# Hook tampering Go terbatas (P4.2 - PR1 Backend, API & Trace)

ARTEX mendukung hook tampering HTTP opt-in khusus operator yang ditulis dalam subset Go terbatas dan deterministik, tanpa runtime Python dan tanpa dependensi interpreter eksternal. Hook berjalan di dalam capture proxy setelah aturan rewrite deklaratif pada setiap fase (`request` atau `response`), bersifat fail-open untuk error apa pun, dan mencatat diff tingkat field ke SQLite `exchange_rewrites`.

## Kill switch dan otoritas

- **Kill switch (`ARTEX_TAMPER_HOOKS_ENABLED=1`, nonaktif secara default)**: ketika tidak diatur atau false, **tidak ada hook yang dimuat** ke capture proxy dan proxy mengikuti jalur baseline yang tidak berubah.
- **Khusus operator**: hook adalah konfigurasi admin global yang hanya dikelola melalui `/api/traffic/hooks*` dan **tidak pernah diekspos sebagai tool agent**.
- **Dibuat dalam keadaan nonaktif**: setiap hook dibuat dengan `enabled: false` dan harus diaktifkan secara eksplisit melalui toggle atau pembaruan.
- **Terenkripsi saat disimpan**: `source` dan `matchers` pada `traffic_tamper_hooks` maupun `traffic_tamper_hook_versions` (migrasi `0011_traffic_tamper_hooks.sql`) dienkripsi saat disimpan dengan `db/secrets.go` (AES-256-GCM) karena hook dapat berisi signing key atau token yang di-hardcode.

## Urutan eksekusi, mode kegagalan & batasan

- **Urutan**: per fase (`priority ASC, id ASC`), **aturan rewrite deklaratif dijalankan terlebih dahulu**, kemudian **hook tampering** menerima pesan setelah aturan diterapkan.
- **Prefilter matcher**: hook menggunakan kembali matcher `traffic/rewrite` yang sama persis (`methods`, `host`, `url_regex`, `headers`, `body_regex`, `status`, `resp_headers`, `resp_body_regex`). Exchange yang tidak cocok tidak pernah memanggil VM.
- **Hanya fail-open (0.7)**: error apa pun yang dikembalikan, panic, timeout, batas langkah, batas memori, atau mutasi HTTP terlarang akan **membatalkan semua mutasi hook tersebut secara atomik**, meneruskan pesan sebelum hook tanpa perubahan, mencatat baris trace `outcome='error'` di `exchange_rewrites` beserta alasannya (`panic`, `timeout`, `step_limit`, `memory_limit`, `forbidden_mutation`, `forbidden_method`, `invalid_url`, `invalid_status`, `forbidden_header`, `invalid_header`, `body_too_large`, `hook_error`), dan memperbarui `last_error` in-memory (`class`, `at`, `count`).
- **Pesan yang dilewati**:
  - **Body biner tidak dimodifikasi di 0.7** (`not rewritten: binary`).
  - Body yang lebih besar dari **1 MiB** (`not rewritten: body too large`), body terkompresi (`Content-Encoding` selain `identity`), upgrade WebSocket, body respons SSE, dan respons ≥ 5 MiB (`StreamLargeBodies`) dilewati.
- **Field tainted tetap termask**: jika aturan rewrite `sensitive: true` menulis field lebih awal dalam fase tersebut, baris trace hook berikutnya untuk field itu hanya mengeluarkan fingerprint HMAC ter-key dan tidak pernah menyimpan plaintext `after_inline`/`after_blob`.

### Batasan sumber daya & penyimpanan

| Batasan | Default |
|---|---|
| Timeout wall-clock per hook | `25 ms` |
| Timeout kumulatif hook per fase | `100 ms` |
| Anggaran langkah CPU per pemanggilan | `100,000` langkah |
| Anggaran alokasi memori per pemanggilan | `4 MiB` |
| Kedalaman pemanggilan | `32` |
| Ukuran pola regexp | `1 KiB` (RE2) |
| Ukuran source | `64 KiB` |
| Ukuran body | `1 MiB` |
| Hook tersimpan / aktif | `50` total / `20` aktif |
| Riwayat versi yang dipertahankan | `20` versi terbaru per hook |

## Spesifikasi subset Go

Hook diurai dengan `go/parser` standar Go dan harus mendeklarasikan `package hook`. Hook **bukan** Go idiomatik penuh; hanya sintaks, field, dan fungsi stdlib virtual persis seperti di bawah ini yang didukung.

### Titik masuk

- Fase request (`phase: "request"`):
  ```go
  package hook
  func OnRequest(req *Request) error
  ```
- Fase response (`phase: "response"`):
  ```go
  package hook
  func OnResponse(req *Request, resp *Response) error
  ```
  Pada `OnResponse`, `req` berisi salinan terisolasi dari request sebagaimana dikirim ke target: penugasan field (`req.Method`, `req.Path`, `req.RawQuery`, `req.Body`, `req.Headers`) dan metode mutator (`req.SetHeader`, `req.AddHeader`, `req.DelHeader`) gagal dengan `forbidden_mutation`, sedangkan penulisan langsung ke elemen map/slice (seperti `req.Headers[k] = ...`, `delete(req.Headers, k)`, atau `req.Body[0] = ...`) hanya memodifikasi salinan VM dan dibuang tanpa memengaruhi exchange di jaringan atau trace.

### Sintaks yang diizinkan

- `import`, `const` (literal dasar / bool / unary `-`) di level package, dan definisi `func` pembantu (tanpa receiver, tanpa `init()`, tanpa `var` di level package, tanpa deklarasi `type`).
- Pernyataan: `:=`, `=`, `+=`, `-=`, `++`, `--`, `var` lokal, `if` / `else if` / `else`, `for` (gaya C, hanya kondisi, `for {}` tak hingga, dan `for k, v := range ...` dengan **kunci map terurut secara leksikografis**), `break`, `continue`, `return`.
- Ekspresi: literal (`int`, `float`, `string`, `rune`, `bool`, `nil`), unary (`!`, `-`, `+`), binary (`+`, `-`, `*`, `/`, `%`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`), pengindeksan (`x[i]`, `m[k]`, comma-ok `v, ok := m[k]`), pengirisan (`x[lo:hi]`), literal komposit (`[]byte{...}`, `[]any{...}`, `map[string]any{...}`), konversi tipe (`[]byte(s)`, `string(b)`, `int(x)`, `int64(x)`, `float64(x)`, `byte(x)`), asersi tipe (`v, ok := x.(T)` untuk `string`, `bool`, `int`/`int64`, `float64`, `[]byte`, `[]any`, `map[string]any`).
- Koleksi: `[]byte`, `[]any`, `map[string]any` (ditambah `map[string][]string` untuk `Headers` dan `url.ParseQuery`).
- Builtin yang diizinkan: `len`, `cap`, `append`, `make`, `delete`, `string`, `int`, `int64`, `float64`, `byte`, `panic`.

### Konstruksi terlarang (ditolak dengan HTTP 400 saat validasi)

- Import terlarang: `os`, `io`, `io/fs`, `net`, `net/http`, `os/exec`, `syscall`, `unsafe`, `reflect`, `time`, `math/rand`, `crypto/rand`, `fmt`, `sort`, atau paket apa pun di luar allowlist tertutup di bawah ini; import dot (`.`) dan blank (`_`).
- Sintaks terlarang: `go` (goroutine), `chan` / `select`, `defer`, `goto`, `switch`, literal anonim `func(...)`, `&` (address-of), `init()`, `var` di level package, `type` kustom / metode.
- Builtin terlarang: `recover`, `print`, `println`, `close`, `complex`, `real`, `imag`, `new`.

### API `Request` dan `Response`

| Tipe | Field / Metode | Akses | Catatan |
|---|---|---|---|
| `*Request` | `Scheme`, `Host`, `Port` (`string`) | **Hanya baca** | Mencoba menetapkan akan gagal secara atomik (`forbidden_mutation`) |
| `*Request` | `Method`, `Path`, `RawQuery` (`string`) | R/W (`OnRequest`), R/O (`OnResponse`) | `CONNECT` ditolak; `Path` harus diawali `/` |
| `*Request` | `Headers` (`map[string][]string`) | R/W (`OnRequest`), R/O (`OnResponse`) | Header terlarang (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Expect`, `Upgrade`, `Proxy-*`, `X-ARTEX-Replay-Nonce`) dan nilai CRLF/NUL ditolak secara atomik |
| `*Request` | `Body` (`[]byte`) | R/W (`OnRequest`), R/O (`OnResponse`) | Dibatasi 1 MiB; memodifikasi akan menghapus `Content-Length`, `ETag`, `Content-MD5`, `Content-Encoding` |
| `*Request` / `*Response` | `GetHeader(name) string`, `SetHeader(name, val)`, `AddHeader(name, val)`, `DelHeader(name)` | Metode | Melakukan kanonikalisasi kunci header |
| `*Response` | `Status` (`int`) | R/W (`OnResponse`) | Harus `200..599` tidak termasuk `204` dan `304` |
| `*Response` | `Headers` (`map[string][]string`), `Body` (`[]byte`) | R/W (`OnResponse`) | Invarian header & body 1 MiB yang sama |

### Paket & fungsi stdlib virtual yang diizinkan

- `strings`: `Contains`, `HasPrefix`, `HasSuffix`, `Index`, `TrimPrefix`, `TrimSuffix`, `ToLower`, `ToUpper`, `TrimSpace`, `ReplaceAll`, `Split` (mengembalikan `[]any` berisi string), `Join`, `Repeat`.
- `bytes`: `Contains`, `HasPrefix`, `HasSuffix`, `Equal`, `Index`, `TrimSpace`, `ToLower`, `ToUpper`, `ReplaceAll`, `Repeat`.
- `encoding/json`: `Decode(b []byte) (any, error)`, `Marshal(v any) ([]byte, error)` (mengurutkan kunci objek secara deterministik).
- `encoding/base64`: `EncodeToString`, `DecodeString`, `URLEncodeToString`, `URLDecodeString`.
- `encoding/hex`: `EncodeToString`, `DecodeString`.
- `net/url`: `QueryEscape`, `QueryUnescape`, `ParseQuery`, `EncodeQuery`.
- `regexp`: `MatchString`, `FindString`, `ReplaceAllString` (RE2, pola ≤ 1 KiB).
- `crypto/sha256`: `Sum256`, `Sum256Hex`.
- `crypto/hmac`: `SHA256(key, data)`, `SHA256Hex(key, data)`.
- `strconv`: `Atoi`, `Itoa`, `ParseBool`, `FormatBool`.
- `errors`: `New`.

## API admin & trace SQLite

Semua rute memerlukan token administrator:

| Rute | Perilaku |
|---|---|
| `GET /api/traffic/hooks` | Mencantumkan hook dalam urutan eksekusi (`priority ASC, id ASC`) beserta `version`, `load_error`, `last_error`, dan `enabled_by_env`. |
| `POST /api/traffic/hooks` | Memvalidasi AST + matcher (400 jika error) dan membuat hook nonaktif (`version: 1`). |
| `PUT /api/traffic/hooks/{id}` | Memvalidasi dan memperbarui hook, menaikkan `version` dan menambahkan entri ke `traffic_tamper_hook_versions`. |
| `DELETE /api/traffic/hooks/{id}` | Menghapus hook beserta riwayat versinya secara cascade. |
| `POST /api/traffic/hooks/{id}/toggle` | Body `{"enabled": true|false}`. |
| `GET /api/traffic/hooks/{id}/versions` | Mencantumkan revisi tersimpan dari yang terbaru. |
| `POST /api/traffic/hooks/{id}/rollback` | Body `{"version": N}`; memulihkan revisi `N` sebagai versi monotonik baru. |
| `POST /api/traffic/hooks/dry-run` | Menjalankan hook tersimpan (`hook_id`) atau inline (`phase`, `matchers`, `source`) terhadap `request`/`response` sintetis tanpa menyentuh traffic aktif. |

Di SQLite, `exchange_rewrites` menambahkan `source_kind` (`'rule'` | `'hook'`), `hook_id`, dan `hook_version`. Baris trace hook menyimpan JSON metadata ringkas (`{"kind":"hook","id":...,"name":...,"version":...,"sha256":...}`) di `rule_snapshot` (tidak pernah source lengkap per exchange) dan mempertahankan data client/target asli di `exchanges`/`exchange_bodies`.
