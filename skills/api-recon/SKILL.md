---
name: api-recon
description: Panggil skill ini saat mengumpulkan endpoint API sebuah situs web.
---

# API recon (rekognisi API frontend)

Dalam engagement yang **terotorisasi**, temukan semaksimal mungkin: **API backend** (path, method, parameter, body respons), **rute frontend**, dan **titik pemicu fitur UI** (tab, modal, aksi tabel, dll.).

---

## Batasan dan larangan (agen wajib membaca, pelanggaran berarti keluar dari batas)

Skill ini **hanya melakukan rekognisi API / permukaan parameter**; ini bukan fase berburu kerentanan atau eksploitasi.

### Batasan tugas

| Cakupan | Diizinkan | Dilarang |
|---|---|---|
| **Target** | Daftarkan path, method, parameter, rute, titik pemicu UI | Kerentanan SQLi/XSS/eskalasi privilege/brute-force/fuzz, serangan paket termodifikasi, operasi destruktif |
| **Auth** | Hook + stub/mock untuk melewati gerbang login **sisi klien** | Meminta kredensial kepada pengguna atau menebaknya; mencoba pengiriman form login asli |
| **Runtime** | Hook endpoint tanpa kredensial dan gunakan respons mock untuk membawa SPA ke shell pasca-login | Alur yang memerlukan sesi backend asli untuk dilanjutkan |

### Analisis dinamis tanpa kredensial (default Phase 3)

1. Gunakan `preload.js` / `runtime_harvest.js` untuk **mencegat dan memberi stub** endpoint bootstrap seperti login, izin, dan menu;
2. Kembalikan body mock untuk endpoint query bisnis yang **strukturnya benar, membawa kode bisnis sukses, dan datanya boleh kosong**;
3. Tetap render halaman pasca-login di frontend bahkan tanpa backend atau dalam kondisi 401, sehingga memicu lebih banyak trafik XHR/fetch/WebSocket;
4. **Data kosong, tabel kosong, dan UI placeholder adalah hal yang diharapkan**, jangan beralih ke login asli atau pengujian kerentanan karena hal itu.

**Dalam satu kalimat**: gunakan mock untuk membuka rute frontend dan mounting komponen serta **hanya catat permintaan keluar**; apa pun yang dikembalikan backend tidak penting, yang penting adalah **endpoint lain mana saja yang masih dipanggil frontend**.

### Larangan proses yang ketat

| Dilarang | Lakukan sebagai gantinya |
|---|---|
| Melakukan grep/curl/Read pada entry utama `index-*.js` untuk mengekstrak path API sebelum Phase 1 selesai | Jalankan `OUTDIR/harvest_static.py` |
| Menulis skrip pengganti harvest secara manual seperti `extract_apis.py` | Edit `OUTDIR/harvest_static.py` lalu jalankan ulang |
| Mengulangi grep/perintah yang sama setelah ≥2 kegagalan | Ganti strategi: baca tool_logs, sesuaikan harvest, konsultasikan reference |
| Melewati gerbang A/B dan menjalankan yang asli langsung dari `scripts/` | Salin ke OUTDIR dan sesuaikan dengan target |
| Username/password asli, OTP, OAuth, dan autentikasi lain | stub/mock (lihat di atas) |
| Melewati stub "untuk mendapatkan data asli" dan menjalankan pengujian eskalasi privilege/injeksi | Hanya catat permintaan keluar; itu batas recon |
| Operasi yang tidak dapat dibalikkan seperti penghapusan, ekspor data sensitif, atau penulisan massal | Berlaku sama untuk klik selama coverage |
| Mengklaim semua halaman dan endpoint sudah tertangkap sebelum enumerasi runtime + dinamis selesai | Lihat "Definisi selesai" atau catat keterbatasannya |
| Mengklaim coverage parameter penuh sebelum matriks pemicu parameter + diff selesai | Matriks Phase 3b + diff Phase 5 |
| Menyimpulkan required/optional dari satu sampel runtime | Diff multisampel atau aturan validasi / inferensi berbasis error |

---

## Model dua lapis + mode eksekusi

| Lapisan | Output | Keterbatasan |
|---|---|---|
| **Statis** (bundle JS) | Path endpoint lengkap, draft rute, kandidat field perakitan payload | Tanpa method HTTP; parameter perlu Phase 1b; melewatkan URL yang dirakit saat runtime |
| **Runtime** (sesi live) | Method + body + respons + URL dinamis + WS/SSE; diff multisampel mengisi parameter | Halaman harus benar-benar ter-render sebelum permintaan terpanggil; satu sampel tidak dapat menentukan required/optional |

| Mode eksekusi | Engine | Paling cocok untuk |
|---|---|---|
| **depth** | `runtime_harvest.js` (Puppeteer) | Inventaris API, METHOD/parameter/body respons, WS/SSE, eksekusi batch yang dapat direproduksi |
| **coverage** | browser + `preload.js` | Klik tab/modal/tabel untuk coverage fitur lebih dalam |
| **both** | depth lalu coverage | Paling lengkap, paling memakan waktu |

**Metodologi parameter** (tidak ada skrip universal): path melalui harvest/regex; parameter melalui **perluasan jendela anchor + rantai binding UI + diff multisampel + inferensi berbasis error** (resep grep ada di [reference.md](reference.md) bagian J).

---

## Definisi selesai

Recon hanya boleh dinyatakan selesai bila semua hal berikut terpenuhi:

- [ ] **Statis**: harvest Phase 1 menghasilkan `api_static.txt`, `routes.txt`, `js/`
- [ ] **Runtime**: minimal salah satu dari depth atau coverage; coverage/both memerlukan **hook yang berfungsi + loop enumerasi dinamis**
- [ ] **Di dalam shell**: mengunjungi path bisnis tidak berakhir di `/login` (hati-hati dengan hash routing)
- [ ] **Parameter**: coverage/both telah menyelesaikan matriks pemicu parameter + `param_samples.json`; Phase 5 telah menggabungkan `params_merged.json`
- [ ] **Depth** (jika halaman modul kosong): pemulihan pohon izin Phase 4 dan jalankan ulang sampai **API tingkat modul** muncul (bukan hanya locale/bootstrap)
- [ ] **Pengiriman**: output Phase 5 lengkap (lihat tabel output Phase 5); `insert_assets` menulis aset service dan endpoint

---

## Skrip dan gerbang

`scripts/` hanya merupakan template referensi; **dilarang** menjalankan yang asli secara langsung dan memperlakukan hasilnya sebagai final.

**Aturan**: baca dulu → sesuaikan dengan target → tulis ke `OUTDIR` (mis. `recon/`) → catat `CHANGES.md`; jika tidak cocok, tulis ulang mengikuti metodologi dan hanya pinjam strukturnya.

| Gerbang | Kapan | Skrip referensi → salinan OUTDIR | Edit yang umum diperlukan |
|---|---|---|---|
| **A (statis)** | Setelah Phase 0, sebelum eksekusi harvest/spider **pertama** | `harvest_static.py` / `spider_mpa.py` | **Sebagian besar situs berjalan baik dengan regex default**; hanya sesuaikan regex endpoint, `publicPath` webpack/Vite, atau exclude/cookie MPA bila manifest/dialek tidak cocok |
| **B (runtime)** | Setelah Phase 2, sebelum menjalankan depth/coverage | `runtime_harvest.js` / `preload.js` + `config.json` | Kunci Cookie/localStorage, nilai sukses yang dinetralkan, stub, regex login, prefix API, routing hash/history |

**Urutan SPA wajib** (tidak dapat ditukar; nomor phase lebih diutamakan daripada "eksplorasi dulu, skrip belakangan"):

| Langkah | Wajib | Dilarang |
|---|---|---|
| Setelah Phase 0 | Perintah Bash berikutnya = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | curl/grep/Read entry utama `index-*.js` (biasanya >500KB) |
| Gate A | Salin skrip → lakukan edit kecil seperlunya → **jalankan segera** | Mengekstrak API secara manual terlebih dahulu lalu memutuskan apakah akan harvest |
| Sebelum Phase 1 selesai | Verifikasi output dengan `wc -l`; bila 404 perbaiki harvest lalu coba lagi | Skrip ekstrak tulisan tangan; terus-menerus melakukan grep pada URL yang tidak pernah diunduh |
| Mulai Phase 1b | grep hanya `OUTDIR/js/*.js` | Menggantikan harvest dengan bundle utama |

- ✅ Salin `harvest_static.py` → (opsional) sesuaikan regex → **jalankan segera**
- ❌ curl bundle utama → grep berulang kali → tulis ekstrak sekali pakai → harvest hanya di akhir
- **MPA**: setelah Phase 0 perintah Bash berikutnya = `python3 OUTDIR/spider_mpa.py ...`

---

## Batasan tooling dan output

| Batasan | Detail |
|---|---|
| File besar | File `index-*.js` >100KB **dilarang** dimasukkan ke konteks melalui Read/grep; proses secara batch dengan skrip OUTDIR |
| Output grep | Harus menggunakan `\| head -20` atau `-m 5`; hanya simpan ringkasan path dalam percakapan, jangan tempel fragmen bundle |
| Verifikasi | Gunakan `wc -l`, `ls \| wc -l`; jangan Read seluruh direktori |
| Probe pertama regex | Opsional, ≤1 kali, hanya pada potongan kecil ≤50KB atau HTML; hasil statis resmi berasal dari harvest |
| reference | Resep/template/troubleshooting ada di [reference.md](reference.md); jangan tampilkan teks lengkap secara inline berulang kali |

---

## Roadmap eksekusi

```
Phase 0 classify + OUTDIR
  → Gate A → Phase 1 harvest (★ run immediately ★)
  → Phase 1b parameter reverse engineering
  → Phase 2 three auth gates → config.json
  → Gate B → Phase 3 runtime + parameter matrix
  → Phase 4 permission tree (if needed) → rerun Phase 3
  → Phase 5 merge report + insert_assets batch-inserts every discovered service and endpoint API asset; never omit a discovered asset when inserting
```

Centang item secara berurutan; **jangan pindah ke phase berikutnya sebelum phase sebelumnya selesai**.

1. [ ] **Phase 0**: triage awal SPA/MPA; buat `OUTDIR` → [Phase 0](#phase-0--classification)
2. [ ] **Gate A + Phase 1**: salin skrip → harvest **segera** → verifikasi dengan `wc -l` → [Phase 1](#phase-1--static)
3. [ ] **Phase 1b**: perluasan jendela anchor + lapisan binding → `param_candidates.json` → [Phase 1b](#phase-1b--parameter-reverse-engineering)
4. [ ] **Phase 2**: tiga gerbang auth → `config.json` → [Phase 2](#phase-2--the-three-auth-gates)
5. [ ] **Gate B**: sesuaikan skrip runtime → [Phase 3](#phase-3--runtime)
6. [ ] **Phase 3**: depth / coverage / both; pastikan berada di dalam shell; matriks pemicu parameter → `param_samples.json`
7. [ ] **Phase 4** (bila perlu): pohon izin → perbaiki stub → jalankan ulang Phase 3 → [Phase 4](#phase-4--permission-tree-restoration)
8. [ ] **Phase 5**: gabungkan output + laporan + `insert_assets` → [Phase 5](#phase-5--merge-and-report)

---

## Phase 0 - klasifikasi

Ambil HTML entry dan **buat `OUTDIR`** (jangan ubah `scripts/` milik skill):

- **SPA**: shell kosong + `<div id=app>` + chunk → Phase 1-5
- **MPA**: SSR + `<form>`, tanpa bundle endpoint → setelah gerbang A:

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

Menghasilkan `forms.txt`, `links.txt`, `api_inline.txt`. Untuk SPA, jika forms ≈ 0 → beralih ke Phase 1.

---

## Phase 1 - statis

Ikuti [Skrip dan gerbang](#scripts-and-gates) · [Batasan tooling dan output](#tooling-and-output-constraints).

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest: parse skrip HTML → manifest webpack/Vite → unduh semua lazy chunk → hasilkan `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt`.

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- jumlah chunk vs manifest: bila 404 perbaiki harvest lalu coba lagi; jangan curl chunk satu per satu secara manual
- Entri dalam `api_static.txt` terlalu sedikit → longgarkan regex endpoint di dalam OUTDIR lalu jalankan ulang (lihat reference)

### Phase 1b - rekayasa balik parameter

Path berasal dari Phase 1; field parameter memerlukan recon terpisah. Lihat [Batasan tooling dan output](#tooling-and-output-constraints) untuk aturan grep.

**Kriteria selesai**: untuk setiap endpoint penting, Anda dapat menjawab nama field, lokasi transport, inferensi tipe, wajib atau tidak, nilai sampel, dan tingkat kepercayaan.

#### 1b.0 - bentuk transport

| Bentuk | Lokasi parameter | Periksa pertama secara statis |
|---|---|---|
| REST JSON | body + query | `(params\|data\|body)\s*:\s*\{` di dekat anchor path |
| GraphQL | `variables` | template gql, `$page: Int` |
| Formulir tradisional | urlencoded | `<form>`, `FormData` |
| Unggahan file | multipart | `FormData.append` |
| Parameter path | `/user/:id` | tabel rute + `useParams` / `$route.params` |
| Terenkripsi/ditandatangani | dibungkus dalam `sign`/`data` | Hook input fungsi kripto (reference bagian D) |

Output: beri anotasi setiap endpoint dengan `transport: query|json|form|graphql|encrypted`.

#### 1b.1 - perluasan jendela anchor

Lakukan anchor pada path yang diketahui dan lebarkan jendelanya untuk menemukan objek perakitan payload:

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| Lapisan pembungkus | Petunjuk parameter |
|---|---|
| instance axios | `data` / `params` |
| Permintaan terpadu | Field global yang diinjeksi interceptor |
| Klien OpenAPI | Signature method yang dihasilkan |
| React Query / SWR | Argumen kedua hook |
| Vue composable | Input composable |

Sisa tipe: `yup`/`zod`/rules, `Form.Item name=`, Swagger yang tertanam.

→ `param_candidates.json`:`{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 - lapisan binding

```
Form field → onFinish/handleSubmit → transform → API payload
```

| Sumber binding | Teknik |
|---|---|
| Submit form | Ikuti submit → transform → API |
| Pencarian tabel | `getFieldsValue()` → `params` |
| Rute | `:id` / `?tab=` |
| Interceptor | `tenantId` global, pagination, sign |
| Pilihan enum | `options` → nilai enum API |

Gunakan call stack DevTools untuk menelusuri ke atas dari `fetch`/`XHR.send` ke fungsi perakitan payload.

#### 1b.3 - tiga pertanyaan perakitan payload (bukan tiga gerbang auth Phase 2)

| Pertanyaan | Yang harus dijawab |
|---|---|
| **Perakitan** | Di mana payload dibangun, jejak transform |
| **Validasi** | required, pattern, enum |
| **Transport** | path / query / body / multipart / headers |

Gerbang interceptor (Phase 2) juga merupakan tempat field yang diinjeksi secara global dibaca (Authorization, `X-Tenant-Id`, sign).

#### 1b.4 - menghubungkan ke Phase 3

Field kandidat berasal dari lapisan statis/binding; **dependensi required/optional/kondisional** memerlukan matriks parameter Phase 3 + diff + inferensi berbasis error Phase 5.

---

## Phase 2 - tiga gerbang auth

grep di `OUTDIR/js/` (dengan `head`) dan tulis temuannya ke `config.json` (resep ada di reference):

| Gerbang | Pertanyaan | Kata kunci |
|---|---|---|
| **Gerbang render** | Bagaimana aplikasi menentukan pengguna sudah login? | `isLogin`, `getToken`, Cookie/localStorage |
| **Gerbang interceptor** | Apa yang memicu redirect ke `/login`? | `response_code`, `errno`, axios interceptor |
| **Gerbang konten** | Dari mana menu/izin berasal? | `menu`, `permission`, `role`, `acl`, `routes` |

Jangan pernah memperlakukan nama kunci localStorage sebagai kredensial, konfirmasikan dari chunk/rantai permintaan.

**Keluar = gerbang B**: tulis kesimpulan ke `config.json` dan edit `OUTDIR/runtime_harvest.js` / `preload.js`.

### Phase 2b - observasi API (opsional)

Gunakan salinan `preload.js` di OUTDIR untuk mengkonfirmasi nama kunci sesi, Authorization, dan URL API bersarang:

| Konfigurasi | Output |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | Observasi header |
| `extractUrlsFromResponse: true` | Sub-API di dalam respons |
| `observe.storageReads/cookieReads: true` | Mengisi ulang config |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

Setiap ronde coverage mengekspor: `__API_RECON_LOG__`, `__API_RECON_DETAIL__`, `__API_RECON_ROUTES__`, `__API_RECON_OBSERVE__`.

---

## Phase 3 - runtime

Gate B harus sudah lolos; ikuti [Batasan dan larangan](#boundaries-and-prohibitions-agents-must-read--violation-means-going-out-of-bounds) · strategi mock tanpa kredensial.

Atur `"runtimeMode": "depth" | "coverage" | "both"` di `config.json` (template ada di reference).

### Hook dan stub (bersama untuk depth + coverage)

| Lapisan | Cakupan | Tujuan |
|---|---|---|
| L1 presisi | stub auth/izin/bootstrap | Loloskan auth layar pertama |
| L2 perbaikan negatif | Semua respons JSON | Kode belum login → sukses |
| L3 fallback | `/api` dll. yang tidak cocok dengan L1 | Body sukses kosong untuk membuka UI |

- **depth**: auth palsu + `forward` untuk mempatch kode bisnis + `stubs`; iterasikan `routes` (hash/history); hasilkan `runtime_api.json`
- **coverage**: injeksikan `preload.js` di **document-start** (CDP `addScriptToEvaluateOnNewDocument` atau Userscript)

Verifikasi: `window.__API_RECON_PRELOAD__` ada; path bisnis tidak jatuh kembali ke `/login`.

```bash
cd recon && npm ci --ignore-scripts
node runtime_harvest.js config.json
```

### 3b - enumerasi dinamis coverage (wajib)

1. Nav utama/sidebar: klik setiap item, tunggu 1-3s untuk jaringan
2. Tab: `role=tab`, `.ant-tabs-tab`
3. Tabel: lihat/edit/detail baris pertama
4. Toolbar: export, filter, create (**hindari penghapusan yang tidak dapat dibalikkan**)
5. Saat masuk ke setiap modul: gabungkan API/rute
6. SPA: `pushState` terkontrol untuk path yang tidak tercakup `routes.txt` (dilarang untuk MPA)

**Matriks pemicu parameter** (wajib): catat sekali per jenis operasi per modul dan **diff beberapa sampel**:

| Operasi | Parameter yang biasanya diperoleh |
|---|---|
| Layar pertama daftar | Pagination + filter default |
| Klik pencarian | keyword, filter |
| Filter lanjutan | Lebih banyak optional |
| Buat/edit | Entitas lengkap |
| Massal/export/urutkan | `ids[]`, `exportType`, `sortField` |

**Saat memakai stub, body/header keluar tetap asli**, permintaan adalah sumber kebenaran. Pencatatan → `scan_raw.json`, `param_samples.json`, `api_detail.json`.

- **Vue**: `neutralizeVueRouter: true` + preload document-start
- **React**: `routes.txt` + klik sidebar + `pushState`
- **both**: depth 3a terlebih dahulu, lalu coverage 3b

---

## Phase 4 - pemulihan pohon izin

**Pemicu**: halaman modul kosong / hanya bootstrap (mis. locale) per rute → gerbang konten belum lolos.

| Gejala | Makna |
|---|---|
| Berhasil masuk ke dalam shell | Gerbang render + gerbang interceptor lolos |
| Item sidebar hilang/kosong saat diklik | Bentuk stub tidak lengkap atau kode izin tidak lengkap |
| API per rute sama dan sangat sedikit | `v-if permission` tidak lolos |
| `routes.txt` jauh lebih kecil daripada bundle | Harus dilengkapi dari modul auth |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

Rantai khas: `role_permissions` (kode datar) + `permissions/all` (pohon) → `getResultTree` → `userRouteAuth[CODE].url`.

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

Output antara: `route_map.json`, `userRouteAuth.json`, `permissions_tree.json`, `*_stub.json`, `perm_codes_all.txt`.

Pemeriksaan stub: `response_code` luar cocok dengan gerbang interceptor; kode datar selaras dengan pohon; `routes` mencakup setiap link di `route_map`.

Setelah memperbarui `config.json`, **jalankan ulang Phase 3**. Untuk SPA besar, sesuaikan `waitUntil`, `routeTimeout`, `perRouteMs` (lihat bagian A3/I di reference).

---

## Phase 5 - penggabungan dan laporan

### Tabel output

| File | Phase | Isi |
|---|---|---|
| `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt` | 1 | Bundle statis dan path |
| `param_candidates.json` | 1b | Kandidat field parameter statis |
| `config.json` | 2 | Tiga gerbang + konfigurasi runtime |
| `runtime_api.json` | 3a | Pencatatan depth terperinci (termasuk WS/SSE) |
| `param_samples.json`, `scan_raw.json`, `api_detail.json` | 3b | Multisampel, log klik, detail |
| `route_map.json` etc. | 4 | Intermediate pohon izin (bila dijalankan) |
| `params_merged.json` | 5 | Field parameter yang digabungkan + kepercayaan |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | Rute, API, parameter, titik fitur, keterbatasan |
| **insert_assets** | 5 | Tulis semua aset service dan endpoint ke asset store |

### 5b - penggabungan parameter

Diff dari `param_samples.json`; **tidak ada skrip penggabungan universal**. Aturan kepercayaan ada di reference J7 (high/medium/low/awaiting-trigger).

### 5c - inferensi berbasis error

Dalam cakupan yang terotorisasi, Anda boleh mengirim permintaan tidak lengkap untuk membaca 400s (**ini adalah recon parameter, bukan pengujian kerentanan**): `field 'x' is required`, error enum, dll. Perhatikan pembungkusan `data`, `variables`, dan `bizData` sebelum enkripsi.

Laporan harus menyatakan: runtimeMode, jumlah API statis/runtime, kepercayaan parameter, modul yang belum tercakup, dan ringkasan `CHANGES.md` relatif terhadap skrip referensi.

Struktur `site_map.json` yang disarankan:

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

Field lain dan resep grep ada di [reference.md](reference.md).

---

## Catatan umum

- **Agnostik framework**: lazy loading webpack/Vite/Angular bekerja dengan cara yang sama
- **Transport**: REST/JSON, GraphQL, WebSocket, SSE; gRPC-web di luar cakupan
- **SSR**: fetch sisi klien dapat direkam; RSC/Server Actions tidak sepenuhnya dapat dienumerasi
- **Titik buta**: JSVMP, WASM, HMAC/mTLS yang ketat → statis + catat keterbatasan
- **Titik buta parameter**: coupling kondisional, parameter tersembunyi, perakitan payload WASM → "awaiting trigger" / "unreachable"
- **Statis adalah jaring pengaman**: bila runtime terhambat, statis tetap dapat mengenumerasi endpoint

---

## Sumber daya tambahan

- Resep grep, template `config.json`, troubleshooting, hook, bagian J rekayasa balik parameter, template site_map: **[reference.md](reference.md)**
- Path skrip referensi ada di tabel [Skrip dan gerbang](#scripts-and-gates)
