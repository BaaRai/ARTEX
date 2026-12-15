# Afinitas cache provider

Layer provider menyelesaikan petunjuk routing cache yang spesifik per endpoint dan dapat memulihkan binding routing TokenHub yang sudah kedaluwarsa. API profil dan uji koneksi meneruskan pengaturan yang sudah dinormalisasi melalui `agent.Config.Options`; fallback environment mempertahankan perilaku yang sudah ada tanpa mengaktifkan afinitas. Pemanggil langsung yang melewatkan opsi baru mempertahankan perilaku legacy.

## Kontrak konfigurasi

Nilai nol `llmpolicy.Options{}` di `agent.Config` mempertahankan jalur provider yang sudah ada: `SessionHeaderKey` kosong tidak mengirim header, dan kunci nonkosong membawa ID sesi logis. Cara ini tidak menambahkan body cache key atau pemulihan binding kedaluwarsa. `Config.CachePolicy()` melaporkan kebijakan legacy yang sama.

Pemanggil dapat mengaktifkan default endpoint secara eksplisit:

```go
cfg.Options = llmpolicy.Options{
    SessionHeaderMode:   llmpolicy.Auto,
    SessionRecoveryMode: llmpolicy.Auto,
    PromptCacheKeyMode:  llmpolicy.Auto,
}
```

Untuk kebijakan yang dipilih secara eksplisit, mode yang dilewatkan dinormalisasi menjadi `off`, kecuali nama header legacy yang nonkosong memilih `custom` ketika mode header dilewatkan. Mode yang didukung adalah:

- `SessionHeaderMode`: `auto`, `custom`, atau `off`; `SessionHeaderKey` menentukan nama header custom.
- `SessionRecoveryMode`: `auto` atau `off`; pemulihan otomatis terbatas pada respons TokenHub di bawah.
- `PromptCacheKeyMode`: `auto`, `session`, atau `off`; session key eksplisit memerlukan format wire Chat Completions atau Responses.

Kontrol ini saling independen. Mematikan header menonaktifkan pemulihan berbasis header, tetapi tidak mematikan body key atau cache implisit provider itu sendiri. `llmpolicy.Resolve` dan `Config.CachePolicy()` menyelesaikan kebijakan tanpa DNS atau request provider. Hasilnya tidak berisi kredensial, prompt, atau nilai identifier sesi.

## Konfigurasi profil

Profil menyimpan `session_header_mode`, `session_recovery_mode` dan `prompt_cache_key_mode`. Header custom nonkosong yang sudah ada dimigrasi ke `custom`; header kosong dimigrasi ke `off`. Recovery dan cache key secara default `off`, termasuk baris baru dan fallback pembacaan. Migrasi dapat diulang dan mempertahankan mode eksplisit, termasuk `auto`. API menerapkan kebijakan ternormalisasi yang sama ke profil aktif, provider terikat profil, dan uji koneksi.

Pengaturan yang dilewatkan mempertahankan nilai tersimpan. Tanpa profil tersimpan, mode yang dilewatkan adalah `off` (header legacy yang diberikan tetap memilih `custom`); menetapkan hanya mode cache key tidak pernah mengaktifkan routing header atau recovery. Formulir profil baru secara default `off`, dan fallback environment tidak mengaktifkan afinitas. Pilih mode secara eksplisit dalam profil untuk opt in. Klien lama yang secara eksplisit mengirim `session_header_key` kosong tanpa mode menonaktifkan header; memilih `auto` secara eksplisit mengaktifkan default endpoint. Pembaruan `POST /api/llm` legacy mempertahankan kebijakan tersimpan dan batas output token, memvalidasi perubahan protokol yang kompatibel sebelum menyimpan, dan membangun ulang runtime dari profil tersimpan penuh.

## Pratinjau pengaturan

Drawer pengaturan LLM mengekspos mode header, recovery, dan body key, serta mempratinjau kebijakan terselesaikan mereka saat endpoint, format API, atau opsi berubah. Drawer membedakan petunjuk yang dinonaktifkan dari default otomatis yang tidak didukung. Platform yang dikenali tidak menjamin cache hit.

Endpoint `POST /api/llm/policy` terautentikasi dan hanya baca menggunakan resolver kebijakan dan default URL SDK yang sama dengan runtime. Endpoint ini tidak memuat kredensial, mengakses database, menyelesaikan DNS, menghubungi provider, atau menyimpan profil. Mode draft yang dilewatkan dinormalisasi menjadi `off`, sesuai opsi runtime; UI mengirim mode yang dipilih secara eksplisit. UI menahan request dengan debounce dan mengabaikan respons untuk masukan yang sudah ketinggalan; perubahan draft tetap memerlukan Save.

## Nilai default dan bukti

Pencocokan otomatis memerlukan HTTPS, hostname hasil parse yang tepat, port default atau 443, segmen path yang cocok, dan format API yang didukung. Path yang cocok dan lebih panjang diutamakan. Substring hostname, alias DNS, tebakan berdasarkan nama model, dan proxy privat yang tidak dikenali tidak memicu default.

| Endpoint / awalan path | Format API | Header otomatis | Body key / pemulihan otomatis | Bukti |
| --- | --- | --- | --- | --- |
| `tokenhub.tencentmaas.com/v1` | Chat | `X-Session-ID` | Kunci; satu pemulihan binding kedaluwarsa | [Caching](https://cloud.tencent.com/document/product/1823/131410), [Bidang Chat](https://cloud.tencent.com/document/product/1823/135872), [kode error](https://cloud.tencent.com/document/product/1823/131595) |
| `openrouter.ai/api` | Chat, Responses, Messages | `x-session-id` | Tidak keduanya | [Sticky routing](https://openrouter.ai/docs/guides/best-practices/prompt-caching), [Messages](https://openrouter.ai/docs/api/api-reference/anthropic-messages/create-a-message) |
| `api.fireworks.ai/inference/v1` | Chat | `x-session-affinity` | Tidak keduanya | [Prompt caching](https://docs.fireworks.ai/guides/prompt-caching) |
| `api.modelarts-maas.com`, `api-ap-southeast-1.modelarts-maas.com` | Chat, Messages | `X-Session-ID` | Tidak keduanya | [Panduan caching MaaS](https://support.huaweicloud.com/bestpractice-maas/bestpractice_maas_0027_02.html) |
| `opencode.ai/inference/openai`, `/inference/go/openai` | Chat, Responses | `x-opencode-session` | Tidak keduanya | [Integrasi harness](https://opencode.ai/docs/console/harnesses/) |
| `opencode.ai/inference/anthropic`, `/inference/go/anthropic` | Messages | `x-opencode-session` | Tidak keduanya | [Integrasi harness](https://opencode.ai/docs/console/harnesses/) |
| `ark.cn-beijing.volces.com/api/v3` | Chat, Responses | Tidak ada | Hanya kunci | [Context caching](https://console.volcengine.com/ark/region:cn-beijing/docs/context-cache) |
| `api.openai.com/v1` | Chat, Responses | Tidak ada | Tidak keduanya; session key eksplisit tersedia | Default konservatif; pengguna dapat opt in |

Dukungan untuk bidang routing tidak membuktikan bahwa setiap model melakukan cache atau bahwa request tertentu akan hit. Dukungan model, panjang/stabilitas awalan, eviction, dan beban tetap berperan. Afinitas otomatis TokenHub Responses/Anthropic, metadata Ark Messages, resource cache Gemini, dan gateway tidak dikenal sengaja berada di luar tabel awal ini. OpenRouter dapat merutekan ulang provider yang tidak tersedia dengan sendirinya; ARTEX tidak mengarang reset sesi sisi klien generik untuk platform lain.

## Perilaku request dan pemulihan

ID sesi transcript logis yang sudah ada tetap stabil. Jika diaktifkan, `prompt_cache_key` tingkat request adalah digest SHA-256 64 karakter darinya; nilai ini tidak menyertakan prompt, kredensial, atau identifier per panggilan yang baru dibuat. Transport menambahkan kunci hanya ke request generasi Chat dan Responses yang memenuhi syarat dan memiliki ID sesi. Nilai JSON lain, termasuk batas token dan data tool, dipertahankan sebagai JSON mentah. Serialisasi Anthropic tidak berubah.

Dengan kebijakan yang dipilih secara eksplisit, header hanya diterapkan ke request POST generasi. Pemulihan TokenHub memerlukan HTTP 410 plus kode terstruktur `410001`, header `X-Session-ID` aktual, body yang dapat di-replay, context aktif, dan anggaran pemulihan per pemanggilan yang belum dipakai. Pemulihan hanya mengubah header routing, mencoba ulang satu kali dengan body/deadline yang sama, dan mempertahankan percakapan logis, body cache key, dan batas output token. Wrapper meneruskan `MaxTokens` tanpa perubahan, termasuk nol (biarkan SDK/provider yang memilih); wrapper tidak mengurangi cap yang dikonfigurasi atau mengubah bidang batas token yang dipilih. Anggaran tersebut dipakai bersama lintas retry HTTP SDK. Respons 410 generik, 429/5xx, error jaringan biasa, dan cache miss tidak merotasi sesi.

Binding yang dirotasi disimpan per instance provider dan per origin/sesi logis, disinkronkan untuk pemanggil konkuren, dibatasi hingga 4096 entri, dan kedaluwarsa setelah 24 jam idle. Restart proses/eviction dapat menyebabkan 410 lain yang dapat dipulihkan. Redirect lintas origin tetap diblokir dan kebijakan redirect yang lebih ketat yang sudah ada dipertahankan. Log pemulihan hanya berisi platform/status/kode, tidak pernah nilai header.

## Integrasi dan dependensi

Perubahan provider, profil/API, dan UI pengaturan merupakan unit review yang terpisah. Input profil dan pratinjau draft menormalisasi opsi sebelum membuat atau memeriksa provider; klien lama mempertahankan semantik bidang yang dilewatkan dan header yang dikosongkan secara eksplisit.

Ini menggunakan rilis resmi `github.com/BaaRai/Norma v0.4.13` yang sama dengan main. Cache key lingkup request diterapkan oleh transport ARTEX; fallback endpoint mencerminkan rilis SDK terpaku tersebut dan diteruskan secara eksplisit ke SDK. Tidak ada fork pribadi atau prasyarat SDK yang belum dirilis.
