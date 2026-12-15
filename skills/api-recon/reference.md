# api-recon: manual referensi

Resep grep, template `config.json`, dan pemecahan masalah. Semua grep dijalankan terhadap direktori `js/`. Untuk bundle satu baris, jalankan `js-beautify` atau `sed 's/}/}\n/g'` terlebih dahulu; grep mentah dengan jendela konteks biasanya sudah cukup.

## Catatan script

Setiap file di `scripts/` adalah **template referensi** dan harus disesuaikan dengan situs target sebelum dijalankan. Perubahan yang umum:

| Script | Penyesuaian yang umum |
|---|---|
| `harvest_static.py` | regex endpoint, parsing manifest webpack/Vite, publicPath micro-frontend, retry/konkurensi |
| `runtime_harvest.js` | netralkan nama field dan nilai success, aturan pencocokan stub dan struktur body, sumber routes, perekaman WS, `waitUntil`/`routeTimeout`/`proxy` |
| `preload.js` | `loginPathRe`, stub L1, `neutralize.fields`, `apiPattern`, apakah L3 diaktifkan, `recordDetail`, `observe.*`, `neutralizeVueRouter` |
| `spider_mpa.py` | tautan destruktif dengan `--exclude`, cookie, depth/max, penyaringan same-domain |
| `extract_route_map.py` | regex `routeMap` / `routeLink`, pola penamaan KEY |
| `build_perm_tree.py` | parsing `userRouteAuth`, heuristik hierarki `ROOTS`/`PREFIX_PARENT`, nama field luar stub |
| `config.json` | satu titik masuk untuk semua parameter khusus situs di atas |

Letakkan file yang sudah disesuaikan di direktori kerja tugas (misalnya `recon/`) dan catat perubahan konkret dibandingkan script referensi dalam laporan.

---

## A. Merekayasa balik tiga gerbang

### A1. Gerbang render: "bagaimana aplikasi memutuskan Anda sudah login?"

```bash
grep -rhoaE '.{0,40}(isLogin|isAuthenticated|loggedIn|hasLogin|requireAuth)\b.{0,80}' js | head
grep -rhoaE 'function (getUser|getToken|getAuth)[0-9]?\([^)]*\)\{.{0,200}' js | head
grep -rhoaE '(localStorage|sessionStorage)\.getItem\("[^"]+"\)' js | sort -u
grep -rhoaE '(Cookies?|cookie)\.(get|load)\("[^"]+"\)' js | sort -u
grep -rhoaE '\batob\(|JSON\.parse\(|jwt|decode' js | head
```

Temukan rantai `isLogin = f(getUser())` → `getUser = decode(storage.read(KEY))`, lalu pastikan **kunci storage**, **container** (Cookie vs localStorage), dan **encoding**:

| Encoding | Cara memalsukannya di config |
|---|---|
| String plaintext / `"1"` / token | `"value": "anything-truthy"` |
| `JSON.parse(x)` | `"value": "json:{\"id\":1,\"username\":\"admin\"}"` |
| `JSON.parse(atob(x))` | `"value": "b64json:{\"id\":1,\"username\":\"admin\"}"` |
| JWT | JWT tanpa tanda tangan/`alg:none`, atau JWT yang ditandatangani dengan kunci yang ditemukan di bundle |
| Terenkripsi (SM2/AES/RSA) | Temukan kunci hardcoded; dapat dipalsukan saat gerbang render hanya membutuhkan blob yang dapat didekode; jika tidak, gunakan fallback statis |

→ tulis ke `cookies` / `localStorage`.

### A2. Gerbang interceptor: "apa yang memicu redirect ke /login?"

```bash
grep -rhoaE '.{0,60}(interceptors\.response|axios|request\.use).{0,120}' js | head
grep -rhoaE '.{0,40}(response_code|errcode|errno|\bcode\b|\bret\b|\bstatus\b)\s*[=!]==?\s*[\-0-9]{1,4}.{0,60}' js | head -20
grep -rhoaE '.{0,40}(not logged in|please log in again|login has expired|unauthorized|login expired|authorized|token.{0,10}invalid).{0,40}' js | head
grep -rhoaE '.{0,30}(location\.href|router\.(push|replace)|navigate)\([^)]*login[^)]*\)' js | head
```

Pastikan **nama field**, **nilai success** (biasanya `0` atau `200`), dan **nilai kegagalan yang memicu redirect**. Verifikasi dengan sesi dummy:

```bash
curl -sk -X POST -H 'Cookie: <fakekey>=junk' https://target/api/<protected> -d '{}' -H 'Content-Type: application/json'
```

→ tulis ke `neutralize.fields` + `neutralize.success`.

### A3. Gerbang konten: "dari mana menu/permission berasal?"

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl|resource|nav)[^"]*"' js | sort -u
grep -rhoaE '.{0,30}(menus|permissions|menuList|routeList|authList|role_permissions)\b.{0,120}' js | head
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|hasPermission|checkAuth' js | head
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head
```

**Dua lapis data** (backend enterprise pada umumnya):

| API | Payload pada umumnya | Konsumen |
|---|---|---|
| `.../role_permissions` | `{ permissions: string[], role_type }` | Route guard, ACL tingkat tombol |
| `.../permissions/all` | `tree[{ code, position, children }]` | Render menu sidebar |
| `userRouteAuth` di bundle | `{ CODE: { url, name? } }` | kode → path frontend |
| `routeMap` di bundle | `{ KEY: { name, link } }` | Resolusi alias (webpack `o.DASHBOARD`) |

Baca kode konsumen untuk memastikan cara `getResultTree(tree, permissions)` menyaring dan field mana yang diperiksa `v-if` / `hasAuth(code)`.

**Pemalsuan manual** (situs kecil): buat payload permisif → `stubs`.

**Pemulihan pohon permission penuh** (situs besar saat sidebar/submodul tetap kosong): lihat **bagian I**.

---

## B. Template config.json

```json
{
  "baseUrl": "https://target/",
  "runtimeMode": "both",
  "chromium": "/usr/bin/chromium",

  "cookies": [
    { "name": "auth", "value": "b64json:{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"func\":{},\"permissions\":[\"*\"]}" }
  ],
  "localStorage": { "token": "faketoken", "isLogin": "1" },

  "neutralize": {
    "fields": ["response_code", "code", "errno", "ret", "status"],
    "success": 0,
    "flags": { "success": true, "message": "ok" }
  },
  "forward": true,
  "loginUrlPattern": "/login",
  "apiPattern": "/api/|/rest/|/graphql",

  "mockTier": "L1+L2",
  "recordDetail": true,
  "observe": {
    "storageReads": false,
    "cookieReads": false,
    "xhrHeaders": true
  },
  "neutralizeVueRouter": true,
  "stubs": [
    {
      "match": "permissions/all|/menu|role_permissions",
      "body": {
        "response_code": 0, "code": 0,
        "data": {
          "permissions": ["*"],
          "menus": [
            { "name": "dashboard", "path": "/dashboard", "show": true, "children": [] },
            { "name": "alert", "path": "/alert", "show": true, "children": [] }
          ]
        }
      }
    }
  ],

  "explore": {
    "clickTabs": true,
    "clickTables": true,
    "pushStateFallback": true,
    "maxMenuItems": 50
  },

  "routes": ["/dashboard", "/alert", "/asset", "/device", "/report", "/config", "/system"],
  "waitMs": 1500, "perRouteMs": 900, "headless": true,
  "waitUntil": "domcontentloaded",
  "routeTimeout": 12000,
  "proxy": "",

  "captureResponses": true, "recordWs": true, "respMax": 600
}
```

Catatan field:
- `runtimeMode`: `depth` (Puppeteer), `coverage` (browser MCP), `both`
- `cookies[].value` awalan: `b64json:` → base64(JSON); `json:` → JSON mentah; tanpa awalan → literal
- `forward: true` meneruskan request asli dan menulis ulang field code; `false` berarti stub sepenuhnya offline
- `mockTier`: tier yang diaktifkan preload dalam mode coverage, misalnya `L1+L2`, `L1+L2+L3`
- `routes` berasal dari `routes.txt`; setelah menu dipalsukan, harness menambahkan `<a href>` secara otomatis
- `captureResponses` / `recordWs` hanya berlaku dalam mode depth
- `waitUntil`: gunakan `domcontentloaded` untuk SPA besar agar tidak macet di `networkidle2`
- `routeTimeout`: timeout `page.goto` per route (milidetik)
- `proxy`: Puppeteer `--proxy-server`; `HTTP_PROXY` / `HTTPS_PROXY` juga dapat diatur

### B1. Template stub ganda (role_permissions + permissions/all)

```json
"stubs": [
  {
    "match": "role_permissions",
    "body": {
      "response_code": 0,
      "data": {
        "permissions": ["MONITOR", "MONITOR_ALERT", "THREAT", "ASSETS_RISK"],
        "role_type": "SUPER_ADMIN"
      }
    }
  },
  {
    "match": "permissions/all",
    "body": {
      "response_code": 0,
      "data": [
        {
          "code": "MONITOR",
          "position": 1,
          "children": [
            { "code": "MONITOR_ALERT", "position": 1, "children": [] }
          ]
        }
      ]
    }
  }
]
```

Nama field luar (`response_code` / `code` / `data`) harus cocok dengan gerbang interceptor A2; `permissions` harus mencakup setiap kode leaf dalam pohon.

---

## C. Mode coverage: konfigurasi preload

Ubah objek `CONFIG` di bagian atas `scripts/preload.js`, atau ganti sebelum injeksi CDP:

```javascript
const CONFIG = {
  loginPathRe: /\/(login|signin)(\/|$|\?)/i,
  mockTier: 'L1+L2',
  forward: true,
  recordDetail: true,
  extractUrlsFromResponse: true,
  neutralizeVueRouter: true,
  observe: { storageReads: false, cookieReads: false, xhrHeaders: true },
  neutralize: { fields: ['response_code', 'code'], success: 0 },
  stubs: [ /* same as the config.json stubs */ ],
  apiPattern: /\/(api|apis|v\d+|dev|internal|graphql)\//i,
};
```

Verifikasi: `window.__API_RECON_PRELOAD__ === true` dan pathname tetap stabil.

Ekspor hasil rekaman:

```javascript
JSON.stringify({
  apis: [...window.__API_RECON_LOG__],
  detail: window.__API_RECON_DETAIL__,
  routes: [...(window.__API_RECON_ROUTES__ || [])],
  observe: window.__API_RECON_OBSERVE__,
}, null, 2)
```

---

## D. Kemampuan hook preload / runtime

Kemampuan hook browser yang dibangun ke preload (coverage) dan runtime_harvest (depth), beserta cakupannya:

| Kemampuan hook | Nilai untuk penemuan API | Cakupan |
|---|---|---|
| Hook fetch / XHR.open | Merekam URL/method request | ✅ `recordDetail` + `__API_RECON_LOG__` |
| Hook XHR.setRequestHeader | Menemukan header seperti Authorization | ✅ `observe.xhrHeaders` |
| Hook pembacaan localStorage/cookie | Memastikan nama kunci sesi | ⚠️ opsional `observe.storageReads/cookieReads` |
| Penangkapan route Vue | Mengisi frontendRoutes | ✅ `__API_RECON_ROUTES__` (route yang sudah dimuat) |
| Netralisasi Vue route-guard / pemblokiran redirect login | Membuka modul untuk memicu API | ✅ `neutralizeVueRouter` + netralisasi redirect native |
| Penangkapan route React | Mengisi routes | ⚠️ statis + klik; tanpa hook khusus |
| Pemblokiran navigasi (path login) | Tetap di halaman untuk analisis | ⚠️ hanya memblokir path login sehingga navigasi bisnis tidak terpengaruh |
| Hook pustaka crypto (CryptoJS/SM dll.) | Parameter terenkripsi → body API plaintext | ❌ membutuhkan hook manual pada input fungsi crypto; tulis kesimpulan ke config |
| Bypass anti-debugging | Jika tidak, runtime tidak merekam API apa pun | ❌ harus ditangani manual; statis tetap berfungsi |

---

## E. Regex ekstraksi endpoint (saat hasil statis terlalu sedikit)

Longgarkan `extract_endpoints` di `harvest_static.py`, atau lakukan manual:

```bash
grep -rhoaE '"/[a-z][A-Za-z0-9_/\-]{3,}"' js | sort -u
grep -rhoaE '/api/[a-zA-Z0-9_./-]+' js | sort -u
```

---

## F. Pemecahan masalah

| Gejala | Penyebab → perbaikan |
|---|---|
| Sedikit API statis | Dialek endpoint tidak cocok → longgarkan regex (bagian D) |
| Jumlah chunk ≪ manifest | Chunk hanya CSS atau belum deployed; 404 sudah di-retry |
| runtime masih menampilkan halaman login | Gerbang render salah → periksa ulang A1: nama kunci, container, encoding, domain |
| Di dalam shell tetapi modul kosong | Gerbang konten → palsukan menu (A3); path `routes` mungkin salah |
| Hanya bootstrap/locale per route | Kode permission tidak lengkap → pemulihan pohon permission bagian I; periksa stub ganda `role_permissions` + `permissions/all` |
| Sidebar memiliki item tetapi subhalaman kosong | Pohon melewatkan node perantara, atau kode tidak cocok dengan `userRouteAuth` |
| Setiap API redirect ke login | Gerbang interceptor → pastikan `neutralize`; field bersarang membutuhkan penelusuran yang diperluas |
| Tidak ada frame WS | Berlangganan hanya setelah interaksi pengguna; perpanjang `perRouteMs` |
| Body respons kosong | Respons asli hanya ada dengan `forward: true` |
| Chromium tidak ditemukan | Install chromium atau atur `config.chromium` / `CHROMIUM` |
| Mock banyak tetapi tetap kembali ke login | Hook terlalu lambat atau setter `location.href` tidak terpasang → document-start + preload |
| Semua daftar kosong | Array kosong L3 normal; terus klik tab/pengaturan/detail |
| Salah mengira action Redux sebagai route | Saring path internal yang mengandung get/set/change/clear/toggle/upload |
| Vue masih redirect ke login | preload bukan document-start → ubah timing injeksi; atau bersihkan guard secara manual saat `neutralizeVueRouter: false` |
| URL ada di respons tetapi tidak di log | Aktifkan `extractUrlsFromResponse`; atau ekstrak manual dari `__API_RECON_DETAIL__` |
| Nama header Authorization tidak diketahui | Aktifkan `observe.xhrHeaders` atau periksa header request di DevTools |
| runtime sangat lambat / timeout | Beralih ke `waitUntil: domcontentloaded`; turunkan `routeTimeout`; jangan gunakan `networkidle2` |
| Koneksi proxy gagal | Periksa `proxy` / variabel env; Puppeteer dan curl harus menggunakan port proxy yang sama |

---

## G. Target yang diperkeras

Saat server memvalidasi sesi selangkah demi selangkah (cookie bertanda tangan yang tidak dapat dipalsukan, menu hasil render server yang tidak dapat di-stub), runtime macet di shell. Perilaku yang diharapkan:

- **Statis sudah cukup untuk enumerasi endpoint**: path modul ada di kode
- Jika otorisasi mengizinkan, jalankan harness yang sama dengan **sesi asli**: `forward: true`, tanpa neutralize, sambil menangkap method/parameter/respons asli

---

## H. Daftar periksa tugas tunggal

1. Konfirmasi ruang lingkup yang diizinkan
2. **Baca** `scripts/harvest_static.py` → sesuaikan untuk target → jalankan → tinjau `api_static.txt`, `routes.txt`
3. **Phase 1b**: perluasan jendela anchor path + lapisan binding → `param_candidates.json` (bagian J)
4. Rekayasa balik A1/A2/A3 → tulis `config.json` khusus situs
5. **Baca dan sesuaikan** `runtime_harvest.js` / `preload.js` sebelum menjalankan
6. `runtimeMode=depth`: `npm ci --ignore-scripts` (menginstal versi dalam `package-lock.json`) → jalankan script harvest yang sudah disesuaikan
7. `runtimeMode=coverage/both`: suntikkan preload yang sudah disesuaikan di document-start → enumerasi dinamis browser MCP + **matriks pemicu parameter**
8. Modul tidak ter-render → **pemulihan pohon permission bagian I** → patch stub → jalankan ulang
9. Diff parameter multi-sampel + inferensi berbasis error → `params_merged.json`
10. Gabungkan → `site_map.json` + `api_merged.txt`, dengan catatan jujur soal cakupan, celah, dan perubahan script

---

## I. Pemulihan pohon permission (penyelaman mendalam Phase 4)

Gunakan saat memalsukan `menus: [{ path, show: true }]` sederhana tidak berhasil dan submodul tetap tidak ter-mount.

### I1. Temukan modul auth

```bash
grep -l 'userRouteAuth' js/*.js
grep -l 'routeMap\|routeLink' js/*.js
grep -rhoaE 'getResultTree|role_permissions|permissions/all' js | head
```

Catat: **path API permission**, **nama field respons**, **nama file chunk konsumen**.

### I2. Ekstrak routeMap

```bash
python3 scripts/extract_route_map.py recon/js recon/
# produces recon/route_map.json
```

Jika `[!] no routeMap pattern found`: longgarkan regex di `extract_route_map.py`, atau grep manual:

```bash
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head -20
```

### I3. Bangun pohon permission + stub

```bash
python3 scripts/build_perm_tree.py recon/js recon/ --config recon/config.json
```

Logika script:
1. Parse `userRouteAuth={MONITOR:{url:...},...}` (termasuk alias webpack seperti `He=o.DASHBOARD`)
2. Gunakan `route_map.json` untuk menyelesaikan alias → path asli
3. Inferensi parent dari awalan kode (`MONITOR_ALERT` → `MONITOR`)
4. Keluarkan `permissions_tree.json`, `permissions_all_stub.json`, `role_permissions_stub.json`
5. Dengan `--config`, tulis otomatis `stubs` di `config.json` dan perluas `routes`

**Sesuaikan untuk target** (di bagian atas script):
- `DEFAULT_ROOTS`: daftar kode modul tingkat atas
- `DEFAULT_PREFIX_PARENT`: pemetaan `PREFIX_` → parent
- `DEFAULT_EXTRA_PARENT`: node yatim yang tidak memiliki relasi awalan

### I4. Validasi konsistensi stub

```bash
# the number of permissions should be ≈ the number of userRouteAuth entries
wc -l recon/perm_codes_all.txt
# routes should cover every link in route_map
python3 -c "import json; m=json.load(open('recon/route_map.json')); r=set(json.load(open('recon/config.json'))['routes']); print('missing', [v['link'] for v in m.values() if v['link'] not in r])"
```

### I5. Jalankan ulang runtime dan bandingkan

```bash
node recon/runtime_harvest.js recon/config.json
# compare runtime_api.json entry counts before/after forging; check whether module APIs such as /attack and /asset appear
```

| Sebelum pemalsuan | Setelah pemalsuan (berhasil) |
|---|---|
| Panggilan bootstrap 3-5 yang sama per route | Route berbeda memicu API modul yang berbeda |
| Hanya `/api/locale/language` | Endpoint modul `/api/web/...` muncul |
| Route satu digit dalam `routes.txt` | `routes` 80-110+ dari route_map |

### I6. Jika masih gagal

- **mode coverage**: klik sidebar + tab; gating permission mungkin baru diminta setelah interaksi
- **field stub**: bandingkan API asli (curl + sesi asli) dengan nesting stub
- **guard tambahan**: grep pemeriksaan tingkat tombol seperti `hasPermission|checkRole|func.` dan perluas `role_permissions.permissions`
- **fallback statis**: path API modul tetap ada di `api_static.txt`; runtime hanya menambahkan METHOD/body; parameter tetap di `param_candidates.json` + sampel hasil rekaman

---

## J. Rekayasa balik parameter (Phase 1b / 5b / 5c)

**Sebuah metodologi, bukan script universal.** Regex untuk path; perluasan jendela anchor + rantai binding UI + diff multi-sampel + inferensi berbasis error untuk parameter.

### J1. Perluasan jendela anchor: temukan objek perakitan payload dari sebuah path

```bash
# anchor on a path known from Phase 1
grep -n '"/api/user/list"' js/*.js
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' js | head
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' js | head
grep -rhoaE '(get|post|put|delete|patch)\([^,]+,\s*\{' js | head
```

### J2. Lapisan wrapper dan bentuk transport

```bash
# axios / unified request
grep -rhoaE '(axios|request)\.(get|post|put|delete|patch)\(' js | head
grep -rhoaE 'interceptors\.(request|response)' js | head

# GraphQL
grep -rhoaE '(query|mutation)\s+\w+|gql`|graphql\(' js | head
grep -rhoaE '\$[a-zA-Z_]+\s*:\s*(Int|String|Boolean|\[)' js | head

# FormData / multipart
grep -rhoaE 'FormData|\.append\(' js | head

# path parameters
grep -rhoaE 'path:\s*"/[^"]*:[^"]+"' js | head
grep -rhoaE 'useParams|route\.params|\$route\.params' js | head
```

### J3. Gerbang validasi: required / format / enum

```bash
grep -rhoaE '(required|message|pattern|enum|validator)\s*:' js | head
grep -rhoaE 'yup\.|zod\.|async-validator|Form\.Item|a-form-item|el-form-item' js | head
grep -rhoaE 'rules\s*:\s*\[|name:\s*["\'][a-zA-Z_]+["\']' js | head
grep -rhoaE 'label.*value|options\s*:\s*\[' js | head
```

### J4. Lapisan binding: form → API

```bash
grep -rhoaE 'onFinish|handleSubmit|getFieldsValue|validateFields' js | head
grep -rhoaE '(pick|omit|transform|dayjs|moment)\(' js | head
```

Mengisi celah saat runtime: DevTools → Network → request → **Initiator** (call stack), telusuri naik dari `fetch`/`send` ke fungsi perakitan payload.

### J5. Parameter terenkripsi

```bash
grep -rhoaE 'encrypt|decrypt|sign|CryptoJS|sm2|sm3|sm4|RSA|AES' js | head
```

**Jangan menebak field dari ciphertext**: hook **input** fungsi crypto dan rekam payload plaintext sebelum enkripsi; tulis kesimpulan ke `config.json` / `param_candidates.json`.

### J6. Matriks pemicu parameter (wajib di Phase 3)

Rekam sekali per operasi per modul dan diff body/query request:

| Operasi | Yang perlu diperhatikan |
|---|---|
| Layar pertama daftar | Pagination default |
| Pencarian | keyword, filter |
| Filter lanjutan | field opsional |
| Buat/edit | entitas lengkap |
| Massal/export | `ids[]`, `exportType` |
| Urutkan/paginasi | `sortField`, `order` |

Menghasilkan `param_samples.json`: `[{ "path", "method", "action": "search", "body", "query", "headers" }]`

### J7. Aturan tingkat kepercayaan

| Tingkat kepercayaan | Kondisi |
|---|---|
| **Tinggi** | callsite statis + ≥2 sampel runtime yang konsisten |
| **Sedang** | statis saja, atau hanya 1 sampel runtime |
| **Rendah** | disimpulkan dari respons/error, tanpa verifikasi kedua |
| **Menunggu pemicu** | field diketahui secara statis, tetapi path UI/permission tidak pernah dicoba |

### J8. Resep cepat per skenario

| Skenario | Urutan |
|---|---|
| Halaman daftar REST | J1 objek payload → J6 empat diff → J3 aturan |
| Form buat/edit | J3 nama Form → J4 rantai submit → submit saat runtime + sengaja kosongkan field untuk melihat 400 |
| GraphQL | J2 deklarasi variabel → rekam variabel untuk setiap operasi saat runtime |
| Body terenkripsi | J5 hook input → field sebelum enkripsi adalah parameter asli |

### J9. Pemetaan ke fase api-recon

| api-recon | Recon parameter |
|---|---|
| Phase 1 statis | Perluasan jendela anchor J1 |
| Phase 2 interceptor A2 | field yang disuntikkan global (tenantId, sign) |
| Phase 3 runtime | Matriks pemicu J6 + `param_samples.json` |
| Phase 4 pohon permission | Modul berbeda memiliki form berbeda → field lengkap hanya terpicu dengan permission yang cukup |
| Phase 5 gabungan | `params_merged.json` + tingkat kepercayaan; jangan pernah menetapkan required/optional dari satu sampel |

### J10. Pemecahan masalah

| Gejala | Perbaikan |
|---|---|
| Nama field yang ditemukan secara statis tidak pernah muncul saat runtime | Tandai "menunggu pemicu"; lengkapi pohon permission / klik filter lanjutan / coba setiap opsi select terkait |
| Path sama dengan bentuk body berbeda | Normal: rekam satu entri per `action`, jangan paksa gabungkan skema |
| Respons stub palsu tetapi Anda membutuhkan parameter | **Lihat body/header request keluar**; jangan simpulkan dari respons stub |
| 400 melaporkan field bersarang | Perhatikan wrapper luar `data`/`bizData`/`variables` |
| GraphQL hanya menampilkan nama operasi | Uraikan JSON `variables`; temukan `$var: Type` secara statis |

---
