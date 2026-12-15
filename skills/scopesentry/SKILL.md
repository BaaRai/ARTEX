---
name: scopesentry
description: "Kelola platform pemindaian keamanan (proyek, tugas, template, aset, node) melalui ScopeSentry MCP. Gunakan skill ini saat tugas memerlukan operasi ScopeSentry: membuat pemindaian, menanyakan aset, atau membaca hasil pemindaian."
mcps: scopesentry
---

# Panduan penggunaan ScopeSentry MCP

Untuk deployment yang terhubung ke **instance ScopeSentry** eksternal melalui integrasi MCP ARTEX.

## 1. Persiapan

### 1.1 Pastikan layanan dapat dijangkau

- Antarmuka web default: `http://<host>`
- Endpoint MCP: `http://<host>/mcp` (jika ada reverse proxy atau frontend proxy di depan, gunakan alamat `/mcp` yang sebenarnya)

### 1.2 Buat API key

1. Masuk ke antarmuka web ScopeSentry melalui browser
2. Buka halaman pengelolaan **API Key** untuk membuat key (atau buat melalui endpoint yang disediakan admin)
3. Simpan string `ssk_...` yang dikembalikan (**hanya ditampilkan sekali**)

### 1.3 Konfigurasikan server MCP di ARTEX

Di ARTEX, buka **System -> MCP -> Add Server** (transport HTTP/Streamable HTTP):
- **Name**: `scopesentry`
- **URL**: `http://<your-host>:8082/mcp`
- **Headers**: `X-API-Key: ssk_your-key` (atau `Authorization: Bearer ssk_your-key`)
- Ikatkan ke agen yang harus menanyakan ScopeSentry.

Di ARTEX, tool MCP diekspos dengan prefiks server `mcp__scopesentry__<tool>` (misalnya `mcp__scopesentry__list_assets` dan `mcp__scopesentry__list_tasks`; jangan tertukar dengan tool bawaan ARTEX `list_assets` atau `list_tasks`).

---

## 2. Gambaran umum tool


| Tool                      | Tujuan                |
| ---------------------- | ----------------- |
| `mcp__scopesentry__list_projects`        | Pohon proyek yang dikelompokkan menurut tag (dengan ID proyek) |
| `mcp__scopesentry__list_projects_data`   | Daftar proyek berpaginasi, dapat dicari berdasarkan nama     |
| `mcp__scopesentry__get_project`          | Detail proyek              |
| `mcp__scopesentry__create_project`       | Buat proyek              |
| `mcp__scopesentry__list_tasks`           | Daftar tugas pemindaian            |
| `mcp__scopesentry__get_task`             | Detail tugas              |
| `mcp__scopesentry__list_scan_templates`  | Daftar template pemindaian            |
| `mcp__scopesentry__get_scan_template`    | Detail template              |
| `mcp__scopesentry__list_plugin_modules`  | Nama modul pipeline pemindaian          |
| `mcp__scopesentry__list_plugins`         | Plugin yang tersedia (dengan hash, parameter default) |
| `mcp__scopesentry__create_scan_template` | Buat template pemindaian            |
| `mcp__scopesentry__create_scan_task`     | Buat tugas pemindaian            |
| `mcp__scopesentry__list_assets`          | Kueri semua jenis aset (daftar berpaginasi)       |
| `mcp__scopesentry__count_assets`         | Hitung aset (`/api/assets/common/total`) |
| `mcp__scopesentry__get_asset_detail`     | Detail aset atau kerentanan           |
| `mcp__scopesentry__add_asset_tag`        | Tambahkan tag ke aset           |
| `mcp__scopesentry__list_nodes`           | Daftar node pemindaian            |


Lihat deskripsi MCP (schema) masing-masing tool untuk parameternya; `mcp__scopesentry__list_assets` / `mcp__scopesentry__count_assets` berbagi sintaks pencarian dan filter yang sama. Baca deskripsi `mcp__scopesentry__list_assets` sebelum menanyakan aset.

Gunakan `mcp__scopesentry__count_assets` (tool ini dipetakan ke endpoint total berpaginasi web) saat Anda perlu mengetahui "berapa totalnya"; tidak perlu melakukan paging melalui `mcp__scopesentry__list_assets` hanya untuk menghitung.

---

## 3. Alur kerja umum

### 3.1 Kueri aset berdasarkan proyek

Saat pengguna atau konteks **sudah memiliki batasan proyek**, sertakan `filter.project` untuk mempersempit cakupan dan menghindari respons lambat akibat terlalu banyak data lintas proyek. Tanpa proyek yang eksplisit, filter proyek tidak wajib.

1. Gunakan `mcp__scopesentry__list_projects` atau `mcp__scopesentry__list_projects_data` untuk mendapatkan **ObjectID** proyek target (`id` / `children[].value`)
2. Teruskan `filter.project` ke `mcp__scopesentry__list_assets` (**harus berupa ID, bukan nama tampilan proyek**)

```json
{
  "asset_type": "asset",
  "pageIndex": 1,
  "pageSize": 20,
  "search": "domain=^example.com",
  "filter": {
    "project": ["<project-ObjectID>"]
  }
}
```

### 3.2 Buat tugas pemindaian

1. `list_nodes` untuk mendapatkan nama node yang online
2. `list_scan_templates` atau `create_scan_template` untuk mendapatkan **ObjectID** template
3. `create_scan_task`: `name` dan `node` wajib diisi; `template` menerima ID template (bukan nama template)

**Sumber target `targetSource` (sama seperti Web UI):**

| targetSource | Deskripsi | Parameter wajib |
| --- | --- | --- |
| `general` | Target yang dimasukkan secara langsung | `target` |
| `project` | Baca target dari proyek | `project` (array dari ObjectID proyek) |
| `asset` | Cari di penyimpanan aset web | `search`; opsional `project`, `filter`, `targetNumber` |
| `RootDomain` | Cari di penyimpanan root domain | `search`; opsional `project`, `filter`, `targetNumber` |
| `subdomain` | Cari di penyimpanan subdomain | `search`; opsional `project`, `filter`, `targetNumber` |
| `UrlScan` | Cari hasil pemindaian URL | `search`; opsional `project`, `filter`, `targetNumber` |
| `*Source` (mis. `subdomainSource`) | Dibuat dari halaman aset melalui "select/search" | Gunakan `search` saat `targetTp=search`; gunakan `targetIds` saat `targetTp=select` |

**Contoh pemindaian root domain secara langsung:**

```json
{
  "name": "example-subdomain-collection",
  "node": ["node-1"],
  "template": "<template-ObjectID>",
  "targetSource": "general",
  "target": "example.com\nfoo.com",
  "project": ["<project-ObjectID>"]
}
```

**Contoh, lanjutkan pemindaian dari penyimpanan subdomain (difilter berdasarkan nama tugas sebelumnya):**

```json
{
  "name": "example-port-and-vulnerability",
  "node": ["node-1"],
  "template": "<follow-up-module-template-ObjectID>",
  "targetSource": "subdomain",
  "search": "task==\"example-subdomain-collection\"",
  "project": ["<project-ObjectID>"]
}
```

### 3.3 Pengumpulan informasi lengkap untuk root domain (disarankan dua tahap)

Saat input berupa **root domain** dan diperlukan **pengumpulan informasi lengkap**, jalankan dua pemindaian alih alih menjalankan seluruh pipeline sekaligus.

**Alasannya:** tugas terdistribusi dikirim per **target tunggal**. Saat root domain menjadi target, node tempat tugas itu mendarat akan terus menjalankan modul lanjutan untuk setiap subdomain yang ditemukan pada node tersebut, yang mudah menyebabkan beban tidak merata, kelambatan, dan error.

**Praktik terbaik:**

1. **Tahap 1, pengumpulan subdomain saja**
   - `targetSource`: `general`
   - `target`: semua root domain (beberapa baris)
   - Template: aktifkan hanya `SubdomainScan` dan `SubdomainSecurity` (pemindaian subdomain + pengambilalihan subdomain)
   - Gunakan `get_task` untuk menunggu tugas selesai

2. **Tahap 2, modul lanjutan**
   - `targetSource`: `subdomain`
   - `search`: `task=="<stage-1-task-name>"` (pencocokan persis dengan nama tugas)
   - `project` opsional untuk mempersempit cakupan
   - Template: pemindaian port, pemetaan aset, pemindaian kerentanan, dan lain-lain (SubdomainScan dapat dihilangkan)
   - Subdomain dikirim ke node sebagai target independen, dengan efisiensi paralel yang lebih baik

Anda juga dapat memfilter berdasarkan nama tugas pada halaman aset "Subdomain" di antarmuka web dan menggunakan "Create task from subdomains"; hasilnya sama.

```mermaid
flowchart LR
  A[Root domain list] --> B[Stage 1: general + SubdomainScan]
  B --> C[Subdomains stored]
  C --> D[Stage 2: subdomain + task==stage-1 task name]
  D --> E[Port/asset/vulnerability modules]
```

### 3.4 Buat template pemindaian

1. `list_plugin_modules` → daftar nama modul
2. `list_plugins` (dapat difilter berdasarkan `module`) → `hash` dan `parameter` default setiap plugin
3. `create_scan_template`: gunakan `modules` untuk menentukan "modul → array hash plugin"

---

## 4. Kueri aset (`mcp__scopesentry__list_assets` / `mcp__scopesentry__count_assets`)

`mcp__scopesentry__count_assets` menerima `asset_type`, `search`, dan `filter` yang sama seperti `mcp__scopesentry__list_assets`, mengembalikan `{ "total": N }`, dan dipetakan ke endpoint web `/api/assets/common/total`.

```json
{
  "asset_type": "subdomain",
  "search": "task==\"some-task-name\"",
  "filter": {"project": ["<project-ObjectID>"]}
}
```

**Tips performa (berlaku untuk `mcp__scopesentry__list_assets` / `mcp__scopesentry__count_assets`):** dengan batasan proyek, utamakan `filter.project` untuk mempersempit cakupan; pada `search`, utamakan equality `==` atau pencocokan prefiks `^` pada field yang terindeks (lihat [4.3](#43-search-expressions)) dan hindari kueri fuzzy `=` berskala besar yang memperlambat respons. Tanpa konteks proyek, filter proyek tidak wajib.

Lihat tabel [4.4](#44-filter-exact-filtering) untuk jenis yang mendukung `filter.project`.

### 4.1 Jenis aset `asset_type`

`asset`, `RootDomain`, `subdomain`, `app`, `mp`, `UrlScan`, `SensitiveResult`, `DirScanResult`, `crawler`, `vulnerability`, `PageMonitoring`, `IPAsset`, `SubdomainTakerResult`

Contoh alias: `web`→asset, `vuln`→vulnerability, `ip`→IPAsset, `url`→UrlScan

### 4.2 Parameter


| Parameter                      | Deskripsi                                      |
| ------------------------ | --------------------------------------- |
| `pageIndex` / `pageSize` | Paginasi, default 1 / 20 |
| `search`                 | Ekspresi pencarian (lihat bagian berikutnya) |
| `filter`                 | JSON exact filter (lihat bagian berikutnya) |
| `sort`                   | Hanya UrlScan dan DirScanResult yang mendukung pengurutan berdasarkan `length` |
| `sid`                    | Hanya SensitiveResult: nama aturan sensitif |


`search` dan `filter` **dapat digunakan bersama**.

### 4.3 Ekspresi search

DSL khusus (**bukan SQL**):


| Operator | Arti | Indeks | Contoh |
| ---- | ---- | ---- | --------------------------- |
| `=`  | Pencocokan fuzzy (regex) | Tanpa indeks | `domain=example` |
| `==` | Pencocokan persis (equality) | **Menggunakan indeks** | `port==443` |
| `!=` | Kecualikan | Tidak berlaku | `port!="80"` |
| `&&` | AND | Tidak berlaku | `domain==example.com && port==443` |
| `||` | OR | Tidak berlaku | `title=admin || body=login` |


**Indeks dan operator:** field seperti `domain`, `ip`, `port`, dan `title` terindeks, tetapi hanya **equality `==`** atau **pencocokan prefiks saat nilai diawali `^`** (mis. `domain=^example.com`) yang menggunakan indeks; **`=` menjadi pencocokan fuzzy regex dan tidak dapat menggunakan indeks**, yang menjadi lambat pada dataset besar.

**Field search yang umum untuk semua jenis:** `tag`, `task` (nama tugas), `rootDomain`

**project tidak dapat dimasukkan ke search** (tidak valid, atau menyebabkan error saat digabungkan dengan `&&`). Filter proyek dengan `filter.project`.

**Field search umum per jenis:**


| asset_type           | Field |
| -------------------- | ----------------------------------------------------------------------------------- |
| asset                | domain, ip, port, service, app, title, statuscode, icon, banner, type, body, header |
| RootDomain           | domain, icp, company                                                                |
| subdomain            | domain, ip, type, value                                                             |
| app                  | name, icp, company, category, description, url, apk                                 |
| mp                   | name, icp, company, category, description, url                                      |
| UrlScan              | url, input, source, resultId, type                                                  |
| SensitiveResult      | url, sname, body, info, md5                                                         |
| DirScanResult        | url, statuscode, redirect, length                                                   |
| vulnerability        | url, vulname, matched, request, response, level                                     |
| crawler              | url, method, body, resultId                                                         |
| PageMonitoring       | url, hash, diff, response                                                           |
| IPAsset              | ip, domain, port, service, webServer, app                                           |
| SubdomainTakerResult | domain, value, type, response                                                       |


**Contoh search:**

- `domain==www.example.com && port==443` (equality, menggunakan indeks)
- `domain=^example.com` (pencocokan prefiks, menggunakan indeks)
- `ip==192.168.1.1`
- `task=="some-task-name"`
- `level==high` (kerentanan)
- `statuscode==200` (DirScanResult)

Gunakan `=` hanya saat Anda memerlukan pencocokan fuzzy untuk containment, mis. `title=admin` (tanpa indeks; sebaiknya digabungkan dengan proyek atau batasan serupa untuk mempersempit cakupan).

### 4.4 Filter exact

Objek JSON: beberapa nilai untuk key yang sama berarti **OR**; key yang berbeda berarti **AND**.

**Utamakan `project` jika Anda memilikinya:** jika pengguna atau konteks sudah menyebutkan proyek dan asset_type mendukung `project`, sertakan untuk mempersempit cakupan; tanpa informasi proyek, hal ini tidak wajib.


| filter key   | Arti | Catatan nilai |
| ------------ | -------- | -------------------------------------------------------- |
| `project`    | Proyek pemilik | **ObjectID**, diperoleh melalui `mcp__scopesentry__list_projects` / `mcp__scopesentry__list_projects_data` |
| `task`       | Tugas sumber | **Nama tugas**, yaitu `name` dari `mcp__scopesentry__list_tasks` |
| `port`       | Port | mis. `"443"` |
| `service`    | Service/protokol | mis. `"https"` |
| `app`        | Fingerprint aplikasi | mis. `"Nginx"` |
| `icon`       | Hash ikon | |
| `statuscode` | Kode status HTTP | Terutama untuk asset |
| `status`     | Status | Kode HTTP untuk UrlScan/DirScan; status penanganan kerentanan/info sensitif |
| `level`      | Tingkat keparahan kerentanan | critical / high / medium / low / info |
| `type`       | Jenis | mis. tipe record subdomain A, CNAME |
| `color`      | Warna aturan sensitif | SensitiveResult |
| `sname`      | Nama aturan sensitif | SensitiveResult |
| `tags`       | Tag | |


**Kunci filter yang tersedia per jenis:**


| asset_type                            | filter key                                                      |
| ------------------------------------- | --------------------------------------------------------------- |
| asset                                 | project, port, service, app, icon, statuscode, type, task, tags |
| RootDomain                            | project, tags                                                   |
| subdomain                             | project, type, task, tags                                       |
| app / mp                              | project, tags                                                   |
| UrlScan                               | status, tags                                                    |
| DirScanResult                         | status, tags                                                    |
| SensitiveResult                       | status, color, sname, tags                                      |
| crawler                               | project, task, tags                                             |
| vulnerability                         | project, level, status, task, tags                              |
| PageMonitoring / SubdomainTakerResult | tags                                                            |
| IPAsset                               | project, port, service, app                                     |


**Contoh filter:**

```json
{"project": ["<project-ObjectID>"], "port": ["443"]}
```

**Contoh kueri gabungan:**

```json
{
  "asset_type": "asset",
  "search": "domain=^baidu && port==443",
  "filter": {"project": ["<project-ObjectID>"]},
  "pageIndex": 1,
  "pageSize": 10
}
```

**Catatan:**

- Dengan batasan proyek, sertakan `filter.project` (jika didukung); tanpa konteks proyek, hal ini opsional
- Jangan masukkan nama tampilan proyek ke `filter.project`
- Gunakan `==` untuk nilai yang diketahui dan `^` untuk prefiks; hindari pencocokan fuzzy `=` yang berat pada tabel besar
- Status HTTP UrlScan dimasukkan ke `filter.status`; DirScanResult dapat menggunakan `statuscode==200` pada search
- SensitiveResult berdasarkan nama aturan: gunakan `sname=rule-name` pada `search`, atau `filter.sname`

### 4.5 Pengurutan (sort)

Hanya **UrlScan** dan **DirScanResult** yang mendukungnya:

```json
{"length": "ascending"}
```

Jenis lain mengabaikan `sort` dan menggunakan pengurutan default berdasarkan waktu.

---

## 5. Nama modul template pemindaian

`TargetHandler`, `SubdomainScan`, `SubdomainSecurity`, `PortScanPreparation`, `PortScan`, `PortFingerprint`, `AssetMapping`, `AssetHandle`, `URLScan`, `WebCrawler`, `URLSecurity`, `DirScan`, `VulnerabilityScan`, `PassiveScan`

---

## 6. Pemecahan masalah


| Gejala        | Perbaikan                                                 |
| --------- | -------------------------------------------------- |
| Tidak ada tool MCP | Periksa URL, API Key, dan apakah ScopeSentry sedang berjalan |
| 401 / 403 | Buat ulang atau ganti API Key |
| Aset tidak ditemukan | Pastikan `filter.project` merupakan ObjectID; jangan masukkan project ke search |
| Pembuatan template/tugas gagal | `template` harus berupa ObjectID template; `node` menerima nama node yang online |
| Kueri lambat/macet | Tambahkan `filter.project` jika Anda memiliki proyek; pada search gunakan prefiks `==` atau `^` pada field terindeks, gunakan `=` seperlunya; kurangi `pageSize` |


---

