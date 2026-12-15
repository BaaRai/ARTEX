# Pembuatan test (perencanaan → pembuatan → perbaikan)

Workflow end-to-end untuk menulis dan merawat test Playwright dengan `playwright-cli`. Setiap tindakan `playwright-cli` menghasilkan kode TypeScript Playwright yang setara, dan kode yang dihasilkan itu menjadi bahan utama untuk setiap test. Bagian berikut dapat digunakan secara mandiri:

- **Cara pembuatan bekerja**: mekanisme utama yang menjadi dasar semua bagian lain. Tindakan menjadi TypeScript, ditambah cara menambahkan assertion.
- **Perencanaan**: jelajahi aplikasi, buat file spec yang menjelaskan hal yang akan dites.
- **Pembuatan**: ubah spec menjadi file test Playwright. Perbarui spec jika masih samar atau sudah kedaluwarsa.
- **Perbaikan**: diagnosis test yang gagal, perbaiki kode, sesuaikan spec dengan kondisi aktual.

Perencanaan / pembuatan / perbaikan menggunakan mekanisme yang sama: jalankan `npx playwright test --debug=cli` di latar belakang, lalu `playwright-cli attach tw-XXXX` untuk menjalankan halaman yang terjeda secara interaktif. Lihat [playwright-tests.md](playwright-tests.md) untuk mekanisme debug/attach.

---

## 0. Cara pembuatan bekerja

Setiap tindakan yang Anda lakukan dengan `playwright-cli` menghasilkan kode TypeScript Playwright yang sesuai. Kode ini muncul di output dan dapat disalin langsung ke file test Anda.

```bash
# Start a session
playwright-cli open https://example.com/login

# Take a snapshot to see elements
playwright-cli snapshot
# Output shows: e1 [textbox "Email"], e2 [textbox "Password"], e3 [button "Sign In"]

# Fill form fields - generates code automatically
playwright-cli fill e1 "user@example.com"
# Ran Playwright code:
# await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');

playwright-cli fill e2 "password123"
# Ran Playwright code:
# await page.getByRole('textbox', { name: 'Password' }).fill('password123');

playwright-cli click e3
# Ran Playwright code:
# await page.getByRole('button', { name: 'Sign In' }).click();
```

### Membuat file test

Kumpulkan kode yang dihasilkan menjadi satu test Playwright:

```typescript
import { test, expect } from '@playwright/test';

test('login flow', async ({ page }) => {
  // Generated code from playwright-cli session:
  await page.goto('https://example.com/login');
  await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');
  await page.getByRole('textbox', { name: 'Password' }).fill('password123');
  await page.getByRole('button', { name: 'Sign In' }).click();

  // Add assertions
  await expect(page).toHaveURL(/.*dashboard/);
});
```

### Gunakan locator semantik

Kode yang dihasilkan menggunakan locator berbasis role jika memungkinkan, dan locator jenis ini lebih tahan terhadap perubahan:

```typescript
// Generated (good - semantic)
await page.getByRole('button', { name: 'Submit' }).click();

// Avoid (fragile - CSS selectors)
await page.locator('#submit-btn').click();
```

### Jelajahi dulu sebelum merekam

Ambil snapshot untuk memahami struktur halaman sebelum merekam tindakan:

```bash
playwright-cli open https://example.com
playwright-cli snapshot
# Review the element structure
playwright-cli click e5
```

### Tambahkan assertion secara manual

Kode yang dihasilkan menangkap tindakan, tetapi tidak menangkap assertion. Tambahkan ekspektasi di test Anda menggunakan salah satu matcher yang disarankan:

- `toBeVisible()`: elemen dirender dan terlihat
- `toHaveText(text)`: konten teks elemen cocok
- `toHaveValue(value) / toBeEmpty()`: nilai input/select cocok
- `toBeChecked() / toBeUnchecked()`: status checkbox cocok
- `toMatchAriaSnapshot(snapshot)`: halaman (atau locator) cocok dengan snapshot aksesibilitas sebagian

Gunakan `playwright-cli generate-locator <target>` untuk menghasilkan ekspresi locator untuk assertion, dan gunakan perintah snapshot/eval untuk menangkap nilai yang diharapkan.

Saat membuat assertion terhadap konten teks, pastikan locator yang dihasilkan tidak mengandung teks dari elemen itu sendiri. `getByTestId()` atau `getByLabel()` biasanya cocok untuk assertion teks. Jika locator berbasis teks, lebih baik gunakan `toBeVisible()`.

Snapshot yang akan dicocokkan tidak harus memuat semua informasi. Cukup tangkap bagian yang diperlukan untuk assertion. Anda dapat menggunakan ekspresi reguler untuk nilai yang tidak stabil.

```bash
# Get a stable locator for an element ref to use in the assertion
playwright-cli --raw generate-locator e5
# getByRole('button', { name: 'Submit' })

# Capture expected text content for toHaveText
playwright-cli --raw eval "el => el.textContent" e5

# Capture expected input value for toHaveValue/toBeEmpty
playwright-cli --raw eval "el => el.value" e5

# Capture expected aria snapshot for toMatchAriaSnapshot/toBeChecked
# (whole page, or use a ref to scope to a region)
playwright-cli --raw snapshot
playwright-cli --raw snapshot e5
```

```typescript
// Generated action
await page.getByRole('button', { name: 'Submit' }).click();

// Manual assertions using the outputs above:
await expect(page.getByRole('alert', { name: 'Success' })).toBeVisible();
await expect(page.getByTestId('main-header')).toHaveText('Welcome, user');
await expect(page.getByRole('textbox', { name: 'Email' })).toHaveValue('user@example.com');
await expect(page.getByRole('checkbox', { name: 'Enable notifications' })).toBeChecked();

// toMatchAriaSnapshot on the whole page, finds a matching region
await expect(page).toMatchAriaSnapshot(`
  - heading "Welcome, user"
  - link /\\d+ new messages?/
  - button "Sign out"
`);

// toMatchAriaSnapshot scoped to a region
await expect(page.getByRole('navigation')).toMatchAriaSnapshot(`
  - link "Home"
  - link /\\d+ new messages?/
  - link "Profile"
`);
```

---

## 1. Perencanaan

Tujuan: buat file spec (misalnya `specs/<feature>.plan.md`) yang mencantumkan skenario yang akan dites. **Selalu** tulis spec ke file.

### 1.1 Prasyarat: workspace

Periksa apakah workspace sudah memasang Playwright sebelum melakukan langkah lain:

```bash
# Either of these confirms a workspace:
test -f playwright.config.ts || test -f playwright.config.js
npx --no-install playwright --version
```

Jika belum ada instalasi Playwright, tambahkan test runner pada versi yang dikirim ARTEX (Chromium miliknya sudah terpasang di image), lalu tulis `playwright.config.ts` minimal dengan `testDir: './tests'`:

```bash
npm init -y
npm install --save-dev --save-exact @playwright/test@1.65.1
```

### 1.2 Prasyarat: seed test

**Seed test** adalah test minimal yang menempatkan halaman pada status awal setiap skenario: navigasi ke aplikasi, login yang diperlukan, feature flag, dan seterusnya. Skenario mengasumsikan start baru *setelah* seed. `--debug=cli` menjeda *di dalam* test ini, jadi seed adalah titik awal setiap sesi perencanaan dan pembuatan.

Seed minimal yang dapat digunakan:

```ts
// tests/seed.spec.ts
import { test } from '@playwright/test';

test('seed', async ({ page }) => {
  await page.goto('https://example.com/');
});
```

Cara yang disarankan: pindahkan navigasi ke fixture agar test skenario dapat menggunakannya kembali:

```ts
// tests/fixtures.ts
import { test as baseTest } from '@playwright/test';
export { expect } from '@playwright/test';

export const test = baseTest.extend({
  page: async ({ page }, use) => {
    await page.goto('https://example.com/');
    await use(page);
  },
});
```

```ts
// tests/seed.spec.ts
import { test } from './fixtures';

test('seed', async ({ page }) => {
  // Fixture already navigates. This empty body tells agents where to start.
});
```

Jika belum ada seed, buat seed yang setidaknya menavigasi ke aplikasi.

### 1.3 Jelajahi aplikasi

Jalankan aplikasi melalui seed di latar belakang, lalu attach:

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/seed.spec.ts --debug=cli
# wait for "Debugging Instructions" and the session name tw-XXXX
playwright-cli attach tw-XXXX
```

Resume agar seed berjalan, lalu jelajahi aplikasi:

```bash
playwright-cli resume                   # resume so that seed test runs fully
playwright-cli snapshot                 # inventory of interactive elements
playwright-cli click e5                 # follow a flow
playwright-cli eval "location.href"     # read URL / state
playwright-cli show --annotate          # ask the user to point at something
```

Petakan hal berikut:

- Permukaan interaktif (formulir, tombol, daftar, filter, modal).
- Alur utama pengguna secara end-to-end.
- Kasus tepi: status kosong, error validasi, input sangat panjang, nilai batas.
- Persistensi: reload, penyimpanan local/session, fragmen URL.
- Navigasi: kontrol mana yang mengubah URL, perilaku back/forward.

**Penting**: Jangan hanya membuka URL aplikasi dengan playwright-cli. Selalu jalankan melalui test agar penyiapan khusus yang dilakukan di sana ikut tertangkap.
**Penting**: Hentikan test latar belakang setelah selesai menjelajahi.

### 1.4 Tulis file spec

Simpan di `specs/<feature>.plan.md`. Gunakan struktur berikut:

```markdown
# <Feature> Test Plan

## Application Overview

<One paragraph describing what the feature does and why it matters.>

## Test Scenarios

### 1. <Group Name>

**Seed:** `tests/seed.spec.ts`

#### 1.1. <kebab-case-scenario-name>

**File:** `tests/<group>/<kebab-case-scenario-name>.spec.ts`

**Steps:**
  1. <Concrete user step>
    - expect: <observable outcome>
    - expect: <another observable outcome>
  2. <Next step>
    - expect: <outcome>

#### 1.2. <next-scenario>
...

### 2. <Next Group>

**Seed:** `tests/seed.spec.ts`
...
```

Panduan:

- Setiap skenario bersifat independen dan dimulai dari status baru seed. Jangan pernah merangkai skenario.
- Nama skenario menggunakan kebab-case dan cocok dengan nama file test (`should-add-single-todo` → `should-add-single-todo.spec.ts`).
- Cakupan meliputi happy path, kasus tepi, validasi, alur negatif, dan persistensi.
- Tulis langkah pada level pengguna ("Ketik 'Beli susu' ke dalam input"), bukan level API ("panggil `fill`").
- Tempatkan hasil yang dapat diamati dalam bullet `- expect:`; setiap bullet menjadi assertion pada saat pembuatan.

---

## 2. Pembuatan

Tujuan: ambil file spec dan hasilkan file test Playwright. Jika spec sudah tidak sesuai lagi dengan aplikasi, perbarui spec.

### 2.1 Input

- **File spec**, misalnya `specs/basic-operations.plan.md`.
- **Target**: satu skenario tertentu (misalnya `1.2`), satu grup utuh (`1`), atau semua.
- **File seed**, dibaca dari baris `**Seed:**` pada grup skenario.

### 2.2 Buat satu skenario

Untuk setiap skenario target, kerjakan secara berurutan (jangan pernah paralel karena skenario berbagi sesi seed):

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test <seed-file> --debug=cli   # background
playwright-cli attach tw-XXXX
# resume
```

**Jangan** hanya membuka URL aplikasi dengan playwright-cli. Selalu jalankan melalui test agar penyiapan khusus yang dilakukan di sana ikut tertangkap.

Jalankan `Steps:` skenario satu per satu dengan `playwright-cli`, dengan spec sebagai rencana dan aplikasi yang berjalan sebagai sumber kebenaran. Jika langkah masih samar ("klik tombolnya", tombol yang mana?), merujuk elemen yang sudah tidak ada, atau bertentangan dengan perilaku aktual aplikasi, gunakan penilaian Anda: perbarui spec agar sesuai dengan perilaku aplikasi yang sebenarnya, lalu lanjutkan. Mengedit spec di tengah pembuatan memang diharapkan.

Setiap tindakan mencetak TypeScript Playwright yang setara (lihat [Cara pembuatan bekerja](#0-how-generation-works)):

```bash
playwright-cli snapshot                         # find refs
playwright-cli fill e3 "John Doe"               # -> page.getByRole('textbox', {...}).fill(...)
playwright-cli press Enter
playwright-cli click e7
```

Untuk setiap bullet `- expect:`, tambahkan assertion yang eksplisit. Lihat [Cara pembuatan bekerja](#0-how-generation-works) untuk detailnya.

Kumpulkan kode yang dihasilkan dan tulis file test di path yang diberikan dalam spec:

```ts
// spec: specs/basic-operations.plan.md
// seed: tests/seed.spec.ts
import { test, expect } from './fixtures';   // or '@playwright/test' if no fixtures file

test.describe('Signing in and out', () => {
  test('should sign in', async ({ page }) => {
    // 1. Navigate to the application
    // (handled by the seed fixture)

    // 2. Type 'John Doe' into the username field
    await page.getByRole('textbox', { name: 'username' }).fill('John Doe');

    // 3. Type password
    await page.getByRole('textbox', { name: 'password' }).fill('TestPassword');

    // 4. Press Enter to submit
    await page.getByRole('textbox', { name: 'password' }).press('Enter');

    await expect(page.getByRole('heading')).toContainText('Welcome, John Doe!');
  });
});
```

Aturan:

- **Satu test per file.** Path file, nama describe, dan nama test diambil persis dari spec (tanpa ordinal).
- Awali setiap langkah bernomor dengan komentar `// N. <step text>` sebelum tindakannya.
- Gunakan nama grup describe persis seperti di spec (tanpa ordinal `1.`).
- Impor dari `./fixtures` jika proyek memiliki file tersebut, jika tidak dari `@playwright/test`.
- **Penting**: tutup sesi CLI dan hentikan test latar belakang sebelum pindah ke skenario berikutnya.

### 2.3 Buat beberapa skenario

Jalankan langkah 2.2 untuk setiap skenario target satu per satu, mulai ulang seed di antara keduanya agar setiap test dimulai dari halaman yang bersih. Cara ini aman untuk diparalelkan karena nama sesi yang dihasilkan unik. Pastikan setiap proses test dihentikan.

### 2.4 Jalankan test yang dihasilkan

Setelah pembuatan, jalankan test baru satu kali:

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/<group>/<scenario>.spec.ts
```

Kegagalan apa pun masuk ke Bagian 3.

---

## 3. Perbaikan

Tujuan: perbaiki test yang gagal, dan perbarui spec jika perilaku aplikasi yang diinginkan telah berubah.

### 3.1 Temukan test yang gagal

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test
```

Catat daftar entri `<file>:<line>` yang gagal dan proses satu per satu. Jangan mencoba perbaikan paralel. State bersama dan sesi CLI tunggal membuat cara itu rapuh.

### 3.2 Debug satu kegagalan

Jalankan test tunggal yang gagal dalam mode debug di latar belakang, lalu attach:

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/<group>/<scenario>.spec.ts:<line> --debug=cli
# wait for "Debugging Instructions" and the tw-XXXX session name
playwright-cli attach tw-XXXX
```

Test dijeda di awal. Majukan eksekusi selangkah demi selangkah, atau jalankan sampai tepat sebelum tindakan atau assertion yang gagal, lalu lakukan diagnosis:

```bash
playwright-cli snapshot                # did the element change / move / rename?
playwright-cli console                 # app-side errors?
playwright-cli requests                # failed request? wrong payload?
playwright-cli show --annotate         # ask the user to point somewhere
```

Penyebab umum: selector berubah, elemen wrapper baru, label/ARIA diganti namanya, timing (transisi, pemuatan async), teks assertion diperbarui di aplikasi, data test bocor antar eksekusi.

Latih ulang interaksi yang sudah diperbaiki dengan `playwright-cli`. Kode yang dihasilkan di output adalah kode yang Anda tempel kembali ke test.

### 3.3 Terapkan perbaikan

Edit file test: perbarui locator, assertion, urutan langkah, atau input agar sesuai dengan perilaku yang sudah diperbaiki. Hentikan proses debug latar belakang. Jalankan ulang test tunggal untuk memastikan tidak ada kegagalan.

Jangan pernah melewati hook atau menambahkan sleep sebagai perbaikan. Jangan pernah menggunakan `networkidle`.

### 3.4 Sesuaikan dengan spec

Buka spec yang dirujuk header `// spec:` di file test dan temukan skenario yang cocok dengan test.

- **Perbaikan hanya bersifat teknis** (locator bergeser, bentuk assertion yang lebih baik) dan perilaku pada level pengguna di spec masih cocok dengan aplikasi → biarkan spec apa adanya.
- **Perbaikan mengubah langkah, input, urutan, atau hasil yang diharapkan pada level pengguna** yang dijelaskan spec → perbarui spec agar sesuai dengan kenyataan. Pertahankan id skenario dan path file tetap stabil; hanya baris langkah / expect yang berubah.
- **Tidak jelas apakah perubahan aplikasi memang disengaja** (spec kedaluwarsa) **atau regresi** (test benar, aplikasi salah) → **berhenti dan tanyakan ke pengguna**. Berikan:
  - id skenario (misalnya `2.3`),
  - baris spec yang sudah tidak cocok,
  - perilaku aplikasi yang teramati (kutip cuplikan snapshot atau hasil konkret).

Hanya setelah pengguna menjawab, perbarui spec (perubahan disengaja) atau tandai test tersebut sebagai test yang menutupi bug (regresi).

### 3.5 Iterasi dan menyerah

- Perbaiki kegagalan satu per satu; jalankan ulang setelah setiap perbaikan.
- Jika setelah investigasi menyeluruh Anda yakin test benar tetapi aplikasi salah *dan* pengguna telah mengonfirmasi bahwa itu bug: tandai test `test.fixme(...)` dengan komentar yang menunjuk keputusan pengguna atau link issue. Jangan pernah melewati secara diam-diam.

---

## Referensi silang

| Untuk... | Lihat |
|---|---|
| Mekanisme `--debug=cli` / attach | [playwright-tests.md](playwright-tests.md) |
| Mocking request selama eksplorasi/pembuatan | [request-mocking.md](request-mocking.md) |
| Mengelola sesi browser CLI | [session-management.md](session-management.md) |
