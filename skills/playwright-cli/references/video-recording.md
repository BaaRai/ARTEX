# Rekaman video

Rekam sesi otomasi browser sebagai video untuk debugging, dokumentasi, atau verifikasi. Menghasilkan WebM (codec VP8/VP9).

## Perekaman dasar

```bash
# Open browser first
playwright-cli open

# Start recording
playwright-cli video-start demo.webm

# Add a chapter marker for section transitions
playwright-cli video-chapter "Getting Started" --description="Opening the homepage" --duration=2000

# Navigate and perform actions
playwright-cli goto https://example.com
playwright-cli snapshot
playwright-cli click e1

# Add another chapter
playwright-cli video-chapter "Filling Form" --description="Entering test data" --duration=2000
playwright-cli fill e2 "test input"

# Stop and save
playwright-cli video-stop
```

## Praktik terbaik

### 1. Pakai nama file yang deskriptif

```bash
# Include context in filename
playwright-cli video-start recordings/login-flow-2024-01-15.webm
playwright-cli video-start recordings/checkout-test-run-42.webm
```

### 2. Rekam seluruh skrip hero.

Saat merekam video untuk pengguna atau sebagai bukti hasil kerja, cara terbaik adalah membuat cuplikan kode dan menjalankannya dengan run-code.
Cara ini memungkinkan penambahan jeda yang sesuai di antara tindakan dan pemberian anotasi pada video. Ada API Playwright baru untuk keperluan tersebut.

1) Jalankan skenario menggunakan CLI dan catat semua locator dan tindakan. Anda akan memerlukan locator tersebut untuk meminta bounding box guna keperluan highlight.
2) Buat file dengan skrip yang dimaksud untuk video (di bawah). Gunakan pressSequentially dengan delay agar pengetikan terlihat rapi, dan berikan jeda yang wajar.
3) Gunakan playwright-cli run-code --filename your-script.js

**Penting**: Overlay memakai `pointer-events: none`, jadi tidak mengganggu interaksi halaman. Anda dapat membiarkan overlay tetap tampil saat mengklik, mengisi, atau melakukan tindakan lain di halaman.

```js
async page => {
  await page.screencast.start({ path: 'video.webm', size: { width: 1280, height: 800 } });
  await page.goto('https://demo.playwright.dev/todomvc');

  // Show a chapter card — blurs the page and shows a dialog.
  // Blocks until duration expires, then auto-removes.
  // Use this for simple use cases, but always feel free to hand-craft your own beautiful
  // overlay via await page.screencast.showOverlay().
  await page.screencast.showChapter('Adding Todo Items', {
    description: 'We will add several items to the todo list.',
    duration: 2000,
  });

  // Perform action
  await page.getByRole('textbox', { name: 'What needs to be done?' }).pressSequentially('Walk the dog', { delay: 60 });
  await page.getByRole('textbox', { name: 'What needs to be done?' }).press('Enter');
  await page.waitForTimeout(1000);

  // Show next chapter
  await page.screencast.showChapter('Verifying Results', {
    description: 'Checking the item appeared in the list.',
    duration: 2000,
  });

  // Add a sticky annotation that stays while you perform actions.
  // Overlays are pointer-events: none, so they won't block clicks.
  const annotation = await page.screencast.showOverlay(`
    <div style="position: absolute; top: 8px; right: 8px;
      padding: 6px 12px; background: rgba(0,0,0,0.7);
      border-radius: 8px; font-size: 13px; color: white;">
      ✓ Item added successfully
    </div>
  `);

  // Perform more actions while the annotation is visible
  await page.getByRole('textbox', { name: 'What needs to be done?' }).pressSequentially('Buy groceries', { delay: 60 });
  await page.getByRole('textbox', { name: 'What needs to be done?' }).press('Enter');
  await page.waitForTimeout(1500);

  // Remove the annotation when done
  await annotation.dispose();

  // You can also highlight relevant locators and provide contextual annotations.
  const bounds = await page.getByText('Walk the dog').boundingBox();
  await page.screencast.showOverlay(`
    <div style="position: absolute;
      top: ${bounds.y}px;
      left: ${bounds.x}px;
      width: ${bounds.width}px;
      height: ${bounds.height}px;
      border: 1px solid red;">
    </div>
    <div style="position: absolute;
      top: ${bounds.y + bounds.height + 5}px;
      left: ${bounds.x + bounds.width / 2}px;
      transform: translateX(-50%);
      padding: 6px;
      background: #808080;
      border-radius: 10px;
      font-size: 14px;
      color: white;">Check it out, it is right above this text
    </div>
  `, { duration: 2000 });

  await page.screencast.stop();
}
```

Manfaatkan kreativitas Anda. Overlay sangat berguna.

### Ringkasan API overlay

| Metode | Kasus penggunaan |
|--------|----------|
| `page.screencast.showChapter(title, { description?, duration?, styleSheet? })` | Kartu bab layar penuh dengan latar buram, ideal untuk transisi antarbagian |
| `page.screencast.showOverlay(html, { duration? })` | Overlay HTML kustom, dipakai untuk callout, label, dan highlight |
| `disposable.dispose()` | Hapus overlay tetap yang ditambahkan tanpa durasi |
| `page.screencast.hideOverlays()` / `page.screencast.showOverlays()` | Sembunyikan atau tampilkan sementara semua overlay |

## Tracing vs video

| Fitur | Video | Tracing |
|---------|-------|---------|
| Hasil | File WebM | File trace (dapat dilihat di Trace Viewer) |
| Ditampilkan | Rekaman visual | Snapshot DOM, jaringan, konsol, tindakan |
| Kasus penggunaan | Demo, dokumentasi | Debugging, analisis |
| Ukuran | Lebih besar | Lebih kecil |

## Batasan

- Perekaman menambah overhead kecil pada otomasi
- Rekaman berukuran besar dapat mengonsumsi ruang disk yang signifikan
