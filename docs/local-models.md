# Menjalankan ARTEX pada model self-hosted

Sebuah task menutup goal-nya berdasarkan bukti: `prove_goal` hanya menerima finding atau fact bila ada bukti yang terverifikasi. Pada model frontier yang dihosting, pengaturan default umumnya sudah bekerja. Pada model self-hosted, empat pengaturan menentukan apakah sebuah task sama sekali bisa selesai berdasarkan bukti, dan masing-masing gagal tanpa pesan error: finding tetap muncul, goal tetap terbuka, dan task berakhir karena timeout.

## Sebelum task pertama

| Pemeriksaan | Alasan | Lokasi |
|---|---|---|
| **Traffic capture aktif** | `prove_goal` menutup sebuah goal dengan finding HTTP hanya jika traffic hasil capture yang terverifikasi terikat padanya. Capture nonaktif secara default. | System Settings, `traffic_capture` |
| **Agent Auto Traffic Binding aktif** | Jika nonaktif, agent tidak pernah melihat tool binding atau field traffic pada `report_finding`, sehingga finding web tidak dapat memperoleh traffic terikat yang dibutuhkan bukti. Pengaturan ini nonaktif secara default ([vulnerability-traffic-evidence.md](vulnerability-traffic-evidence.md)) dan menghabiskan token tambahan. | System Settings, `agent_traffic_binding` |
| **Context window diatur pada profil model** | Profil yang dibiarkan pada `context_window_k = 0` diperlakukan sebagai window 200K untuk compaction (`defaultWindowK` di `agent/provider.go`). Model yang disajikan dengan 128K atau kurang akan overflow sebelum compaction dimulai. Atur nilainya sedikit di bawah window yang disajikan, misalnya 120 untuk 128K. | LLM Configuration, context window pada profil tersebut |
| **Slot paralel yang cukup pada server model** | Dalam pengujian kami, ARTEX membuat panggilan model bersamaan kira-kira sebanyak workers ditambah tiga. Jika slot paralel pada server lebih sedikit, panggilan akan mengantre dan intent akan mencapai batas waktunya. Kami menjalankan 2 workers dengan 5 slot. | Server model Anda (misalnya llama-server `--parallel`, vLLM, LM Studio) |

## Gejala dan penyebab

| Yang Anda lihat | Penyebab yang mungkin |
|---|---|
| Finding dilaporkan, `prove_goal` terus menolak, goal tetap terbuka hingga task timeout | Traffic capture atau Agent Auto Traffic Binding nonaktif |
| Error overflow context dari server model, atau stall panjang setelah banyak turn | `context_window_k` dibiarkan pada 0 pada model dengan window yang lebih kecil |
| Banyak intent mencapai batas waktunya sementara server menunjukkan request yang menunggu | Slot paralel terlalu sedikit untuk workers ditambah planner dan main agent |
| Fact mengutip hasil tool tetapi tidak pernah dihitung sebagai bukti | Build sebelum #1098: model kecil menghilangkan `confidence` pada `record_fact`. Sejak #1098, fact yang telah dikaitkan server dengan hasil tool yang tercatat diberi label `observed` ketika model membiarkan field tersebut kosong |

## Periksa apakah run selesai berdasarkan bukti

Status task saja tidak menunjukkannya. Periksa goal-nya: setiap goal yang terpenuhi harus menyebutkan finding atau fact yang membuktikannya, dan finding web harus memiliki traffic yang terikat dengan role `proof`. Hitung panggilan `prove_goal` yang ditampilkan aktivitas task sebagai diterima dan ditolak: run yang sebagian besar panggilannya ditolak menunjukkan masalah pada pengaturan di atas.

## Hasil pengukuran kami

Pada model open-weight 27B yang disajikan oleh llama-server dengan 5 slot paralel berukuran 128K, 2 workers, dan anggaran 8 jam: tujuh run tanpa keempat pemeriksaan terpasang tidak pernah selesai berdasarkan bukti. Dengan keempatnya terpasang, empat run berturut-turut selesai dengan semua 7 goal terpenuhi berdasarkan bukti, dalam waktu antara 2 dan sedikit lebih dari 6 jam. Keempat run tersebut juga menyertakan dua perubahan kecil di sisi server dari kami: `record_fact` memberi label `observed` pada fact hasil tool yang terverifikasi (sejak digabungkan sebagai #1098), dan `report_finding` mengikat satu exchange hasil capture yang cocok dengan finding. Tanpa capture dan binding, tidak ada finding web yang dapat membuktikan sebuah goal, dan window yang tidak diatur menyebabkan overflow pada server; apakah keempat pemeriksaan sudah cukup tanpa perubahan kedua belum kami ukur. Instruksi dalam prompt agent saja (meminta agent mengikat traffic atau mengatur confidence) hampir tidak mengubah hasil: model kecil melewati aturan prompt yang tidak ditegakkan oleh tool.
