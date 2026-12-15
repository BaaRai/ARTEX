# Permintaan akses jaringan eksplisit

`network_access({"host":"api.example.com","reason":"why the task needs it"})`
mencatat host/IP yang dimaksudkan tanpa DNS atau koneksi. Mengembalikan `in_scope`,
`approval_pending`, atau `denied`; input yang tidak valid atau kebijakan yang tidak
tersedia merupakan error. Identitas Task dimiliki platform, dan argumen model tidak
dapat menyetujui suatu permintaan.

Deklarasi di luar cakupan membuat baris Task Scope yang belum disetujui. Operator
dapat menyetujuinya dengan menambahkan domain/IP yang sama di Task → Overview → Test scope
(POST scope API yang sudah ada meningkatkan baris tersebut). Izin yang diberikan
berlaku untuk seluruh task, mencakup semua port, dan mencakup subdomain. Permintaan
berulang menggunakan kembali baris yang tertunda. Hasil tertunda memberi tahu agent
untuk menunggu atau melakukan pekerjaan independen daripada melakukan polling.

Cakupan yang disetujui diperbarui sebelum perintah sandbox dan panggilan panel
berikutnya. Pencabutan izin memengaruhi operasi berikutnya, bukan koneksi yang sudah
terbuka. Jeda task untuk pencabutan segera. Pembaruan yang gagal mencegah eksekusi.

Aturan blokir host/IP yang cocok atau hard deny runner yang umum mengembalikan
`denied`, bahkan saat gerbang target task dinonaktifkan. Deklarasi ini tidak melakukan
resolusi DNS atau memeriksa rentang jaringan khusus runner maupun path URL: `in_scope`
bukan janji bahwa koneksi berikutnya akan melewati semua pemeriksaan runtime.
