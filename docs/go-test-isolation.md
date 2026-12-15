# Mengulang tes transport dan cooldown Go

Jalankan paket ini dari root repository dengan versi Go dari `go.mod`.
Tes ini menggunakan fixture lokal dan tidak memerlukan service aktif atau akun.

```sh
go test -count=20 -shuffle=101 -cpu=1,4 -timeout=90s ./chatbridge ./mcphttp ./llmpool
go test -race -count=3 -shuffle=101 ./chatbridge ./mcphttp ./llmpool
```

Di PowerShell, beri tanda kutip pada `'-cpu=1,4'`. Race detector memerlukan
platform yang didukung dengan cgo dan C compiler. Gunakan `-shuffle=on`
untuk mencoba urutan lain dan putar ulang seed yang dicetak dengan
`-shuffle=<seed>`. Jalankan ulang seluruh paket terlebih dahulu jika
kegagalan bergantung pada tes sebelumnya.

## Batasan fixture

- `newLocalMCPServer` memiliki listener loopback sendiri dan membatasi
  perubahan environment dengan `t.Setenv`. Jalankan tes yang menggunakannya
  secara serial. Suite juga harus lulus saat environment induk mengatur
  `ARTEX_MCP_ALLOW_LOCAL=0`.
- Tes timeout MCP melakukan discovery melalui loopback. Respons in-memory
  yang tertunda kemudian menguji deadline client pada clock
  `testing/synctest`. Jaga I/O jaringan nyata tetap di luar clock tersebut.
- Pembatalan Telegram dimulai saat fixture menerima poll. Timer lima detik
  membatasi kegagalan. Fixture yang sama dapat membatalkan responsnya
  sendiri untuk menghasilkan error transport tanpa mengandalkan port yang
  tidak terpakai.
- Tes model pool memeriksa breaker satu nanosecond sebelum kedaluwarsa dan
  saat kedaluwarsa menggunakan virtual time. Tes callback memeriksa
  registry lock secara langsung agar hasilnya tidak bergantung pada
  penjadwalan goroutine.
