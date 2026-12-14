# Charter: Jaringan putus di tengah proses

## Tujuan
Cari bug saat koneksi hilang atau kembali di saat yang tidak tepat, memakai tool network (off lalu on).

## Yang dicoba
- Putus jaringan lalu buka layar yang memuat data (apakah ada pesan jelas dan tombol coba lagi).
- Putus jaringan tepat sebelum menekan kirim/simpan, lalu sambungkan lagi (apakah data hilang, terkirim dobel, atau bisa dikirim ulang).
- Sambungkan lagi jaringan saat layar error tampil (apakah bisa pulih tanpa menutup app).
- Login atau refresh token saat offline.

## Yang dianggap bug
Crash, loading tanpa akhir, error teknis mentah (mis. SocketException, DioError) tampil ke user, data hilang tanpa pemberitahuan, app tidak pulih setelah online.
Selalu panggil network on setelah selesai menguji.
