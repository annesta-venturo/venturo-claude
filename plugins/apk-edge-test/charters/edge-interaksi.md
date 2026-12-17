# Charter: Interaksi cepat dan ganda

## Tujuan
Cari bug akibat user yang tidak sabar: tombol ditekan berkali-kali, aksi saat layar masih loading, gestur beruntun.

## Yang dicoba
- Tekan tombol kirim/simpan/lanjut dua kali atau lebih secara cepat (apakah data dobel atau layar terbuka dua kali): `device.py tap n --ulang 5` (5 tap dalam satu perintah, < 1 detik; `tap` biasa butuh 1-2 detik per tap, terlalu lambat untuk uji ini). Android saja: di iOS catat case ini `blocked`.
- Submit field pencarian/form lewat tombol Enter keyboard: `device.py enter` (Android saja; iOS: tap tombol kirim/cari di layar).
- Tekan tombol lain atau back saat indikator loading masih tampil.
- Buka dan tutup dialog/dropdown/bottom sheet berulang dengan cepat.
- Scroll cepat sampai ujung daftar lalu tarik untuk refresh berulang.
- Tap item daftar saat daftar masih dimuat.

## Yang dianggap bug
Crash, aksi terkirim dua kali, layar menumpuk (halaman sama terbuka dua kali), loading tidak pernah selesai, tombol mati permanen.
