# Charter: Interaksi cepat dan ganda

## Tujuan
Cari bug akibat user yang tidak sabar: tombol ditekan berkali-kali, aksi saat layar masih loading, gestur beruntun.

## Yang dicoba
- Tekan tombol kirim/simpan/lanjut dua kali atau lebih secara cepat (apakah data dobel atau layar terbuka dua kali).
- Tekan tombol lain atau back saat indikator loading masih tampil.
- Buka dan tutup dialog/dropdown/bottom sheet berulang dengan cepat.
- Scroll cepat sampai ujung daftar lalu tarik untuk refresh berulang.
- Tap item daftar saat daftar masih dimuat.

## Yang dianggap bug
Crash, aksi terkirim dua kali, layar menumpuk (halaman sama terbuka dua kali), loading tidak pernah selesai, tombol mati permanen.
