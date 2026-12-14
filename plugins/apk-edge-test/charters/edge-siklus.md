# Charter: App ditinggal dan dibuka lagi

## Tujuan
Cari bug saat app pindah ke background lalu dibuka lagi, memakai tool background_app.

## Yang dicoba
- Isi sebagian form, kirim app ke background beberapa detik, buka lagi (apakah isian hilang tanpa peringatan).
- Kirim app ke background saat loading/proses kirim berjalan, lalu buka lagi.
- Background lama (30-60 detik) lalu buka: apakah sesi login, filter, dan posisi layar masih benar.
- Buka lagi app dari layar dalam (detail, form) dan tekan back: apakah urutan navigasi masuk akal.

## Yang dianggap bug
Crash, layar kosong/putih, data form hilang tanpa peringatan, sesi berakhir tanpa alasan, proses berjalan dua kali.
