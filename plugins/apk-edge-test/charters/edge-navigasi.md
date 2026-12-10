# Charter: Navigasi tak wajar

## Tujuan
Cari bug pada urutan perpindahan layar yang tidak biasa dilakukan user normal.

## Yang dicoba
- Tekan back berulang dari layar paling dalam sampai keluar app, lalu buka lagi.
- Tekan back saat dialog, dropdown, atau keyboard terbuka.
- Masuk ke layar yang sama lewat dua jalur berbeda lalu kembali.
- Setelah aksi berhasil (simpan/kirim), tekan back: apakah form lama bisa dikirim ulang.
- Logout lalu tekan back (apakah layar yang butuh login masih bisa dibuka).

## Yang dianggap bug
Crash, keluar app tanpa konfirmasi di tengah proses, layar lama yang seharusnya tertutup muncul lagi, data terkirim ulang, layar butuh login bisa diakses setelah logout.
