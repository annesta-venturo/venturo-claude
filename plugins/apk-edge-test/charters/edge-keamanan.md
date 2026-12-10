# Charter: Ketahanan keamanan sesi dan validasi

## Tujuan
Uji apakah app milik tim menjaga sesi login dan validasi data dengan benar dari sisi user, memakai akun uji di server staging.

## Yang dicoba
- Logout lalu tekan back berulang: layar yang butuh login tidak boleh tampil lagi atau masih memuat data.
- Logout, lalu buka app dari daftar app terbaru (background_app / kill_app): sesi harus benar-benar berakhir.
- Login lalu kill_app dan buka lagi berulang kali: sesi tetap konsisten, tidak ada data akun lain yang muncul.
- Isi form dengan nilai yang seharusnya ditolak server: jumlah negatif/nol, tanggal mundur, teks sangat panjang, ID/kode yang tidak ada atau milik data lain di daftar: app harus menolak dengan pesan jelas, bukan menyimpan.
- Kirim ulang form lama setelah berhasil (back lalu kirim lagi): server tidak boleh menyimpan data dobel.
- Ubah data lalu batalkan di tengah (back, kill_app): data setengah jadi tidak boleh tersimpan.
- Perhatikan apakah layar menampilkan data sensitif berlebihan (token, password, nomor lengkap) atau pesan error teknis yang membocorkan detail server.

## Yang dianggap bug
Layar terproteksi masih bisa dibuka setelah logout, sesi tidak berakhir, data akun lain muncul, nilai tidak valid tersimpan, data dobel/setengah jadi, pesan error teknis (stack trace, SQL, URL internal) tampil ke user, data sensitif tampil utuh.
