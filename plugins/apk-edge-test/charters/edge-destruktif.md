# Charter: Uji destruktif dan stress

## Tujuan
Coba rusak app sekeras mungkin seperti user paling ceroboh atau kondisi HP paling buruk: app dibunuh di tengah proses, input acak beruntun, layar diputar, semua izin dicabut.

## Yang dicoba
- Tap Simpan/Kirim/Hapus lalu langsung kill_app: apakah data setengah tersimpan, dobel, atau hilang; apakah app bisa dibuka lagi dengan normal.
- kill_app saat loading data atau saat dialog terbuka, lalu ulangi aksi yang sama.
- monkey (200-500 event) di layar paling kompleks (form panjang, daftar, detail): app tidak boleh crash/ANR.
- rotate ke landscape di tengah mengisi form, saat dialog/dropdown terbuka, dan saat loading; lalu kembali portrait.
- deny_permissions lalu pakai fitur yang butuh izin (kamera/scan, lokasi, file, notifikasi): app harus meminta izin ulang atau menjelaskan, bukan crash atau diam.
- Gabungkan kondisi: jaringan putus + tekan kirim berkali-kali + kill_app; background lalu rotate.

## Yang dianggap bug
Crash, ANR, app tidak bisa dibuka lagi, data rusak/dobel/hilang, layar kosong, tombol tidak berfungsi setelah kondisi ekstrem, fitur diam tanpa pesan saat izin dicabut.
