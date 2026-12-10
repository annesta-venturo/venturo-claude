# Charter: Input ekstrem di form

## Tujuan
Cari bug pada setiap field isian (login, pencarian, form data) dengan nilai di luar kebiasaan: kosong, hanya spasi, sangat panjang, karakter spesial, emoji, angka ekstrem.

## Yang dicoba
- Field kosong dan hanya berisi spasi lalu kirim.
- Teks sangat panjang (lebih dari 200 karakter) di field nama, catatan, pencarian.
- Karakter spesial dan injeksi: ' " < > & ; -- %, juga emoji dan huruf non-latin.
- Angka: 0, negatif, desimal dengan koma/titik, sangat besar, di field angka/jumlah.
- Format salah: email tanpa @, nomor HP berisi huruf, tanggal mundur.
- Spasi di awal/akhir teks (apakah dipangkas atau membuat data berbeda).

## Yang dianggap bug
Crash, error teknis tampil ke user, data tersimpan walau tidak valid, pesan validasi tidak ada atau menyesatkan, tampilan rusak (teks keluar layar/overflow).
