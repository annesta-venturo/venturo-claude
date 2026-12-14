# Charter: Input ekstrem di form

## Tujuan
Cari bug pada setiap field isian (login, pencarian, form data) dengan nilai di luar kebiasaan: kosong, hanya spasi, sangat panjang, karakter spesial, emoji, angka ekstrem.

## Yang dicoba
- Field kosong dan hanya berisi spasi lalu kirim.
- Teks sangat panjang (lebih dari 200 karakter) di field nama, catatan, pencarian.
- Karakter spesial dan injeksi: ' " < > & ; -- %.
- Unicode (diketik lewat ADB Keyboard, lihat SKILL.md): emoji (`😀👍🏽`), huruf beraksen (`José Müller`), teks RTL (`مرحبا`), karakter zero-width di tengah teks (`ab\u200bcd` = "ab" + U+200B + "cd", terlihat sama dengan "abcd"). Lihat apakah tersimpan utuh, tampilan rusak, atau pencarian gagal menemukan data yang terlihat sama.
- Angka: 0, negatif, desimal dengan koma/titik, sangat besar, di field angka/jumlah.
- Format salah: email tanpa @, nomor HP berisi huruf, tanggal mundur.
- Spasi di awal/akhir teks (apakah dipangkas atau membuat data berbeda).

## Yang dianggap bug
Crash, error teknis tampil ke user, data tersimpan walau tidak valid, pesan validasi tidak ada atau menyesatkan, tampilan rusak (teks keluar layar/overflow).
