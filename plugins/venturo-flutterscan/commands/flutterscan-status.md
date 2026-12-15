---
description: Ringkasan scan flutterscan terakhir per app (skor, temuan, umur hasil, perubahan dibanding scan sebelumnya) tanpa membuka laporan
argument-hint: "[nama app atau paket, kosong = semua]"
allowed-tools: Bash(python3:*), Bash(python:*), Bash(py:*)
---

Tampilkan status scan flutterscan dari riwayat lokal di laptop ini (`~/.venturo/flutterscan-history/`).
Riwayat tidak ada di repo mana pun: scan di laptop lain tidak terlihat di sini.

Jalankan (hanya butuh Python standar, tanpa venv):

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/history.py" $ARGUMENTS
```

Di Windows, bila `python3` tidak ada, pakai `py` atau `python` dengan argumen yang sama.

Tampilkan keluarannya apa adanya. Formatnya satu baris per app per jenis scan, lalu lokasi laporannya:

```
Todo [APK] 70 | 1 critical, 2 high | 2 hari lalu | 2 baru, 3 beres
    laporan: /path/report-app.html
```

Aturan saat menjelaskan hasil:

- `belum di-scan` artinya tidak ada data, BUKAN aman. Tawarkan scan dengan skill flutterscan.
- Baris bertanda `sudah lebih dari 7 hari` sudah lama: sebut bahwa hasilnya mungkin tidak mencerminkan
  build sekarang dan tawarkan scan ulang.
- `scan pertama` artinya belum ada scan sebelumnya untuk dibandingkan.
- Jangan membuka atau membaca ulang laporan kecuali user memintanya; perintah ini untuk ringkasan cepat.
