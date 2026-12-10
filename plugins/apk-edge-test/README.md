# apk-edge-test

Plugin Claude Code untuk menguji APK Android milik tim: Claude memakai app di HP sungguhan dan mencari bug lewat kondisi tak wajar (negative/destructive test), mengaudit keamanan APK (OWASP MASVS), lalu membuat laporan PDF.

Pengganti APK AI Tester versi web + backend Go: tidak perlu Postgres, Redis, API, web, maupun MCP server. Semua berjalan di sesi Claude Code milik user.

## Syarat

- Claude Code (langganan/akun yang dipakai tim).
- HP Android dengan **USB debugging** aktif, tersambung USB, dialog "Izinkan USB debugging" sudah disetujui. Disarankan "Tetap terjaga saat diisi daya" (skrip juga menyalakannya).
- Android SDK: `adb` (platform-tools) dan `aapt` (build-tools). Skrip mencari di PATH, `ANDROID_HOME`/`ANDROID_SDK_ROOT`, lalu lokasi default Android Studio. Lokasi lain: set env `AAPT`.
- Python 3.9+ (stdlib saja, tanpa `pip install`).
- Microsoft Edge atau Google Chrome untuk PDF. Tanpa browser, laporan tetap disimpan sebagai HTML.

## Pasang

Uji lokal tanpa marketplace:

```bash
claude --plugin-dir /path/ke/apk-edge-test
```

Setelah digabung ke marketplace `venturo-tools`: `/plugin install apk-edge-test@venturo-tools`.

## Pakai

1. Sambungkan HP. Cek: `python3 scripts/device.py cek`.
2. Di folder kerja mana pun, jalankan Claude Code lalu:
   ```
   /apk-edge-test:apk-edge-test njs.apk
   ```
   Bisa juga dengan kalimat biasa: "tes edge case APK njs.apk, kategori jaringan dan destruktif saja".
3. Form "Akun uji" muncul di layar: isi email + password akun staging yang **valid** (password tersamar, tidak lewat chat Claude), atau pilih "Lewati" untuk uji tanpa login. Akun disimpan di `~/.apk-edge-test/akun/<package>.json` dan dipakai lagi berikutnya. Ganti akun: `python3 scripts/akun.py --paket <package>`; hapus: tambah `--hapus`. Tanpa layar grafis, form ditanyakan di terminal.
4. Tunggu. Claude akan menginstall app, menjalankan kategori satu per satu (maks 15 menit per kategori), mengaudit keamanan, lalu memberi path PDF.

Berhenti di tengah: tekan Esc. Jalankan lagi di hari yang sama dengan APK yang sama, kategori yang sudah selesai dilewati.

## Hasil

`./hasil/<app>-<tanggal>/`:

| File | Isi |
|---|---|
| `laporan.pdf`, `laporan.html` | ringkasan, edge case per kategori, temuan + screenshot, audit keamanan |
| `findings.jsonl` | temuan edge case: kategori, judul, tingkat, layar, langkah, expected, actual, screenshot |
| `cases.jsonl` | test case per kategori: pass / fail / blocked |
| `audit.json` | temuan audit keamanan: severity, bukti, rekomendasi, langkah cek ulang |
| `progress.json` | kategori mulai/selesai, durasi, ringkasan |
| `shots/`, `log.txt` | screenshot dan log aksi (password disamarkan `***`) |

## Kategori edge case

`charters/`: edge-input, edge-interaksi, edge-jaringan, edge-navigasi, edge-siklus, edge-destruktif, edge-keamanan. Tambah kategori: buat `charters/edge-<nama>.md` dan daftarkan namanya di `KATEGORI` pada `scripts/record.py`.

## Audit keamanan

`scripts/security_audit.py` (bisa tanpa HP: `--statis app.apk`):

- Manifest: `debuggable`, `allowBackup`, `usesCleartextTraffic`, komponen exported tanpa permission.
- Secret tertanam di APK (private key, AWS, GitHub, Slack, JWT, Google API key, endpoint `http://`), nilai disamarkan.
- `shared_prefs` (hanya bila APK debuggable) dan logcat app: password akun uji / JWT / Bearer tersimpan atau tercetak.
- FLAG_SECURE: screenshot layar pertama tidak hitam.

## Batasan

- Android saja; iOS belum.
- Belum ada inspeksi trafik HTTPS (proxy/sertifikat).
- Scan QR/kamera fisik tidak didukung: langkah itu dicatat `blocked`.
- `adb input text` tidak bisa mengetik emoji/karakter non-ASCII.
- Hanya untuk APK milik tim, server staging, dan akun uji.

## Pengembangan

```bash
python3 -m unittest discover tests
```
