# apk-edge-test

Plugin Claude Code untuk menguji APK Android (dan app iOS di iOS Simulator, lihat [Uji app iOS](#uji-app-ios-macos)) milik tim: Claude memakai app di HP sungguhan dan mencari bug lewat kondisi tak wajar (negative/destructive test), mengaudit keamanan APK (OWASP MASVS), lalu membuat laporan PDF.

Semua berjalan di sesi Claude Code milik user: tidak perlu server, database, maupun MCP server.

## Syarat

- Claude Code (langganan/akun yang dipakai tim).
- HP Android dengan **USB debugging** aktif, tersambung USB, dialog "Izinkan USB debugging" sudah disetujui. Disarankan "Tetap terjaga saat diisi daya" (skrip juga menyalakannya).
- Android SDK: `adb` (platform-tools) dan `aapt` (build-tools). Skrip mencari di PATH, `ANDROID_HOME`/`ANDROID_SDK_ROOT`, lalu lokasi default Android Studio. Lokasi lain: set env `AAPT`.
- Python 3.9+ (stdlib saja, tanpa `pip install`).
- Microsoft Edge atau Google Chrome untuk PDF. Tanpa browser, laporan tetap disimpan sebagai HTML.

## Pasang

Sekali saja, di Claude Code:

```
/plugin marketplace add venturo-id/venturo-claude
/plugin install apk-edge-test@venturo-tools
```

Restart Claude Code setelah install. Update versi baru: `/plugin marketplace update venturo-tools`.

Uji lokal tanpa marketplace (untuk pengembang plugin):

```bash
claude --plugin-dir /path/ke/apk-edge-test
```

### Pakai dari Codex (tanpa Claude Code)

Skrip plugin ini Python biasa, jadi bisa dijalankan dari [Codex](https://github.com/openai/codex) juga. Plugin tidak dipasang lewat marketplace; Codex membaca `SKILL.md` langsung dari clone repo. Syaratnya sama dengan [Syarat](#syarat) (kecuali Claude Code) dan [Uji app iOS](#uji-app-ios-macos), ditambah Codex CLI yang sudah login (`codex login`).

1. Clone repo sekali ke folder home (update berikutnya: `git -C "$HOME/venturo-claude" pull`):
   ```bash
   git clone https://github.com/venturo-id/venturo-claude.git "$HOME/venturo-claude"
   ```
   Windows PowerShell: `git clone https://github.com/venturo-id/venturo-claude.git "$HOME\venturo-claude"` (jangan pakai `~`: PowerShell meneruskannya apa adanya ke git, repo masuk ke folder bernama `~`).
2. Simpan akun uji dulu di terminal sendiri (bukan di chat Codex), supaya password tidak masuk riwayat chat dan Codex tidak perlu menanyakannya. Lewati langkah ini untuk tes tanpa login. Ganti `to.njs.njs_qc` dengan package (Android) atau bundle id (iOS) app: lihat `aapt dump badging njs.apk` baris `package: name=` (`aapt` ada di folder `build-tools/<versi>/` Android SDK bila tidak di PATH), atau `plutil -extract CFBundleIdentifier raw Runner.app/Info.plist` untuk iOS. Tidak tahu: langsung ke langkah 3-4; output `setup` menyebut package-nya (`App: <nama> (<package>)`) dan `Akun uji: BELUM ADA`. Simpan akun di terminal lain dengan perintah di bawah, lalu balas di chat Codex "akun sudah disimpan, lanjut login".
   ```bash
   printf '%s' '<password>' | python3 "$HOME/venturo-claude/plugins/apk-edge-test/scripts/akun.py" --paket to.njs.njs_qc --email qa@contoh.id
   printf '%s' '<password>' | APK_PLATFORM=ios python3 "$HOME/venturo-claude/plugins/apk-edge-test/scripts/akun.py" --paket to.njs.njs_qc --email qa@contoh.id   # akun iOS
   ```
   Windows PowerShell (`python`, bukan `python3`; password akun uji harus huruf/angka/simbol ASCII, dan baris pertama membuat password non-ASCII ditolak dengan pesan jelas, bukan tersimpan rusak jadi `?`):
   ```powershell
   $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
   '<password>' | python "$HOME\venturo-claude\plugins\apk-edge-test\scripts\akun.py" --paket to.njs.njs_qc --email qa@contoh.id
   ```
3. Buka terminal di folder kerja yang berisi APK atau `Runner.zip` (laporan ditulis ke `./hasil/` di folder ini), lalu jalankan:
   ```bash
   codex --sandbox danger-full-access
   ```
   Tanpa opsi ini Codex memulai folder yang bukan repo git dalam mode `read-only`, dan hampir setiap perintah tes butuh izin: `adb` (tersambung lewat jaringan lokal port 5037), `xcrun simctl`/`axe`/`brew`, penulisan sesi ke `~/.apk-edge-test/` dan laporan ke `./hasil/`, Edge/Chrome headless untuk PDF, dan pembuka gambar QR. Satu kategori bisa puluhan aksi, jadi menyetujui satu per satu tidak praktis. `danger-full-access` mematikan sandbox untuk **seluruh komputer** (tulis di mana saja, jaringan terbuka): pakai hanya untuk sesi tes ini, jangan jadikan default.
4. Beri prompt (ganti `njs.apk`/`Runner.zip` dengan nama file kamu, dan path bila clone di tempat lain; di Windows selalu ganti `~/venturo-claude/...` dengan `C:\Users\<nama>\venturo-claude\plugins\apk-edge-test`):
   - Android: `Folder plugin: ~/venturo-claude/plugins/apk-edge-test. Baca skills/apk-edge-test/SKILL.md di folder itu dan ikuti alurnya untuk menguji njs.apk di HP Android yang tersambung USB. ${CLAUDE_PLUGIN_ROOT} di SKILL.md = folder plugin itu. Setiap langkah yang menyuruh AskUserQuestion: tanyakan ke saya di chat dengan pilihan bernomor, lalu tunggu jawaban saya.`
   - iOS Simulator: `Folder plugin: ~/venturo-claude/plugins/apk-edge-test. Baca skills/apk-edge-test/SKILL.md di folder itu dan ikuti alurnya untuk menguji Runner.zip di iOS Simulator yang sedang menyala (bagian iOS di SKILL.md). ${CLAUDE_PLUGIN_ROOT} di SKILL.md = folder plugin itu. Setiap langkah yang menyuruh AskUserQuestion: tanyakan ke saya di chat dengan pilihan bernomor, lalu tunggu jawaban saya.`
   - Uji ulang build perbaikan: tambahkan `Ini build perbaikan: uji ulang temuan sesi sebelumnya.` di akhir prompt.
   - Windows: tambahkan `Shell saya PowerShell: pakai python (bukan python3) dan sintaks PowerShell untuk perintah bash di SKILL.md.`

Padanan langkah khusus Claude di `SKILL.md`:

| Di `SKILL.md` | Di Codex |
|---|---|
| `/apk-edge-test:apk-edge-test njs.apk` | prompt di langkah 4 |
| `${CLAUDE_PLUGIN_ROOT}`, `S/device.py` | folder plugin di prompt; `S/device.py` = `python3 <folder plugin>/scripts/device.py` |
| AskUserQuestion (mis. staging/production, izin destruktif, akun uji, hapus versi lama, timpa app terpasang, uji ulang atau uji penuh, pasang AXe/ADB Keyboard, HP terputus, QR uji terbaca) | Codex bertanya di chat dengan pilihan bernomor; jawab dengan nomor atau ketik isinya |
| Esc untuk berhenti | Esc di Codex menghentikan langkah yang sedang berjalan; di sesi yang sama minta "reset HP". Codex sudah ditutup: jalankan sendiri `python3 "$HOME/venturo-claude/plugins/apk-edge-test/scripts/device.py" reset` (iOS: `python3 "$HOME/venturo-claude/plugins/apk-edge-test/scripts/ios.py" reset`; Windows PowerShell: `python "$HOME\venturo-claude\plugins\apk-edge-test\scripts\device.py" reset`) |
| Claude melihat screenshot dari path yang dicetak `layar` | Codex membuka file gambar di path itu |

Hasilnya sama dengan Claude Code: PDF + HTML di `./hasil/`, data kerja di `~/.apk-edge-test/sesi/`. Password akun uji disamarkan di log plugin dan laporan; password yang diketik di chat Codex tetap tercatat di riwayat chat Codex, karena itu simpan akun lewat langkah 2.

## Cara pakai

### 1. Siapkan HP

1. Aktifkan **Opsi pengembang** (Setelan > Tentang ponsel > ketuk "Nomor build" 7x), lalu nyalakan **USB debugging**.
2. Sambungkan HP ke laptop dengan kabel USB, setujui dialog "Izinkan USB debugging?" di HP (centang "Selalu izinkan").
3. Cek dari terminal: `adb devices` harus menampilkan serial HP dengan status `device` (bukan `unauthorized`).
4. Lebih dari satu HP tersambung: set `ANDROID_SERIAL=<serial>` sebelum menjalankan Claude Code.

### 2. Jalankan tes

1. Buka terminal di folder yang berisi APK (laporan ditulis ke `./hasil/` di folder ini), jalankan `claude`.
2. Ketik:
   ```
   /apk-edge-test:apk-edge-test njs.apk
   ```
   Bisa juga dengan kalimat biasa, sekaligus memilih kategori atau layar:
   - "tes edge case APK njs.apk"
   - "tes njs.apk, kategori jaringan dan destruktif saja"
   - "tes njs.apk, fokus di halaman Scan QR"
3. Claude bertanya APK ini staging atau production. Untuk production, Claude juga bertanya apakah boleh menjalankan aksi destruktif (kirim/simpan/hapus, input acak). Kalau tidak diizinkan, tes berjalan baca-saja: aksi yang bisa membuat transaksi asli dicatat "Tidak bisa diuji". Kalau app production sudah terpasang di HP, Claude bertanya dulu sebelum menimpanya.
4. Claude menginstall APK dan membuka app di HP. Bila HP sudah punya versi app yang tidak cocok (beda signature/versi lebih baru), Claude bertanya dulu sebelum menghapus versi lama (data app lama ikut terhapus).

### 3. Isi akun uji

Saat akun untuk app itu belum tersimpan, Claude bertanya di terminal:

- **Pakai akun uji**: pilih "Other", ketik email dan password akun uji yang valid (staging atau production, sesuai APK) dengan format `email password`, mis. `qa.njs@contoh.id Rahasia123`.
- **Login Google**: app yang masuk lewat tombol "Masuk dengan Google". Ketik email akun Google di "Other"; akun itu harus sudah ditambahkan di HP (Setelan > Akun). Claude memilihnya di dialog akun Google, tanpa password. Android saja: di iOS Simulator login Google meminta password, jadi pilih "Pakai akun uji" dengan email + password akun Google itu.
- **Tanpa login**: Claude hanya menguji layar login.

Akun disimpan di `~/.apk-edge-test/akun/<package>.json` (sesi iOS: `<package>-ios.json`; selama belum ada, sesi iOS memakai akun email + password Android app yang sama, bukan akun Google) dan dipakai lagi di tes berikutnya tanpa ditanya. Password tidak ditulis di log, temuan, maupun laporan (diganti `***`). Pakai akun khusus testing, jangan akun pribadi.

Ganti atau hapus akun:

```bash
printf '%s' '<password-baru>' | python3 scripts/akun.py --paket to.njs.njs_qc --email qa@contoh.id
python3 scripts/akun.py --paket to.njs.njs_qc --google qa.tim@gmail.com
python3 scripts/akun.py --paket to.njs.njs_qc --hapus
printf '%s' '<password-baru>' | APK_PLATFORM=ios python3 scripts/akun.py --paket to.njs.njs_qc --email qa@contoh.id   # akun iOS
APK_PLATFORM=ios python3 scripts/akun.py --paket to.njs.njs_qc --hapus   # akun iOS (<package>-ios.json)
```

(`scripts/` ada di folder plugin; atau minta saja ke Claude: "ganti akun uji njs".)

### 4. Tunggu dan biarkan HP

Claude menjalankan kategori satu per satu (maks 15 menit per kategori, total ±1-2 jam untuk 7 kategori), lalu audit keamanan dan laporan. Selama tes, jangan pakai HP dan jangan cabut kabel: Claude menyalakan/mematikan mode pesawat, memutar layar, dan mencabut izin app. Setelah selesai, setelan HP (rotasi, WiFi/data, mode pesawat, layar tetap menyala, dialog crash, skala animasi yang dimatikan selama tes) dikembalikan seperti sebelum tes (snapshot diambil saat `setup`; bila sesi sebelumnya belum di-`reset`, snapshot lama itu yang dipakai dan `setup` mencetak tanggalnya), dan izin yang dicabut saat uji diberikan lagi (juga di awal tiap kategori). App yang diuji ditutup saat reset (tidak di-uninstall). Pakai kabel USB: lewat adb WiFi, uji putus jaringan ditolak karena mode pesawat akan memutus adb.

Di akhir, Claude memberi path PDF di `./hasil/`, jumlah temuan per tingkat, dan 3 temuan terpenting.

### 5. Berhenti dan lanjut

- Berhenti kapan saja: tekan **Esc**. Kembalikan setelan HP seperti sebelum tes: minta Claude "reset HP" (atau `python3 scripts/device.py reset`).
- Lanjut (juga setelah "reset HP"): jalankan perintah yang sama dengan APK yang sama di hari yang sama. Kategori yang sudah selesai dilewati.
- Kabel tercabut atau HP terkunci di tengah tes: waktu kategori dijeda otomatis. Colok ulang, buka kunci HP, lalu jawab pertanyaan Claude; kategori dilanjutkan tanpa mengulang test case yang sudah dicatat, dan laporan mencatat jedanya (durasi kategori memakai waktu aktif).
- Tes ulang dari awal: hapus folder `~/.apk-edge-test/sesi/<package>-v<versi>-<staging|production>-<tanggal>/`.

### Uji ulang build perbaikan

Saat developer mengirim build perbaikan, cukup uji ulang temuan sesi sebelumnya (±30 menit, bukan 1-2 jam):

```
/apk-edge-test:apk-edge-test njs-fix.apk, uji ulang temuan kemarin
```

Claude menjalankan `setup --uji-ulang`: hanya temuan sesi terakhir untuk package yang sama yang diuji ulang, dengan langkah reproduksi yang sama, lalu audit keamanan dijalankan lagi. Hasilnya `hasil/Laporan-Uji-Ulang-<App>-v<versi>[-iOS]-<Staging|Production>-<tanggal>.pdf`: tiap temuan lama berstatus Masih ada, Sudah diperbaiki, atau Tidak bisa diuji ulang. Uji penuh tetap dipakai untuk build dengan fitur baru.

### Masalah umum

| Pesan | Solusi |
|---|---|
| `GAGAL: tidak ada HP Android tersambung` | cek kabel (pakai kabel data), USB debugging, `adb devices` |
| status `unauthorized` | buka kunci HP, setujui dialog USB debugging |
| `aapt tidak ditemukan` | install Android SDK build-tools, atau set env `AAPT` ke path `aapt` |
| Login ditolak app | akun salah/tidak aktif: Claude akan meminta akun baru |
| Laporan hanya HTML | Edge/Chrome tidak ditemukan; set env `REPORT_PDF_BROWSER` ke path browser |
| `daftar elemen tidak tersedia` di layar yang diam | HP lambat (dump UI > 8 detik); set env `APK_EDGE_DUMP_DETIK`, mis. `20` |
| `daftar elemen tidak tersedia` di layar dengan banner/carousel auto-slide | animasi buatan app (mis. Home Eragim) tetap jalan walau animasi HP dimatikan, jadi `uiautomator` tidak pernah idle; Claude memakai screenshot + koordinat |
| `sesi Android dan iOS sama-sama sedang dipakai` | `record.py`/`report.py`/`akun.py`/`qr.py` tidak menebak: tulis `APK_PLATFORM=android` atau `APK_PLATFORM=ios` di depan perintah, atau `reset` sesi yang sudah selesai. Sesi yang lebih dari 6 jam tidak dipakai dilewati otomatis (`Catatan:`) |

## Hasil

Di folder kerja, `./hasil/` hanya berisi laporan untuk dikirim ke user/klien (app iOS: `...-v1.0.7-iOS-Staging-...`):

```
hasil/
  Laporan-Pengujian-NJS-QC-v1.0.7-Staging-2026-12-10.pdf
  Laporan-Pengujian-NJS-QC-v1.0.7-Staging-2026-12-10.html
```

Crash, ANR, dan Unhandled Exception Flutter dicek otomatis setelah tiap aksi di HP (kecuali saat app sengaja dimatikan); temuan crash memuat potongan logcat (maks 30 baris, password/token disamarkan) yang bisa dilipat di HTML dan tercetak di PDF.

Isi laporan: kalimat kesimpulan, matriks hasil test case per kategori (Aman / Bermasalah / Tidak bisa diuji), info sesi, temuan app (T) dan audit keamanan (S) digabung urut tingkat dengan screenshot, lalu semua test case per kategori (ringkasan agen AI, langkah, seharusnya dan yang terjadi, hasil, dan thumbnail screenshot bukti tiap case, termasuk yang aman; thumbnail lebar 144 px dibuat lewat `sips` di macOS atau System.Drawing di Windows, beberapa KB per case; di OS lain atau bila thumbnail gagal dibuat, baris case tanpa gambar agar HTML tetap kecil, kartu temuan tetap memuat screenshot utuh). Baris test case bermasalah tertaut ke kartu temuannya. Bila ada sesi sebelumnya untuk package yang sama (versi/HP/lingkungan boleh beda), laporan menambah bagian "Dibanding pengujian sebelumnya": tiap temuan diberi status Masih ada, Baru, Sudah diperbaiki, atau Tidak diuji ulang. HTML berdiri sendiri (screenshot tertanam), bisa dibuka di browser mana pun.

Data kerja Claude (log aksi, temuan mentah `findings.jsonl`/`cases.jsonl`/`audit.json`, screenshot) disimpan terpisah di `~/.apk-edge-test/sesi/<package>-v<versi>-<staging|production>-<tanggal>/`, tidak perlu dibuka kecuali untuk debugging.

## Kategori edge case

`charters/`: edge-input, edge-interaksi, edge-jaringan, edge-navigasi, edge-siklus, edge-destruktif, edge-keamanan. Tambah kategori: buat `charters/edge-<nama>.md` dan daftarkan namanya di `KATEGORI` pada `scripts/record.py`.

## Test case yang butuh scan QR

Alur inti banyak app (QC NJS, sparepart, HSO) diawali scan QR. Bila user memberi isi QR uji (mis. kode QR staging), Claude menjalankan `scripts/qr.py "<isi>"`: gambar QR dibuat (stdlib, tanpa install) lalu dibuka di layar laptop, dan user cukup mengarahkan kamera belakang HP ke layar saat diminta. Tanpa isi QR uji, langkah yang butuh scan tetap dicatat "Tidak bisa diuji".

Opsi lain yang sudah diriset (2026-12-15):

| Opsi | Hasil |
|---|---|
| QR di layar laptop, kamera HP diarahkan user (dipakai) | Jalan di HP fisik mana pun, tanpa ubah app. Semi-otomatis: user memegang HP sebentar per scan. |
| Kamera virtual emulator (virtual scene berisi gambar QR) | Tanpa campur tangan user, tapi hanya di emulator Android (bukan HP fisik yang dipakai skill ini); QR harus kecil di kanvas besar agar terbaca, dan emulator berat bersama Gradle. Kandidat bila nanti ada mode emulator. |
| Push gambar QR ke galeri HP (`adb push` + media scan), app memilih dari galeri | Paling otomatis di HP fisik, tapi hanya untuk app yang punya tombol "pilih dari galeri". App Qtrust (NJS QC: `mobile_scanner` kamera saja) tidak punya, jadi tidak dipakai. |

## Audit keamanan

`scripts/security_audit.py` (bisa tanpa HP: `--statis app.apk`):

- Manifest: `debuggable`, `allowBackup`, `usesCleartextTraffic`, komponen exported tanpa permission (komponen bawaan Firebase/Google Play services, mis. redirect login Firebase Auth, dicatat terpisah sebagai info).
- Secret tertanam di APK (private key, AWS, GitHub, Slack, JWT, Google API key, endpoint `http://`), nilai disamarkan.
- `shared_prefs` (hanya bila APK debuggable) dan logcat app: password akun uji / JWT / Bearer tersimpan atau tercetak.
- FLAG_SECURE: screenshot layar pertama tidak hitam.

## Uji app iOS (macOS)

Skrip `scripts/ios.py` menjalankan alur yang sama di iOS Simulator. Instalasi, buka/tutup app, screenshot, dan izin lewat `xcrun simctl`. Tap, ketik, swipe, dan daftar elemen lewat [AXe](https://github.com/cameroncooke/AXe), atau [idb](https://fbidb.io) bila AXe tidak ada. Laporan, akun uji, uji ulang, dan regresi sama dengan Android; laporan menampilkan mis. "iPhone 15 (Simulator), iOS 17.2". Sesi, laporan (`Laporan-Pengujian-<App>-v<versi>-iOS-...`), dan pembanding sesi sebelumnya terpisah dari Android walau bundle id sama dengan package Android. Build `.zip`/`.ipa` diekstrak ke folder sesinya (`~/.apk-edge-test/sesi/<sesi>/app/`) dan ikut terhapus bila folder sesi dihapus.

### Syarat (sekali)

1. macOS dengan Xcode dan Python 3.9+.
2. Simulator menyala: `open -a Simulator` (pilih iPhone di menu File > Open Simulator). Cek: `xcrun simctl list devices booted`.
3. AXe (tap, ketik, swipe, dan daftar elemen di Simulator): tidak perlu dipasang manual. Bila belum ada, Claude menawarkan memasangnya lewat Homebrew (`ios.py cek --pasang-axe`) setelah kamu setuju. Manual: `brew install cameroncooke/axe/axe`. Alternatif idb: `brew tap facebook/fb && brew install idb-companion`, lalu `pip3 install fb-idb`.
4. Build app untuk Simulator (bukan `.ipa`). Flutter: `flutter build ios --simulator` menghasilkan `build/ios/iphonesimulator/Runner.app`. Untuk dikirim: `cd build/ios/iphonesimulator && zip -r Runner.zip Runner.app`.

### Jalankan

```
/apk-edge-test:apk-edge-test Runner.zip
```

Claude memakai `ios.py` untuk semua aksi. Biarkan Simulator tetap terbuka selama tes; bila ditutup, waktu kategori dijeda (`SIMULATOR TERPUTUS`) sampai Simulator dibuka lagi.

### Uji coba pertama (checklist penguji iOS)

Jalankan dari folder kerja, dengan `S=<folder plugin>/scripts`. Catat hasil tiap baris (berhasil, atau pesan GAGAL-nya) dan kirim ke pengembang plugin bersama versi macOS, Xcode, dan Simulator.

| No | Perintah | Yang diharapkan |
|---|---|---|
| 1 | `python3 $S/ios.py cek` | nama Simulator, versi iOS, tool UI (axe/idb) |
| 2 | `python3 $S/ios.py setup Runner.zip --lingkungan staging` | app terpasang dan terbuka, `app hidup` |
| 3 | `python3 $S/ios.py layar` | screenshot + daftar elemen `#n ... (x,y)` |
| 4 | `python3 $S/ios.py tap <n>` lalu `layar` | elemen ter-tap |
| 5 | tap field, `python3 $S/ios.py ketik "tes 123"`, lalu `hapus-teks` | teks terketik lalu terhapus |
| 6 | `python3 $S/ios.py swipe up`, lalu `back` | daftar ter-scroll, kembali ke layar sebelumnya |
| 7 | `python3 $S/record.py mulai edge-siklus`, `ios.py background 3`, `ios.py kill`, `ios.py deny-permissions` | app dibuka lagi tanpa `CRASH TERDETEKSI` |
| 8 | `python3 $S/record.py case edge-siklus pass "Kill lalu buka" --langkah "Kill app" --expected "Kembali normal" --actual "Normal"`, lalu `record.py selesai edge-siklus "uji coba"` | case tercatat |
| 9 | `python3 $S/ios.py audit` | temuan audit (ATS, URL scheme, secret, NSUserDefaults) |
| 10 | `python3 $S/report.py`, lalu `python3 $S/ios.py reset` | PDF di `./hasil/`, app tertutup |

### Riset opsi iOS (2026-12-15)

| Opsi | Hasil |
|---|---|
| iOS Simulator + `simctl` + AXe/idb (dipakai) | Tanpa server. Install/launch/screenshot/izin bawaan Xcode; tap/ketik/swipe/daftar elemen lewat API aksesibilitas Simulator. Tidak bisa putus jaringan, rotasi, kamera. |
| iPhone fisik (`xcrun devicectl` + WebDriverAgent/Appium) | `devicectl` bisa install/launch/terminate, tapi tap/ketik/daftar elemen butuh WebDriverAgent (server XCUITest di iPhone, perlu signing Apple Developer). Ditunda. |
| Maestro | Mendukung Simulator, tapi membawa runtime sendiri (JVM, driver XCTest) dan alur YAML; lebih berat dari skrip tipis yang sama dengan versi Android. |

## Batasan

- iOS hanya di iOS Simulator (macOS + Xcode); iPhone fisik belum. Di Simulator tidak bisa: putus jaringan, monkey, rotasi, scan QR (tanpa kamera), ketik emoji/non-ASCII, dan deteksi Unhandled Exception Flutter yang tidak mematikan app.
- iOS: mengembalikan izin setelah `deny-permissions` memakai `simctl privacy reset all`, jadi semua izin app kembali ke "belum ditanya" (dialog izin muncul lagi, bukan bug app). Audit penyimpanan membaca file NSUserDefaults di disk; data yang baru disimpan bisa belum tertulis, jadi tidak ada temuan bukan bukti penyimpanan aman.
- Belum ada inspeksi trafik HTTPS (proxy/sertifikat).
- Scan QR butuh isi QR uji dari user (ditampilkan di layar laptop, kamera HP diarahkan user); tanpa itu langkah scan dicatat `blocked`.
- Emoji/karakter non-ASCII dan urutan `%s` tidak bisa lewat `adb input text`; `ketik` mengirimnya lewat [ADB Keyboard](https://github.com/senzhk/ADBKeyBoard) (pasang sekali: `device.py pasang-keyboard ADBKeyboard.apk`). Keyboard HP dikembalikan setelah tiap ketikan dan saat `reset`. Tanpa ADB Keyboard, case seperti ini dicatat `blocked`. Baris baru/tab tetap tidak bisa diketik.
- APK production tanpa izin destruktif diuji baca-saja. Skrip menolak monkey, kill, dan kategori edge-destruktif; larangan menekan Simpan/Kirim/Hapus adalah instruksi untuk Claude, bukan blok di kode (skrip tidak tahu arti tombol yang di-tap). Skrip juga tidak mendeteksi lingkungan APK: APK production yang dijawab "staging" diuji tanpa proteksi ini.
- `hapus-teks` Android memakai Ctrl+A + DEL, lalu mengecek isi field yang fokus lewat dump UI; field Flutter yang tidak ter-select semua (Android 15) dihapus lagi per kata (Ctrl+Backspace, Android 13+) lalu dengan DEL sepanjang sisa teks (dua putaran). Teks yang di putaran terakhir tidak lagi memendek dari belakang (biasanya placeholder field kosong yang ditaruh dump UI di `text`) dijawab OK dengan PERINGATAN agar dicek lewat `layar`; teks yang masih memendek tapi belum habis dijawab `GAGAL`. Android < 13 (tanpa `input keycombination`) menghapus maksimal 500 karakter per putaran, total ±1500. Teks `ketik` iOS dikirim ke AXe lewat stdin, jadi password tidak terlihat di daftar proses; dengan idb (tanpa AXe) teks masih lewat argumen proses. Di iOS Simulator, backspace dikirim per 100 tombol (batas AXe) sampai isi field berhenti berubah, maksimal 2000 karakter; lebih dari itu `GAGAL`.
- Uji putus jaringan butuh kabel USB (adb WiFi ikut putus) dan dianggap berhasil hanya bila radio HP mati dan ping 8.8.8.8 gagal; selain itu case dicatat `blocked`. `network on` menunggu internet tersambung lagi: ping 8.8.8.8 berhasil, atau Android sudah memvalidasi jaringannya (WiFi yang memblok ICMP).
- Screenshot tidak disamarkan; field password Android sudah tampil sebagai titik, tapi data pribadi lain di layar ikut masuk laporan. Pakai akun khusus testing. Case atau temuan yang layarnya menampilkan password/token dicatat dengan `--tanpa-shot` (`record.py case ...` dan `record.py temuan ...`).
- Dua HP sekaligus: set `ANDROID_SERIAL` berbeda di tiap terminal; tiap HP punya sesi aktif sendiri. Sesi Android dan iOS punya pointer sesi aktif terpisah, dan `reset` melepas pointer sesinya (lanjut: `setup` lagi dengan APK yang sama di hari yang sama).

## Pengembangan

```bash
python3 -m unittest discover tests
```
