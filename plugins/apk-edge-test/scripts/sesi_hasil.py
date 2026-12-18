"""Sesi pengujian: folder hasil satu sesi (session.json, log, temuan, screenshot) dan pointer sesi aktif per
platform (Android/iOS)."""
import json
import os
import sys
import time
from pathlib import Path

from common import (CRASH_FILE, CRASH_MAKS_BARIS, ENV_PLATFORM, LIMIT_MENIT, LOGCAT_WAKTU, PLATFORM_ANDROID,
                    PLATFORM_IOS, RE_CRASH_BERAT, RE_LOGCAT_WAKTU, SESI_DIR, Device, Gagal, akun_path, baca_akun,
                    lebih_baru, mask_password, menit_aktif, now_wib, samarkan_rahasia, sidik, slug)

ALIVE_CEK, ALIVE_JEDA = 3, 1  # app belum terlihat berjalan: cek ulang (baru dibuka setelah kill/relaunch)
SESI_DITINGGAL_DETIK = 6 * 3600  # sesi platform lain tanpa aksi selama ini (belum di-reset) dianggap ditinggal
PESAN_SESI_IOS = "sesi aktif adalah iOS: pakai ios.py (bukan device.py/destruct.py/security_audit.py)"


def sesi_android():
    """Sesi aktif untuk skrip khusus Android; sesi iOS ditolak sebelum ada yang diubah (mis. ukuran layar)."""
    sesi = Sesi.aktif()  # APK_PLATFORM=android diisi cli skrip Android: pointer Android
    if sesi.data.get("platform") == PLATFORM_IOS:  # APK_SESI menunjuk sesi iOS
        raise Gagal(PESAN_SESI_IOS)
    return sesi


def pointer_path(platform=None):
    """Pointer sesi aktif per platform (Android .sesi-aktif, iOS .sesi-aktif-ios) dan per device (ANDROID_SERIAL /
    IOS_UDID): sesi Android dan iOS tidak saling menimpa walau env device tidak di-set."""
    platform = platform or os.environ.get(ENV_PLATFORM) or PLATFORM_ANDROID
    if platform not in (PLATFORM_ANDROID, PLATFORM_IOS):
        raise Gagal(f"{ENV_PLATFORM}={platform} tidak dikenal; pakai {PLATFORM_ANDROID} atau {PLATFORM_IOS}")
    if platform == PLATFORM_IOS:
        base, serial = ".sesi-aktif-ios", os.environ.get("IOS_UDID")
    else:
        base, serial = ".sesi-aktif", os.environ.get("ANDROID_SERIAL")
    return SESI_DIR / (f"{base}-{slug(serial)}" if serial else base)


def baca_pointer(path):
    """Folder sesi yang ditunjuk pointer, atau None bila pointer/sesinya tidak ada."""
    try:
        folder = path.read_text("utf-8").strip()
    except OSError:
        return None
    return folder if folder and (Path(folder) / "session.json").exists() else None


def lepas_pointer(sesi):
    """Saat reset: pointer platform ini dilepas hanya bila menunjuk sesi yang direset (bukan sesi APK_SESI lain)."""
    path = pointer_path()
    if baca_pointer(path) and Path(baca_pointer(path)).resolve() == sesi.dir.resolve():
        path.unlink(missing_ok=True)


def aktivitas_sesi(folder):
    """Waktu aksi terakhir sesi (mtime log.txt, ditulis tiap aksi; tanpa log: session.json); 0 bila tidak terbaca."""
    for nama in ("log.txt", "session.json"):
        try:
            return (Path(folder) / nama).stat().st_mtime
        except OSError:
            continue
    return 0


def folder_aktif():
    """Folder sesi aktif. APK_PLATFORM (skrip khusus platform, atau user) memilih pointernya; tanpa itu (record.py,
    report.py, akun.py, qr.py) sesi Android dan iOS yang sama-sama dipakai (selisih aksi terakhir < SESI_DITINGGAL_DETIK)
    tidak ditebak: case/temuan bisa masuk ke sesi yang salah. Sesi lain yang sudah lama ditinggal tanpa `reset`
    dilewati, dengan catatan di stderr."""
    if os.environ.get(ENV_PLATFORM):
        return baca_pointer(pointer_path())
    aktif = sorted((aktivitas_sesi(f), p, f) for p in (PLATFORM_ANDROID, PLATFORM_IOS)
                   if (f := baca_pointer(pointer_path(p))))
    if len(aktif) > 1 and aktif[-1][0] - aktif[0][0] < SESI_DITINGGAL_DETIK:
        raise Gagal("sesi Android dan iOS sama-sama sedang dipakai. Tulis platformnya di depan perintah, mis. "
                    f"`{ENV_PLATFORM}=ios python3 record.py ...` (atau `android`), atau `reset` sesi yang sudah selesai.")
    if len(aktif) > 1:
        print(f"Catatan: sesi {aktif[0][1]} belum di-reset tapi sudah lama tidak dipakai; dipakai sesi {aktif[-1][1]}. "
              f"Untuk sesi {aktif[0][1]}: tulis `{ENV_PLATFORM}={aktif[0][1]}` di depan perintah.", file=sys.stderr)
    return aktif[-1][2] if aktif else None


class Sesi:
    """Folder hasil satu sesi: session.json, log.txt, findings.jsonl, dll."""

    def __init__(self, folder):
        self.dir = Path(folder)
        self.data = json.loads((self.dir / "session.json").read_text("utf-8"))

    @classmethod
    def aktif(cls, folder=None):
        folder = folder or os.environ.get("APK_SESI") or folder_aktif()
        if not folder or not (Path(folder) / "session.json").exists():
            raise Gagal("belum ada sesi. Jalankan dulu: device.py setup <file.apk> (iOS: ios.py setup <App.zip>)")
        return cls(folder)

    def save(self):
        (self.dir / "session.json").write_text(json.dumps(self.data, indent=2, ensure_ascii=False), "utf-8")

    @property
    def pkg(self):
        return self.data["package"]

    def device(self):
        if self.data.get("platform") == PLATFORM_IOS:
            from ios import IosDevice  # impor di sini: ios.py memakai sesi_hasil.py
            return IosDevice(self.data["serial"])
        return Device(self.data["serial"])

    def account(self):
        """Akun uji {email, password}: file --akun, atau yang diisi lewat akun.py (tidak disalin). iOS tanpa akun iOS
        memakai akun email + password Android app yang sama; akun Google Android tidak (Simulator tanpa akun Google)."""
        if self.data.get("account_file"):
            return baca_akun(self.data["account_file"])
        if self.data.get("platform") != PLATFORM_IOS:
            return baca_akun(akun_path(self.pkg))
        akun = baca_akun(akun_path(self.pkg, PLATFORM_IOS)) or baca_akun(akun_path(self.pkg))
        return {} if akun.get("google") else akun

    @property
    def baca_saja(self):
        """APK production tanpa izin user untuk aksi yang bisa membuat/menghapus data asli."""
        # fail-closed: sesi tanpa keterangan lingkungan diperlakukan seperti production
        return self.data.get("lingkungan") != "staging" and not self.data.get("izin_destruktif")

    def grant_back(self, dev):
        """Izin runtime yang dicabut `deny-permissions` diberikan lagi (antar kategori dan saat reset)."""
        perms = self.data.get("izin_dicabut", [])
        if perms:
            dev.grant(self.pkg, perms)
            self.data["izin_dicabut"] = []
            self.save()
        return len(perms)

    def cek_destruktif(self, aksi):
        if self.baca_saja:
            raise Gagal(f"{aksi} ditolak: APK production tanpa izin destruktif (bisa membuat transaksi/menghapus data asli). "
                        "Catat sebagai blocked, atau minta konfirmasi user lalu setup ulang dengan --izin-destruktif.")

    def mask(self, text):
        return mask_password(text, self.account().get("password"))

    def log(self, line):
        """Catat aksi ke log.txt (password disamarkan) + peringatan batas waktu."""
        stamp = now_wib().strftime("%H:%M:%S")
        with open(self.dir / "log.txt", "a", encoding="utf-8") as f:
            f.write(f"{stamp} {self.mask(line)}\n")
        warn = self.over_limit()
        if warn:
            print(warn)

    def progress(self):
        path = self.dir / "progress.json"
        return json.loads(path.read_text("utf-8")) if path.exists() else {}

    def save_progress(self, prog):
        (self.dir / "progress.json").write_text(json.dumps(prog, indent=2, ensure_ascii=False), "utf-8")

    def berjalan(self, prog=None):
        """{kategori: progress} yang sudah mulai dan belum selesai."""
        prog = self.progress() if prog is None else prog
        return {k: p for k, p in prog.items() if p.get("mulai") and not p.get("selesai")}

    def jeda(self, sejak=None):
        """Tandai jeda kategori yang berjalan (HP terputus: sejak sekarang; sesi terhenti karena Esc/Claude mati:
        sejak aksi terakhir); kembalikan nama kategori yang sedang dijeda."""
        prog = self.progress()
        names = list(self.berjalan(prog))
        for k in names:
            prog[k].setdefault("jeda_mulai", max(sejak or time.time(), prog[k]["mulai"]))
        if names:
            self.save_progress(prog)
        return names

    def aktivitas_terakhir(self):
        """Waktu aksi terakhir (mtime log.txt), atau None. Dipakai sebelum aksi pertama setelah sesi terhenti."""
        log = self.dir / "log.txt"
        return log.stat().st_mtime if log.exists() else None

    def over_limit(self):
        for name, p in self.berjalan().items():
            if p.get("jeda_mulai"):
                return f"Kategori {name} masih dijeda (HP sempat terputus): jalankan record.py lanjut {name}."
            menit, batas = menit_aktif(p), p.get("batas_menit", LIMIT_MENIT)
            if menit > batas:
                return (f"BATAS WAKTU: kategori {name} sudah {menit:.0f} menit aktif (> {batas}). "
                        f"Catat test case terakhir lalu jalankan record.py selesai {name}.")
        return ""

    def shot_path(self, name):
        return self.dir / "shots" / f"{name}.png"

    def append_jsonl(self, file, rec):
        with open(self.dir / file, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def read_jsonl(self, file):
        path = self.dir / file
        if not path.exists():
            return []
        return [json.loads(l) for l in path.read_text("utf-8").splitlines() if l.strip()]

    def crash_sejak_clear(self, dev):
        """Baris crash sejak setup/`crash --clear` (iOS: laporan .ips 24 jam terakhir disaring penanda crash_clear;
        Android tanpa penanda: logcat sudah dikosongkan saat setup/clear)."""
        clear = self.data.get("crash_clear", "")
        return [l for l in dev.crash_lines(self.pkg)
                if not clear or RE_LOGCAT_WAKTU.match(l) and lebih_baru(l[LOGCAT_WAKTU], clear)]

    def crash_baru(self, dev):
        """Potongan logcat crash/ANR/Unhandled Exception sejak cek terakhir (penanda waktu + sidik baris pada waktu
        penanda di session.json), atau ''. kill/deny-permissions tidak menulis FATAL: crash setelah relaunch tetap
        dilaporkan."""
        sampai = self.data.get("crash_sampai", "")
        sudah = set(self.data.get("crash_sidik", []))
        baru = [l for l in dev.crash_lines(self.pkg) if RE_LOGCAT_WAKTU.match(l)
                and lebih_baru(l[LOGCAT_WAKTU], sampai) and sidik(l) not in sudah]
        if not baru:
            return ""
        akhir = baru[-1][LOGCAT_WAKTU]  # logcat urut waktu: baris terakhir = paling baru
        lama = sudah if akhir == sampai else set()
        self.data.update(crash_sampai=akhir, crash_sidik=sorted(lama | {sidik(l) for l in baru if l.startswith(akhir)}))
        self.save()
        if not any(RE_CRASH_BERAT.search(l) for l in baru):
            return ""
        teks = self.mask(samarkan_rahasia("\n".join(baru[:CRASH_MAKS_BARIS])))  # awal: jenis exception + frame teratas
        (self.dir / CRASH_FILE).write_text(teks, "utf-8")
        return teks

    def berjalan_app(self, dev):
        """App berjalan? Dicek ulang ALIVE_CEK kali: app yang baru dibuka (kill, deny-permissions) belum punya proses
        sesaat setelah launch, jangan langsung divonis APP TIDAK BERJALAN."""
        for i in range(ALIVE_CEK):
            if dev.is_running(self.pkg):
                return True
            if i < ALIVE_CEK - 1:
                time.sleep(ALIVE_JEDA)
        return False

    def alive_note(self, dev):
        """Status app setelah aksi + peringatan crash baru di logcat (tanpa perintah `crash` terpisah)."""
        note = "app hidup" if self.berjalan_app(dev) else "APP TIDAK BERJALAN"
        crash = self.crash_baru(dev)
        if crash:
            note += f"\nCRASH TERDETEKSI (catat temuan high dengan --logcat):\n{crash}"
        return note
