"""Fungsi bersama skrip apk-edge-test: adb, aapt, sesi hasil, log.

Logika diambil dari apk-ai-tester-be (emulator/device.go, worker/apkinfo.go).
Hanya Python stdlib agar jalan di Windows, macOS, dan Linux tanpa install.
"""
import datetime
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

HASIL_DIR = Path("hasil")  # di folder kerja user: hanya laporan PDF + HTML
SESI_DIR = Path.home() / ".apk-edge-test" / "sesi"  # data kerja: log, temuan, screenshot
POINTER = SESI_DIR / ".sesi-aktif"
LIMIT_MENIT = 15  # batas waktu per kategori edge case
DETIK_PER_MENIT = 60
WIB = datetime.timezone(datetime.timedelta(hours=7))
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


class Gagal(Exception):
    """Error yang pesannya ditampilkan ke user apa adanya (tanpa traceback)."""


def main(fn):
    """Jalankan fn(argv); Gagal dicetak singkat dengan exit code 2."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        fn(sys.argv[1:])
    except Gagal as e:
        print(f"GAGAL: {e}", file=sys.stderr)
        sys.exit(2)


def to_int(value, what):
    try:
        return int(value)
    except (TypeError, ValueError):
        raise Gagal(f"{what} harus angka: {value!r}")


def now_wib():
    return datetime.datetime.now(WIB)


# ---------- tool Android ----------

def sdk_dirs():
    env = [os.environ.get(k) for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT")]
    home = Path.home()
    guess = [home / "AppData/Local/Android/Sdk", home / "Library/Android/sdk", home / "Android/Sdk"]
    return [Path(p) for p in env if p] + guess


def find_tool(name, sub):
    """Cari tool di PATH lalu di SDK Android (sub = folder relatif SDK)."""
    found = shutil.which(name)
    if found:
        return found
    for sdk in sdk_dirs():
        for cand in sorted(sdk.glob(f"{sub}/{name}*"), reverse=True):
            if cand.stem == name:
                return str(cand)
    return None


def adb_path():
    path = find_tool("adb", "platform-tools")
    if not path:
        raise Gagal("adb tidak ditemukan. Install Android SDK platform-tools dan tambahkan ke PATH.")
    return path


def aapt_path():
    path = os.environ.get("AAPT") or find_tool("aapt", "build-tools/*")
    if not path:
        raise Gagal("aapt tidak ditemukan. Install Android SDK build-tools atau set env AAPT.")
    return path


def run(cmd, timeout=120, check=True):
    """Jalankan perintah, kembalikan stdout (bytes)."""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Gagal(f"perintah terlalu lama (> {timeout} dtk): {' '.join(cmd[:4])}")
    if check and p.returncode != 0:
        msg = (p.stderr or p.stdout).decode("utf-8", "replace").strip()
        raise Gagal(f"{Path(cmd[0]).stem} {' '.join(cmd[1:4])}: {msg[-400:]}")
    return p.stdout


def parse_devices(out):
    """Ambil (serial, status) dari output `adb devices`."""
    rows = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            rows.append((parts[0], parts[1]))
    return rows


def pick_device():
    """Serial HP yang siap dipakai; pesan jelas bila tidak ada/unauthorized."""
    rows = parse_devices(run([adb_path(), "devices"]).decode("utf-8", "replace"))
    want = os.environ.get("ANDROID_SERIAL")
    if want:
        rows = [r for r in rows if r[0] == want]
    ready = [s for s, st in rows if st == "device"]
    if len(ready) == 1:
        return ready[0]
    if len(ready) > 1:
        raise Gagal(f"lebih dari satu HP tersambung ({', '.join(ready)}). Set env ANDROID_SERIAL ke salah satunya.")
    if any(st == "unauthorized" for _, st in rows):
        raise Gagal("HP tersambung tapi belum diizinkan. Buka layar HP dan tekan 'Izinkan' pada dialog USB debugging.")
    if rows:
        raise Gagal(f"HP berstatus {rows[0][1]}. Cabut-pasang kabel USB atau jalankan 'adb kill-server'.")
    raise Gagal("tidak ada HP Android tersambung. Sambungkan lewat USB dan aktifkan USB debugging (Opsi pengembang).")


class Device:
    def __init__(self, serial):
        self.serial = serial
        self.adb = adb_path()

    def run(self, *args, timeout=120, check=True):
        return run([self.adb, "-s", self.serial, *args], timeout=timeout, check=check)

    def shell(self, cmd, timeout=120, check=True):
        return self.run("shell", cmd, timeout=timeout, check=check).decode("utf-8", "replace").strip()

    def screen_size(self):
        return parse_wm_size(self.shell("wm size"))

    def screenshot(self, dst):
        png = self.run("exec-out", "screencap", "-p")
        if not png.startswith(PNG_MAGIC):
            raise Gagal("screencap tidak menghasilkan PNG")
        Path(dst).parent.mkdir(parents=True, exist_ok=True)
        Path(dst).write_bytes(png)
        return png

    def is_running(self, pkg):
        return bool(self.shell(f"pidof {shlex.quote(pkg)}", check=False))

    def launch(self, pkg, activity=""):
        if activity:
            out = self.shell(f"am start -W -n {shlex.quote(pkg + '/' + activity)}")
            if "Error" in out:
                raise Gagal(f"app gagal dibuka: {out}")
        else:
            self.shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1")

    @property
    def wireless(self):
        """adb lewat WiFi (ip:port / mDNS): mode pesawat akan memutus adb."""
        return ":" in self.serial or "._adb-tls" in self.serial

    def online(self):
        return self.shell("ping -c 1 -W 3 8.8.8.8 >/dev/null 2>&1 && echo ONLINE || echo OFFLINE", check=False) == "ONLINE"

    def reset_state(self):
        """Mode pesawat mati, WiFi + data nyala, layar potret (kondisi normal antar kategori)."""
        self.shell("cmd connectivity airplane-mode disable; svc wifi enable; svc data enable; "
                   "settings put system accelerometer_rotation 0; settings put system user_rotation 0", check=False)

    def snapshot_settings(self):
        """Setelan HP yang diubah skrip, dibaca saat setup agar bisa dikembalikan."""
        cmd = "; ".join(f"settings get {ns} {key}" for ns, key in HP_SETTINGS)
        values = self.shell(cmd, check=False).splitlines()
        if len(values) != len(HP_SETTINGS):
            raise Gagal(f"setelan HP tidak terbaca: {values!r}")
        return {key: v.strip() for (_, key), v in zip(HP_SETTINGS, values)}

    def restore_settings(self, orig):
        self.shell(restore_cmd(orig), check=False)


# (namespace, key) setelan HP yang diubah skrip apk-edge-test
VALUE_SETTINGS = [("global", "stay_on_while_plugged_in"), ("global", "hide_error_dialogs"),
                  ("system", "accelerometer_rotation"), ("system", "user_rotation")]
NETWORK_SETTINGS = [("global", "wifi_on"), ("global", "mobile_data"), ("global", "airplane_mode_on")]
HP_SETTINGS = VALUE_SETTINGS + NETWORK_SETTINGS


def restore_cmd(orig):
    """Perintah shell untuk mengembalikan setelan HP ke nilai sebelum sesi."""
    cmds = []
    for ns, key in VALUE_SETTINGS:
        v = orig.get(key, "null")
        cmds.append(f"settings delete {ns} {key}" if v == "null" else f"settings put {ns} {key} {shlex.quote(v)}")
    cmds.append(f"svc wifi {'disable' if orig.get('wifi_on') == '0' else 'enable'}")
    cmds.append(f"svc data {'disable' if orig.get('mobile_data') == '0' else 'enable'}")
    cmds.append(f"cmd connectivity airplane-mode {'enable' if orig.get('airplane_mode_on') == '1' else 'disable'}")
    return "; ".join(cmds)


RE_WM = re.compile(r"(Physical|Override) size: (\d+)x(\d+)")


def parse_wm_size(out):
    """Lebar, tinggi dari `wm size` (Override didahulukan)."""
    w = h = 0
    for kind, mw, mh in RE_WM.findall(out):
        if w == 0 or kind == "Override":
            w, h = int(mw), int(mh)
    if not w or not h:
        raise Gagal(f"ukuran layar tidak terbaca: {out!r}")
    return w, h


RE_PKG = re.compile(r"^package: name='([^']+)'", re.M)
RE_ACT = re.compile(r"^launchable-activity: name='([^']+)'", re.M)
RE_LABEL = re.compile(r"^application-label(?:-[a-zA-Z_]+)?:'([^']*)'", re.M)
RE_VER = re.compile(r"versionName='([^']*)'")
RE_JAVA_NAME = re.compile(r"[A-Za-z0-9_.$]+")


def parse_badging(out):
    """Package, launcher activity, nama app dari `aapt dump badging`."""
    pkg = RE_PKG.search(out)
    if not pkg:
        raise Gagal("package name tidak ditemukan di APK")
    act, label, ver = RE_ACT.search(out), RE_LABEL.search(out), RE_VER.search(out)
    for name in (pkg.group(1), act.group(1) if act else "x"):
        if not RE_JAVA_NAME.fullmatch(name):
            raise Gagal(f"nama package/activity tidak wajar: {name!r}")
    return {"package": pkg.group(1), "activity": act.group(1) if act else "",
            "app": label.group(1) if label and label.group(1) else pkg.group(1),
            "versi": ver.group(1) if ver else ""}


def akun_path(pkg):
    """File akun uji per app, di luar folder hasil (diisi lewat akun.py)."""
    return Path.home() / ".apk-edge-test" / "akun" / f"{pkg}.json"


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "app"


# ---------- sesi hasil ----------

def mask_password(text, pw):
    """Ganti password dengan ***, hanya bila tidak menempel huruf/angka lain (password '1234' tidak merusak '12345')."""
    if not pw:
        return text
    return re.sub(rf"(?<![A-Za-z0-9]){re.escape(pw)}(?![A-Za-z0-9])", "***", text)


class Sesi:
    """Folder hasil satu sesi: session.json, log.txt, findings.jsonl, dll."""

    def __init__(self, folder):
        self.dir = Path(folder)
        self.data = json.loads((self.dir / "session.json").read_text("utf-8"))

    @classmethod
    def aktif(cls, folder=None):
        folder = folder or os.environ.get("APK_SESI")
        if not folder and POINTER.exists():
            folder = POINTER.read_text("utf-8").strip()
        if not folder or not (Path(folder) / "session.json").exists():
            raise Gagal("belum ada sesi. Jalankan dulu: device.py setup <file.apk>")
        return cls(folder)

    def save(self):
        (self.dir / "session.json").write_text(json.dumps(self.data, indent=2, ensure_ascii=False), "utf-8")

    @property
    def pkg(self):
        return self.data["package"]

    def device(self):
        return Device(self.data["serial"])

    def account(self):
        """Akun uji {email, password}: file --akun, atau yang diisi lewat akun.py (tidak disalin)."""
        path = self.data.get("account_file") or akun_path(self.pkg)
        if not Path(path).exists():
            return {}
        try:
            return json.loads(Path(path).read_text("utf-8"))
        except (OSError, ValueError) as e:
            raise Gagal(f"file akun uji tidak terbaca ({path}): {e}")

    @property
    def baca_saja(self):
        """APK production tanpa izin user untuk aksi yang bisa membuat/menghapus data asli."""
        return self.data.get("lingkungan") == "production" and not self.data.get("izin_destruktif")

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

    def over_limit(self):
        for name, p in self.progress().items():
            if p.get("mulai") and not p.get("selesai"):
                menit = (time.time() - p["mulai"]) / DETIK_PER_MENIT
                if menit > LIMIT_MENIT:
                    return (f"BATAS WAKTU: kategori {name} sudah {menit:.0f} menit (> {LIMIT_MENIT}). "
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

    def alive_note(self, dev):
        return "app hidup" if dev.is_running(self.pkg) else "APP TIDAK BERJALAN"
