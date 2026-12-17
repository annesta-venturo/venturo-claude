"""Fungsi bersama skrip apk-edge-test: adb, aapt, sesi hasil, log.

Logika diambil dari apk-ai-tester-be (emulator/device.go, worker/apkinfo.go).
Hanya Python stdlib agar jalan di Windows, macOS, dan Linux tanpa install.
"""
import datetime
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

HASIL_DIR = Path("hasil")  # di folder kerja user: hanya laporan PDF + HTML
SESI_DIR = Path.home() / ".apk-edge-test" / "sesi"  # data kerja: log, temuan, screenshot
RELAUNCH_WAIT = 2  # detik tunggu app tampil setelah dibuka ulang
PING_CHECK ="ping -c 1 -W 3 8.8.8.8 >/dev/null 2>&1 && echo ONLINE || echo OFFLINE"
MASK_ANYWHERE_MIN = 6  # password sepanjang ini disamarkan meski menempel teks lain
LIMIT_MENIT = 15  # batas waktu per kategori edge case
DETIK_PER_MENIT = 60
WIB = datetime.timezone(datetime.timedelta(hours=7))
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_SIZE = slice(16, 24)  # lebar, tinggi (big-endian uint32) di header IHDR PNG
ALIVE_CEK, ALIVE_JEDA = 3, 1  # app belum terlihat berjalan: cek ulang (baru dibuka setelah kill/relaunch)
CRASH_GREP = "AndroidRuntime|ANR in |Fatal signal|flutter"  # disaring di HP: yang dikirim lewat USB sedikit
RE_FLUTTER_ERROR = re.compile(r"Unhandled Exception|EXCEPTION CAUGHT BY|overflowed by")
# memicu CRASH TERDETEKSI; baris iOS = buatan ios.baris_crash_ips (bukan teks log app Android yang kebetulan mirip)
RE_CRASH_BERAT = re.compile(r"FATAL EXCEPTION|ANR in |Fatal signal|Unhandled Exception|^\d\d-\d\d [\d:.]+ iOS crash \S+: ")
PLATFORM_IOS = "ios"  # session.json "platform"; tanpa key = Android
PLATFORM_ANDROID = "android"  # hanya untuk APK_PLATFORM / pointer, tidak ditulis ke session.json
SESI_DITINGGAL_DETIK = 6 * 3600  # sesi platform lain tanpa aksi selama ini (belum di-reset) dianggap ditinggal
ENV_PLATFORM = "APK_PLATFORM"  # diisi device.py/destruct.py/security_audit.py/ios.py; skrip bersama: pilihan user
LOGCAT_WAKTU = slice(0, len("12-15 08:04:01.123"))  # awal baris `logcat -v time`
RE_LOGCAT_WAKTU = re.compile(r"\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}")
RE_LOGCAT_PID = re.compile(r"^\S+ \S+ \w/[^(]*\(\s*(\d+)\)")  # PID di baris `logcat -v time`
BULAN_LOMPAT = 6  # selisih bulan > 6: penanda dan baris logcat beda tahun (12-31 lalu 01-01)
PEMISAH_PID = "--pid--"
CRASH_MAKS_BARIS = 30
SIDIK_PANJANG = 16
COMM_MAKS = 15  # Bionic mencetak nama proses dari /proc/self/comm: 15 karakter terakhir nama paket
CRASH_FILE = "crash-terakhir.txt"  # potongan logcat crash terakhir, dipakai `record.py temuan --logcat`
RE_JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+")
RE_AUTH = re.compile(r"(?i)((?:bearer|basic)\s+)[\w.~+/=-]+")
# header Authorization (skema boleh tidak ada) dan Cookie/Set-Cookie: seluruh nilainya sampai kutip/akhir baris;
# nilai boleh di dalam list JSON ({"set-cookie":["sid=.."]} dari response.headers.map Dio)
RE_HEADER_RAHASIA = re.compile(r"(?i)((?:authorization|cookie)(?:\\?[\"'])?\s*[:=]\s*\[?\s*(?:\\?[\"'])?"
                               r"(?:(?:bearer|basic)\s+)?)[^\"'\\}\r\n]+")
# kutip boleh ber-escape (JSON di dalam string log: {\"password\":\"x\"})
RE_KUNCI_RAHASIA = re.compile(r"(?i)((?:password|passwd|pwd|token|secret|api[_-]?key|otp|session(?:[_-]?id)?)"
                              r"(?:\\?[\"'])?\s*[:=]\s*\[?\s*"
                              r"(?:\\?[\"'])?)[^\s\"',}&\\]+")


RE_TERPUTUS = re.compile(r"device '[^']*' not found|no devices/emulators found|device offline|device unauthorized|"
                         r"error: closed")
PESAN_TERPUTUS = ("HP TERPUTUS dari adb. Minta user mencolok ulang kabel USB dan membuka kunci HP "
                  "(setujui dialog USB debugging bila muncul).")


class Gagal(Exception):
    """Error yang pesannya ditampilkan ke user apa adanya (tanpa traceback)."""


class TimeoutGagal(Gagal):
    """Perintah melewati batas waktu (bukan exit code bukan 0): tetap dilempar walau check=False."""


class Terputus(Gagal):
    """adb kehilangan HP (kabel dicabut, HP terkunci/offline): waktu kategori yang berjalan dijeda."""


def main(fn):
    """Jalankan fn(argv); Gagal dicetak singkat dengan exit code 2."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        fn(sys.argv[1:])
    except Terputus as e:
        print(f"GAGAL: {e}{jeda_kategori()}", file=sys.stderr)
        sys.exit(2)
    except Gagal as e:
        print(f"GAGAL: {e}", file=sys.stderr)
        sys.exit(2)


def jeda_kategori():
    """Jeda waktu kategori yang berjalan di sesi aktif; teks lanjutan untuk pesan HP terputus."""
    try:
        names = Sesi.aktif().jeda()
    except (Gagal, OSError, ValueError):
        return ""
    if not names:
        return ""
    return (f"\nWaktu kategori {', '.join(names)} dijeda. Setelah HP tersambung lagi: "
            f"record.py lanjut {names[0]} (case yang sudah dicatat tidak perlu diulang).")


def menit_aktif(p, now=None):
    """Menit aktif kategori: dari mulai sampai selesai/jeda/sekarang, dikurangi total jeda karena HP terputus."""
    akhir = p.get("selesai") or p.get("jeda_mulai") or now or time.time()
    return (akhir - p["mulai"] - p.get("jeda_detik", 0)) / DETIK_PER_MENIT


def tutup_jeda(p, now=None):
    """Akhiri jeda yang sedang berjalan; lama jeda (menit) dicatat untuk catatan kaki laporan."""
    if not p.get("jeda_mulai"):
        return 0.0
    detik = (now or time.time()) - p.pop("jeda_mulai")
    p["jeda_detik"] = p.get("jeda_detik", 0) + detik
    p.setdefault("jeda", []).append(round(detik / DETIK_PER_MENIT, 1))
    return detik / DETIK_PER_MENIT


def to_int(value, what):
    try:
        return int(value)
    except (TypeError, ValueError):
        raise Gagal(f"{what} harus angka: {value!r}") from None


def now_wib():
    return datetime.datetime.now(WIB)


# ---------- tool Android ----------

def sdk_dirs():
    env = [os.environ.get(k) for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT")]
    home = Path.home()
    guess = [home / "AppData/Local/Android/Sdk", home / "Library/Android/sdk", home / "Android/Sdk"]
    return [Path(p) for p in env if p] + guess


def version_key(path):
    """Urutan versi folder build-tools secara angka (34.0.0 lebih baru dari 9.0.0)."""
    return [int(x) if x.isdigit() else -1 for x in re.split(r"[.-]", path.parent.name)]


def find_tool(name, sub):
    """Cari tool di PATH lalu di SDK Android (sub = folder relatif SDK)."""
    found = shutil.which(name)
    if found:
        return found
    for sdk in sdk_dirs():
        for cand in sorted(sdk.glob(f"{sub}/{name}*"), key=version_key, reverse=True):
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


def run(cmd, timeout=120, check=True, masukan=None):
    """Jalankan perintah, kembalikan stdout (bytes). masukan = stdin (bytes), mis. teks rahasia yang tidak boleh
    lewat argumen."""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, input=masukan)
    except subprocess.TimeoutExpired:
        raise TimeoutGagal(f"perintah terlalu lama (> {timeout} dtk): {' '.join(cmd[:4])}") from None
    except OSError as e:  # tool tidak ada/tidak bisa dieksekusi: GAGAL dengan pesan, bukan traceback
        raise Gagal(f"{Path(cmd[0]).name} tidak bisa dijalankan: {e.strerror or e}") from None
    if p.returncode == 0:
        return p.stdout
    msg = (p.stderr or p.stdout).decode("utf-8", "replace").strip()
    if RE_TERPUTUS.search(msg):  # juga untuk check=False: HP hilang tidak boleh lolos diam-diam
        raise Terputus(PESAN_TERPUTUS)
    if check:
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

    def ping(self):
        """HP masih tersambung (adb putus = Terputus)."""
        self.shell("true")

    def info(self):
        """Keterangan HP untuk session.json dan laporan."""
        w, h = self.screen_size()
        return {"model": self.shell("getprop ro.product.model"), "android": self.shell("getprop ro.build.version.release"),
                "width": w, "height": h}

    def terpasang(self, pkg):
        return bool(self.shell(f"pm path {shlex.quote(pkg)}", check=False))

    def grant(self, pkg, perms):
        """Berikan lagi izin runtime yang dicabut `deny-permissions`."""
        q = shlex.quote(pkg)
        self.shell("; ".join(f"pm grant {q} {shlex.quote(p)}" for p in perms) + "; true")  # adb putus = GAGAL, daftar tetap

    def screenshot(self, dst):
        png = self.run("exec-out", "screencap", "-p")
        if not png.startswith(PNG_MAGIC):
            raise Gagal("screencap tidak menghasilkan PNG")
        Path(dst).parent.mkdir(parents=True, exist_ok=True)
        Path(dst).write_bytes(png)
        return png

    def crash_lines(self, pkg):
        """Baris crash/ANR/error Flutter milik pkg di logcat (`; true`: grep tanpa hasil bukan error). PID app yang
        berjalan dikirim lebih dulu agar error Flutter app lain di HP tidak ikut."""
        out = self.shell(f"pidof {shlex.quote(pkg)}; echo {PEMISAH_PID}; "
                         f"logcat -d -v time -b crash -b system -b main | grep -E {shlex.quote(CRASH_GREP)}; true")
        pids, _, log = out.partition(PEMISAH_PID)
        return filter_crash(log, pkg, set(pids.split()))

    def is_running(self, pkg):
        # `|| true`: app tidak jalan = exit 0 dengan output kosong; adb putus tetap jadi GAGAL (bukan "app mati")
        return bool(self.shell(f"pidof {shlex.quote(pkg)} || true"))

    def launch(self, pkg, activity=""):
        if activity:
            out = self.shell(f"am start -W -n {shlex.quote(pkg + '/' + activity)}")
            if RE_AM_ERROR.search(out):
                raise Gagal(f"app gagal dibuka: {out}")
            return
        out = self.shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1 2>&1; true")
        if "No activities found" in out:
            raise Gagal(f"app tidak punya layar launcher untuk dibuka: {pkg}")

    def wait(self, seconds=RELAUNCH_WAIT):
        time.sleep(seconds)

    def network_values(self):
        """Nilai NETWORK_SETTINGS saat ini (wifi_on, mobile_data, airplane_mode_on)."""
        return self.shell("; ".join(f"settings get {ns} {key}" for ns, key in NETWORK_SETTINGS), check=False).split()

    @property
    def wireless(self):
        """adb lewat WiFi (ip:port / mDNS): mode pesawat akan memutus adb."""
        return ":" in self.serial or "._adb-tls" in self.serial

    def offline(self):
        """Benar-benar offline: radio mati (mode pesawat, atau WiFi + data mati) DAN ping 8.8.8.8 gagal.
        Ping saja tidak cukup (jaringan yang memblok ICMP terbaca offline)."""
        cmd = "; ".join(f"settings get {ns} {key}" for ns, key in NETWORK_SETTINGS)
        out = self.shell(f"{cmd}; {PING_CHECK}", check=False).split()
        return radios_off(out[:-1]) and out[-1:] == ["OFFLINE"]

    def reset_state(self):
        """Mode pesawat mati, WiFi + data nyala, layar potret (kondisi normal antar kategori; tablet yang bawaannya
        landscape juga potret, lihat user_rotation)."""
        self.shell("cmd connectivity airplane-mode disable; svc wifi enable; svc data enable; "
                   "settings put system accelerometer_rotation 0; "
                   f"settings put system user_rotation {user_rotation(self, 'portrait')}", check=False)

    def snapshot_settings(self):
        """Setelan HP yang diubah skrip, dibaca saat setup agar bisa dikembalikan."""
        cmd = "; ".join(f"settings get {ns} {key}" for ns, key in HP_SETTINGS)
        values = self.shell(cmd, check=False).splitlines()
        if len(values) != len(HP_SETTINGS):
            raise Gagal(f"setelan HP tidak terbaca: {values!r}")
        return {key: v.strip() for (_, key), v in zip(HP_SETTINGS, values)}

    def restore_settings(self, orig):
        # `; true`: perintah setelan yang tidak ada di Android lama tidak menggagalkan, adb putus tetap GAGAL
        self.shell(restore_cmd(orig) + "; true")


def filter_crash(logcat, pkg, pids=None):
    """Baris crash/ANR/native crash milik pkg dan error Flutter. Baris FATAL EXCEPTION ditahan sampai baris Process
    berikutnya (crash app lain tidak ikut); stack trace AndroidRuntime sesudahnya ikut sebagai bukti. pids = PID app
    yang berjalan: error Flutter hanya diambil dari PID itu (kosong/None: app mati, semua error Flutter diambil)."""
    q = re.escape(pkg)
    proses = re.compile(rf"Process: {q}(?:[,:]|$)")
    lain = re.compile(rf"ANR in {q}(?![\w.])|Fatal signal .*\({re.escape(pkg[-COMM_MAKS:])}\)")
    out, fatal, trace = [], "", ""
    for line in logcat.splitlines():
        if "FATAL EXCEPTION" in line:
            fatal, trace = line, ""
        elif fatal and "Process: " in line:
            trace = pid_baris(line) if proses.search(line) else ""
            if trace:
                out += [fatal, line]
            fatal = ""
        elif trace and "AndroidRuntime" in line:
            trace, ambil = baris_trace(line, trace)
            out += ambil
        elif baris_error(line, lain, pids):
            out.append(line)
    return out


def baris_trace(line, trace):
    """(PID trace, [baris]) untuk baris AndroidRuntime setelah crash: PID lain (uiautomator, am, monkey) = stack
    trace usai, baris itu dan sesudahnya tidak diambil."""
    return (trace, [line]) if pid_baris(line) == trace else ("", [])


def pid_baris(line):
    """PID di baris `logcat -v time`, atau '-' bila tidak terbaca (stack trace tetap ikut)."""
    pid = RE_LOGCAT_PID.match(line)
    return pid.group(1) if pid else "-"


def baris_error(line, lain, pids=None):
    """ANR/native crash milik app (pola `lain`) atau error Flutter dari PID app. Native crash tidak difilter PID:
    app bisa sudah hidup lagi dengan PID baru saat dicek."""
    if lain.search(line):
        return True
    if "flutter" not in line or not RE_FLUTTER_ERROR.search(line):
        return False
    pid = RE_LOGCAT_PID.match(line)
    return not pids or not pid or pid.group(1) in pids


def lebih_baru(waktu, sampai):
    """Waktu logcat `MM-DD hh:mm:ss.mmm` (tanpa tahun) setelah penanda; lompatan bulan > 6 = beda tahun."""
    if not sampai:
        return True
    selisih = int(waktu[:2]) - int(sampai[:2])
    if abs(selisih) > BULAN_LOMPAT:
        return selisih < 0  # 01-xx setelah penanda 12-xx = tahun baru
    return waktu >= sampai  # milidetik sama dengan penanda: baris yang sudah dilaporkan dibuang lewat sidik


def sidik(line):
    """Sidik baris logcat di session.json (isi baris bisa memuat rahasia: tidak disimpan apa adanya)."""
    return hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()[:SIDIK_PANJANG]


def samarkan_rahasia(text):
    """Token JWT/Bearer dan nilai password/token/secret di potongan logcat diganti ***."""
    text = RE_JWT.sub("***", text)
    text = RE_HEADER_RAHASIA.sub(r"\1***", text)
    text = RE_AUTH.sub(r"\1***", text)
    return RE_KUNCI_RAHASIA.sub(r"\1***", text)


# animasi HP dimatikan selama sesi: carousel/transisi tidak membuat dump UI menunggu idle terus (device.py layar)
ANIMATION_SETTINGS = [("global", "animator_duration_scale"), ("global", "transition_animation_scale"),
                      ("global", "window_animation_scale")]
# (namespace, key) setelan HP yang diubah skrip apk-edge-test
VALUE_SETTINGS = ANIMATION_SETTINGS + [("global", "stay_on_while_plugged_in"), ("global", "hide_error_dialogs"),
                  ("system", "accelerometer_rotation"), ("system", "user_rotation"),
                  ("secure", "enabled_input_methods"), ("secure", "default_input_method")]  # keyboard: `ketik` non-ASCII
NETWORK_SETTINGS = [("global", "wifi_on"), ("global", "mobile_data"), ("global", "airplane_mode_on")]
HP_SETTINGS = VALUE_SETTINGS + NETWORK_SETTINGS


def radios_off(values):
    """values = nilai NETWORK_SETTINGS (wifi_on, mobile_data, airplane_mode_on) dari `settings get global`."""
    if len(values) != len(NETWORK_SETTINGS):
        return False
    wifi, data, airplane = values
    return airplane == "1" or (wifi == "0" and data == "0")


def restore_cmd(orig):
    """Perintah shell untuk mengembalikan setelan HP ke nilai sebelum sesi."""
    cmds = []
    for ns, key in VALUE_SETTINGS:
        v = orig.get(key)
        if v is None:  # snapshot lama tanpa key ini: biarkan, jangan dihapus
            continue
        cmds.append(f"settings delete {ns} {key}" if v == "null" else f"settings put {ns} {key} {shlex.quote(v)}")
    # nilai null (mis. HP dual-SIM memakai mobile_data1/2) = tidak diketahui: biarkan, jangan dinyalakan paksa
    toggles = (("wifi_on", "svc wifi", "enable", "disable"), ("mobile_data", "svc data", "enable", "disable"),
               ("airplane_mode_on", "cmd connectivity airplane-mode", "enable", "disable"))
    for key, cmd, on, off in toggles:
        v = orig.get(key, "null")
        if v != "null":
            cmds.append(f"{cmd} {off if v == '0' else on}")
    return "; ".join(cmds)


RE_WM = re.compile(r"(Physical|Override) size: (\d+)x(\d+)")
ROTATION = {"portrait": 0, "landscape": 1}  # settings system user_rotation di HP yang bawaannya portrait (user_rotation())
RE_AM_ERROR = re.compile(r"^Error", re.M)  # baris error `am start`, bukan nama activity yang memuat "Error"


def parse_wm_size(out):
    """Lebar, tinggi dari `wm size` (Override didahulukan)."""
    w = h = 0
    for kind, mw, mh in RE_WM.findall(out):
        if w == 0 or kind == "Override":
            w, h = int(mw), int(mh)
    if not w or not h:
        raise Gagal(f"ukuran layar tidak terbaca: {out!r}")
    return w, h


def user_rotation(dev, arah):
    """user_rotation 0 = orientasi bawaan HP (`wm size`): di tablet yang bawaannya landscape, portrait = 1.
    `wm size` tidak terbaca: dianggap bawaan portrait (seperti HP pada umumnya)."""
    try:
        w, h = dev.screen_size()
    except Terputus:
        raise
    except Gagal:
        w = h = 0
    return ROTATION[arah] ^ (w > h)


RE_PKG = re.compile(r"^package: name='([^']+)'", re.M)
RE_ACT = re.compile(r"^launchable-activity: name='([^']+)'", re.M)
RE_LABEL = re.compile(r"^application-label(?:-[a-zA-Z_]+)?:'([^']*)'", re.M)
RE_VER = re.compile(r"versionName='([^']*)'")
RE_JAVA_NAME = re.compile(r"[A-Za-z0-9_.$]+")
RE_NAMA_APP = re.compile(r"[A-Za-z0-9_.$-]+")  # package Android atau bundle id iOS (boleh '-')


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


def akun_path(pkg, platform=None):
    """File akun uji per app, di luar folder hasil (diisi lewat akun.py). iOS punya file sendiri (<pkg>-ios.json):
    menyimpan akun dari sesi iOS tidak menimpa akun Android dengan bundle id sama (mis. akun Google Android)."""
    if not RE_NAMA_APP.fullmatch(pkg or ""):
        raise Gagal(f"nama package tidak wajar: {pkg!r}")
    return Path.home() / ".apk-edge-test" / "akun" / f"{pkg}{'-ios' if platform == PLATFORM_IOS else ''}.json"


def baca_akun(path):
    """Isi file akun uji; {} bila belum ada."""
    if not Path(path).exists():
        return {}
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError) as e:
        raise Gagal(f"file akun uji tidak terbaca ({path}): {e}")


def hp_asli_path(serial):
    """Setelan asli HP sebelum sesi pertama; dihapus setelah `device.py reset` mengembalikannya."""
    return Path.home() / ".apk-edge-test" / f"hp-asli-{slug(serial)}.json"


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "app"


# ---------- sesi hasil ----------

def has_control(text):
    """Karakter kontrol (baris baru, tab, ESC): tidak bisa diketik lewat adb maupun ADB Keyboard."""
    return any(unicodedata.category(c) == "Cc" for c in text)


def untypeable(text):
    """Alasan teks tidak bisa diketik `adb input text` dengan benar (adb tetap exit 0), atau ''."""
    if not text.isprintable():
        return "berisi karakter kontrol (baris baru/tab)"
    if not text.isascii():
        return "berisi emoji/huruf non-ASCII"
    if "%s" in text:
        return "berisi urutan '%s' (diketik adb sebagai spasi)"
    return ""


def mask_password(text, pw):
    """Ganti password dengan ***. Password panjang diganti di mana pun; password pendek ('1234')
    hanya bila tidak menempel huruf/angka lain, agar '12345' atau jam log tidak rusak."""
    if not pw:
        return text
    if len(pw) >= MASK_ANYWHERE_MIN:
        return text.replace(pw, "***")
    return re.sub(rf"(?<![A-Za-z0-9]){re.escape(pw)}(?![A-Za-z0-9])", "***", text)


PESAN_SESI_IOS = "sesi aktif adalah iOS: pakai ios.py (bukan device.py/destruct.py/security_audit.py)"


def sesi_android():
    """Sesi aktif untuk skrip khusus Android; sesi iOS ditolak sebelum ada yang diubah (mis. ukuran layar)."""
    sesi = Sesi.aktif()  # APK_PLATFORM=android diisi cli skrip Android: pointer Android
    if sesi.data.get("platform") == PLATFORM_IOS:  # APK_SESI menunjuk sesi iOS
        raise Gagal(PESAN_SESI_IOS)
    return sesi


def jadi_platform(platform):
    """Tandai platform skrip yang berjalan (cli device.py/destruct.py/security_audit.py/ios.py): sesi aktif, pointer,
    dan jeda saat terputus memakai pointer platform ini, bukan pointer platform lain."""
    os.environ[ENV_PLATFORM] = platform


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
            from ios import IosDevice  # impor di sini: ios.py memakai common.py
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
