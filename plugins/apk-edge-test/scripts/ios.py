"""Driver iOS Simulator untuk skill apk-edge-test (macOS + Xcode). Perintahnya sama dengan device.py/destruct.py:

  ios.py cek                            cek xcrun, Simulator yang menyala, AXe/idb
  ios.py setup <App.app|App.zip> --lingkungan staging|production [--izin-destruktif] [--akun f.json] [--uji-ulang]
  ios.py layar [nama] | tap <n> | tap <x> <y> | ketik <teks> | ketik --akun email|password | hapus-teks
  ios.py swipe up|down|left|right | swipe <x1> <y1> <x2> <y2> | back | buka | crash
  ios.py kill | background [detik] | deny-permissions | reset
  ios.py network|monkey|rotate          tidak bisa di Simulator: GAGAL, catat case blocked
  ios.py audit [--statis <App.app|.ipa>] audit statis app (Info.plist, entitlements, secret) + NSUserDefaults

Install, buka/tutup app, screenshot, dan izin privacy lewat `xcrun simctl`. Tap, ketik, swipe, dan daftar elemen lewat
AXe (`brew install cameroncooke/axe/axe`) atau idb (`brew tap facebook/fb && brew install idb-companion` +
`pip3 install fb-idb`). Koordinat dalam point (sama dengan daftar elemen `layar`), bukan piksel screenshot.
Teks `ketik` dikirim sesudah `--` (teks berawalan '-' tetap teks). Hanya Simulator: iPhone fisik butuh server
WebDriverAgent untuk tap/ketik (lihat README).
"""
import argparse
import datetime
import json
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import destruct
import device
import ios_audit
import security_audit as audit
from common import (CRASH_FILE, CRASH_MAKS_BARIS, PESAN_SESI_IOS, PLATFORM_IOS, PNG_MAGIC, RE_NAMA_APP, Gagal, Sesi,
                    Terputus, TimeoutGagal, jadi_platform, lepas_pointer, main, now_wib, run, slug)

SIMCTL = ("xcrun", "simctl")
ENV_UDID = "IOS_UDID"
DIAG_DIR = Path.home() / "Library" / "Logs" / "DiagnosticReports"  # laporan crash app Simulator (.ips)
DIAG_DETIK = 24 * 60 * 60  # laporan crash yang dibaca: diubah dalam 1 hari terakhir
RE_TERPUTUS_IOS = re.compile(r"Invalid device|current state: Shutdown|No devices are booted")
PESAN_TERPUTUS_IOS = ("SIMULATOR TERPUTUS: Simulator mati atau ditutup. Minta user membuka lagi Simulator yang sama "
                      "(open -a Simulator).")
RE_RUNTIME = re.compile(r"iOS-(\d+)-(\d+)")
RE_ANGKA = re.compile(r"-?\d+(?:\.\d+)?")
IPS_CRASH = {"309", "109"}  # bug_type laporan crash app (.ips v2 / lama); jenis lain (jetsam, stackshot) bukan crash
APP_MAKS = 4 << 30  # ukuran total isi .zip/.ipa yang mau diekstrak (zip bomb)
MODE_SHIFT, BIT_EXEC = 16, 0o111  # izin file Unix di ZipInfo.external_attr
MIKRO_PER_MILI = 1000
UDID = "<udid>"  # penanda posisi --udid di argumen tool UI
KILL_CEK, KILL_JEDA = 10, 0.5  # cek app benar-benar mati setelah terminate: maks ±5 detik
PRIVACY_CEK = 4  # simctl privacy bisa menutup app sesaat kemudian: tunggu maks ±2 detik sebelum memutuskan relaunch
SIM_DEVICES = "CoreSimulator/Devices/"  # path proses di laporan .ips Simulator memuat .../Devices/<UDID>/...
FRAME_KEYS = ("x", "y", "width", "height")
ROOT = "Application"  # node seluruh layar di describe-ui/describe-all
EDITABLE = {"TextField", "SecureTextField", "TextView", "SearchField"}
CLICKABLE = EDITABLE | {"Button", "Link", "Cell", "Switch", "Tab", "Slider", "MenuItem"}
SECURE = "SecureTextField"
KEY_HAPUS = 42  # HID usage Backspace
HAPUS_PUTARAN_MAKS = 20  # putaran backspace sampai isi field berhenti berubah (20 x 100 = 2000 karakter)
KEYS_PER_PERINTAH = 100  # AXe key-sequence menolak > 100 tombol per perintah
TEPI_BACK, BACK_JARAK = 2, 0.6  # back = swipe dari tepi kiri sampai 60% lebar layar
SWIPE_DETIK = 0.3
TIMEOUT_INSTALL = 600
AXE_FORMULA = "cameroncooke/axe/axe"
TIMEOUT_BREW = 900  # detik; brew install AXe pertama kali bisa sekalian update Homebrew
SIM_BUILD = "iPhoneSimulator"
TEKS_STDIN = {"axe"}  # tool yang menerima teks `ketik` lewat stdin: password tidak terlihat di daftar proses (ps)
UI_CMD = {  # argumen tiap aksi UI per tool; tanpa UDID, `--udid <udid>` ditambahkan di akhir
    "axe": {"tap": lambda x, y: ["tap", "-x", x, "-y", y], "text": lambda t: ["type", "--stdin", "--udid", UDID],
            "swipe": lambda x1, y1, x2, y2: ["swipe", "--start-x", x1, "--start-y", y1, "--end-x", x2, "--end-y", y2,
                                             "--duration", SWIPE_DETIK],
            "keys": lambda codes: ["key-sequence", "--keycodes", ",".join(map(str, codes))],
            "home": lambda: ["button", "home"], "describe": lambda: ["describe-ui"]},
    "idb": {"tap": lambda x, y: ["ui", "tap", x, y], "text": lambda t: ["ui", "text", "--udid", UDID, "--", t],
            "swipe": lambda x1, y1, x2, y2: ["ui", "swipe", x1, y1, x2, y2, "--duration", SWIPE_DETIK],
            "keys": lambda codes: ["ui", "key-sequence", *codes],
            "home": lambda: ["ui", "button", "HOME"], "describe": lambda: ["ui", "describe-all", "--json"]},
}
BLOCKED = {"network": "mode pesawat (Simulator memakai jaringan Mac)", "monkey": "input acak (tidak ada monkey di iOS)",
           "rotate": "rotasi layar (tidak ada perintah rotasi Simulator)"}


# ---------- Simulator ----------

def ui_tool():
    for name in UI_CMD:
        if shutil.which(name):
            return name
    if shutil.which("brew"):
        raise Gagal(f"tap/ketik/swipe di Simulator butuh AXe (sekali per Mac). Tanya user dulu; bila setuju jalankan "
                    f"`ios.py cek --pasang-axe` (menjalankan brew install {AXE_FORMULA}).")
    raise Gagal("tap/ketik/swipe di Simulator butuh AXe, dan Homebrew belum terpasang. Minta user memasang Homebrew "
                f"(https://brew.sh), lalu `ios.py cek --pasang-axe` (atau manual: brew install {AXE_FORMULA}).")


def pasang_axe():
    """`cek --pasang-axe`, hanya setelah user setuju: pasang AXe lewat Homebrew bila AXe/idb belum ada."""
    if any(shutil.which(name) for name in UI_CMD):
        print("AXe/idb sudah terpasang, tidak ada yang dipasang.")
        return
    brew = shutil.which("brew")
    if not brew:
        ui_tool()  # GAGAL dengan petunjuk pasang Homebrew
    print(f"Memasang AXe: brew install {AXE_FORMULA} (bisa beberapa menit)...")
    run([brew, "install", AXE_FORMULA], timeout=TIMEOUT_BREW)
    if not shutil.which("axe"):
        raise Gagal("brew selesai tapi `axe` belum ada di PATH. Buka terminal baru lalu ulangi `ios.py cek`.")
    print("OK AXe terpasang.")


def simulator_menyala(out):
    """[(udid, nama, versi iOS)] dari `xcrun simctl list devices booted --json`."""
    rows = []
    for runtime, devs in json.loads(out).get("devices", {}).items():
        m = RE_RUNTIME.search(runtime)
        if m:  # Simulator watchOS/tvOS diabaikan
            rows += [(d["udid"], d.get("name", "-"), f"{m.group(1)}.{m.group(2)}") for d in devs if d.get("state") == "Booted"]
    return rows


def pilih_simulator():
    rows = simulator_menyala(run([*SIMCTL, "list", "devices", "booted", "--json"]).decode("utf-8", "replace"))
    want = os.environ.get(ENV_UDID)
    pilih = [r for r in rows if not want or r[0] == want]
    if len(pilih) == 1:
        return pilih[0]
    if want and rows:
        raise Gagal(f"Simulator {ENV_UDID}={want} tidak menyala (yang menyala: {', '.join(r[1] for r in rows)}). "
                    f"Boot Simulator itu atau ubah {ENV_UDID}.")
    if rows:
        raise Gagal(f"lebih dari satu Simulator menyala ({', '.join(r[1] for r in rows)}). Set env {ENV_UDID}.")
    raise Gagal("tidak ada Simulator yang menyala. Buka dulu: open -a Simulator (pilih iPhone di menu File > Open Simulator).")


class IosDevice:
    """Simulator iOS dengan antarmuka yang dipakai skrip bersama (Sesi, record.py, tulis_sesi)."""

    def __init__(self, udid):
        self.serial = udid

    def simctl(self, *args, timeout=120, check=True):
        """check=False: exit code bukan 0 jadi output kosong; Simulator mati tetap Terputus (timer kategori dijeda)
        dan simctl macet (timeout) tetap GAGAL, bukan dibaca sebagai 'app tidak berjalan/tidak terpasang'."""
        try:
            return run([*SIMCTL, *map(str, args)], timeout=timeout).decode("utf-8", "replace")
        except TimeoutGagal:
            raise
        except Terputus:  # stderr mirip pesan adb: tetap pesan Simulator, bukan "colok ulang kabel USB"
            raise Terputus(PESAN_TERPUTUS_IOS) from None
        except Gagal as e:
            if RE_TERPUTUS_IOS.search(str(e)):
                raise Terputus(PESAN_TERPUTUS_IOS) from None
            if check:
                raise
            return ""

    def ui(self, aksi, *args):
        """Jalankan aksi AXe/idb. Pesan gagal tanpa argumen; untuk `text` stderr tool juga tidak ditampilkan
        (teks yang diketik bisa password)."""
        tool = ui_tool()
        argv = [str(v) for v in UI_CMD[tool][aksi](*args)]
        if UDID in argv:  # hanya penanda pertama (posisi --udid); teks `ketik "<udid>"` sesudahnya tidak diganti
            argv[argv.index(UDID)] = self.serial
        else:
            argv += ["--udid", self.serial]
        masukan = str(args[0]).encode() if aksi == "text" and tool in TEKS_STDIN else None
        try:
            return run([tool, *argv], masukan=masukan).decode("utf-8", "replace")
        except Terputus:
            raise Terputus(PESAN_TERPUTUS_IOS) from None
        except TimeoutGagal:
            raise TimeoutGagal(f"{tool} {aksi} terlalu lama (Simulator macet?); tunggu sebentar lalu ulangi") from None
        except Gagal as e:
            detail = str(e).split(": ", 1)[-1]
            if RE_TERPUTUS_IOS.search(detail):
                raise Terputus(PESAN_TERPUTUS_IOS) from None
            if aksi == "text":  # stderr bisa mengulang teks (password) terpotong/ter-escape: tidak ditampilkan
                raise Gagal(f"{tool} {aksi} gagal (pesan tool disembunyikan karena bisa memuat teks yang diketik). "
                            "Tap field teks dulu lalu ulangi; bila tetap gagal, catat case ini blocked") from None
            raise Gagal(f"{tool} {aksi} gagal: {detail}") from None

    def shell(self, *_args, **_kw):
        """Penjaga: perintah Android (device.py, destruct.py, security_audit.py) dipanggil di sesi iOS."""
        raise Gagal(PESAN_SESI_IOS)

    run = shell

    def ping(self):
        self.simctl("getenv", self.serial, "HOME")

    def info(self):
        _, nama, versi = next((r for r in simulator_menyala(self.simctl("list", "devices", "booted", "--json"))
                               if r[0] == self.serial), (self.serial, "-", "-"))
        return {"model": f"{nama} (Simulator)", "ios": versi}

    def terpasang(self, pkg):
        return bool(self.simctl("get_app_container", self.serial, pkg, check=False).strip())

    def grant(self, pkg, _perms):
        """Izin yang dicabut `deny-permissions` dikembalikan ke 'belum ditanya' (app bertanya lagi). simctl privacy
        bisa menutup app; app yang tadinya berjalan dibuka lagi (Android `pm grant` tidak menutup app), supaya aksi
        berikutnya tidak dibaca APP TIDAK BERJALAN."""
        berjalan = self.is_running(pkg)
        self.simctl("privacy", self.serial, "reset", "all", pkg)
        if berjalan and tunggu_berhenti(self, pkg, PRIVACY_CEK):  # PID lama bisa masih terdaftar sesaat
            self.launch(pkg)

    def reset_state(self):
        """Simulator: jaringan dan rotasi tidak diubah skrip, tidak ada yang dinormalkan."""

    def screenshot(self, dst):
        Path(dst).parent.mkdir(parents=True, exist_ok=True)
        self.simctl("io", self.serial, "screenshot", str(dst))
        png = Path(dst).read_bytes()
        if not png.startswith(PNG_MAGIC):
            raise Gagal("screenshot Simulator tidak menghasilkan PNG")
        return png

    def is_running(self, pkg):
        out = self.simctl("spawn", self.serial, "launchctl", "list", check=False)
        return any(l.split()[0].isdigit() and f"UIKitApplication:{pkg}[" in l for l in out.splitlines() if l.split())

    def crash_lines(self, pkg):
        batas = time.time() - DIAG_DETIK
        files = sorted((m, p) for p, m in ((p, mtime(p)) for p in DIAG_DIR.glob("*.ips")) if m > batas)
        return [l for l in (baris_crash_ips(p, pkg, self.serial) for _, p in files) if l]

    def launch(self, pkg):
        self.simctl("launch", self.serial, pkg)
        time.sleep(device.LAUNCH_WAIT)

    def terminate(self, pkg):
        self.simctl("terminate", self.serial, pkg, check=False)

    def elements(self):
        """(elemen bermakna seperti device.parse_hierarchy, [lebar, tinggi] layar dalam point atau None)."""
        return parse_ui(self.ui("describe"))


def stempel(t):
    """Format waktu penanda crash (sama dengan awal baris `logcat -v time`, sampai milidetik)."""
    return f"{t:%m-%d %H:%M:%S}.{t.microsecond // MIKRO_PER_MILI:03d}"


def mtime(path):
    try:
        return path.stat().st_mtime
    except OSError:  # laporan dihapus saat dibaca
        return 0


def header_ips(f):
    try:
        meta = json.loads(f.readline())
    except ValueError:
        return {}
    return meta if isinstance(meta, dict) else {}


def baris_crash_ips(path, pkg, udid=""):
    """Satu baris ringkas dari laporan crash .ips milik pkg, atau None. Header (baris pertama) dibaca dulu: isi
    laporan app lain atau laporan non-crash tidak dibaca."""
    waktu = mtime(path)  # sekali, sebelum dibaca: file dipindah ReportCrash di tengah jalan tidak jadi stempel 01-01
    if not waktu:
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            meta = header_ips(f)
            if meta.get("bundleID") != pkg or str(meta.get("bug_type")) not in IPS_CRASH:
                return None
            body = f.read()
    except OSError:
        return None
    path_proses = body.replace("\\/", "/")  # JSON .ips menulis path dengan slash ter-escape (\/)
    if udid and SIM_DEVICES in path_proses and udid not in path_proses:  # crash Simulator lain / Xcode, bundle id sama
        return None
    try:
        exc = json.loads(body).get("exception") or {}
    except (ValueError, AttributeError):
        exc = {}
    jenis = f"{exc.get('type', '-')} {exc.get('signal', '')}".strip()
    return f"{stempel(datetime.datetime.fromtimestamp(waktu))} iOS crash {pkg}: {jenis} ({path.name})"


# ---------- daftar elemen ----------

def simpul(data):
    """Semua node ber-frame dari output describe-ui (AXe: pohon children) / describe-all (idb: daftar)."""
    if isinstance(data, list):
        for d in data:
            yield from simpul(d)
    elif isinstance(data, dict):
        if "frame" in data:
            yield data
        yield from simpul(data.get("children") or [])


def bingkai(frame):
    """[x, y, lebar, tinggi] dari frame dict atau string '{{x, y}, {w, h}}'; None bila tidak terbaca."""
    if isinstance(frame, dict):
        return [float(frame.get(k) or 0) for k in FRAME_KEYS]
    nums = RE_ANGKA.findall(str(frame or ""))
    return [float(n) for n in nums[:len(FRAME_KEYS)]] if len(nums) >= len(FRAME_KEYS) else None


def baca_json_ui(out):
    try:
        return json.loads(out)
    except ValueError:  # sebagian versi idb: satu objek JSON per baris
        pass
    rows = []
    for line in out.splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue  # baris log/peringatan tool
    if out.strip() and not rows:
        raise Gagal(f"daftar elemen dari AXe/idb tidak terbaca: {out.strip()[:200]}")
    return rows


def pusat(frame):
    """Titik tengah (x, y) frame berukuran; None bila frame tidak terbaca atau kosong."""
    f = bingkai(frame)
    if not f:
        return None
    x, y, w, h = f
    return (int(x + w / 2), int(y + h / 2)) if w > 0 and h > 0 else None


def elemen(node, n):
    """Node aksesibilitas -> elemen format device.summary; None bila tidak bermakna atau tanpa ukuran."""
    jenis = str(node.get("type") or node.get("role") or "")
    teks = {k: str(node.get(ax) or "") for k, ax in (("text", "AXValue"), ("desc", "AXLabel"), ("id", "AXUniqueId"))}
    xy = pusat(node.get("frame"))
    if not xy or not (any(teks.values()) or jenis in CLICKABLE):
        return None
    return {"n": n, **teks, "class": jenis, "clickable": jenis in CLICKABLE, "editable": jenis in EDITABLE,
            "password": jenis == SECURE, "x": xy[0], "y": xy[1]}


def ukuran_layar(nodes):
    """[lebar, tinggi] dalam point dari node Application; tanpa node itu (versi AXe/idb lain) dari tepi kanan-bawah
    terjauh semua frame; None bila tidak ada frame sama sekali."""
    root = next((bingkai(n.get("frame")) for n in nodes if n.get("type") == ROOT), None)
    ukuran = [int(v) for v in root[2:]] if root else tepi_terjauh(nodes)
    return ukuran if ukuran and min(ukuran) > 0 else None  # frame kosong/0: swipe tidak memakai ukuran (0, 0)


def tepi_terjauh(nodes):
    """[x, y] tepi kanan-bawah terjauh dari semua frame; None bila tidak ada frame."""
    tepi = [(x + w, y + h) for x, y, w, h in filter(None, (bingkai(n.get("frame")) for n in nodes))]
    return [int(max(t[0] for t in tepi)), int(max(t[1] for t in tepi))] if tepi else None


def parse_ui(out):
    nodes = list(simpul(baca_json_ui(out)))
    els = []
    for node in nodes:
        e = elemen(node, len(els) + 1) if node.get("type") != ROOT else None
        if e:
            els.append(e)
    return els, ukuran_layar(nodes)


# ---------- app ----------

def siapkan_app(path, tmp):
    """Folder .app siap dipasang: .app langsung, atau .zip/.ipa diekstrak ke folder sementara `tmp`."""
    path = Path(path).resolve()
    if path.suffix == ".app" and path.is_dir():
        return path
    if not path.is_file() or not zipfile.is_zipfile(path):
        raise Gagal(f"bukan .app, .zip, atau .ipa: {path}")
    dst = Path(tmp) / "ekstrak"  # subfolder: ekstrak gagal menghapus dst tanpa mengganggu cleanup TemporaryDirectory
    ekstrak(path, dst)
    apps = sorted((p for p in dst.rglob("*.app") if (p / "Info.plist").is_file()),
                  key=lambda p: (len(p.parts), str(p)))
    if not apps:
        raise Gagal(f"tidak ada .app di dalam {path.name}")
    return apps[0]


def pasang_ke_sesi(a, app, info, dev, hasil_ekstrak):
    """tulis_sesi; .app hasil ekstrak disimpan di <folder sesi>/app/ (satu salinan per sesi: Runner.zip build lain
    tidak menimpanya, ikut terhapus bersama folder sesinya). .app ditukar dulu (salinan lama disimpan di app-lama),
    lalu tulis_sesi; bila salah satu gagal, salinan lama dikembalikan dan folder sesi baru dihapus, jadi session.json
    tidak pernah menunjuk .app yang tidak ada."""
    if not hasil_ekstrak:  # .app milik user dipakai langsung
        return device.tulis_sesi(a, app, info, dev)
    folder = device.sesi_folder(info, a.lingkungan, a.uji_ulang)
    baru, siap, dst = not (folder / "session.json").exists(), folder / "app-baru", folder / "app"
    shutil.rmtree(siap, ignore_errors=True)
    lama, tertukar = folder / "app-lama", []
    try:
        siap.mkdir(parents=True)
        shutil.move(str(app), str(siap / app.name))  # dari tmp: harus pindah sebelum TemporaryDirectory dihapus
        tukar_app(siap, dst, lama, tertukar)
        sesi = device.tulis_sesi(a, dst / app.name, info, dev, folder)
    except (Gagal, OSError) as e:
        if tertukar:  # app-lama hanya dipasang lagi bila memang salinan yang baru disingkirkan (bukan sisa basi)
            kembalikan_app(dst, lama)
        shutil.rmtree(folder if baru else siap, ignore_errors=True)
        if isinstance(e, Gagal):
            raise
        raise Gagal(f"gagal menyimpan .app ke {dst}: {e}. Tutup program yang memakai folder itu lalu ulangi setup.") from None
    shutil.rmtree(lama, ignore_errors=True)
    return sesi


def tukar_app(siap, dst, lama, tertukar):
    """Salinan lama disingkirkan utuh ke `lama` (bukan dihapus sebagian), lalu salinan baru dipasang. `tertukar`
    diisi True setelah `dst` pindah ke `lama`: app-lama basi (rmtree gagal diam-diam) tidak dipasang lagi."""
    shutil.rmtree(lama, ignore_errors=True)
    if dst.exists():
        os.replace(dst, lama)
        tertukar.append(True)
    os.replace(siap, dst)


def kembalikan_app(dst, lama):
    """Batalkan tukar_app: salinan baru dibuang, salinan lama (bila ada) dipasang lagi."""
    if lama.exists():
        shutil.rmtree(dst, ignore_errors=True)
        os.replace(lama, dst)


def ekstrak(path, dst):
    """Ekstrak .zip/.ipa; extractall membuang path absolut dan '..', bit executable dikembalikan dari external_attr
    hanya untuk file di dalam dst. Zip rusak/terenkripsi/disk penuh = GAGAL dan folder setengah jadi dihapus."""
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            if sum(i.file_size for i in infos) > APP_MAKS:
                raise Gagal(f"isi {path.name} lebih dari {APP_MAKS >> 30} GB setelah diekstrak; bukan build app biasa")
            z.extractall(dst)
        root = dst.resolve()
        for i in infos:
            target = (dst / i.filename).resolve()
            if (i.external_attr >> MODE_SHIFT) & BIT_EXEC and root in target.parents and target.is_file():
                target.chmod(target.stat().st_mode | BIT_EXEC)
    except audit.ZIP_ERRORS as e:
        shutil.rmtree(dst, ignore_errors=True)
        raise Gagal(f"{path.name} tidak bisa diekstrak: {e}") from None


def app_info(app, simulator=True):
    """package (bundle id), nama, versi dari Info.plist; build iPhone fisik ditolak untuk Simulator."""
    p = ios_audit.baca_plist(app)
    pkg = p.get("CFBundleIdentifier", "")
    if not isinstance(pkg, str) or not RE_NAMA_APP.fullmatch(pkg):
        raise Gagal(f"bundle id tidak wajar: {pkg!r}")
    if simulator and SIM_BUILD not in (p.get("CFBundleSupportedPlatforms") or [SIM_BUILD]):
        raise Gagal("ini build iPhone fisik (.ipa), tidak bisa dipasang di Simulator. Minta build Simulator, mis. "
                    "`flutter build ios --simulator` (build/ios/iphonesimulator/Runner.app), lalu zip folder .app-nya.")
    return {"package": pkg, "activity": "", "app": p.get("CFBundleDisplayName") or p.get("CFBundleName") or pkg,
            "versi": str(p.get("CFBundleShortVersionString", "")), "platform": PLATFORM_IOS}


# ---------- perintah ----------

def aktif():
    sesi = Sesi.aktif()  # APK_PLATFORM=ios diisi cli: pointer iOS
    if sesi.data.get("platform") != PLATFORM_IOS:
        raise Gagal("sesi aktif bukan iOS; untuk Android pakai device.py/destruct.py")
    return sesi, sesi.device()


def selesai_aksi(sesi, dev, label):
    sesi.log(label)
    print(f"OK {sesi.mask(label)} | {sesi.alive_note(dev)}")


def cmd_setup(a):
    dev = IosDevice(pilih_simulator()[0])
    with tempfile.TemporaryDirectory(prefix="apk-edge-ios-") as tmp:
        app = siapkan_app(a.app, tmp)
        info = app_info(app)
        sesi = pasang_ke_sesi(a, app, info, dev, Path(tmp) in app.parents)
    sesi.data["crash_sampai"] = sesi.data["crash_clear"] = stempel(datetime.datetime.now())  # crash lama tidak ikut
    for key in ("crash_sidik", "layar_wh"):  # sesi lanjutan: Simulator bisa beda ukuran, crash lama tidak dipakai
        sesi.data.pop(key, None)
    sesi.save()
    (sesi.dir / CRASH_FILE).unlink(missing_ok=True)
    sesi.jeda(sesi.aktivitas_terakhir())  # sesi dilanjutkan: kategori berjalan dijeda sejak aksi terakhir
    app = Path(sesi.data["apk"])  # .app hasil ekstrak sudah dipindah ke folder sesi
    sesi.log(f"setup {app.name} ({a.lingkungan}) di {sesi.data['model']} ({dev.serial})")
    try:
        dev.simctl("install", dev.serial, str(app), timeout=TIMEOUT_INSTALL)
        dev.terminate(sesi.pkg)
        dev.launch(sesi.pkg)
    except (Terputus, TimeoutGagal):  # Simulator ditutup/macet: pesan aslinya, kategori berjalan tetap dijeda
        raise
    except Gagal as e:
        raise Gagal(f"{e}\nApp belum terpasang/terbuka di Simulator: perbaiki build (arsitektur Simulator, versi iOS "
                    "minimum), lalu ulangi setup. Jangan lanjut menguji sesi ini.") from None
    dev.screenshot(sesi.shot_path("000-buka"))
    print(f"Sesi: {sesi.dir}\nApp: {info['app']} ({sesi.pkg})\nSimulator: {sesi.data['model']} iOS {sesi.data['ios']}\n"
          f"Screenshot: {sesi.shot_path('000-buka')}\n{sesi.alive_note(dev)}")
    device.cetak_akun_dan_lanjutan(sesi)


def cmd_layar(a):
    sesi, dev = aktif()
    path = sesi.shot_path(slug(a.nama or f"{now_wib():%H%M%S}"))
    dev.screenshot(path)
    els, ukuran = dev.elements()
    if ukuran:
        sesi.data["layar_wh"] = ukuran  # swipe terskala ukuran layar dalam point
    else:
        sesi.data.pop("layar_wh", None)  # ukuran layar sebelumnya tidak dipakai: swipe/back minta `layar` lagi
    sesi.save()
    (sesi.dir / "ui-terakhir.json").write_text(json.dumps(els, ensure_ascii=False), "utf-8")
    sesi.log(f"layar {path.name}")
    print(f"Screenshot: {path}\n{sesi.alive_note(dev)}\n{sesi.mask(device.summary(els))}")


def cmd_tap(a):
    sesi, dev = aktif()
    x, y = device.posisi_tap(sesi, a.pos)
    dev.ui("tap", x, y)
    selesai_aksi(sesi, dev, f"tap {x},{y}")


def cmd_ketik(a):
    sesi, dev = aktif()
    text, label = device.teks_ketik(sesi, a)
    if not text.isascii() or not text.isprintable():
        raise Gagal("emoji/huruf non-ASCII/karakter kontrol belum bisa diketik di Simulator lewat AXe/idb; catat case blocked")
    dev.ui("text", text)
    selesai_aksi(sesi, dev, label)


def isi_field(dev):
    """Isi semua field yang bisa diketik di layar, urut tampil (AXe tidak menandai field yang fokus)."""
    return [e["text"] for e in dev.elements()[0] if e["editable"]]


def cmd_hapus_teks(_):
    """Backspace per KEYS_PER_PERINTAH (batas AXe) sampai isi field berhenti berubah, jadi teks sepanjang apa pun
    terhapus; masih berubah setelah HAPUS_PUTARAN_MAKS putaran = GAGAL, bukan OK."""
    sesi, dev = aktif()
    awal = sebelum = isi_field(dev)
    for _ in range(HAPUS_PUTARAN_MAKS):
        dev.ui("keys", [KEY_HAPUS] * KEYS_PER_PERINTAH)
        sesudah = isi_field(dev)
        if sesudah == sebelum:
            break
        sebelum = sesudah
    else:
        if any(sebelum):  # putaran terakhir mengosongkan field: bukan GAGAL
            raise Gagal(f"hapus-teks: isi field masih berkurang setelah {HAPUS_PUTARAN_MAKS * KEYS_PER_PERINTAH} "
                        "backspace; field belum kosong, jalankan hapus-teks lagi")
    selesai_aksi(sesi, dev, "hapus-teks" + catatan_hapus(awal, sebelum))


def catatan_hapus(awal, akhir):
    """Keterangan hasil hapus-teks dari isi field sebelum dan sesudah."""
    if awal == akhir:
        return " (isi field tidak berubah: sudah kosong, atau belum ada field yang fokus; tap field dulu)"
    sisa = [b for a, b in zip(awal, akhir) if a != b and b]
    if len(awal) == len(akhir) and not sisa:
        return ": field kosong"
    # panjang saja: isi field bisa password
    return (f" (field berubah tapi masih terbaca {len(sisa[0]) if sisa else '?'} karakter: placeholder, teks tidak "
            "terhapus, atau layar berganti; cek dengan layar)")


def cmd_swipe(a):
    sesi, dev = aktif()
    x1, y1, x2, y2 = device.koordinat_swipe(sesi, a.args)
    dev.ui("swipe", x1, y1, x2, y2)
    selesai_aksi(sesi, dev, f"swipe {x1},{y1}->{x2},{y2}")


def cmd_back(_):
    """iOS tanpa tombol back: swipe dari tepi kiri (gesture kembali di navigasi iOS)."""
    sesi, dev = aktif()
    if "layar_wh" not in sesi.data:
        raise Gagal("ukuran layar belum diketahui; jalankan `ios.py layar` dulu")
    w, h = sesi.data["layar_wh"]
    dev.ui("swipe", TEPI_BACK, h // 2, int(w * BACK_JARAK), h // 2)
    selesai_aksi(sesi, dev, "back (swipe tepi kiri)")


def cmd_buka(_):
    sesi, dev = aktif()
    dev.launch(sesi.pkg)
    selesai_aksi(sesi, dev, "buka app")


def tunggu_berhenti(dev, pkg, cek=KILL_CEK):
    """True bila app sudah tidak berjalan; launchd bisa masih mendaftarkan PID sesaat setelah terminate."""
    for _ in range(cek):
        if not dev.is_running(pkg):
            return True
        time.sleep(KILL_JEDA)
    return False


def cmd_kill(_):
    sesi, dev = aktif()
    sesi.cek_destruktif("kill")
    dev.terminate(sesi.pkg)
    if not tunggu_berhenti(dev, sesi.pkg):  # terminate check=False: gagal diam-diam tidak boleh dicatat sebagai kill
        raise Gagal("app tidak bisa dimatikan paksa (simctl terminate gagal); catat case ini blocked")
    dev.launch(sesi.pkg)
    selesai_aksi(sesi, dev, "kill: app dimatikan paksa lalu dibuka lagi (app mati di sini bukan crash)")


def cmd_background(a):
    sesi, dev = aktif()
    detik = destruct.clamp(destruct.opt_int(a.detik, "detik"), destruct.BACKGROUND_DETIK)
    dev.ui("home")
    time.sleep(detik)
    dev.launch(sesi.pkg)
    selesai_aksi(sesi, dev, f"background: app di background {detik} detik lalu dibuka lagi")


def cmd_deny(_):
    sesi, dev = aktif()
    sesi.data["izin_dicabut"] = ["all"]  # dicatat dulu: dikembalikan saat kategori berikutnya mulai/selesai dan reset
    sesi.save()
    dev.simctl("privacy", dev.serial, "revoke", "all", sesi.pkg)
    tunggu_berhenti(dev, sesi.pkg, PRIVACY_CEK)  # revoke bisa menutup app sesaat kemudian: launch sesudahnya
    dev.launch(sesi.pkg)
    selesai_aksi(sesi, dev, "deny-permissions: semua izin privacy dicabut; app dibuka lagi (app mati di sini bukan crash)")


def cmd_blocked(a):
    raise Gagal(f"{a.aksi}: {BLOCKED[a.aksi]} tidak bisa di iOS Simulator; catat case ini blocked")


def cmd_crash(a):
    sesi, dev = aktif()
    lines = sesi.crash_sejak_clear(dev)[-CRASH_MAKS_BARIS:]
    if a.clear:  # padanan `logcat -c` Android: penanda crash dan cek crash otomatis maju ke sekarang
        sesi.data["crash_sampai"] = sesi.data["crash_clear"] = stempel(datetime.datetime.now())
        sesi.data.pop("crash_sidik", None)
        sesi.save()
        (sesi.dir / CRASH_FILE).unlink(missing_ok=True)
    print("\n".join(lines) if lines else f"Tidak ada laporan crash {sesi.pkg} di {DIAG_DIR} (1 hari terakhir).")


def cmd_reset(_):
    """Akhir sesi: izin dikembalikan dan app ditutup (tidak tertinggal berjalan di Simulator)."""
    sesi, dev = aktif()
    perms = sesi.grant_back(dev)
    dev.terminate(sesi.pkg)
    sesi.log("reset Simulator (izin dikembalikan, app ditutup)")
    lepas_pointer(sesi)  # sesi selesai: tidak lagi dianggap aktif (laporan: report.py --sesi)
    print(f"OK Simulator direset: app ditutup, {'izin app dikembalikan' if perms else 'tidak ada izin yang dicabut'}")


def cmd_cek(a):
    if not shutil.which("xcrun"):
        raise Gagal("xcrun tidak ditemukan: butuh macOS dengan Xcode (xcode-select --install)")
    if a.pasang_axe:
        pasang_axe()
    tool = ui_tool()  # sebelum Simulator: AXe yang belum ada langsung disebut, tanpa perlu membuka Simulator dulu
    udid, nama, versi = pilih_simulator()
    print(f"xcrun: {shutil.which('xcrun')}\nSimulator: {nama} iOS {versi} ({udid})\nUI: {tool}")


# ---------- audit ----------

def cmd_audit(a):
    if a.statis:
        with tempfile.TemporaryDirectory(prefix="apk-edge-ios-") as tmp:
            print(json.dumps(ios_audit.static_issues(siapkan_app(a.statis, tmp)), indent=2, ensure_ascii=False))
        return
    sesi, dev = aktif()
    audit.simpan_audit(sesi, ios_audit.static_issues(sesi.data["apk"]) + ios_audit.storage_issues(sesi, dev))


# ---------- CLI ----------

def tambah_setup(sub):
    s = sub.add_parser("setup")
    s.add_argument("app")
    s.add_argument("--lingkungan", required=True, choices=["staging", "production"])
    s.add_argument("--izin-destruktif", action="store_true")
    s.add_argument("--akun")
    s.add_argument("--uji-ulang", action="store_true")
    s.set_defaults(fn=cmd_setup, timpa_app_terpasang=True)  # Simulator: tidak ada data asli user yang tertimpa


def build_parser():
    p = argparse.ArgumentParser(prog="ios.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    tambah_setup(sub)
    for name, fn, arg, kw in (("layar", cmd_layar, "nama", {"nargs": "?"}), ("tap", cmd_tap, "pos", {"nargs": "+"}),
                              ("swipe", cmd_swipe, "args", {"nargs": "+"}), ("background", cmd_background, "detik", {"nargs": "?"})):
        s = sub.add_parser(name)
        s.add_argument(arg, **kw)
        s.set_defaults(fn=fn)
    s = sub.add_parser("ketik")
    s.add_argument("teks", nargs="?")
    s.add_argument("--akun", choices=["email", "password"])
    s.set_defaults(fn=cmd_ketik)
    s = sub.add_parser("audit")
    s.add_argument("--statis", metavar="APP")
    s.set_defaults(fn=cmd_audit)
    s = sub.add_parser("cek")
    s.add_argument("--pasang-axe", action="store_true", help="pasang AXe lewat Homebrew (hanya setelah user setuju)")
    s.set_defaults(fn=cmd_cek)
    for name, fn in (("hapus-teks", cmd_hapus_teks), ("back", cmd_back), ("buka", cmd_buka),
                     ("kill", cmd_kill), ("deny-permissions", cmd_deny), ("reset", cmd_reset)):
        sub.add_parser(name).set_defaults(fn=fn)
    s = sub.add_parser("crash")
    s.add_argument("--clear", action="store_true", help="crash sebelum sekarang tidak dicek otomatis lagi")
    s.set_defaults(fn=cmd_crash)
    for name in BLOCKED:
        s = sub.add_parser(name)
        s.add_argument("arg", nargs="?")  # off/on, landscape/portrait, jumlah event: tetap ditolak
        s.set_defaults(fn=cmd_blocked, aksi=name)
    return p


def cli(argv):
    a = build_parser().parse_args(argv)
    jadi_platform(PLATFORM_IOS)
    a.fn(a)


if __name__ == "__main__":
    sys.exit(main(cli))
