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
import plistlib
import re
import shutil
import sys
import time
import zipfile
from xml.parsers.expat import ExpatError
from pathlib import Path

import destruct
import device
import security_audit as audit
from common import (CRASH_FILE, CRASH_MAKS_BARIS, PLATFORM_IOS, PNG_MAGIC, RE_NAMA_APP, SESI_DIR, Gagal, Sesi, Terputus,
                    TimeoutGagal, main, now_wib, run, slug)

SIMCTL = ("xcrun", "simctl")
ENV_UDID = "IOS_UDID"
APP_DIR = SESI_DIR.parent / "ios-app"  # .app hasil ekstrak .zip/.ipa
DIAG_DIR = Path.home() / "Library" / "Logs" / "DiagnosticReports"  # laporan crash app Simulator (.ips)
DIAG_DETIK = 24 * 60 * 60  # laporan crash yang dibaca: diubah dalam 1 hari terakhir
RE_TERPUTUS_IOS = re.compile(r"Invalid device|current state: Shutdown|No devices are booted")
PESAN_TERPUTUS_IOS = ("SIMULATOR TERPUTUS: Simulator mati atau ditutup. Minta user membuka lagi Simulator yang sama "
                      "(open -a Simulator).")
RE_RUNTIME = re.compile(r"iOS-(\d+)-(\d+)")
RE_ANGKA = re.compile(r"-?\d+(?:\.\d+)?")
PLIST_ERRORS = (OSError, plistlib.InvalidFileException, ValueError, ExpatError)  # ExpatError: plist XML rusak
IPS_CRASH = {"309", "109"}  # bug_type laporan crash app (.ips v2 / lama); jenis lain (jetsam, stackshot) bukan crash
APP_MAKS = 4 << 30  # ukuran total isi .zip/.ipa yang mau diekstrak (zip bomb)
MODE_SHIFT, BIT_EXEC = 16, 0o111  # izin file Unix di ZipInfo.external_attr
MIKRO_PER_MILI = 1000
UDID = "<udid>"  # penanda posisi --udid di argumen tool UI
RE_PLIST_XML = re.compile(rb"<\?xml.*?</plist>", re.S)  # plist di dalam embedded.mobileprovision (CMS)
FRAME_KEYS = ("x", "y", "width", "height")
ROOT = "Application"  # node seluruh layar di describe-ui/describe-all
EDITABLE = {"TextField", "SecureTextField", "TextView", "SearchField"}
CLICKABLE = EDITABLE | {"Button", "Link", "Cell", "Switch", "Tab", "Slider", "MenuItem"}
SECURE = "SecureTextField"
KEY_HAPUS = 42  # HID usage Backspace
HAPUS_MAKS = 200  # backspace pengosong field
TEPI_BACK, BACK_JARAK = 2, 0.6  # back = swipe dari tepi kiri sampai 60% lebar layar
SWIPE_DETIK = 0.3
TIMEOUT_INSTALL = 600
SIM_BUILD = "iPhoneSimulator"
WADAH = "app iOS"  # sebutan file yang diaudit di judul temuan
LANGKAH_PREFS = ["Login di app", "xcrun simctl get_app_container booted <bundle> data",
                 "plutil -p <container>/Library/Preferences/<bundle>.plist"]
UI_CMD = {  # argumen tiap aksi UI per tool; tanpa UDID, `--udid <udid>` ditambahkan di akhir
    "axe": {"tap": lambda x, y: ["tap", "-x", x, "-y", y], "text": lambda t: ["type", "--udid", UDID, "--", t],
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
    raise Gagal("tap/ketik/swipe di Simulator butuh AXe (brew install cameroncooke/axe/axe) atau idb "
                "(brew tap facebook/fb && brew install idb-companion; pip3 install fb-idb)")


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
    rows = [r for r in rows if not want or r[0] == want]
    if len(rows) == 1:
        return rows[0]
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
        except Gagal as e:
            if RE_TERPUTUS_IOS.search(str(e)):
                raise Terputus(PESAN_TERPUTUS_IOS) from None
            if check:
                raise
            return ""

    def ui(self, aksi, *args):
        """Jalankan aksi AXe/idb. Pesan gagal tanpa argumen (teks `ketik` bisa berisi password)."""
        tool = ui_tool()
        argv = [str(v) for v in UI_CMD[tool][aksi](*args)]
        argv = [self.serial if v == UDID else v for v in argv] if UDID in argv else argv + ["--udid", self.serial]
        try:
            return run([tool, *argv]).decode("utf-8", "replace")
        except Gagal as e:
            detail = str(e).split(": ", 1)[-1]
            if RE_TERPUTUS_IOS.search(detail):
                raise Terputus(PESAN_TERPUTUS_IOS) from None
            raise Gagal(f"{tool} {aksi} gagal: {detail}") from None

    def shell(self, *_args, **_kw):
        """Penjaga: perintah Android (device.py, destruct.py, security_audit.py) dipanggil di sesi iOS."""
        raise Gagal("sesi aktif adalah iOS: pakai ios.py (bukan device.py/destruct.py/security_audit.py)")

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
        """Izin yang dicabut `deny-permissions` dikembalikan ke 'belum ditanya' (app bertanya lagi)."""
        self.simctl("privacy", self.serial, "reset", "all", pkg)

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
        return [l for l in (baris_crash_ips(p, pkg) for _, p in files) if l]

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


def baris_crash_ips(path, pkg):
    """Satu baris ringkas dari laporan crash .ips milik pkg, atau None. Header (baris pertama) dibaca dulu: isi
    laporan app lain atau laporan non-crash tidak dibaca."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            meta = header_ips(f)
            if meta.get("bundleID") != pkg or str(meta.get("bug_type")) not in IPS_CRASH:
                return None
            body = f.read()
    except OSError:
        return None
    try:
        exc = json.loads(body).get("exception") or {}
    except (ValueError, AttributeError):
        exc = {}
    jenis = f"{exc.get('type', '-')} {exc.get('signal', '')}".strip()
    return f"{stempel(datetime.datetime.fromtimestamp(mtime(path)))} iOS crash {pkg}: {jenis} ({path.name})"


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
    """[lebar, tinggi] dalam point dari node Application; None bila tidak ada."""
    root = next((bingkai(n.get("frame")) for n in nodes if n.get("type") == ROOT), None)
    return [int(v) for v in root[2:]] if root else None


def parse_ui(out):
    nodes = list(simpul(baca_json_ui(out)))
    els = []
    for node in nodes:
        e = elemen(node, len(els) + 1) if node.get("type") != ROOT else None
        if e:
            els.append(e)
    return els, ukuran_layar(nodes)


# ---------- app ----------

def siapkan_app(path):
    """Folder .app siap dipasang: .app langsung, atau .zip/.ipa diekstrak ke ~/.apk-edge-test/ios-app/."""
    path = Path(path).resolve()
    if path.suffix == ".app" and path.is_dir():
        return path
    if not path.is_file() or not zipfile.is_zipfile(path):
        raise Gagal(f"bukan .app, .zip, atau .ipa: {path}")
    dst = APP_DIR / slug(path.stem)
    shutil.rmtree(dst, ignore_errors=True)
    ekstrak(path, dst)
    apps = sorted((p for p in dst.rglob("*.app") if (p / "Info.plist").is_file()), key=lambda p: (len(p.parts), str(p)))
    if not apps:
        raise Gagal(f"tidak ada .app di dalam {path.name}")
    return apps[0]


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


def baca_plist(app):
    try:
        with open(Path(app) / "Info.plist", "rb") as f:
            return plistlib.load(f)
    except PLIST_ERRORS as e:
        raise Gagal(f"Info.plist tidak terbaca di {app}: {e}") from None


def app_info(app, simulator=True):
    """package (bundle id), nama, versi dari Info.plist; build iPhone fisik ditolak untuk Simulator."""
    p = baca_plist(app)
    pkg = p.get("CFBundleIdentifier", "")
    if not RE_NAMA_APP.fullmatch(pkg):
        raise Gagal(f"bundle id tidak wajar: {pkg!r}")
    if simulator and SIM_BUILD not in (p.get("CFBundleSupportedPlatforms") or [SIM_BUILD]):
        raise Gagal("ini build iPhone fisik (.ipa), tidak bisa dipasang di Simulator. Minta build Simulator, mis. "
                    "`flutter build ios --simulator` (build/ios/iphonesimulator/Runner.app), lalu zip folder .app-nya.")
    return {"package": pkg, "activity": "", "app": p.get("CFBundleDisplayName") or p.get("CFBundleName") or pkg,
            "versi": p.get("CFBundleShortVersionString", ""), "platform": PLATFORM_IOS}


# ---------- perintah ----------

def aktif():
    sesi = Sesi.aktif()
    if sesi.data.get("platform") != PLATFORM_IOS:
        raise Gagal("sesi aktif bukan iOS; untuk Android pakai device.py/destruct.py")
    return sesi, sesi.device()


def selesai_aksi(sesi, dev, label):
    sesi.log(label)
    print(f"OK {sesi.mask(label)} | {sesi.alive_note(dev)}")


def cmd_setup(a):
    app = siapkan_app(a.app)
    info = app_info(app)
    dev = IosDevice(pilih_simulator()[0])
    sesi = device.tulis_sesi(a, app, info, dev)
    sesi.data["crash_sampai"] = stempel(datetime.datetime.now())  # laporan crash lama app ini tidak ikut
    for key in ("crash_sidik", "layar_wh"):  # sesi lanjutan: Simulator bisa beda ukuran, crash lama tidak dipakai
        sesi.data.pop(key, None)
    sesi.save()
    (sesi.dir / CRASH_FILE).unlink(missing_ok=True)
    sesi.jeda(sesi.aktivitas_terakhir())  # sesi dilanjutkan: kategori berjalan dijeda sejak aksi terakhir
    sesi.log(f"setup {app.name} ({a.lingkungan}) di {sesi.data['model']} ({dev.serial})")
    dev.simctl("install", dev.serial, str(app), timeout=TIMEOUT_INSTALL)
    dev.terminate(sesi.pkg)
    dev.launch(sesi.pkg)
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


def cmd_hapus_teks(_):
    sesi, dev = aktif()
    dev.ui("keys", [KEY_HAPUS] * HAPUS_MAKS)
    selesai_aksi(sesi, dev, "hapus-teks")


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


def cmd_kill(_):
    sesi, dev = aktif()
    sesi.cek_destruktif("kill")
    dev.terminate(sesi.pkg)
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
    dev.launch(sesi.pkg)
    selesai_aksi(sesi, dev, "deny-permissions: semua izin privacy dicabut; app dibuka lagi (app mati di sini bukan crash)")


def cmd_blocked(a):
    raise Gagal(f"{a.aksi}: {BLOCKED[a.aksi]} tidak bisa di iOS Simulator; catat case ini blocked")


def cmd_crash(_):
    sesi, dev = aktif()
    lines = dev.crash_lines(sesi.pkg)[-CRASH_MAKS_BARIS:]
    print("\n".join(lines) if lines else f"Tidak ada laporan crash {sesi.pkg} di {DIAG_DIR} (1 hari terakhir).")


def cmd_reset(_):
    """Akhir sesi: izin dikembalikan dan app ditutup (tidak tertinggal berjalan di Simulator)."""
    sesi, dev = aktif()
    perms = sesi.grant_back(dev)
    dev.terminate(sesi.pkg)
    sesi.log("reset Simulator (izin dikembalikan, app ditutup)")
    print(f"OK Simulator direset: app ditutup, {'izin app dikembalikan' if perms else 'tidak ada izin yang dicabut'}")


def cmd_cek(_):
    if not shutil.which("xcrun"):
        raise Gagal("xcrun tidak ditemukan: butuh macOS dengan Xcode (xcode-select --install)")
    udid, nama, versi = pilih_simulator()
    print(f"xcrun: {shutil.which('xcrun')}\nSimulator: {nama} iOS {versi} ({udid})\nUI: {ui_tool()}")


# ---------- audit ----------

def ats_issues(p):
    ats = p.get("NSAppTransportSecurity") or {}
    out = []
    if ats.get("NSAllowsArbitraryLoads"):
        out.append(audit.issue("medium", "App Transport Security dimatikan (NSAllowsArbitraryLoads=true)",
                               "Info.plist: NSAppTransportSecurity > NSAllowsArbitraryLoads = true. App boleh memakai HTTP tanpa enkripsi.",
                               "Hapus NSAllowsArbitraryLoads; bila perlu HTTP untuk domain tertentu, pakai NSExceptionDomains.",
                               ["plutil -p App.app/Info.plist", "Cari NSAppTransportSecurity"]))
    http = [d for d, v in (ats.get("NSExceptionDomains") or {}).items() if (v or {}).get("NSExceptionAllowsInsecureHTTPLoads")]
    if http:
        out.append(audit.issue("low", "Domain dikecualikan dari HTTPS", ", ".join(sorted(http)),
                               "Pastikan domain itu memang tidak bisa HTTPS; kecualikan seminimal mungkin.",
                               ["plutil -p App.app/Info.plist", "Cari NSExceptionDomains"]))
    return out


def scheme_issues(p):
    schemes = sorted({s for t in p.get("CFBundleURLTypes") or [] for s in (t or {}).get("CFBundleURLSchemes") or []})
    if not schemes:
        return []
    return [audit.issue("info", "URL scheme terdaftar (deep link bisa dipanggil app lain)", ", ".join(schemes),
                        "Validasi semua parameter deep link dan jangan jalankan aksi sensitif tanpa konfirmasi user.",
                        ["plutil -p App.app/Info.plist", "Cari CFBundleURLTypes"])]


def entitlement_issues(app):
    """get-task-allow (app bisa di-debug) dari embedded.mobileprovision: hanya ada di build iPhone fisik (.ipa)."""
    prov = Path(app) / "embedded.mobileprovision"
    m = RE_PLIST_XML.search(prov.read_bytes()) if prov.is_file() else None
    if not m:
        return []
    try:
        ent = plistlib.loads(m.group(0)).get("Entitlements") or {}
    except PLIST_ERRORS:
        return []
    if not ent.get("get-task-allow"):
        return []
    return [audit.issue("high", "App bisa di-debug (get-task-allow=true)",
                        "embedded.mobileprovision: Entitlements > get-task-allow = true (profil development).",
                        "Build rilis/TestFlight/App Store harus memakai profil distribusi (get-task-allow=false).",
                        ["unzip App.ipa", "security cms -D -i Payload/App.app/embedded.mobileprovision | grep -A1 get-task-allow"])]


def isi_app(app):
    """(nama relatif, isi) file di .app yang perlu dicek secret (symlink dilewati: bisa menunjuk ke luar app);
    (None, None) lalu berhenti bila total melebihi batas yang sama seperti APK."""
    total = 0
    for p in sorted(Path(app).rglob("*")):
        if p.is_symlink() or not p.is_file() or p.suffix.lower() in audit.SKIP_EXT or p.stat().st_size > audit.MAX_ENTRY:
            continue
        total += p.stat().st_size
        if total > audit.MAX_TOTAL:
            yield None, None
            return
        yield str(p.relative_to(app)), p.read_bytes()


def secret_app(app):
    found, out = {}, []
    for name, data in isi_app(app):
        if name is None:
            out.append(audit.issue("info", f"Cek secret berhenti di {audit.MAX_TOTAL_MB} MB isi app",
                                   "Isi app lebih besar dari batas; file sisanya tidak dicek.",
                                   "Cek manual file besar di app bila perlu.", ["du -sh App.app/*"]))
            break
        for s in audit.find_secrets(name, data):
            found.setdefault((s["kind"], s.pop("raw")), s)
    return audit.secret_issues(audit.limit_per_kind(found), WADAH) + out


def static_issues(app):
    p = baca_plist(app)
    return ats_issues(p) + scheme_issues(p) + entitlement_issues(app) + secret_app(app)


def storage_issues(sesi, dev):
    """NSUserDefaults app (shared_preferences Flutter di iOS) di container Simulator: password/token tersimpan polos?"""
    data = dev.simctl("get_app_container", dev.serial, sesi.pkg, "data", check=False).strip()
    pref = Path(data) / "Library" / "Preferences" / f"{sesi.pkg}.plist" if data else None
    if not pref or not pref.is_file():
        return []
    try:
        prefs = plistlib.loads(pref.read_bytes())
    except PLIST_ERRORS:
        return []
    teks = "\n".join(f"{k}={v}" for k, v in prefs.items())  # nilai apa adanya (tanpa escape JSON) agar password cocok
    return audit.storage_issues(teks, sesi.account().get("password", ""), True, LANGKAH_PREFS)


def cmd_audit(a):
    if a.statis:
        print(json.dumps(static_issues(siapkan_app(a.statis)), indent=2, ensure_ascii=False))
        return
    sesi, dev = aktif()
    audit.simpan_audit(sesi, static_issues(sesi.data["apk"]) + storage_issues(sesi, dev))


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
    for name, fn in (("cek", cmd_cek), ("hapus-teks", cmd_hapus_teks), ("back", cmd_back), ("buka", cmd_buka),
                     ("kill", cmd_kill), ("deny-permissions", cmd_deny), ("crash", cmd_crash), ("reset", cmd_reset)):
        sub.add_parser(name).set_defaults(fn=fn)
    for name in BLOCKED:
        s = sub.add_parser(name)
        s.add_argument("arg", nargs="?")  # off/on, landscape/portrait, jumlah event: tetap ditolak
        s.set_defaults(fn=cmd_blocked, aksi=name)
    return p


def cli(argv):
    a = build_parser().parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    sys.exit(main(cli))
