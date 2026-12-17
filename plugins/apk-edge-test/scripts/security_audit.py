"""Audit keamanan defensif APK milik tim (acuan OWASP MASVS).

Port dari apk-ai-tester-be (security/*.go, worker/security_audit.go).
  security_audit.py                 audit APK sesi aktif -> <sesi>/audit.json
  security_audit.py --statis <apk>  hanya cek file APK (tanpa HP), cetak JSON

Cek: manifest (debuggable, allowBackup, cleartext, komponen exported), secret
tertanam, shared_prefs (bila debuggable), log app, FLAG_SECURE. Password akun
uji hanya dipakai untuk mencocokkan kebocoran, tidak pernah ditulis.
"""
import argparse
import json
import re
import shlex
import struct
import sys
import zipfile
import zlib
from html import escape
from pathlib import Path

from common import (PLATFORM_ANDROID, PNG_MAGIC, Gagal, aapt_path, jadi_platform, main, mask_password, now_wib, run,
                    sesi_android)

WADAH_APK = "APK"  # sebutan file yang diaudit di judul temuan (ios.py: "app iOS")

# ---------- manifest ----------

RE_ELEMENT = re.compile(r"^\s*E: ([\w-]+)")
RE_ATTR = re.compile(r"^\s*A: (?:android:)?(\w+)\([^)]*\)=(.*)$")
RE_STR = re.compile(r'^"([^"]*)"')
RE_HEX = re.compile(r"0x([0-9a-f]+)$")
COMPONENTS = {"activity", "activity-alias", "service", "receiver", "provider"}
# komponen exported bawaan library (redirect OAuth Firebase Auth, Play services): bukan kode app, jadi info
LIB_KOMPONEN = ("com.google.firebase.", "com.google.android.gms.")
IMPLICIT_EXPORT_SDK = 31  # sebelum Android 12, komponen ber-intent-filter otomatis exported
HEX_BASE = 16
APP_ATTRS = {"debuggable": "debuggable", "allowBackup": "allowBackup", "usesCleartextTraffic": "cleartext"}
LAUNCHER_NAMES = ("android.intent.action.MAIN", "android.intent.category.LAUNCHER")
PERMISSION_ATTRS = ("permission", "readPermission", "writePermission")
RESOURCE_REF = "resource"  # nilai atribut merujuk @bool/..., tidak bisa dipastikan dari manifest saja


def attr_bool(raw):
    """True/False dari nilai boolean aapt; RESOURCE_REF bila nilainya referensi resource (@bool/..)."""
    if "=@" in raw or raw.startswith("@"):
        return RESOURCE_REF
    m = RE_HEX.search(raw)
    return bool(m) and m.group(1) != "0"


def attr_str(raw):
    m = RE_STR.match(raw)
    return m.group(1) if m else raw


def parse_manifest(xmltree):
    """Atribut keamanan dari `aapt dump xmltree <apk> AndroidManifest.xml`."""
    m = {"debuggable": False, "allowBackup": None, "cleartext": None, "targetSdk": 0, "components": []}
    cur, element = None, ""
    for line in xmltree.replace("\r", "").split("\n"):
        e = RE_ELEMENT.match(line)
        if e:
            element = e.group(1)
            if element in COMPONENTS:
                cur = {"kind": element, "name": "", "exported": None, "filter": False, "launcher": False,
                       **{k: "" for k in PERMISSION_ATTRS}}
                m["components"].append(cur)
            elif element == "intent-filter" and cur:
                cur["filter"] = True
            elif element == "queries":
                cur = None  # <queries><intent> (template Flutter) bukan milik komponen terakhir
            continue
        a = RE_ATTR.match(line)
        if a:
            apply_attr(m, cur, element, a.group(1), a.group(2))
    return m


def apply_attr(m, cur, element, name, raw):
    if element == "uses-sdk" and name == "targetSdkVersion":
        h = RE_HEX.search(raw)
        m["targetSdk"] = int(h.group(1), HEX_BASE) if h else 0
    elif element == "application" and name in APP_ATTRS:
        m[APP_ATTRS[name]] = attr_bool(raw)
    elif cur is not None:
        apply_component_attr(cur, element, name, raw)


def apply_component_attr(cur, element, name, raw):
    if element in COMPONENTS and name == "name":
        cur["name"] = attr_str(raw)
    elif element in COMPONENTS and name in PERMISSION_ATTRS:
        cur[name] = attr_str(raw)
    elif element in COMPONENTS and name == "exported":
        cur["exported"] = attr_bool(raw)
    elif element in ("action", "category") and name == "name":
        cur["launcher"] |= attr_str(raw) in LAUNCHER_NAMES


def protected(c):
    """Dilindungi permission; provider dengan readPermission saja masih bisa ditulis app lain (dan sebaliknya)."""
    return bool(c["permission"] or (c["readPermission"] and c["writePermission"]))


def open_components(m):
    out = []
    for c in m["components"]:
        implicit = c["exported"] is None and c["filter"] and m["targetSdk"] < IMPLICIT_EXPORT_SDK
        exported = c["exported"] in (True, RESOURCE_REF) or implicit  # nilai resource: anggap terbuka
        if exported and not protected(c) and not c["launcher"]:
            out.append(c)
    return out


def issue(severity, title, evidence, recommendation, steps):
    return {"severity": severity, "title": title, "evidence": evidence, "recommendation": recommendation, "steps": steps}


def manifest_issues(m):
    out = []
    unresolved = [k for k in ("debuggable", "cleartext") if m[k] == RESOURCE_REF]
    if unresolved:
        out.append(issue("info", "Atribut keamanan manifest memakai nilai resource, tidak bisa dipastikan otomatis",
                         "Nilai dari @bool/...: " + ", ".join(unresolved),
                         "Pastikan nilai resource tersebut false di build rilis.",
                         ["aapt dump resources app.apk", "Cari nilai bool yang dirujuk atribut tersebut"]))
    if m["debuggable"] is True:
        out.append(issue("high", "APK bisa di-debug (android:debuggable=true)",
                         "Manifest: android:debuggable=true. Data app bisa dibaca dan diubah lewat adb run-as tanpa root.",
                         "Pastikan build rilis/produksi debuggable=false. Abaikan hanya bila APK ini sengaja build debug/profile untuk testing.",
                         ["aapt dump xmltree app.apk AndroidManifest.xml", "Cari android:debuggable pada elemen application"]))
    if m["allowBackup"] is not False:
        out.append(issue("medium", "Backup data app diizinkan (android:allowBackup)",
                         "allowBackup tidak diset false: data app (termasuk token login) bisa ikut backup/transfer device.",
                         'Set android:allowBackup="false" atau batasi isi backup dengan dataExtractionRules/fullBackupContent.',
                         ["Cek atribut android:allowBackup pada elemen application di manifest"]))
    if m["cleartext"] is True:
        out.append(issue("medium", "App mengizinkan koneksi HTTP tanpa enkripsi", "Manifest: android:usesCleartextTraffic=true.",
                         "Matikan cleartext traffic dan pakai HTTPS saja; bila perlu pengecualian, batasi per domain lewat networkSecurityConfig.",
                         ["Cek android:usesCleartextTraffic pada elemen application"]))
    return out + component_issues(open_components(m))


def component_issues(opened):
    """Komponen exported tanpa permission: milik app = medium; bawaan library (LIB_KOMPONEN) = info. Judul library
    memakai kata judul app agar uji ulang sesi lama (sebelum dipisah) tetap mencocokkannya (regresi.skor)."""
    out = []
    lib = [c for c in opened if c["name"].startswith(LIB_KOMPONEN)]
    app = [c for c in opened if c not in lib]
    if app:
        out.append(issue("medium", f"{len(app)} komponen app bisa dibuka app lain tanpa izin",
                         "Exported tanpa android:permission: " + "; ".join(f"{c['kind']} {c['name']}" for c in app),
                         'Set android:exported="false" bila tidak perlu dipanggil app lain, atau lindungi dengan permission '
                         "dan validasi data intent.",
                         ["Cek android:exported dan android:permission tiap activity/service/receiver/provider"]))
    if lib:
        out.append(issue("info", f"{len(lib)} komponen bawaan library bisa dibuka app lain tanpa izin "
                                 "(Firebase/Google Play services)",
                         "Exported tanpa android:permission: " + "; ".join(f"{c['kind']} {c['name']}" for c in lib),
                         "Umumnya bawaan library (mis. redirect login Firebase Auth), bukan kode app. Cukup pastikan "
                         "versi library terbaru.", ["aapt dump xmltree app.apk AndroidManifest.xml"]))
    return out


# ---------- secret tertanam ----------

HTTP_KIND = "Endpoint HTTP tanpa enkripsi"
SECRET_PATTERNS = [
    ("Kunci privat (private key)", "high", rb"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    ("AWS access key", "high", rb"AKIA[0-9A-Z]{16}"),
    ("Token GitHub", "high", rb"gh[pousr]_[A-Za-z0-9]{36}"),
    ("Token Slack", "high", rb"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("JWT/token tertanam", "medium", rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Google API key", "info", rb"AIza[0-9A-Za-z_-]{35}"),
    (HTTP_KIND, "low", rb"http://([A-Za-z0-9.-]+)(:\d{1,5})?"),
]
# Namespace XML/schema dan URL dokumentasi library: bukan server app (dicocokkan per akhiran host).
HTTP_IGNORED = ("android.com", "w3.org", "adobe.com", "xmlpull.org", "apache.org", "microsoft.com", "purl.org",
                "xml.org", "xmlsoap.org", "apple.com", "json-schema.org", "example.com", "unicode.org", "google.com",
                "goo.gl", "g.co", "github.com", "openssl.org", "mozilla.org", "ietf.org", "whatwg.org", "semver.org",
                "sourceforge.net", "caltech.edu", "attribution.com", "localhost",
                # teks bawaan Dart SDK/Flutter engine (pesan error, lisensi), ada di semua app Flutter
                "dartbug.com", "dart.dev", "dartlang.org", "flutter.dev", "flutter.io", "pub.dev", "wikipedia.org",
                "creativecommons.org", "sil.org", "gnu.org", "fsf.org", "opensource.org")
HTTP_LIB_DEFAULTS = {"http://10.0.2.2:8969"}  # Sentry Spotlight (sentry-android), ikut di semua app ber-Sentry
RE_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
OCTET_MAX = 255
SKIP_EXT = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".ttf", ".otf", ".mp3", ".ogg", ".wav", ".mp4"}
BYTES_PER_MB = 1 << 20
MAX_ENTRY = 64 * BYTES_PER_MB  # file lebih besar (mis. kernel_blob.bin) dipindai per potongan sebesar ini
CHUNK_OVERLAP = 4096  # secret/URL yang terbelah di batas potongan tetap utuh di potongan berikutnya
MAX_TOTAL_MB = 1024  # zip bomb: total isi yang dibaca dibatasi 1 GB
MAX_TOTAL = MAX_TOTAL_MB * BYTES_PER_MB
MAX_PER_KIND = 5
MASK_KEEP = 6
ZIP_ERRORS = (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, OSError, EOFError)


def mask(value, kind):
    """Secret disamarkan 6 karakter + ***; URL tetap utuh (perlu untuk perbaikan)."""
    return value if kind == HTTP_KIND or len(value) <= MASK_KEEP else value[:MASK_KEEP] + "***"


def valid_ipv4(host):
    return bool(RE_IPV4.fullmatch(host)) and all(int(o) <= OCTET_MAX for o in host.split("."))


def http_server(m):
    """'http://host[:port]' bila match mengarah ke server; None untuk namespace, dokumentasi, atau potongan string."""
    host = m.group(1).decode("latin-1").strip(".")
    labels = host.split(".")
    if valid_ipv4(host):
        ok = not host.startswith(("127.", "0."))
    else:
        # huruf besar = nama kelas/konstanta Java (javax.xml.XMLConstants), bukan host di kode app
        ok = (host.islower() and len(labels) >= 2 + (labels[0] == "www") and labels[-1].isalpha()
              and not any(host == d or host.endswith("." + d) for d in HTTP_IGNORED))
    url = "http://" + host + (m.group(2) or b"").decode()
    return url if ok and url not in HTTP_LIB_DEFAULTS else None


def find_secrets(name, data, terpotong=False):
    """Secret unik per jenis di satu file (maks MAX_PER_KIND); `raw` = nilai asli untuk dedup, tidak ditampilkan.
    terpotong = masih ada potongan berikutnya (potongan()): match yang menyentuh ujung data (bisa terbelah) atau
    mulai di CHUNK_OVERLAP byte terakhir (mis. `http://host` tanpa `:port` yang terpotong) dilewati, karena dipindai
    utuh di awal potongan berikutnya."""
    out = []
    for kind, sev, pat in SECRET_PATTERNS:
        if kind == HTTP_KIND and (name.endswith((".proto", ".h")) or name.startswith("META-INF/")
                                  or "Flutter.framework/" in name):
            continue  # lisensi/dokumentasi library dan engine Flutter iOS, bukan kode app
        out += [{"kind": kind, "severity": sev, "file": name, "value": mask(v, kind), "raw": v}
                for v in nilai_unik(kind, pat, data, terpotong)]
    return out


def nilai_unik(kind, pat, data, terpotong):
    """Nilai unik satu jenis secret (maks MAX_PER_KIND); match di ujung potongan yang belum terakhir dilewati."""
    seen, ujung = [], len(data) - CHUNK_OVERLAP
    for m in re.finditer(pat, data):
        if terpotong and (m.end() == len(data) or m.start() >= ujung):
            continue
        v = http_server(m) if kind == HTTP_KIND else m.group(0).decode("latin-1")
        if v is not None and v not in seen:
            seen.append(v)
        if len(seen) >= MAX_PER_KIND:
            break
    return seen


def potongan(f):
    """(isi, terpotong) per potongan MAX_ENTRY (+ CHUNK_OVERLAP byte potongan sebelumnya): file besar tetap dipindai
    tanpa dimuat utuh ke memori. terpotong = masih ada potongan berikutnya (f.peek tidak memajukan posisi baca)."""
    sisa = b""
    while data := f.read(MAX_ENTRY):
        yield sisa + data, bool(f.peek(1))
        sisa = data[-CHUNK_OVERLAP:]


def apk_entries(z):
    """(nama, isi, terpotong) entri APK yang perlu dicek, file besar per potongan (potongan()); berhenti
    (None, None, False) bila total melebihi MAX_TOTAL. File besar (> MAX_ENTRY, mis. model ML/aset game) dipindai
    terakhir: batas total tidak habis sebelum classes.dex dan libapp.so (tempat key biasanya) terbaca."""
    total = 0
    for info in sorted(z.infolist(), key=lambda i: i.file_size > MAX_ENTRY):
        if Path(info.filename).suffix.lower() in SKIP_EXT:
            continue
        total += info.file_size
        if total > MAX_TOTAL:
            yield None, None, False
            return
        with z.open(info) as f:
            yield from ((info.filename, data, terpotong) for data, terpotong in potongan(f))


def scan_apk(apk):
    """(secret unik per jenis, terpotong?) dari isi APK."""
    found, truncated = {}, False
    try:
        with zipfile.ZipFile(apk) as z:
            for name, data, terpotong in apk_entries(z):
                if name is None:
                    truncated = True
                    break
                for s in find_secrets(name, data, terpotong):
                    found.setdefault((s["kind"], s.pop("raw")), s)
    except ZIP_ERRORS as e:
        raise Gagal(f"APK tidak bisa dibaca sebagai zip ({e}); cek file APK") from None
    return limit_per_kind(found), truncated


def limit_per_kind(found):
    per_kind, out = {}, []
    for key in sorted(found):
        s = found[key]
        if per_kind.get(s["kind"], 0) < MAX_PER_KIND:
            per_kind[s["kind"]] = per_kind.get(s["kind"], 0) + 1
            out.append(s)
    return out


def secret_issues(secrets, wadah=WADAH_APK):
    by_kind = {}
    for s in secrets:
        by_kind.setdefault(s["kind"], []).append(s)
    out = []
    for kind, items in by_kind.items():
        sev = items[0]["severity"]
        if kind == HTTP_KIND:
            advice = "Pakai HTTPS untuk endpoint ini. Bila bukan server yang dipanggil app (mis. teks dokumentasi library), abaikan."
        elif sev == "info":
            advice = ("Wajar untuk app Firebase, tetapi pastikan key dibatasi (application restriction + API restriction) "
                      "di Google Cloud Console.")
        else:
            advice = (f"Jangan simpan secret di app: pindahkan ke server dan ganti (rotate) nilai yang terlanjur ada di "
                      f"{wadah}.")
        out.append(issue(sev, f"{kind} ditemukan di dalam {wadah}", "; ".join(f"{s['value']} ({s['file']})" for s in items),
                         advice, [f"Ekstrak {wadah} (unzip) lalu cari nilai di file yang disebut"]))
    return out


# ---------- runtime: penyimpanan, log, FLAG_SECURE ----------

RE_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(?i:bearer\s+[A-Za-z0-9._-]{20,})")
DARK_LUMA = 8


def has_password(text, password):
    """Password ada di teks: aturan yang sama dengan masking (password pendek harus berdiri sendiri),
    juga bentuk ter-escape XML/HTML seperti di shared_prefs (&amp; &lt; &quot; ...)."""
    return bool(password) and any(mask_password(text, pw) != text for pw in {password, escape(password)})


PENYIMPANAN_ANDROID = {
    "tempat": "shared_preferences", "langkah": ["Login di app", "adb shell run-as <package> cat shared_prefs/*.xml"],
    "saran_password": "Jangan simpan password. Simpan token saja di penyimpanan terenkripsi "
                      "(flutter_secure_storage / Android Keystore).",
    "saran_token": "Simpan token di flutter_secure_storage (Android Keystore), bukan SharedPreferences biasa."}


def storage_issues(prefs, password, readable, penyimpanan=None):
    """penyimpanan = nama tempat simpan, penyimpanan aman, dan langkah cek ulang per platform (default Android;
    ios.py memberi NSUserDefaults/Keychain)."""
    if not readable:
        return []
    p = penyimpanan or PENYIMPANAN_ANDROID
    tempat, steps = p["tempat"], list(p["langkah"])  # salinan: temuan tidak berbagi list konstanta modul
    out = []
    if has_password(prefs, password):
        out.append(issue("high", "Password akun tersimpan polos di penyimpanan app",
                         f"Password akun uji ditemukan apa adanya di {tempat} (nilai tidak ditampilkan).",
                         p["saran_password"], steps))
    if RE_TOKEN.search(prefs):
        out.append(issue("medium", f"Token login tersimpan polos di {tempat}",
                         f"Ditemukan token berformat JWT/Bearer di {tempat} tanpa enkripsi.",
                         p["saran_token"], steps))
    return out


def log_issues(app_log, password):
    out = []
    if has_password(app_log, password):
        out.append(issue("high", "Password akun tercetak di log HP", "Password akun uji muncul di logcat (nilai tidak ditampilkan).",
                         "Hapus print/log body request login; nonaktifkan logging request di build rilis.",
                         ["Login di app", "adb logcat -d, cari baris flutter/package app"]))
    if RE_TOKEN.search(app_log):
        out.append(issue("medium", "Token login tercetak di log HP",
                         "Token berformat JWT/Bearer muncul di logcat app; siapa pun dengan akses log/adb bisa membacanya.",
                         "Matikan log interceptor (mis. Dio LogInterceptor/print header) di build rilis, atau samarkan header Authorization.",
                         ["Login lalu buka beberapa layar", "adb logcat -d, cari 'Bearer' atau 'eyJ'"]))
    return out


RE_LOG_PID = re.compile(r"^\w/[^(]*\(\s*(\d+)\)")  # format `logcat -v brief`: I/flutter ( 1234): ...


def app_log_lines(logcat, pkg, running_pids=()):
    """Baris log milik app: menyebut package, atau baris flutter dari PID app (bukan app Flutter lain)."""
    pids = set(running_pids) | set(re.findall(rf"Start proc (\d+):{re.escape(pkg)}(?=[/:])", logcat))  # termasuk proses a.b:remote
    own = re.compile(rf"(?<![\w.]){re.escape(pkg)}(?!\.?\w)")  # a.b dan "a.b.", bukan a.b.other
    out = []
    for line in logcat.splitlines():
        m = RE_LOG_PID.match(line)
        if own.search(line) or ("/flutter" in line and m and m.group(1) in pids):
            out.append(line)
    return "\n".join(out)


CHUNK_HEAD = struct.Struct(">I4s")  # panjang + tipe chunk PNG
CHUNK_CRC_LEN = 4
IHDR = struct.Struct(">IIBB")  # lebar, tinggi, bit depth, color type
PNG_DEPTH = 8
PNG_BPP = {2: 3, 6: 4}  # color type RGB / RGBA -> byte per piksel
RGB_CHANNELS = 3
BYTE_MASK = 0xFF
FILTER_SUB, FILTER_UP, FILTER_AVERAGE, FILTER_PAETH = 1, 2, 3, 4


def png_chunks(png):
    """(tipe, isi) tiap chunk PNG; ValueError bila bukan PNG."""
    if not png.startswith(PNG_MAGIC):
        raise ValueError("bukan PNG")
    pos = len(PNG_MAGIC)
    while pos < len(png):
        size, kind = CHUNK_HEAD.unpack(png[pos:pos + CHUNK_HEAD.size])
        start = pos + CHUNK_HEAD.size
        yield kind, png[start:start + size]
        if kind == b"IEND":
            return
        pos = start + size + CHUNK_CRC_LEN


def png_mean_luma(png, step=16):
    """Kecerahan rata-rata 0-255 dari PNG 8-bit RGB/RGBA (format screencap)."""
    ihdr, idat = None, b""
    for kind, body in png_chunks(png):
        if kind == b"IHDR":
            ihdr = IHDR.unpack(body[:IHDR.size])
        elif kind == b"IDAT":
            idat += body
    w, h, depth, ctype = ihdr
    if depth != PNG_DEPTH or ctype not in PNG_BPP:
        raise ValueError("format PNG tidak didukung")
    bpp = PNG_BPP[ctype]
    rows = unfilter(zlib.decompress(idat), w * bpp, h, bpp)
    lumas = [sum(rows[y][x * bpp:x * bpp + RGB_CHANNELS]) // RGB_CHANNELS
             for y in range(0, h, step) for x in range(0, w, step)]
    return sum(lumas) // len(lumas) if lumas else 0


def paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    return a if pa <= pb and pa <= pc else b if pb <= pc else c


def predict(ftype, a, b, c):
    """Nilai prediksi filter PNG: a = kiri, b = atas, c = kiri-atas; filter None = 0."""
    if ftype == FILTER_SUB:
        return a
    if ftype == FILTER_UP:
        return b
    if ftype == FILTER_AVERAGE:
        return (a + b) // 2
    if ftype == FILTER_PAETH:
        return paeth(a, b, c)
    return 0


def unfilter(raw, stride, h, bpp):
    if len(raw) < h * (stride + 1):
        raise ValueError("data gambar PNG terpotong")
    rows, prev, pos = [], bytearray(stride), 0
    for _ in range(h):
        ftype, line = raw[pos], bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        for i in range(stride):
            a, c = (line[i - bpp], prev[i - bpp]) if i >= bpp else (0, 0)
            line[i] = (line[i] + predict(ftype, a, prev[i], c)) & BYTE_MASK
        rows.append(line)
        prev = line
    return rows


def screenshot_issues(png):
    try:
        if png_mean_luma(png) < DARK_LUMA:
            return []
    except (ValueError, zlib.error, struct.error, TypeError):
        return []
    return [issue("low", "Layar app bisa di-screenshot dan terlihat di daftar app terbaru",
                  "Screenshot layar app berhasil diambil (tidak hitam): FLAG_SECURE tidak dipakai.",
                  "Pasang FLAG_SECURE di layar sensitif (login, data pribadi, nomor dokumen), mis. lewat package secure_application.",
                  ["Buka layar login", "adb exec-out screencap -p > layar.png"])]


# ---------- alur ----------

def static_issues(apk):
    tree = run([aapt_path(), "dump", "xmltree", str(apk), "AndroidManifest.xml"]).decode("utf-8", "replace")
    secrets, truncated = scan_apk(apk)
    out = manifest_issues(parse_manifest(tree)) + secret_issues(secrets)
    if truncated:
        out.append(issue("info", f"Cek secret berhenti di {MAX_TOTAL_MB} MB isi APK",
                         "Isi APK setelah diekstrak lebih besar dari batas; file sisanya tidak dicek.",
                         "Cek manual file besar di APK (unzip) bila perlu.", ["unzip -l app.apk"]))
    return out


def runtime_issues(sesi):
    dev = sesi.device()
    password = sesi.account().get("password", "")
    pkg = shlex.quote(sesi.pkg)
    prefs = dev.shell(f"run-as {pkg} sh -c 'cat shared_prefs/*.xml'", check=False)
    out = storage_issues(prefs, password, "<map" in prefs)
    logcat = dev.run("logcat", "-d", "-v", "brief", check=False).decode("utf-8", "replace")
    pids = dev.shell(f"pidof {pkg}", check=False).split()
    out += log_issues(app_log_lines(logcat, sesi.pkg, pids), password)
    first = sesi.shot_path("000-buka")
    if first.exists():
        out += screenshot_issues(first.read_bytes())
    return out


def cli(argv):
    p = argparse.ArgumentParser(prog="security_audit.py")
    p.add_argument("--statis", metavar="APK", help="hanya cek file APK, tanpa HP")
    a = p.parse_args(argv)
    if a.statis:
        print(json.dumps(static_issues(a.statis), indent=2, ensure_ascii=False))
        return
    jadi_platform(PLATFORM_ANDROID)
    sesi = sesi_android()
    simpan_audit(sesi, static_issues(sesi.data["apk"]) + runtime_issues(sesi))


def simpan_audit(sesi, issues):
    """Tulis <sesi>/audit.json (password akun uji disamarkan) dan cetak ringkasannya; dipakai juga oleh ios.py."""
    text = json.dumps({"waktu": now_wib().isoformat(timespec="seconds"), "issues": issues}, indent=2, ensure_ascii=False)
    pw = sesi.account().get("password", "")
    for form in (pw, json.dumps(pw, ensure_ascii=False)[1:-1]):  # bentuk asli dan ter-escape JSON (" dan \\)
        text = mask_password(text, form)
    (sesi.dir / "audit.json").write_text(text, "utf-8")  # sabuk pengaman: password tidak pernah ditulis
    sesi.log(f"audit keamanan: {len(issues)} temuan")
    for i in issues:
        print(f"[{i['severity']}] {i['title']}")
    print(f"{len(issues)} temuan audit -> {sesi.dir / 'audit.json'}")


if __name__ == "__main__":
    sys.exit(main(cli))
