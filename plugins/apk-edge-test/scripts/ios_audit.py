"""Audit keamanan statis dan penyimpanan app iOS untuk ios.py (Info.plist, entitlement, secret, NSUserDefaults)."""
import plistlib
import re
from pathlib import Path
from xml.parsers.expat import ExpatError

import security_audit as audit
from common import Gagal

PLIST_ERRORS = (OSError, plistlib.InvalidFileException, ValueError, ExpatError)  # ExpatError: plist XML rusak
RE_PLIST_XML = re.compile(rb"<\?xml.*?</plist>", re.S)  # plist di dalam embedded.mobileprovision (CMS)
WADAH = "app iOS"  # sebutan file yang diaudit di judul temuan
PENYIMPANAN_IOS = {"tempat": "NSUserDefaults",
                   "saran_password": "Jangan simpan password. Simpan token saja di Keychain (flutter_secure_storage di iOS).",
                   "saran_token": "Simpan token di Keychain (flutter_secure_storage di iOS), bukan NSUserDefaults biasa.",
                   "langkah": ["Login di app", "xcrun simctl get_app_container booted <bundle> data",
                               "plutil -p <container>/Library/Preferences/<bundle>.plist"]}


def baca_plist(app):
    try:
        with open(Path(app) / "Info.plist", "rb") as f:
            p = plistlib.load(f)
    except PLIST_ERRORS as e:
        raise Gagal(f"Info.plist tidak terbaca di {app}: {e}") from None
    if not isinstance(p, dict):
        raise Gagal(f"Info.plist di {app} bukan dictionary; bukan bundle app yang wajar")
    return p


def dict_atau_kosong(v):
    """Nilai Info.plist yang seharusnya dict; tipe lain (plist rusak/aneh) dianggap kosong, bukan traceback."""
    return v if isinstance(v, dict) else {}


def daftar(v):
    """Nilai plist yang seharusnya array; string tunggal dianggap satu item (bukan diurai per huruf)."""
    if isinstance(v, str):
        return [v]
    return v if isinstance(v, list) else []


def ats_issues(p):
    ats = dict_atau_kosong(p.get("NSAppTransportSecurity"))
    out = []
    if ats.get("NSAllowsArbitraryLoads"):
        out.append(audit.issue("medium", "App Transport Security dimatikan (NSAllowsArbitraryLoads=true)",
                               "Info.plist: NSAppTransportSecurity > NSAllowsArbitraryLoads = true. App boleh memakai HTTP tanpa enkripsi.",
                               "Hapus NSAllowsArbitraryLoads; bila perlu HTTP untuk domain tertentu, pakai NSExceptionDomains.",
                               ["plutil -p App.app/Info.plist", "Cari NSAppTransportSecurity"]))
    http = [d for d, v in dict_atau_kosong(ats.get("NSExceptionDomains")).items()
            if dict_atau_kosong(v).get("NSExceptionAllowsInsecureHTTPLoads")]
    if http:
        out.append(audit.issue("low", "Domain dikecualikan dari HTTPS", ", ".join(sorted(http)),
                               "Pastikan domain itu memang tidak bisa HTTPS; kecualikan seminimal mungkin.",
                               ["plutil -p App.app/Info.plist", "Cari NSExceptionDomains"]))
    return out


def scheme_issues(p):
    tipe = p.get("CFBundleURLTypes")
    schemes = sorted({str(s) for t in (tipe if isinstance(tipe, list) else [])
                      for s in daftar(dict_atau_kosong(t).get("CFBundleURLSchemes"))})
    if not schemes:
        return []
    return [audit.issue("info", "URL scheme terdaftar (deep link bisa dipanggil app lain)", ", ".join(schemes),
                        "Validasi semua parameter deep link dan jangan jalankan aksi sensitif tanpa konfirmasi user.",
                        ["plutil -p App.app/Info.plist", "Cari CFBundleURLTypes"])]


def entitlement_issues(app):
    """get-task-allow (app bisa di-debug) dari embedded.mobileprovision: hanya ada di build iPhone fisik (.ipa)."""
    prov = Path(app) / "embedded.mobileprovision"
    try:
        m = RE_PLIST_XML.search(prov.read_bytes()) if prov.is_file() else None
    except OSError:  # tidak terbaca: dilewati seperti profil tanpa entitlement
        return []
    if not m:
        return []
    try:
        ent = dict_atau_kosong(dict_atau_kosong(plistlib.loads(m.group(0))).get("Entitlements"))
    except PLIST_ERRORS:
        return []
    if not ent.get("get-task-allow"):
        return []
    return [audit.issue("high", "App bisa di-debug (get-task-allow=true)",
                        "embedded.mobileprovision: Entitlements > get-task-allow = true (profil development).",
                        "Build rilis/TestFlight/App Store harus memakai profil distribusi (get-task-allow=false).",
                        ["unzip App.ipa", "security cms -D -i Payload/App.app/embedded.mobileprovision | grep -A1 get-task-allow"])]


def file_app(app):
    """(path, ukuran) file di .app yang perlu dicek secret (symlink dilewati: bisa menunjuk ke luar app); file besar
    (> MAX_ENTRY) terakhir, seperti apk_entries."""
    out = []
    for p in sorted(Path(app).rglob("*")):
        try:
            if not p.is_symlink() and p.is_file() and p.suffix.lower() not in audit.SKIP_EXT:
                out.append((p, p.stat().st_size))
        except OSError:  # terhapus saat dipindai: dilewati
            continue
    return sorted(out, key=lambda ps: ps[1] > audit.MAX_ENTRY)


def isi_app(app):
    """(nama relatif, isi, terpotong) file di .app yang perlu dicek secret, file besar (kernel_blob.bin) per potongan
    (audit.potongan); (None, None, False) lalu berhenti bila total melebihi batas yang sama seperti APK. Nama memakai
    `/` di semua OS (pengecualian `Flutter.framework/` di find_secrets)."""
    total = 0
    for p, size in file_app(app):
        if total + size > audit.MAX_TOTAL:  # dicek sebelum dibaca: file yang melewati batas tidak dimuat
            yield None, None, False
            return
        total += size
        try:
            with p.open("rb") as f:
                yield from ((p.relative_to(app).as_posix(), data, terpotong) for data, terpotong in audit.potongan(f))
        except OSError:  # izin ditolak: dilewati, audit tetap jalan
            continue


def secret_app(app):
    found, out = {}, []
    for name, data, terpotong in isi_app(app):
        if name is None:
            out.append(audit.issue("info", f"Cek secret berhenti di {audit.MAX_TOTAL_MB} MB isi app",
                                   "Isi app lebih besar dari batas; file sisanya tidak dicek.",
                                   "Cek manual file besar di app bila perlu.", ["du -sh App.app/*"]))
            break
        for s in audit.find_secrets(name, data, terpotong):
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
    if not isinstance(prefs, dict):  # plist rusak/diubah manual: bukan NSUserDefaults
        return []
    teks = "\n".join(f"{k}={v}" for k, v in prefs.items())  # nilai apa adanya (tanpa escape JSON) agar password cocok
    return audit.storage_issues(teks, sesi.account().get("password", ""), True, PENYIMPANAN_IOS)
