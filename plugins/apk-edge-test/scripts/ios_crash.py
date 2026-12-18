"""Laporan crash app di iOS Simulator (.ips di DiagnosticReports) jadi satu baris berformat waktu logcat."""
import datetime
import json
from pathlib import Path

DIAG_DIR = Path.home() / "Library" / "Logs" / "DiagnosticReports"  # laporan crash app Simulator (.ips)
DIAG_DETIK = 24 * 60 * 60  # laporan crash yang dibaca: diubah dalam 1 hari terakhir
IPS_CRASH = {"309", "109"}  # bug_type laporan crash app (.ips v2 / lama); jenis lain (jetsam, stackshot) bukan crash
MIKRO_PER_MILI = 1000
SIM_DEVICES = "CoreSimulator/Devices/"  # path proses di laporan .ips Simulator memuat .../Devices/<UDID>/...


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
