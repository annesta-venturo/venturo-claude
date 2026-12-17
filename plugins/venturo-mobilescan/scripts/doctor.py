"""mobilescan doctor: tool apa yang ada di mesin -> kemampuan scan apa yang terbuka (mirip `flutter doctor`)."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

PY_VERSION_PARTS = 3   # major.minor.patch di baris doctor
REQUIRED_PY = ("androguard", "lxml", "loguru", "cvss")
MIN_PY = (3, 9)


def _tool_version(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
        return out.splitlines()[0] if out else "?"
    except (OSError, subprocess.SubprocessError):
        return "?"


def check_python() -> tuple[bool, str, str]:
    import importlib.metadata as md
    import importlib.util as iu
    missing = [m for m in REQUIRED_PY if iu.find_spec(m) is None]
    py = ".".join(map(str, sys.version_info[:PY_VERSION_PARTS]))
    if sys.version_info[:2] < MIN_PY or missing:
        why = f"Python {py}" + (f", kurang: {', '.join(missing)}" if missing else " (butuh >= 3.9)")
        return False, why, ('python3 -m venv ~/.venturo/mobilescan-venv && ~/.venturo/mobilescan-venv/bin/pip '
                            'install "androguard==4.1.4" lxml loguru "cvss==3.6"  (path ini dipakai otomatis; lokasi lain: set MOBILESCAN_PY)')
    return True, f"Python {py}, androguard {md.version('androguard')}, lxml, loguru, cvss {md.version('cvss')}", ""


IOS_REQUIRED_PY = ("cvss",)   # severity secret iOS dihitung CVSS; lief opsional
IOS_INSTALL_HINT = ('pasang venv yang sama dengan scan APK: python3 -m venv ~/.venturo/mobilescan-venv && '
                    '~/.venturo/mobilescan-venv/bin/pip install "cvss==3.6"  (lief opsional: pip install "lief>=0.15.0")')


def ios_ready() -> tuple[bool, str, str]:
    """Kemampuan scan IPA: (ok, detail, cara). Tanpa lib cvss, scan error begitu ketemu secret."""
    import importlib.util as iu
    missing = [m for m in IOS_REQUIRED_PY if iu.find_spec(m) is None]
    if missing:
        return False, f"kurang: {', '.join(missing)}", IOS_INSTALL_HINT
    lief_ok = iu.find_spec("lief") is not None
    return (True, "cvss, parser Mach-O bawaan (pure-Python)" + (" + LIEF (lebih teliti)" if lief_ok else ""),
            "" if lief_ok else 'LIEF opsional untuk parsing Mach-O lebih teliti: pip install "lief>=0.15.0"')


def gitleaks_check(gitleaks: Path) -> tuple:
    """(ok, detail, cara) untuk gitleaks + git: ada, cukup baru, dan git tersedia."""
    import gitleaks_run
    gl_ok = gitleaks.is_file()
    gl_old = gitleaks_run.too_old(str(gitleaks)) if gl_ok else None
    if not gl_ok:
        detail = "gitleaks tidak ditemukan"
    else:
        detail = gl_old or f"gitleaks {_tool_version([str(gitleaks), 'version'])}, git"
    if gl_ok and not gl_old:
        return bool(shutil.which("git")), detail, ""
    need = ".".join(map(str, gitleaks_run.MIN_VERSION))
    return False, detail, (f"pasang gitleaks {need} atau lebih baru (brew/paket distro/rilis GitHub); dicari di PATH atau "
                           "MOBILESCAN_GITLEAKS")


def doctor(gitleaks: Path) -> int:
    """Seperti `flutter doctor`: cek tool, tampilkan kemampuan yang terbuka. Exit 1 hanya
    kalau yang WAJIB kurang; tool opsional yang absen cuma menutup kemampuan terkait."""
    checks = [
        ("wajib", "scan APK statik", check_python()),
        ("opsional", "secret di APK + scan kebocoran source/riwayat git", gitleaks_check(gitleaks)),
        ("opsional", "scan IPA iOS statik (Info.plist, entitlements, Mach-O, string Dart)", ios_ready()),
    ]
    print("\nmobilescan doctor")
    for level, unlocks, (ok, detail, hint) in checks:
        print(f"[{'✓' if ok else '✗' if level == 'wajib' else '!'}] {unlocks}  ({level})")
        print(f"    {detail}")
        if hint:
            print(f"    cara: {hint}")
    active = sum(1 for _, _, (ok, _, _) in checks if ok)
    print(f"{active} dari {len(checks)} kemampuan aktif.")
    return 0 if checks[0][2][0] else 1
