"""Helper minimal untuk scan iOS statis.

Pengganti `tool_runners`/`progress` milik plugin lama: HANYA yang dibutuhkan jalur IPA statis.
Sengaja TANPA mobsf/blutter/jadx/semgrep/setup_tools (dynamic/berat, di luar cakupan plugin ini).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from time import monotonic
from typing import Callable, Iterator, List, Optional, Tuple

from .common import Finding, redact_secret

# gitleaks dipakai bareng scan APK/source: env eksplisit menang, selain itu cari di PATH.
GITLEAKS = os.environ.get("FLUTTERSCAN_GITLEAKS") or shutil.which("gitleaks")


class StepProgress:
    """Kirim status dan durasi tiap tahap melalui penulis yang dipilih caller."""

    def __init__(self, emit: Optional[Callable[[str], None]] = None) -> None:
        self.emit = emit

    @contextmanager
    def step(self, label: str) -> Iterator[None]:
        if self.emit is None:
            yield
            return
        self.emit(f"    {label} ...")
        started = monotonic()
        try:
            yield
        finally:
            self.emit(f"    {label} ({monotonic() - started:.2f} dtk)")


# ---------- subprocess + pencari biner ----------
def find_executable(name: str, env_var: Optional[str] = None) -> Optional[str]:
    """Cari biner: env var eksplisit (bila ada) lalu PATH. Tool macOS (otool/codesign)
    hanya ada di Mac; di Linux None → jalur fallback pure-python Mach-O yang dipakai."""
    if env_var and os.environ.get(env_var):
        return os.environ[env_var]
    return shutil.which(name)


def run_cmd(cmd: List[str], timeout: int = 300) -> Tuple[int, str, str]:
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, check=False)
    return proc.returncode, proc.stdout, proc.stderr


# ---------- klasifikasi path Dart (murni, disalin apa adanya) ----------
_CLEAN_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/?=&%-]+$")
_API_PATH_RE = re.compile(
    r"^/(?:api|v\d+|auth|oauth|graphql|webhook|socket\.io|engine\.io|kiosk)(?:/|$|\?)", re.I)
_API_QUERY_RE = re.compile(r"^/[a-zA-Z0-9/_-]{2,80}\?[a-zA-Z_][a-zA-Z0-9_]*=")
_UI_ROUTE_RE = re.compile(r"^/[a-z][a-z0-9_-]{1,50}(?:/[a-z0-9_-]{1,50})*$")
_IGNORE_PATH_PREFIXES = ("/assets/", "/packages/", "/flutter_assets/", "/src/", "/lib/",
                         "/data/", "/tmp/", "/etc/", "/proc/", "/dev/", "/system/",
                         "/usr/", "/envelope/", "/export/")
_IGNORE_PATH_EXTS = (".dart", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".webp", ".json",
                     ".ttf", ".otf", ".so", ".xml", ".html", ".js", ".css", ".ico")


def classify_dart_path(val: str) -> Optional[str]:
    """Klasifikasi string Dart/Mach-O bersih sebagai 'api', 'route', atau None (tolak noise biner)."""
    if not val.startswith("/") or len(val) < 3 or len(val) > 120:
        return None
    if ".." in val or "//" in val or not _CLEAN_PATH_RE.match(val):
        return None
    lower_val = val.lower()
    if lower_val.startswith(_IGNORE_PATH_PREFIXES) or lower_val.endswith(_IGNORE_PATH_EXTS):
        return None
    if _API_PATH_RE.match(val) or _API_QUERY_RE.match(val):
        return "api"
    if _UI_ROUTE_RE.match(val):
        return "route"
    return None


# ---------- gitleaks dir-mode, SELALU --redact (nilai secret tak pernah keluar) ----------
def run_gitleaks(target_dir: Path) -> Tuple[bool, List[Finding], str]:
    """Pindai folder aset IPA yang sudah diekstrak. --redact: gitleaks sendiri tak pernah
    mengeluarkan nilai secret; Finding cuma menyebut jenis aturan + lokasi. Searah dengan
    aturan anti-bocor scan APK/source."""
    if not GITLEAKS or not Path(GITLEAKS).is_file():
        return False, [], "gitleaks tidak terpasang (set FLUTTERSCAN_GITLEAKS atau pasang di PATH)"
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "r.json"
        try:
            rc, _, _ = run_cmd([GITLEAKS, "dir", str(target_dir), "--redact",
                                "-f", "json", "-r", str(report), "--exit-code", "0",
                                "--no-banner", "-l", "error"], timeout=180)
        except subprocess.TimeoutExpired:
            return False, [], "gitleaks timeout"
        except OSError:
            return False, [], "gitleaks tidak dapat dijalankan"
        if rc != 0:
            return False, [], f"gitleaks gagal (exit {rc})"
        try:
            items = json.loads(report.read_text(encoding="utf-8") or "[]")
        except (OSError, ValueError):
            return False, [], "laporan gitleaks tidak dapat dibaca"
        if items is None:
            items = []
        if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
            return False, [], "format laporan gitleaks tidak valid"
    findings: List[Finding] = []
    for item in items:
        rule = str(item.get("RuleID", "secret"))
        try:
            rel = str(Path(str(item.get("File", ""))).resolve().relative_to(target_dir.resolve()))
        except ValueError:
            rel = str(item.get("File", ""))
        line = int(item.get("StartLine", 0) or 0)
        findings.append(Finding(
            rule_id=f"GITLEAKS:{rule}",
            title=f"Potensi Secret Terkemas di IPA ({rule})",
            severity="MEDIUM",   # sementara; severity final dari CVSS di ios_bridge._secret_rating
            masvs="MASVS-STORAGE",
            location=f"{rel}:{line}" if line else rel,
            description="Secret terdeteksi gitleaks di aset yang ikut dibundel ke IPA.",
            evidence=f"{rule} @ {rel}",  # nilai di-redact gitleaks; tak pernah dibaca
            recommendation="Hapus secret dari bundle app dan rotasi kredensial bila sensitif.",
        ))
    return True, findings, f"gitleaks selesai ({len(findings)} temuan)"


# redact_secret dipakai ulang supaya impor ios_scanner lama tetap jalan tanpa tool_runners.
__all__ = ["StepProgress", "find_executable", "run_cmd", "classify_dart_path",
           "run_gitleaks", "redact_secret"]
