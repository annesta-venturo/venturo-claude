"""Susun metadata cakupan untuk laporan iOS dari hasil yang sudah tersedia."""
from __future__ import annotations

from .common import ScanSummary


def _dart_coverage_reason(meta: dict) -> str | None:
    if meta.get("dart_encrypted"):
        return "Biner App.framework/App terenkripsi (FairPlay)."
    if not meta.get("has_App_framework"):
        return "Biner App.framework/App tidak ditemukan."
    if not meta.get("dart_macho_parsed"):
        reason = "Mach-O App.framework/App tidak terbaca oleh parser."
        if meta.get("dart_strings_read"):
            reason += " Hanya string mentah yang diperiksa."
        return reason
    if not meta.get("dart_strings_read"):
        return "String Dart tidak terbaca dari App.framework/App."
    return None


def report_coverage(summary: ScanSummary, *, gitleaks: dict) -> dict:
    meta = summary.metadata
    dart_reason = _dart_coverage_reason(meta)
    parser = meta.get("main_macho_parser")
    macho_reason = None if parser else "Parser tidak dapat membaca Mach-O utama."
    if meta.get("macho_encrypted"):
        macho_reason = "Biner Mach-O utama terenkripsi (FairPlay)."
    entitlements_read = bool(meta.get("entitlements_read"))
    encrypted = meta.get("encrypted_binaries")
    return {
        "code_limited": bool(meta.get("macho_encrypted") or (summary.is_flutter and (dart_reason or macho_reason))),
        "dart": {"ran": dart_reason is None, "reason": dart_reason},
        "macho": {"ran": macho_reason is None, "source": parser, "reason": macho_reason},
        "entitlements": {"ran": entitlements_read, "source": meta.get("entitlements_source"),
                         "reason": None if entitlements_read else "Entitlements dari signature tidak terbaca."},
        "gitleaks": gitleaks,
        **({"encrypted_binaries": encrypted} if encrypted else {}),
    }
