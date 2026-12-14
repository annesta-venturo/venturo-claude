#!/usr/bin/env python3
"""Jembatan scan iOS statis → skema laporan flutterscan (satu format, satu skor).

iOS pakai mesin statis Rifki (scripts/ios/: Info.plist, entitlements, Mach-O, string Dart,
pola secret), lalu TEMUANNYA dipetakan ke `Findings` milik engine ini (severity + skor + render
yang sama dengan scan APK). Keputusan desain, bukan salin format.

Batas yang disengaja (jembatan minimal, keputusan 14 Des):
- Belum ada vektor CVSS v4.0 untuk aturan iOS: severity dipakai apa adanya dari mesin iOS,
  skor tetap dari `compute_score` (penalti severity × keyakinan). CVSS penuh menyusul setelah
  Rifki bisa uji di Mac dengan IPA nyata.
- iOS TIDAK diuji dengan IPA nyata di mesin ini (Linux, tanpa Mac/IPA). Yang terbukti: import,
  selfcheck, dan pemetaan temuan → laporan. Verifikasi pakai IPA asli = Rifki di Mac.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from findings import SEV_PENALTY, Findings, compute_score  # noqa: E402
from ios.common import Finding, ScanSummary  # noqa: E402
from ios.ios_scanner import scan_ipa  # noqa: E402

# Mesin iOS pakai HIGH/MEDIUM/LOW/INFO; engine ini pakai huruf kecil + level critical.
SEV_MAP = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"}

# Keyakinan: fakta pasti dari Info.plist/entitlements/berkas terkemas = confirmed; selain itu
# (pola string, simbol Mach-O, heuristik) = suspected → penalti skor ditimbang lebih ringan.
CONFIRMED_IOS_RULES = frozenset({
    "IOS-GET-TASK-ALLOW", "IOS-MINOS-OLD", "IOS-ATS-ARBITRARY-LOADS",
    "IOS-ATS-WEB-ARBITRARY-LOADS", "IOS-ATS-EXCEPTIONS", "IOS-FILE-SHARING-ENABLED",
    "IOS-URL-SCHEMES", "FLUTTER-ENV-FILE", "IOS-INVALID-IPA",
})


def _to_findings(summary: ScanSummary) -> Findings:
    """Petakan tiap Finding mesin iOS ke skema Findings engine ini."""
    F = Findings()
    for f in summary.findings:
        sev = SEV_MAP.get((f.severity or "").upper(), "info")
        conf = "confirmed" if f.rule_id in CONFIRMED_IOS_RULES else "suspected"
        F.add(
            source="ios-static",
            severity=sev,
            confidence=conf,
            category=f.masvs,             # "MASVS-NETWORK" dll; render bikin tautan bila dikenal
            title=f.title,
            location=f.location,
            evidence=f.evidence,
            remediation=f.recommendation,
            why=f.description or None,    # penjelasan "kenapa" → baris why
            detail=f.code_snippet or None,  # cuplikan mentah → blok "Detail mentah (tool)"
            rule_id=f.rule_id,
        )
    return F


def _report(summary: ScanSummary) -> dict:
    """Laporan berbentuk sama dengan build() APK supaya render.render() memakainya apa adanya."""
    F = _to_findings(summary)
    in_scope = bool(summary.is_flutter)   # IPA bukan Flutter → di luar cakupan (tak diberi skor)
    score = compute_score(F.items, in_scope)
    counts = {s: sum(1 for x in F.items if x["severity"] == s and not x.get("positive"))
              for s in SEV_PENALTY}
    meta = summary.metadata or {}
    min_os = meta.get("MinimumOSVersion")
    hosts = [h.split("//", 1)[-1].split("/", 1)[0] for h in summary.discovered_urls[:12]]
    return {
        "tool": "flutterscan", "schema": "0.1-ios",
        "target": {
            "app_name": summary.app_name or summary.package_name or "IPA",
            "package": summary.package_name or None,
            "version_name": summary.version or None,
            "flutter": in_scope,
            "platform": "ios",
            "platform_label": "Flutter (iOS IPA)" if in_scope else "iOS (bukan Flutter)",
            "sdk_label": f"MinimumOSVersion {min_os}" if min_os else "iOS",
        },
        "scan": {
            "static_tools": summary.tools_used,
            "timestamp": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        },
        "summary": {"score": score, "in_scope": in_scope, "counts": counts,
                    "good": 0, "rasp": False, "rasp_signals": []},
        # host backend saja; jalur sengaja tak ditulis (searah laporan APK: jangan jadi peta serangan)
        "endpoints": {"hosts": sorted(set(h for h in hosts if h)), "path_count": 0},
        "findings": F.items,
    }


def scan(ipa_path: Path | str) -> dict:
    """Scan satu IPA → laporan (dict) siap di-render / dijadikan JSON."""
    return _report(scan_ipa(Path(ipa_path)))


def _selfcheck() -> None:
    """Tanpa IPA: ScanSummary sintetik → pemetaan → skor → render. Membuktikan jembatan jalan."""
    import render as rnd

    s = ScanSummary(platform="ios", target_path="x.ipa", package_name="com.x.app",
                    app_name="Contoh App", version="1.2.0 (5)", is_flutter=True,
                    tools_used=["plistlib (built-in)", "macho-python (built-in)"],
                    metadata={"MinimumOSVersion": "12.0"},
                    discovered_urls=["https://api.contoh.id/v1/login"])
    s.findings = [
        Finding("IOS-ATS-ARBITRARY-LOADS", "ATS dinonaktifkan", "HIGH", "MASVS-NETWORK",
                "Info.plist", "Koneksi HTTP ke semua domain diizinkan.",
                evidence="NSAllowsArbitraryLoads = true", recommendation="Set false, wajibkan HTTPS.",
                code_snippet="<key>NSAllowsArbitraryLoads</key>\n<true/>"),
        Finding("IOS-NATIVE-SSL-BYPASS", "Bypass validasi TLS di binary native", "HIGH",
                "MASVS-NETWORK", "App", "Selector pengabai sertifikat ditemukan.",
                evidence="setAllowsInvalidSSLCertificates", recommendation="Hapus bypass TLS."),
        Finding("IOS-MINOS-OLD", "MinimumOSVersion rendah", "LOW", "MASVS-PLATFORM",
                "Info.plist", "iOS lama tanpa patch keamanan.", evidence="MinimumOSVersion=12.0",
                recommendation="Naikkan ke iOS 13+."),
        Finding("IOS-URL-SCHEMES", "Custom URL scheme", "INFO", "MASVS-PLATFORM", "Info.plist",
                "Scheme bisa dibajak app lain.", evidence="myapp", recommendation="Pakai Universal Links."),
    ]
    rep = _report(s)

    # pemetaan severity + keyakinan
    sev = {x["rule_id"]: x["severity"] for x in rep["findings"]}
    assert sev == {"IOS-ATS-ARBITRARY-LOADS": "high", "IOS-NATIVE-SSL-BYPASS": "high",
                   "IOS-MINOS-OLD": "low", "IOS-URL-SCHEMES": "info"}, sev
    conf = {x["rule_id"]: x["confidence"] for x in rep["findings"]}
    assert conf["IOS-ATS-ARBITRARY-LOADS"] == "confirmed", "fakta Info.plist = confirmed"
    assert conf["IOS-NATIVE-SSL-BYPASS"] == "suspected", "temuan simbol Mach-O = suspected"
    assert all(x["source"] == "ios-static" for x in rep["findings"]), "sumber iOS harus jujur"
    assert all("cvss" not in x for x in rep["findings"]), "iOS belum pasang CVSS (jembatan minimal)"

    # skor: ada HIGH confirmed → floor <= 70; in_scope; counts konsisten
    assert rep["summary"]["in_scope"] is True
    assert rep["summary"]["score"] is not None and rep["summary"]["score"] <= 70, rep["summary"]
    assert rep["summary"]["counts"]["high"] == 2 and rep["summary"]["counts"]["info"] == 1, rep["summary"]["counts"]

    # render: satu format, meta jujur iOS, tanpa jejak Android
    page = rnd.render(rep)
    import json as _json
    assert "<!doctype html>" in page and "Contoh App" in page
    assert "MinimumOSVersion 12.0" in page and "Flutter (iOS IPA)" in page, "meta iOS harus tampil"
    assert "SDK</span>" not in page or "min ?" not in page, "jangan tampilkan SDK min/target ala Android"
    assert "Kode Dart tidak terbaca" not in page and "Pindai APK build rilis" not in page, "catatan Android jangan muncul"
    assert "NSAllowsArbitraryLoads" in page and "Universal Links" in page
    assert "/v1/login" not in _json.dumps(rep["endpoints"]), "jalur API jangan bocor (host saja)"

    # IPA bukan Flutter → di luar cakupan (tak diberi skor)
    s2 = ScanSummary(platform="ios", target_path="n.ipa", is_flutter=False)
    rep2 = _report(s2)
    assert rep2["summary"]["score"] is None and rep2["summary"]["in_scope"] is False, "non-Flutter IPA = tanpa skor"
    print("ios_bridge selfcheck OK")


if __name__ == "__main__":
    import json
    if sys.argv[1:] == ["--selfcheck"]:
        _selfcheck()
    elif sys.argv[1:]:
        print(json.dumps(scan(sys.argv[1]), indent=1, ensure_ascii=False))
    else:
        print("pakai: ios_bridge.py <app.ipa> | --selfcheck", file=sys.stderr)
