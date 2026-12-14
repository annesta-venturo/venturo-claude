#!/usr/bin/env python3
"""Jembatan scan iOS statis → skema laporan flutterscan (satu format, satu skor).

iOS pakai mesin statis Rifki (scripts/ios/: Info.plist, entitlements, Mach-O, string Dart,
pola secret), lalu TEMUANNYA dipetakan ke `Findings` milik engine ini (severity + skor + render
yang sama dengan scan APK). Keputusan desain, bukan salin format.

Batas yang disengaja (jembatan minimal, keputusan 14 Des):
- Temuan SECRET iOS sudah pakai CVSS v4.0 yang sama dengan Android (lihat SECRET_CVSS).
  Aturan iOS lain (ATS, Mach-O, entitlements, dst) belum punya vektor CVSS: severity dipakai apa
  adanya dari mesin iOS. CVSS untuk aturan itu menyusul setelah diuji di Mac dengan IPA nyata.
- iOS TIDAK diuji dengan IPA nyata di mesin ini (Linux, tanpa Mac/IPA). Yang terbukti: import,
  selfcheck, dan pemetaan temuan → laporan. Verifikasi pakai IPA asli = Rifki di Mac.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from findings import SEV_PENALTY, Findings, compute_score  # noqa: E402
from ios.common import Finding, ScanSummary, load_patterns, redact_secret  # noqa: E402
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


# Secret di IPA = ikut ke app (sama seperti isi APK) -> severity dari CVSS v4.0 yang SAMA dengan
# Android, bukan angka tetap mesin iOS. Sentry DSN sengaja tak ada di sini: publik by design (info).
SECRET_CVSS = {"SEC-AWS-KEY": "EMBEDDED_SECRET", "SEC-PRIVATE-KEY": "EMBEDDED_SECRET",
               "SEC-FIREBASE-APIKEY": "GOOGLE_KEY", "SEC-GENERIC-SECRET": "GENERIC_SECRET"}
SECRET_WHY = {
    "EMBEDDED_SECRET": ("Severity critical (suspected): pola secret berketepatan tinggi (AWS/private key) ikut "
                        "terbundel di IPA (CVSS 9.3). Bukan high: siapa pun yang punya IPA bisa mengambilnya tanpa "
                        "syarat dan nilainya memberi akses penuh. Tetap suspected karena statik tak bisa memastikan "
                        "key masih aktif."),
    "GOOGLE_KEY": ("Severity medium (suspected): key Google/Firebase ada di IPA dan tak terbukti dibatasi. "
                   "Bukan high: key ini tidak membuka data dengan sendirinya, data tetap dijaga Rules. "
                   "Bukan low: tanpa batasan bundle ID/API bisa dipakai dari luar (kuota/biaya)."),
    "GENERIC_SECRET": ("Severity medium (suspected): pola mirip secret ada di file yang ikut IPA. Bukan high: "
                       "pola ini sering cocok dengan nilai publik, perlu dilihat manusia. Bukan low: kalau "
                       "ternyata rahasia sungguhan, siapa pun yang punya IPA bisa memakainya."),
}


def _secret_rating(rule_id: str) -> tuple[str, str] | None:
    """(severity, id CVSS) untuk temuan secret iOS; None = bukan secret, severity mesin iOS dipakai."""
    from cvss_map import rate
    if rule_id.startswith("GITLEAKS:"):   # gitleaks: jenis dari RuleID, fungsi CVSS sama dgn scan source
        from source_scan import rate_secret
        r = rate_secret(rule_id.split(":", 1)[1], ships=True)
        return r["severity"], r["cvss"]["id"]
    cid = SECRET_CVSS.get(rule_id)
    return (rate(cid)["band"], cid) if cid else None


import re as _re
from dataclasses import replace as _replace

# Pengaman di batas keluar: cuplikan mesin iOS hanya menyamarkan secret milik temuannya sendiri,
# jadi secret LAIN di baris yang sama bisa tampil utuh (bug bawaan common.scan_text_with_rules).
# Semua teks temuan disaring ulang dengan SEMUA pola secret sebelum masuk laporan.
_SECRET_RX = [_re.compile(r["regex"], _re.M) for r in load_patterns().get("secret_patterns", [])]


def _scrub(text: str) -> str:
    """Samarkan setiap nilai yang cocok pola secret (nilai tidak pernah keluar utuh)."""
    for rx in _SECRET_RX:
        text = rx.sub(lambda m: m.group(0).replace(m.group(m.lastindex or 0), redact_secret(m.group(m.lastindex or 0))), text)
    return text


def _to_findings(summary: ScanSummary) -> Findings:
    """Petakan tiap Finding mesin iOS ke skema Findings engine ini."""
    F = Findings()
    for f in summary.findings:
        f = _replace(f, evidence=_scrub(f.evidence or ""), code_snippet=_scrub(f.code_snippet or ""))
        sev = SEV_MAP.get((f.severity or "").upper(), "info")
        conf = "confirmed" if f.rule_id in CONFIRMED_IOS_RULES else "suspected"
        rated = _secret_rating(f.rule_id)
        if rated:
            sev, cid = rated
            F.add("ios-static", sev, "suspected", f.masvs, f.title, f.location, f.evidence,
                  f.recommendation, cwe="CWE-798", tags=["secret"], cvss=cid,
                  why=SECRET_WHY.get(cid) or f.description or None,
                  detail=f.code_snippet or None, rule_id=f.rule_id)
            continue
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
    # hostname dari urlparse: userinfo (mis. key DSN Sentry di depan @) tak ikut jadi "host"
    hosts = sorted({urlparse(u).hostname for u in summary.discovered_urls} - {None})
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
        "endpoints": {"hosts": hosts, "path_count": 0},
        "findings": F.items,
        "scan_meta": {"gitleaks": _gitleaks_status(summary)},
    }


def _gitleaks_status(summary: ScanSummary) -> dict:
    """Status JUJUR gitleaks (format sama dgn scan APK): tak jalan != 0 secret. Tak diminta =
    tak ada aset teks di IPA untuk dipindai."""
    if "gitleaks" in summary.tools_used:
        return {"requested": True, "ran": True, "reason": None}
    if "gitleaks" in summary.tools_missing:
        return {"requested": True, "ran": False,
                "reason": "gitleaks tak ditemukan atau gagal; pasang gitleaks atau set FLUTTERSCAN_GITLEAKS"}
    return {"requested": False, "ran": False, "reason": "tak ada aset teks di IPA untuk dipindai"}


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
    import json as _json
    rep = _report(s)

    # pemetaan severity + keyakinan
    sev = {x["rule_id"]: x["severity"] for x in rep["findings"]}
    assert sev == {"IOS-ATS-ARBITRARY-LOADS": "high", "IOS-NATIVE-SSL-BYPASS": "high",
                   "IOS-MINOS-OLD": "low", "IOS-URL-SCHEMES": "info"}, sev
    conf = {x["rule_id"]: x["confidence"] for x in rep["findings"]}
    assert conf["IOS-ATS-ARBITRARY-LOADS"] == "confirmed", "fakta Info.plist = confirmed"
    assert conf["IOS-NATIVE-SSL-BYPASS"] == "suspected", "temuan simbol Mach-O = suspected"
    assert all(x["source"] == "ios-static" for x in rep["findings"]), "sumber iOS harus jujur"
    assert all("cvss" not in x for x in rep["findings"]), "aturan iOS non-secret belum ber-CVSS"

    # secret iOS: severity dari CVSS yang sama dgn Android, bukan angka tetap mesin iOS
    def _sec(rid):
        sx = ScanSummary(platform="ios", target_path="s.ipa", is_flutter=True)
        sx.findings = [Finding(rid, "t", "HIGH", "MASVS-STORAGE", "App", "d", evidence="redacted")]
        x = _report(sx)["findings"][0]
        return x["severity"], (x.get("cvss") or {}).get("score")
    assert _sec("SEC-AWS-KEY") == ("critical", 9.3), _sec("SEC-AWS-KEY")
    assert _sec("SEC-FIREBASE-APIKEY")[0] == "medium" and _sec("SEC-GENERIC-SECRET")[0] == "medium"
    assert _sec("GITLEAKS:generic-api-key")[0] == "medium", "gitleaks generik = medium (CVSS), bukan HIGH"
    assert _sec("GITLEAKS:aws-access-token")[0] == "critical", "gitleaks prefiks kuat = critical"
    assert _sec("SEC-SENTRY-DSN") == ("high", None), "non-secret: severity mesin iOS apa adanya"
    # regresi bocor: dua secret di baris yang sama, cuplikan satu temuan tak boleh memuat secret lainnya
    from ios.common import scan_text_with_rules
    aws, gkey = "AKIA" + "Z7Q3LPKW4RHN2XVD", "AIza" + "S" * 35
    sl = ScanSummary(platform="ios", target_path="l.ipa", is_flutter=True)
    scan_text_with_rules(f"{aws} {gkey}", "App", load_patterns(), sl.findings, set(), is_binary_strings=True)
    dumped = _json.dumps(_report(sl))
    assert len(sl.findings) == 2 and aws not in dumped and gkey not in dumped, "NILAI SECRET iOS BOCOR"

    # skor: ada HIGH confirmed → floor <= 70; in_scope; counts konsisten
    assert rep["summary"]["in_scope"] is True
    assert rep["summary"]["score"] is not None and rep["summary"]["score"] <= 70, rep["summary"]
    assert rep["summary"]["counts"]["high"] == 2 and rep["summary"]["counts"]["info"] == 1, rep["summary"]["counts"]

    # render: satu format, meta jujur iOS, tanpa jejak Android
    page = rnd.render(rep)
    assert "<!doctype html>" in page and "Contoh App" in page
    assert "MinimumOSVersion 12.0" in page and "Flutter (iOS IPA)" in page, "meta iOS harus tampil"
    assert "SDK</span>" not in page or "min ?" not in page, "jangan tampilkan SDK min/target ala Android"
    assert "Kode Dart tidak terbaca" not in page and "Pindai APK build rilis" not in page, "catatan Android jangan muncul"
    assert "NSAllowsArbitraryLoads" in page and "Universal Links" in page
    assert "/v1/login" not in _json.dumps(rep["endpoints"]), "jalur API jangan bocor (host saja)"
    assert rep["endpoints"]["hosts"] == ["api.contoh.id"], rep["endpoints"]
    # host dari URL ber-userinfo (DSN Sentry): potongan key tak boleh jadi host
    sd = ScanSummary(platform="ios", target_path="d.ipa", is_flutter=True,
                     discovered_urls=["https://abcd...1234@o1.ingest.sentry.io/42"])
    assert _report(sd)["endpoints"]["hosts"] == ["o1.ingest.sentry.io"], _report(sd)["endpoints"]
    # gitleaks tak jalan -> laporan WAJIB bilang (bukan diam = terbaca aman)
    sg = ScanSummary(platform="ios", target_path="g.ipa", is_flutter=True, tools_missing=["gitleaks"])
    rg = _report(sg)
    assert rg["scan_meta"]["gitleaks"]["ran"] is False and "Scan secret TIDAK dijalankan" in rnd.render(rg)
    assert _report(ScanSummary(platform="ios", target_path="o.ipa", tools_used=["gitleaks"]))[
        "scan_meta"]["gitleaks"]["ran"] is True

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
