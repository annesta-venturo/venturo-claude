"""Library dengan celah dikenal: pubspec.lock dicocokkan dengan database OSV ekosistem Pub (offline).

- Database (zip ~25 KB) diunduh HANYA lewat `--update-osv`, yang dijalankan setelah user setuju.
  Scan sendiri tidak pernah menghubungi jaringan.
- Belum diunduh / rusak = "tidak dicek", BUKAN aman. Umur > 30 hari = peringatan (advisory baru
  tidak ikut).
- Severity dari skor resmi advisory (CVSS v4 bila ada, lalu v3), bukan penilaian plugin.
"""
from __future__ import annotations

import json
import re
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/Pub/all.zip"
DB_PATH = Path.home() / ".venturo" / "flutterscan-osv" / "Pub-all.zip"
MAX_AGE_DAYS = 30
DOWNLOAD_TIMEOUT = 30            # detik; gagal = user diberi tahu, scan jalan tanpa cek library
MAX_DB_BYTES = 5 * 1024 * 1024   # zip asli ~25 KB; batas atas menolak isi aneh
GHSA_LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "LOW": "low"}
_VERSION_RX = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def update_db(path: Path = DB_PATH) -> dict:
    """Unduh database OSV Pub. Ditulis ke file sementara lalu dipindah, jadi DB lama tidak rusak bila gagal."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with urllib.request.urlopen(OSV_URL, timeout=DOWNLOAD_TIMEOUT) as r:
            data = r.read(MAX_DB_BYTES + 1)
    except OSError as e:
        return {"ok": False, "reason": f"unduh gagal: {e}"}
    if len(data) > MAX_DB_BYTES:
        return {"ok": False, "reason": "isi unduhan lebih besar dari batas, ditolak"}
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, suffix=".tmp") as t:
        t.write(data)
    tmp = Path(t.name)
    try:
        with zipfile.ZipFile(tmp) as z:
            count = len([n for n in z.namelist() if n.endswith(".json")])
        if not count:   # zip kosong jangan menimpa DB lama lalu terbaca "0 celah = aman"
            return {"ok": False, "reason": "unduhan tidak berisi advisory, database lama dipertahankan"}
        tmp.replace(path)
        return {"ok": True, "path": str(path), "advisories": count}
    except zipfile.BadZipFile:
        return {"ok": False, "reason": "isi unduhan bukan zip yang valid"}
    finally:
        tmp.unlink(missing_ok=True)   # sudah dipindah = tak ada; gagal = dibersihkan


def read_lock(app: Path) -> dict[str, str]:
    """Paket `source: hosted` dari pubspec.lock -> {nama: versi}. Paket git/path tak punya advisory OSV."""
    lock = app / "pubspec.lock"
    if not lock.is_file():
        return {}
    pkgs, name, info = {}, None, {}
    for raw in lock.read_text(errors="replace").splitlines():
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if indent == 2 and line.endswith(":"):
            name, info = line[:-1].strip('"'), {}
        elif indent == 4 and name and ":" in line:
            k, v = line.split(":", 1)
            info[k] = v.strip().strip('"')
            if info.get("source") == "hosted" and "version" in info:
                pkgs[name] = info["version"]
        elif indent == 0:
            name = None
    return pkgs


def _ver(v: str) -> tuple:
    """Urutan semver: pre-release lebih rendah dari rilis; bagian angka dibandingkan sebagai angka."""
    m = _VERSION_RX.match(v or "")
    if not m:
        raise ValueError(f"versi tak dikenal: {v!r}")
    pre = m.group(4)
    pre_key = (1,) if pre is None else (0, *((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre_key)


def _in_range(version: str, events: list[dict]) -> bool:
    """Event OSV berurutan: introduced membuka rentang, fixed (eksklusif) / last_affected (inklusif) menutup."""
    v, affected = _ver(version), False
    for ev in events:
        if "introduced" in ev:
            affected = affected or ev["introduced"] == "0" or v >= _ver(ev["introduced"])
        elif "fixed" in ev and affected and v >= _ver(ev["fixed"]):
            affected = False
        elif "last_affected" in ev and affected and v > _ver(ev["last_affected"]):
            affected = False
    return affected


def _affects(entry: dict, version: str) -> bool:
    if version in (entry.get("versions") or []):
        return True
    return any(_in_range(version, r.get("events", [])) for r in entry.get("ranges", [])
               if r.get("type") in ("ECOSYSTEM", "SEMVER"))


def _severity(adv: dict) -> tuple[str, dict | None]:
    """Severity resmi advisory: vektor CVSS v4, lalu v3 (dihitung lib cvss), lalu label GHSA."""
    from cvss import CVSS3, CVSS4
    from cvss.exceptions import CVSSError
    from cvss_map import band
    by_type = {s.get("type"): s.get("score") for s in adv.get("severity") or []}
    for kind, cls in (("CVSS_V4", CVSS4), ("CVSS_V3", CVSS3)):
        if by_type.get(kind):
            try:
                c = cls(by_type[kind])
            except CVSSError:   # satu vektor rusak di DB jangan menjatuhkan seluruh scan: coba versi/label lain
                continue
            score = float(c.base_score if kind == "CVSS_V4" else c.scores()[0])
            return band(score), {"vector": by_type[kind], "score": score, "version": kind}
    label = ((adv.get("database_specific") or {}).get("severity") or "").upper()
    return GHSA_LEVEL.get(label, "medium"), None


def _fixed(entry: dict) -> list[str]:
    return sorted({ev["fixed"] for r in entry.get("ranges", []) for ev in r.get("events", []) if "fixed" in ev})


def scan(app: Path, db: Path = DB_PATH, now: float | None = None) -> dict:
    """Cocokkan pubspec.lock dengan DB lokal. Tidak menyentuh jaringan."""
    pkgs = read_lock(app)
    if not pkgs:
        return {"ran": False, "reason": "pubspec.lock tidak ada atau tanpa paket hosted"}
    if not db.is_file():
        return {"ran": False, "reason": "database OSV belum diunduh (jalankan --update-osv setelah user setuju)",
                "needs_download": True}
    age = int(((now or time.time()) - db.stat().st_mtime) // 86400)
    try:
        with zipfile.ZipFile(db) as z:
            advisories = [json.loads(z.read(n)) for n in z.namelist() if n.endswith(".json")]
        if not all(isinstance(a, dict) for a in advisories):
            raise ValueError("advisory bukan objek JSON")
    except (zipfile.BadZipFile, ValueError, UnicodeDecodeError) as e:   # JSONDecodeError turunan ValueError
        return {"ran": False, "reason": f"database OSV rusak ({e}); unduh ulang dengan --update-osv"}
    findings, skipped = [], set()
    for adv in advisories:
        if adv.get("withdrawn"):
            continue
        for entry in adv.get("affected", []):
            pkg = entry.get("package") or {}
            name = pkg.get("name")
            if pkg.get("ecosystem") != "Pub" or name not in pkgs:
                continue
            try:
                hit = _affects(entry, pkgs[name])
            except ValueError:   # versi tak berbentuk semver: catat, jangan gagalkan seluruh scan
                skipped.add(name)
                continue
            if not hit:
                continue
            sev, cv = _severity(adv)
            findings.append({"package": name, "version": pkgs[name], "id": adv["id"],
                             "summary": adv.get("summary", ""), "severity": sev, "cvss": cv,
                             "fixed": _fixed(entry), "url": f"https://osv.dev/vulnerability/{adv['id']}"})
    return {"ran": True, "checked": len(pkgs), "advisories": len(advisories), "db_age_days": age,
            "stale": age > MAX_AGE_DAYS,
            "warning": (f"database OSV berumur {age} hari: advisory baru tidak ikut dicek. "
                        "Unduh ulang dengan --update-osv.") if age > MAX_AGE_DAYS else None,
            "unparsed_versions": sorted(skipped),   # paket yang versinya tak bisa dibandingkan = tidak dicek
            "findings": sorted(findings, key=lambda f: (f["package"], f["id"]))}


def _selfcheck() -> None:
    assert _ver("1.0.0-dev.2") < _ver("1.0.0") < _ver("1.0.1") < _ver("1.10.0"), "urutan semver"
    assert _ver("1.0.0-beta.2") < _ver("1.0.0-beta.10"), "pre-release angka dibandingkan sebagai angka"
    ev = [{"introduced": "0"}, {"fixed": "5.0.0"}]
    assert _in_range("4.0.6", ev) and not _in_range("5.0.0", ev) and not _in_range("5.4.0", ev), "fixed eksklusif"
    assert _in_range("2.1.0", [{"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]), "last_affected inklusif"
    bad = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/RUSAK"}], "database_specific": {"severity": "HIGH"}}
    assert _severity(bad) == ("high", None), "vektor rusak -> label GHSA, bukan crash"
    assert not _in_range("1.9.0", [{"introduced": "2.0.0"}, {"fixed": "2.2.0"}]), "sebelum introduced"
    adv = {"id": "GHSA-test", "summary": "x", "severity": [{"type": "CVSS_V3",
           "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
           "affected": [{"package": {"ecosystem": "Pub", "name": "dio"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.0.0"}]}]},
                        {"package": {"ecosystem": "npm", "name": "dio"},
                         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
    with tempfile.TemporaryDirectory() as d:
        app, db = Path(d), Path(d) / "db.zip"
        (app / "pubspec.lock").write_text(
            'packages:\n  dio:\n    dependency: "direct main"\n    description:\n      name: dio\n'
            '      url: "https://pub.dev"\n    source: hosted\n    version: "4.0.6"\n'
            '  mine:\n    dependency: "direct main"\n    description:\n      path: "../mine"\n'
            '    source: path\n    version: "1.0.0"\nsdks:\n  dart: ">=3.0.0"\n')
        assert read_lock(app) == {"dio": "4.0.6"}, read_lock(app)
        assert scan(app, db)["needs_download"], "tanpa DB -> tidak dicek, bukan aman"
        with zipfile.ZipFile(db, "w") as z:
            z.writestr("GHSA-test.json", json.dumps(adv))
            z.writestr("GHSA-old.json", json.dumps({**adv, "id": "GHSA-old", "withdrawn": "2024-01-01"}))
        rep = scan(app, db)
        assert [(f["id"], f["severity"], f["fixed"]) for f in rep["findings"]] == [("GHSA-test", "critical", ["5.0.0"])], rep
        assert rep["findings"][0]["cvss"]["score"] == 9.1 and not rep["stale"], rep["findings"][0]["cvss"]
        assert scan(app, db, now=time.time() + 31 * 86400)["stale"], "umur > 30 hari -> peringatan"
        (app / "pubspec.lock").write_text(Path(app / "pubspec.lock").read_text().replace('"4.0.6"', '"5.4.0"'))
        assert scan(app, db)["findings"] == [], "versi sudah diperbaiki -> tidak kena"
        (app / "pubspec.lock").write_text(Path(app / "pubspec.lock").read_text().replace('"5.4.0"', '"weird"'))
        assert scan(app, db)["unparsed_versions"] == ["dio"], "versi aneh tidak boleh menggagalkan scan"
        with zipfile.ZipFile(db, "w") as z:
            z.writestr("x.json", "[1, 2]")
        assert scan(app, db)["ran"] is False, "DB berisi bukan objek -> tidak dicek, bukan crash"
    print("osv selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
