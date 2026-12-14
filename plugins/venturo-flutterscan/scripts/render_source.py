"""Laporan HTML dari scan source (--source --format html). Dibuat HANYA bila user meminta.

Gaya dan kartu temuan dipakai ulang dari render.py supaya laporan APK dan source seragam.
Isi hanya dari JSON scan source: field secret yang ada di sana sudah aman (jenis, file, baris,
commit), nilai secret tidak pernah ada.
"""
from __future__ import annotations

from render import SEV_LABEL, SEV_ORDER, TEMPLATE, _card, esc

CSS = TEMPLATE[TEMPLATE.index("<style>"):TEMPLATE.index("</style>") + 8].replace("{{", "{").replace("}}", "}")
FIX_SHIPPED = ("Cabut dan rotasi secret ini di layanannya sekarang, lalu hapus dari kode. Nilainya sudah ikut "
               "APK yang pernah dirilis, jadi siapa pun bisa mengambilnya.")
FIX_REPO = ("Rotasi secret ini di layanannya, lalu hapus dari repo. Menghapus saja tidak cukup: riwayat git "
            "tetap menyimpannya untuk semua yang punya akses repo.")


def _secret_cards(rep: dict) -> list[dict]:
    """Gabungkan temuan file sekarang + riwayat git per (jenis, file, baris) jadi satu kartu."""
    groups: dict[tuple, dict] = {}
    for where, items in (("file sekarang", rep.get("working_tree") or []), ("riwayat git", rep.get("history") or [])):
        for s in items:
            key = (s.get("RuleID"), s.get("File"), s.get("StartLine"))
            g = groups.setdefault(key, {"s": s, "now": False, "commits": []})
            g["now"] = g["now"] or where == "file sekarang"
            if where == "riwayat git" and s.get("Commit"):
                g["commits"].append(s["Commit"][:7])
    cards = []
    for i, ((rule, path, line), g) in enumerate(sorted(groups.items(), key=lambda kv: (
            SEV_ORDER.get(kv[1]["s"]["severity"], 9), kv[0][1] or "", kv[0][2] or 0)), 1):
        s = g["s"]
        where = ("ada di file sekarang" if g["now"] else "sudah dihapus dari file, masih di riwayat git")
        if g["commits"]:
            where += f"; tercatat di {len(g['commits'])} commit ({', '.join(sorted(set(g['commits']))[:5])})"
        cards.append({
            "id": f"S{i:02d}", "severity": s["severity"], "confidence": "suspected", "category": "MSTG-STORAGE-1",
            "cwe": "CWE-798", "source": "gitleaks",
            "title": f"Kemungkinan secret ({rule})" + (f": {s['Name']}" if s.get("Name") else ""),
            "location": f"{path}:{line}", "evidence": where + ("; IKUT ke APK" if s["ships_in_apk"] else "; tidak ikut APK"),
            "remediation": FIX_SHIPPED if s["ships_in_apk"] else FIX_REPO,
            "cvss": {**s["cvss"], "band": s["severity"]},
        })
    return cards


def _library_cards(lib: dict) -> list[dict]:
    return [{
        "id": f"L{i:02d}", "severity": f["severity"], "confidence": "confirmed", "category": "MSTG-CODE-5",
        "source": "osv", "title": f"{f['package']} {f['version']}: {f['summary'] or f['id']}",
        "location": "pubspec.lock", "evidence": f"{f['id']} ({f['url']})",
        "remediation": ("Naikkan ke versi " + " / ".join(f["fixed"])) if f["fixed"] else "Belum ada versi perbaikan; cari pengganti paket.",
        **({"cvss": {"score": f["cvss"]["score"], "vector": f["cvss"]["vector"], "band": f["severity"],
                     "basis": "Skor resmi advisory (" + f["cvss"]["version"].replace("_", " ") + ")."}} if f.get("cvss") else {}),
    } for i, f in enumerate(lib.get("findings") or [], 1)]


def _section(title: str, cards: list[dict], empty: str) -> str:
    body = "\n".join(_card(c) for c in cards) if cards else f'<p class="note">{esc(empty)}</p>'
    return f'<h2 class="sec">{esc(title)}</h2>\n{body}'


def _notices(rep: dict) -> str:
    out = []
    gl, lib, cfg = rep.get("gitleaks") or {}, rep.get("libraries") or {}, rep.get("config") or {}
    if not gl.get("ran"):
        out.append(f'<div class="notice strong"><b>Scan secret TIDAK dijalankan.</b>{esc(gl.get("reason"))}. '
                   'Daftar secret kosong karena scanner tak jalan, BUKAN berarti tak ada secret.</div>')
    if not lib.get("ran"):
        out.append(f'<div class="notice"><b>Library tidak dicek.</b>{esc(lib.get("reason"))}</div>')
    elif lib.get("warning"):
        out.append(f'<div class="notice"><b>Database celah library sudah lama.</b>{esc(lib["warning"])}</div>')
    if not cfg.get("found"):
        out.append(f'<div class="notice"><b>Konfigurasi Android tidak dicek.</b>{esc(cfg.get("reason"))}</div>')
    if cfg.get("uncertain"):
        out.append('<div class="notice"><b>Tak pasti, cek di APK rilis.</b>Nilai ini baru ditentukan saat build:<ul>'
                   + "".join(f'<li><code>{esc(u["what"])}</code> = <code>{esc(u["value"])}</code>: {esc(u["why"])}</li>'
                             for u in cfg["uncertain"]) + "</ul></div>")
    return "\n".join(out)


def render_source(rep: dict) -> str:
    cfg, lib = rep.get("config") or {}, rep.get("libraries") or {}
    secrets, libs = _secret_cards(rep), _library_cards(lib)
    configs = sorted(cfg.get("findings") or [], key=lambda f: SEV_ORDER.get(f["severity"], 9))
    allc = secrets + configs + libs
    counts = {s: sum(1 for c in allc if c["severity"] == s) for s in SEV_LABEL}
    sdk = cfg.get("sdk") or {}
    creds = rep.get("credential_files") or []
    cred_html = ("<ul>" + "".join(f'<li><code>{esc(c["path"])}</code>'
                                  + (" (template)" if c["template"] else "") + (" · IKUT APK" if c["ships_in_apk"] else "")
                                  + "</li>" for c in creds) + "</ul>") if creds else '<p class="note">Tidak ada.</p>'
    summary = " · ".join(f"<b>{counts[s]}</b> {SEV_LABEL[s]}" for s in SEV_LABEL if counts[s])
    name = esc((rep.get("repo") or "").rstrip("/").rsplit("/", 1)[-1])
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Scan source {name}</title>{CSS}
<style>.note{{color:var(--muted);font-size:13.5px}} h2.sec{{margin-top:26px;color:var(--navy)}}</style></head>
<body><div class="wrap">
<header class="cover">
  <div class="eyebrow">Laporan Pindai Source · flutterscan</div>
  <h1>{name}</h1><div class="rule"></div>
  <div class="sub">Secret di file dan riwayat git, konfigurasi Android, library dengan celah dikenal (non-AI)</div>
</header>
<section class="meta">
  <div><span class="mk">Repo</span><span class="mv mono">{esc(rep.get("repo"))}</span></div>
  <div><span class="mk">Folder app</span><span class="mv mono">{esc(rep.get("app_dir"))}</span></div>
  <div><span class="mk">SDK</span><span class="mv">min {esc(sdk.get("min") or "?")} / target {esc(sdk.get("target") or "?")}</span></div>
  <div><span class="mk">Paket dicek</span><span class="mv">{esc(lib.get("checked", "-"))}</span></div>
</section>
<p class="execsum">{(summary + ".") if summary else "Tidak ada temuan."} Tidak ada skor: skor hanya untuk APK yang dirilis.</p>
{_notices(rep)}
{_section("Secret di repo", secrets, "Tidak ada secret yang terdeteksi gitleaks.")}
<h2 class="sec">File kredensial ter-commit</h2>{cred_html}
{_section("Konfigurasi Android", configs, "Tidak ada temuan konfigurasi.")}
{_section("Library dengan celah dikenal", libs, "Tidak ada celah dikenal di database OSV untuk versi yang dipakai.")}
<footer>flutterscan: laporan pindai source statis (non-AI). Nilai secret tidak pernah dibaca: hanya jenis, file, baris,
dan commit dari gitleaks --redact. Severity mengikuti pita CVSS v4.0 (FIRST). Cetak ke PDF via Ctrl-P.</footer>
</div></body></html>"""


def _selfcheck() -> None:
    cv = {"id": "EMBEDDED_SECRET", "score": 9.3, "vector": "CVSS:4.0/AV:N", "basis": "b"}
    s = {"RuleID": "aws-access-token", "File": "lib/k.dart", "StartLine": 3, "ships_in_apk": True,
         "severity": "critical", "cvss": cv}
    rep = {"repo": "/x/app", "app_dir": ".", "credential_files": [{"path": ".env.example", "template": True, "ships_in_apk": False}],
           "gitleaks": {"ran": True}, "working_tree": [{**s, "Name": "awsKey"}],
           "history": [{**s, "Commit": "abc1234def"}, {**s, "Commit": "bbb2222ccc"}],
           "config": {"found": True, "sdk": {"min": 24, "target": 36}, "findings": [],
                      "uncertain": [{"what": "android:allowBackup", "value": "${allowBackup}", "why": "placeholder"}]},
           "libraries": {"ran": True, "checked": 3, "findings": [
               {"package": "dio", "version": "4.0.6", "id": "GHSA-x", "summary": "CRLF", "severity": "high",
                "cvss": {"score": 7.5, "vector": "CVSS:3.1/AV:N", "version": "CVSS_V3"}, "fixed": ["5.0.0"], "url": "u"}]}}
    page = render_source(rep)
    assert page.count('<article class="finding" data-sev="critical"') == 1, "file sekarang + 2 commit = satu kartu"
    for needle in ("2 commit", "IKUT ke APK", "awsKey", "Naikkan ke versi 5.0.0", "${allowBackup}", "1</b> Critical"):
        assert needle in page, f"HTML tanpa '{needle}'"
    off = render_source({**rep, "gitleaks": {"ran": False, "reason": "biner tak ada"}, "working_tree": [], "history": []})
    assert "Scan secret TIDAK dijalankan" in off, "gitleaks tak jalan harus diberi tahu, bukan dianggap bersih"
    print("render_source selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
