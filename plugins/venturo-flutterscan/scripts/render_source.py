"""Laporan HTML dari scan source (--source --format html). Dibuat HANYA bila user meminta.

Gaya dan kartu temuan dipakai ulang dari render.py supaya laporan APK dan source seragam.
Isi hanya dari JSON scan source: field secret yang ada di sana sudah aman (jenis, file, baris,
commit), nilai secret tidak pernah ada.
"""
from __future__ import annotations

from merge import library_items, secret_items
from render import SEV_LABEL, SEV_ORDER, TEMPLATE, _card, esc

CSS = TEMPLATE[TEMPLATE.index("<style>"):TEMPLATE.index("</style>") + 8].replace("{{", "{").replace("}}", "}")

def _section(title: str, cards: list[dict], empty: str) -> str:
    body = "\n".join(_card(c) for c in cards) if cards else f'<p class="note">{esc(empty)}</p>'
    return f'<h2 class="sec">{esc(title)}</h2>\n{body}'


def _notices(rep: dict, resolved: list[dict] | None = None) -> str:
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
    if resolved:
        out.append('<div class="notice"><b>Nilai yang di source baru ditentukan saat build, dijawab dari APK.</b><ul>'
                   + "".join(f'<li><code>{esc(u["what"])}</code> = <code>{esc(u["value"])}</code> di source; di APK: '
                             f'<b style="display:inline">{esc(u["apk_value"] if u["apk_value"] is not None else "tak terbaca")}</b></li>'
                             for u in resolved) + "</ul></div>")
    elif cfg.get("uncertain"):
        out.append('<div class="notice"><b>Tak pasti, cek di APK rilis.</b>Nilai ini baru ditentukan saat build:<ul>'
                   + "".join(f'<li><code>{esc(u["what"])}</code> = <code>{esc(u["value"])}</code>: {esc(u["why"])}</li>'
                             for u in cfg["uncertain"]) + "</ul></div>")
    return "\n".join(out)


def render_source(rep: dict) -> str:
    cfg, lib = rep.get("config") or {}, rep.get("libraries") or {}
    secrets, libs = secret_items(rep), library_items(lib)
    configs = sorted(cfg.get("findings") or [], key=lambda f: SEV_ORDER.get(f["severity"], 9))
    allc = secrets + configs + libs
    counts = {s: sum(1 for c in allc if c["severity"] == s) for s in SEV_LABEL}
    sdk = cfg.get("sdk") or {}
    creds = rep.get("credential_files") or []
    cred_html = ("<ul>" + "".join(f'<li><code>{esc(c["path"])}</code>'
                                  + (" (template)" if c["template"] else "") + (" · IKUT APK" if c["ships_in_apk"] else "")
                                  + "</li>" for c in creds) + "</ul>") if creds else '<p class="note">Tidak ada.</p>'
    summary = " · ".join(f"<b>{counts[s]}</b> {SEV_LABEL[s]}" for s in SEV_LABEL if counts[s])
    name = esc(cfg.get("app_label") or (rep.get("repo") or "").rstrip("/").rsplit("/", 1)[-1])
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


ORIGIN_LABEL = {"keduanya": "APK + source", "apk": "APK saja", "source": "source saja"}


def _merged_card(x: dict) -> str:
    """Kartu temuan gabungan: label asal + file yang diperbaiki."""
    loc = x["location"]
    if x.get("fix_in") and x["fix_in"] != loc:
        loc = f"APK: {loc} · perbaiki di {x['fix_in']}"
    note = (f" (di source: {x['source_severity']})" if x.get("source_severity") else "")
    return _card({**x, "id": x["mid"], "location": loc, "source": ORIGIN_LABEL[x["origin"]],
                  "evidence": (x.get("evidence") or "") + note})


def render_combined(comb: dict) -> str:
    """Satu laporan untuk APK + source. Skor dari APK; daftar temuan dari `merged` (deterministik)."""
    apk, src = comb["apk"], comb["source"]
    t, summ = apk.get("target") or {}, comb["summary"]
    counts = summ["counts"]
    summary = " · ".join(f"<b>{counts[s]}</b> {SEV_LABEL[s]}" for s in SEV_LABEL if counts.get(s))
    origin = summ["by_origin"]
    notices = []
    ver = comb.get("version") or {}
    if ver.get("status") and ver["status"] != "sama":
        notices.append(f'<div class="notice strong"><b>APK dan repo mungkin bukan versi yang sama.</b>{esc(ver["note"])}</div>')
    if comb["package_match"] is False:
        notices.append(f'<div class="notice strong"><b>Paket APK dan repo berbeda.</b>APK <code>{esc(comb["package"])}</code>, '
                       f'repo <code>{esc(comb["application_id"])}</code>. Pastikan keduanya app yang sama.</div>')
    gl_apk = (apk.get("scan_meta") or {}).get("gitleaks") or {}
    if gl_apk.get("requested") and not gl_apk.get("ran"):
        notices.append(f'<div class="notice strong"><b>Scan secret di APK TIDAK dijalankan.</b>{esc(gl_apk.get("reason"))}</div>')
    for m in apk.get("must_check") or []:
        notices.append(f'<div class="notice strong"><b>Wajib dicek: {esc(m["title"])}.</b>{esc(m["steps"])}'
                       + (f' Bila ternyata terbuka: CVSS {esc(m["cvss_if_open"])} (Critical).' if m.get("cvss_if_open") else "")
                       + "</div>")
    notices.append(_notices(src, comb["uncertain"]))
    good = comb.get("good") or []
    good_html = ("\n".join(_card(g) for g in good)) if good else ""
    name = esc(t.get("app_name") or t.get("package") or "app")
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Laporan {name}</title>{CSS}
<style>.note{{color:var(--muted);font-size:13.5px}} h2.sec{{margin-top:26px;color:var(--navy)}}</style></head>
<body><div class="wrap">
<header class="cover">
  <div class="scorebox"><div class="n">{esc(summ["score"] if summ["score"] is not None else "-")}<small>/100</small></div><div class="cap">Skor APK</div></div>
  <div class="eyebrow">Laporan Pindai APK + Source · flutterscan</div>
  <h1>{name}</h1><div class="rule"></div>
  <div class="sub">APK yang dirilis dan repo-nya dalam satu laporan (non-AI, OWASP MASVS/MSTG, CVSS v4.0)</div>
</header>
<section class="meta">
  <div><span class="mk">Paket</span><span class="mv mono">{esc(t.get("package"))}</span></div>
  <div><span class="mk">Versi APK</span><span class="mv">{esc(t.get("version_name") or "-")}</span></div>
  <div><span class="mk">SDK APK</span><span class="mv">min {esc(t.get("min_sdk"))} / target {esc(t.get("target_sdk"))}</span></div>
  <div><span class="mk">Repo</span><span class="mv mono">{esc(src.get("repo"))}</span></div>
  <div><span class="mk">Paket dicek</span><span class="mv">{esc((src.get("libraries") or {}).get("checked", "-"))}</span></div>
</section>
<p class="execsum">{(summary + ".") if summary else "Tidak ada temuan."} Ditemukan di keduanya: {origin["keduanya"]},
hanya APK: {origin["apk"]}, hanya source: {origin["source"]}. Skor hanya dari APK, karena yang menyentuh user adalah yang dirilis.</p>
{"".join(notices)}
<h2 class="sec">Temuan</h2>
{"".join(_merged_card(x) for x in comb["merged"]) or '<p class="note">Tidak ada temuan.</p>'}
{('<h2 class="sec good-sec">Postur baik</h2>' + good_html) if good_html else ""}
<footer>flutterscan: laporan gabungan APK + source (non-AI, deterministik). Nilai secret tidak pernah dibaca. Severity
mengikuti pita CVSS v4.0 (FIRST); temuan di APK dan source dihitung sekali. Cetak ke PDF via Ctrl-P.</footer>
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
    import merge as _merge
    comb = render_combined(_merge.merge(*_merge._fixture()))
    vcomb = render_combined({**_merge.merge(*_merge._fixture()), "version": {"status": "versi_beda", "note": "beda"}})
    assert "mungkin bukan versi yang sama" in vcomb, "peringatan versi harus tampil"
    for needle in ("Skor APK", "APK + source", "perbaiki di android/app/src/main/AndroidManifest.xml",
                   "dijawab dari APK", "Ditemukan di keduanya: 2", "absen (default platform)"):
        assert needle in comb, f"HTML gabungan tanpa '{needle}'"
    print("render_source selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
