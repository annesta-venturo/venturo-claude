"""Laporan HTML dari scan source (--source --format html). Dibuat HANYA bila user meminta.

Gaya dan kartu temuan dipakai ulang dari render.py supaya laporan APK dan source seragam.
Isi hanya dari JSON scan source: field secret yang ada di sana sudah aman (jenis, file, baris,
commit), nilai secret tidak pernah ada.
"""
from __future__ import annotations

from history import html_block
from ios.common import public
from merge import library_items, secret_items
from render import SEV_LABEL, SEV_ORDER, _card, esc, masthead, meta_dl, page

def _section(title: str, cards: list[dict], empty: str) -> str:
    body = "\n".join(_card(c) for c in cards) if cards else f'<p class="lede">{esc(empty)}</p>'
    return f'<section><h2>{esc(title)}</h2>\n{body}</section>'


def _notices(rep: dict, resolved: list[dict] | None = None) -> str:
    out = []
    gl, lib, cfg = rep.get("gitleaks") or {}, rep.get("libraries") or {}, rep.get("config") or {}
    if not gl.get("ran"):
        out.append(f'<div class="notice strong"><b>Scan secret TIDAK dijalankan.</b>{esc(gl.get("reason"))}. '
                   'Daftar secret kosong karena scanner tak jalan, BUKAN berarti tak ada secret.</div>')
    if gl.get("ran") and gl.get("history_blind"):
        out.append('<div class="notice strong"><b>Riwayat git TIDAK dipindai penuh.</b>Aturan atribut git ini membuat '
                   'isi file tak terbaca di riwayat, jadi secret di file itu (di commit lama) tak terdeteksi:<ul>'
                   + "".join(f"<li><code>{esc(b)}</code></li>" for b in gl["history_blind"]) + "</ul></div>")
    if gl.get("ran") and gl.get("not_scanned"):
        out.append('<div class="notice"><b>Tidak terbaca oleh scan secret.</b>"0 secret" hanya berlaku untuk '
                   'file yang bisa dibaca gitleaks. Yang tidak terbaca: ' + "; ".join(esc(x) for x in gl["not_scanned"]) + ".</div>")
    if gl.get("ran") and gl.get("submodules_skipped"):
        out.append('<div class="notice strong"><b>Submodule TIDAK dipindai.</b>Isi folder ini repo lain dan tidak '
                   'ikut dicek secret-nya: ' + ", ".join(f"<code>{esc(x)}</code>" for x in gl["submodules_skipped"]) + "</div>")
    if gl.get("ran") and gl.get("history_shallow"):
        out.append('<div class="notice strong"><b>Riwayat git terpotong (clone dangkal).</b>Commit lama tidak ada di '
                   'repo ini, jadi secret di riwayat lama tidak dicek. Scan dari clone penuh untuk hasil lengkap.</div>')
    if gl.get("ran") and gl.get("repo_ignore_file"):
        out.append(f'<div class="notice"><b>Repo punya {esc(gl["repo_ignore_file"])}.</b>Secret yang tercantum di '
                   'file itu tidak dilaporkan dari riwayat git (file sekarang tetap dipindai tanpa file itu).</div>')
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
    # ID dihitung dari laporan MENTAH (sama persis dengan riwayat/JSON), baru teksnya disaring:
    # menyaring dulu mengubah path -> ID beda -> `--cek <ID dari HTML>` gagal
    secrets, libs = public(secret_items(rep)), public(library_items(rep.get("libraries") or {}))
    rep = public(rep)   # jaring pengaman untuk sisa halaman
    cfg, lib = rep.get("config") or {}, rep.get("libraries") or {}
    configs = sorted(cfg.get("findings") or [], key=lambda f: SEV_ORDER.get(f["severity"], 9))
    allc = secrets + configs + libs
    counts = {s: sum(1 for c in allc if c["severity"] == s) for s in SEV_LABEL}
    sdk = cfg.get("sdk") or {}
    creds = rep.get("credential_files") or []
    cred_html = ("<ul>" + "".join(f'<li><code>{esc(c["path"])}</code>'
                                  + (" (template)" if c["template"] else "") + (" · IKUT APK" if c["ships_in_apk"] else "")
                                  + "</li>" for c in creds) + "</ul>") if creds else (
        '<p class="lede">Tidak dicek: folder ini bukan repo git.</p>' if rep.get("git") is False
        else '<p class="lede">Tidak ada.</p>')
    summary = " · ".join(f"<b>{counts[s]}</b> {SEV_LABEL[s]}" for s in SEV_LABEL if counts[s])
    name = esc(cfg.get("app_label") or (rep.get("repo") or "").rstrip("/").rsplit("/", 1)[-1])
    head = masthead("Laporan pindai source · flutterscan", name)
    meta = meta_dl([("Repo", esc(rep.get("repo")), True), ("Folder app", esc(rep.get("app_dir")), True),
                    ("SDK", f'min {esc(sdk.get("min") or "?")} / target {esc(sdk.get("target") or "?")}', False),
                    ("Paket dicek", esc(lib.get("checked", "-")), False)])
    verdict = (summary + ".") if summary else "Tidak ada temuan."
    body = f"""{head}
<main>
<p class="verdict">{verdict} Tidak ada skor: skor hanya untuk APK yang dirilis.</p>
<p class="lede" style="margin-top:12px">Secret di file dan riwayat git, konfigurasi Android, library dengan celah dikenal (non-AI).</p>
{meta}
{html_block(rep.get("previous_scan"))}{_notices(rep)}
{_section("Secret di repo", secrets, "Tidak ada secret yang terdeteksi gitleaks.")}
<section><h2>File kredensial ter-commit</h2>{cred_html}</section>
{_section("Konfigurasi Android", configs, "Tidak ada temuan konfigurasi.")}
{_section("Library dengan celah dikenal", libs, "Tidak ada celah dikenal di database OSV untuk versi yang dipakai.")}
</main>
<footer class="foot"><p>flutterscan: laporan pindai source statis (non-AI). Nilai secret tidak pernah dibaca: hanya jenis, file, baris,
dan commit dari gitleaks. Severity mengikuti pita CVSS v4.0 (FIRST).</p></footer>"""
    return page(f"Scan source {name}", f"{name}, laporan pindai source", body)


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
    comb = public(comb)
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
    notices.insert(0, html_block(comb.get("previous_scan")))   # perbandingan dengan scan sebelumnya
    good = comb.get("good") or []
    good_html = ("\n".join(_card(g) for g in good)) if good else ""
    name = esc(t.get("app_name") or t.get("package") or "app")
    score = esc(summ["score"] if summ["score"] is not None else "-")
    right = f'<div class="score"><span class="n">{score}<small>/100</small></span><span class="cap">Skor APK</span></div>'
    head = masthead("Laporan pindai APK + source · flutterscan", name, esc(t.get("version_name") or ""), right)
    meta = meta_dl([("Paket", esc(t.get("package")), True), ("Versi APK", esc(t.get("version_name") or "-"), False),
                    ("SDK APK", f'min {esc(t.get("min_sdk"))} / target {esc(t.get("target_sdk"))}', False),
                    ("Repo", esc(src.get("repo")), True),
                    ("Paket dicek", esc((src.get("libraries") or {}).get("checked", "-")), False)])
    good_sec = (f'<section><h2>Postur baik</h2>{good_html}</section>') if good_html else ""
    merged = "".join(_merged_card(x) for x in comb["merged"]) or '<p class="lede">Tidak ada temuan.</p>'
    body = f"""{head}
<main>
<p class="verdict">{(summary + ".") if summary else "Tidak ada temuan."} Ditemukan di keduanya: {origin["keduanya"]},
hanya APK: {origin["apk"]}, hanya source: {origin["source"]}. Skor hanya dari APK, karena yang menyentuh user adalah yang dirilis.</p>
{meta}
{"".join(notices)}
<section class="findings-sec"><h2>Temuan</h2>{merged}</section>
{good_sec}
</main>
<footer class="foot"><p>flutterscan: laporan gabungan APK + source (non-AI, deterministik). Nilai secret tidak pernah dibaca. Severity
mengikuti pita CVSS v4.0 (FIRST); temuan di APK dan source dihitung sekali.</p></footer>"""
    return page(f"Laporan {name}", f"{name}, laporan APK + source", body)


def _selfcheck() -> None:
    cv = {"id": "EMBEDDED_SECRET", "score": 9.3, "vector": "CVSS:4.0/AV:N", "basis": "b"}
    s = {"RuleID": "aws-access-token", "File": "lib/k.dart", "StartLine": 3, "ships_in_apk": True,
         "severity": "critical", "cvss": cv}
    rep = {"repo": "/x/app", "app_dir": ".", "credential_files": [{"path": ".env.example", "template": True, "ships_in_apk": False}],
           "gitleaks": {"ran": True}, "working_tree": [s],
           "history": [{**s, "Commit": "abc1234def"}, {**s, "Commit": "bbb2222ccc"}],
           "config": {"found": True, "sdk": {"min": 24, "target": 36}, "findings": [],
                      "uncertain": [{"what": "android:allowBackup", "value": "${allowBackup}", "why": "placeholder"}]},
           "libraries": {"ran": True, "checked": 3, "findings": [
               {"package": "dio", "version": "4.0.6", "id": "GHSA-x", "summary": "CRLF", "severity": "high",
                "cvss": {"score": 7.5, "vector": "CVSS:3.1/AV:N", "version": "CVSS_V3"}, "fixed": ["5.0.0"], "url": "u"}]}}
    page = render_source(rep)
    assert page.count('<article class="finding sev-critical"') == 1, "file sekarang + 2 commit = satu kartu"
    # review ke-3 PR #27: ID di HTML = ID riwayat, walau nama file berbentuk acak (kunci Firebase admin)
    odd = {**s, "File": "assets/myproj-firebase-adminsdk-x1y2z-1a2b3c4d5e.json", "SecretHash": "c" * 12}
    raw = {"repo": "/x/app", "app_dir": ".", "gitleaks": {"ran": True}, "working_tree": [odd], "history": []}
    ids = [x["id"] for x in secret_items(raw)]
    assert all(i in render_source(raw) for i in ids), "ID secret di HTML harus sama dengan riwayat"
    for needle in ("2 commit", "IKUT ke APK", "Naikkan ke versi 5.0.0", "${allowBackup}", "1</b> Critical"):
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
