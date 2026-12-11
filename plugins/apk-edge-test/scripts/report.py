"""Laporan sesi apk-edge-test: findings.jsonl + cases.jsonl + audit.json -> HTML -> PDF.

  report.py [--sesi <folder>]    tulis ./hasil/Laporan-Pengujian-<App>-v<versi>-<Staging|Production>-<tanggal>.html dan .pdf

PDF dicetak Edge/Chrome headless (env REPORT_PDF_BROWSER untuk path lain).
Tanpa browser, HTML tetap disimpan. Template dan CSS dari pdfreport BE.
"""
import argparse
import base64
import datetime
import json
import os
import re
import shutil
import subprocess
import tempfile
from html import escape
from pathlib import Path

from common import PNG_MAGIC, WIB, Gagal, Sesi, main, mask_password, now_wib

SEVERITY = [("high", "TINGGI"), ("medium", "SEDANG"), ("low", "RENDAH"), ("info", "INFO")]
PDF_MAGIC = b"%PDF"
PDF_TIMEOUT = 180  # detik
DATA_URI_PREFIX = "data:image/png;base64,"
RE_DATA_URI = re.compile(r"(data:image/png;base64,[A-Za-z0-9+/=]+)")
ISO_DATE_LEN = len("YYYY-MM-DD")
CASE_LABEL ={"pass": "Aman", "fail": "Bermasalah", "blocked": "Tidak bisa diuji"}
BROWSERS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
CSS = (Path(__file__).parent / "report.css").read_text("utf-8")


def tanggal(iso):
    try:
        return datetime.datetime.fromisoformat(iso).astimezone(WIB).strftime("%d %b %Y %H:%M WIB")
    except (TypeError, ValueError):
        return "-"


def img_data(path, shots_dir):
    """Data URI screenshot; hanya PNG di folder shots/ sesi yang ikut ke laporan."""
    p = Path(path or "").resolve()
    if Path(shots_dir).resolve() not in p.parents or not p.is_file():
        return ""
    try:
        data = p.read_bytes()
    except OSError:
        return ""
    return DATA_URI_PREFIX + base64.b64encode(data).decode() if data.startswith(PNG_MAGIC) else ""


def mask_html(sesi, html):
    """Samarkan password (apa adanya dan bentuk ter-escape HTML) di teks laporan, tanpa menyentuh base64 gambar."""
    pw = sesi.account().get("password", "")
    hide = lambda text: mask_password(mask_password(text, pw), escape(pw))
    return "".join(p if RE_DATA_URI.fullmatch(p) else hide(p) for p in RE_DATA_URI.split(html))


def load_audit(sesi):
    path = sesi.dir / "audit.json"
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text("utf-8"))["issues"]
    except (ValueError, KeyError, TypeError):
        raise Gagal(f"audit.json rusak ({path}); jalankan ulang security_audit.py") from None


def css_text(text):
    """Teks aman di dalam string CSS content:"..." (tanpa kutip, backslash, tag, baris baru)."""
    return re.sub(r"[\"'\\<>\r\n]", "", str(text or ""))


def e(text):
    return escape(str(text or ""))


def header(s, findings, audit, cases):
    counts = {k: 0 for k, _ in SEVERITY}
    for f in findings:
        counts[f["tingkat"]] = counts.get(f["tingkat"], 0) + 1
    for i in audit:
        counts[i["severity"]] = counts.get(i["severity"], 0) + 1
    by = {k: sum(1 for c in cases if c["hasil"] == k) for k in CASE_LABEL}
    meta = [("Package", s["package"]), ("Versi", s.get("versi") or "-"), ("APK", Path(s["apk"]).name), ("Tanggal", tanggal(s.get("mulai"))),
            ("HP", f"{s.get('model', '-')} Android {s.get('android', '-')}")]
    meta2 = [("Kategori", s["_kategori"]), ("Durasi", f"{s['_menit']:.0f} menit"),
             ("Test case", f"{len(cases)} ({by['pass']} aman, {by['fail']} bermasalah, {by['blocked']} tidak bisa diuji)")]
    item = lambda rows: "".join(f'<span class="meta-item"><strong>{e(k)}:</strong> {e(v)}</span>' for k, v in rows)
    cnt = "".join(f'<span class="cnt-item"><span class="dot dot-{k}"></span> {lbl}: <strong>{counts[k]}</strong></span>'
                  for k, lbl in SEVERITY)
    return f"""<header class="report-header"><div class="header-banner">
<div class="header-eyebrow">Laporan Edge Case &amp; Audit Keamanan APK</div>
<div class="header-title-row"><h1 class="report-title">{e(s['app'])}</h1></div><div class="header-accent"></div>
<div class="header-meta">{item(meta)}</div><div class="header-meta second">{item(meta2)}</div></div>
<div class="summary-strip"><div class="summary-total">Daftar Temuan ({len(findings) + len(audit)} item)</div>
<div class="summary-counts">{cnt}</div></div></header>"""


def kategori_section(progress, cases, findings):
    parts = []
    for name, p in progress.items():
        rows = "".join(f'<tr><td style="width:96px"><span class="case-result case-{e(c["hasil"])}">{CASE_LABEL[c["hasil"]]}</span></td>'
                       f'<td><strong>{e(c["judul"])}</strong>{"<br>" + e(c["catatan"]) if c["catatan"] else ""}</td></tr>'
                       for c in cases if c["kategori"] == name)
        state = f"{p.get('menit', 0)} menit" if p.get("selesai") else "belum selesai"
        n_find = sum(1 for f in findings if f["kategori"] == name)
        note = f'<div class="charter-note"><strong>Ringkasan AI:</strong> {e(p["ringkasan"])}</div>' if p.get("ringkasan") else ""
        table = f'<table class="case-table">{rows}</table>' if rows else ""
        parts.append(f'<section class="charter-card"><div class="charter-head"><span class="charter-name">{e(name)}</span>'
                     f'<span class="charter-meta">{state} · {n_find} temuan</span></div>{note}{table}</section>')
    return "".join(parts) or '<p class="empty-note">Belum ada kategori edge case yang dijalankan.</p>'


def tc_row(n, c):
    """Satu baris Detail Test Case (tanpa screenshot: 40+ PNG penuh membuat HTML > 10 MB; screenshot ada di
    kartu temuan). Case lama tanpa langkah/expected memakai catatan sebagai hasil."""
    layar = f'<br><span class="tc-meta">Layar: {e(c["layar"])}</span>' if c.get("layar") else ""
    return (f'<tr><td class="tc-id">{e(c.get("kode") or f"TC-{n:02d}")}</td>'
            f'<td><strong>{e(c["judul"])}</strong><br><span class="tc-meta">{e(c["kategori"])}</span>{layar}</td>'
            f'<td>{steps_html(c.get("langkah")) or "-"}</td><td>{e(c.get("expected")) or "-"}</td>'
            f'<td>{e(c.get("actual") or c.get("catatan")) or "-"}</td>'
            f'<td><span class="case-result case-{e(c["hasil"])}">{CASE_LABEL[c["hasil"]]}</span></td></tr>')


def test_case_section(cases):
    if not cases:
        return '<p class="empty-note">Belum ada test case.</p>'
    rows = "".join(tc_row(n, c) for n, c in enumerate(cases, 1))
    return ('<table class="tc-table"><thead><tr><th>No</th><th>Test Case</th><th>Langkah</th><th>Seharusnya</th>'
            f'<th>Yang Terjadi</th><th>Hasil</th></tr></thead><tbody>{rows}</tbody></table>')


def card(head, rows, shot="", status=("status-verify", "Perlu Verifikasi")):
    """head = (kode, judul, tingkat, chips); rows = [(label, html)]."""
    code, title, severity, chips = head
    label = dict(SEVERITY).get(severity, severity.upper())
    chip = "".join(f'<span class="meta-chip">{e(c)}</span>' for c in chips)
    body = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows if v)
    img = (f'<div class="shots"><figure><img src="{shot}" alt="Screenshot {e(code)}">'
           f"<figcaption>Screenshot saat temuan dicatat</figcaption></figure></div>") if shot else ""
    return (f'<article class="finding-card"><div class="finding-head"><div class="finding-head-top"><span class="fnd-id">{e(code)}</span>'
            f'<h2 class="finding-title">{e(title)}</h2></div><div class="finding-head-tags"><span class="badge badge-{e(severity)}">{label}</span>'
            f'{chip}<span class="status-pill {status[0]}">{status[1]}</span></div></div>'
            f'<div class="finding-body"><table class="detail-grid">{body}</table>{img}</div></article>')


def steps_html(steps):
    return '<ol class="steps">' + "".join(f"<li>{e(s)}</li>" for s in steps) + "</ol>" if steps else ""


def render(sesi):
    s = dict(sesi.data)
    findings, cases = sesi.read_jsonl("findings.jsonl"), sesi.read_jsonl("cases.jsonl")
    audit = load_audit(sesi)
    progress = sesi.progress()
    s["_kategori"] = f"{sum(1 for p in progress.values() if p.get('selesai'))} selesai dari {len(progress)} dijalankan"
    s["_menit"] = sum(p.get("menit", 0) for p in progress.values())
    cards = [card((f["kode"], f["judul"], f["tingkat"], ["Temuan AI", f["kategori"], f"Layar: {f['layar']}"]),
                  [("Langkah Reproduksi", steps_html(f["langkah"])), ("Seharusnya", e(f["expected"])),
                   ("Yang Terjadi", e(f["actual"]))], img_data(f.get("screenshot"), sesi.dir / "shots")) for f in findings]
    audit_cards = [card((f"S-{n:02d}", i["title"], i["severity"], ["Audit keamanan"]),
                        [("Bukti", e(i["evidence"])), ("Rekomendasi", e(i["recommendation"])),
                         ("Langkah Cek Ulang", steps_html(i["steps"]))], status=("status-open", "Terdeteksi otomatis"))
                   for n, i in enumerate(audit, 1)]
    css = CSS.replace("@@APP@@", css_text(s["app"])).replace("@@PKG@@", css_text(s["package"]))
    return f"""<!DOCTYPE html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Laporan Pengujian {e(s['app'])} {e(s.get('versi', ''))}</title>
<style>{css}</style></head><body><div class="page-wrap">{header(s, findings, audit, cases)}
<h2 class="section-title">Edge Case per Kategori</h2>{kategori_section(progress, cases, findings)}
<h2 class="section-title">Detail Test Case ({len(cases)})</h2>{test_case_section(cases)}
<h2 class="section-title">Temuan Edge Case</h2><main class="findings-list">{"".join(cards) or '<p class="empty-note">Tidak ada temuan.</p>'}</main>
<h2 class="section-title">Audit Keamanan (OWASP MASVS)</h2>{"".join(audit_cards) or '<p class="empty-note">Audit keamanan belum dijalankan atau tanpa temuan.</p>'}
<p class="foot">Temuan edge case dicatat agen AI saat memakai aplikasi di HP uji; "Perlu Verifikasi" wajib dicek manusia sebelum dibuat tiket.
Audit keamanan terdeteksi otomatis dari APK dan HP uji. Dibuat {now_wib():%d %b %Y %H:%M} WIB.</p></div></body></html>"""


def browser():
    cands = [os.environ.get("REPORT_PDF_BROWSER")] + BROWSERS
    cands += [shutil.which(n) for n in ("msedge", "google-chrome", "chromium", "chromium-browser", "chrome")]
    return next((c for c in cands if c and Path(c).is_file()), None)


def print_pdf(exe, html_path, pdf_path):
    profile = tempfile.mkdtemp(prefix="apk-edge-pdf-")
    cmd = [exe, "--headless", "--disable-gpu", "--no-pdf-header-footer", f"--user-data-dir={profile}",
           f"--print-to-pdf={pdf_path}", html_path.resolve().as_uri()]
    try:
        subprocess.run(cmd, capture_output=True, timeout=PDF_TIMEOUT)
    except subprocess.TimeoutExpired:
        pass  # PDF dicek di bawah; pesan Gagal menyarankan print manual dari HTML
    finally:
        shutil.rmtree(profile, ignore_errors=True)  # Windows: browser bisa masih memegang file profil
    if not pdf_path.exists() or not pdf_path.read_bytes().startswith(PDF_MAGIC):
        raise Gagal(f"browser tidak menghasilkan PDF; buka {html_path} lalu Print > Save as PDF")


def nama_file(s):
    """Laporan-Pengujian-NJS-QC-v1.0.7-2026-12-10 (tanpa spasi agar mudah dikirim/diketik)."""
    app = re.sub(r"[^A-Za-z0-9]+", "-", s["app"]).strip("-") or "App"
    versi = re.sub(r"[^A-Za-z0-9.]+", "-", s.get("versi") or "").strip("-.")  # versionName APK: tanpa / \ : dll
    versi = f"-v{versi}" if versi else ""
    env = {"staging": "-Staging", "production": "-Production"}.get(s.get("lingkungan"), "")  # staging & production sehari tidak saling timpa
    tgl = (s.get("mulai") or now_wib().isoformat())[:ISO_DATE_LEN]
    return f"Laporan-Pengujian-{app}{versi}{env}-{tgl}"


def cli(argv):
    p = argparse.ArgumentParser(prog="report.py")
    p.add_argument("--sesi")
    sesi = Sesi.aktif(p.parse_args(argv).sesi)
    html = mask_html(sesi, render(sesi))
    out = Path(sesi.data.get("out_dir") or "hasil")
    out.mkdir(parents=True, exist_ok=True)
    html_path = out / f"{nama_file(sesi.data)}.html"
    pdf_path = html_path.with_suffix(".pdf")
    html_path.write_text(html, "utf-8")
    print(f"HTML: {html_path}")
    exe = browser()
    if not exe:
        print("Edge/Chrome tidak ditemukan: PDF dilewati, HTML tetap tersimpan.")
        return
    pdf_path.unlink(missing_ok=True)
    print_pdf(exe, html_path, pdf_path)
    sesi.log("laporan PDF dibuat")
    print(f"PDF: {pdf_path}")


if __name__ == "__main__":
    main(cli)
