"""Laporan sesi apk-edge-test: findings.jsonl + cases.jsonl + audit.json -> HTML -> PDF.

  report.py [--sesi <folder>]    tulis ./hasil/Laporan-Pengujian-<App>-v<versi>[-iOS]-<Staging|Production>-<tanggal>.html dan .pdf

Isi: kesimpulan, matriks hasil test case per kategori, temuan (T = app di HP, S = audit APK) urut tingkat,
lalu semua test case per kategori dengan screenshot bukti. Sesi --uji-ulang: Laporan-Uji-Ulang-..., bagian "Dibanding pengujian sebelumnya"
menjadi isi utama. PDF dicetak Edge/Chrome headless (env REPORT_PDF_BROWSER untuk path lain).
Tanpa browser, HTML tetap disimpan.
"""
import argparse
import base64
import datetime
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path

import regresi
from common import PLATFORM_IOS, PNG_MAGIC, WIB, Gagal, main, mask_password, now_wib
from record import KATEGORI
from sesi_hasil import Sesi

SEMUA_KATEGORI = KATEGORI + [regresi.UJI_ULANG]

SEVERITY = [("high", "Tinggi"), ("medium", "Sedang"), ("low", "Rendah"), ("info", "Info")]
SEV_RANK = {k: n for n, (k, _) in enumerate(SEVERITY)}
CASE_LABEL = {"pass": "Aman", "fail": "Bermasalah", "blocked": "Tidak bisa diuji"}
KATEGORI_LABEL = {"edge-input": "Input", "edge-interaksi": "Interaksi", "edge-jaringan": "Jaringan",
                  "edge-navigasi": "Navigasi", "edge-siklus": "Siklus hidup app", "edge-destruktif": "Destruktif",
                  "edge-keamanan": "Keamanan", regresi.UJI_ULANG: "Uji ulang"}
ENV_LABEL = {"staging": "Staging", "production": "Production"}
BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]
ANGKA = ["nol", "satu", "dua", "tiga", "empat", "lima", "enam", "tujuh", "delapan", "sembilan", "sepuluh"]
RE_PERINTAH = re.compile(r"^(adb|aapt2?|apksigner|jarsigner|keytool|openssl|curl)\b")  # langkah cek ulang = perintah terminal
EXP_CLASS, ACT_CLASS = ' class="exp"', ' class="act"'  # kolom Seharusnya / Yang terjadi
STATUS_T, STATUS_S = "Perlu Verifikasi", "Terdeteksi otomatis"
PDF_MAGIC = b"%PDF"
PDF_TIMEOUT = 180  # detik
DATA_URI_PREFIX = "data:image/png;base64,"
RE_DATA_URI = re.compile(r"(data:image/png;base64,[A-Za-z0-9+/=]+)")
PNG_HEAD_B64 = 44  # 44 karakter base64 = 33 byte: cukup untuk header IHDR (lebar, tinggi)
PNG_SIZE = slice(16, 24)  # offset lebar+tinggi (big-endian uint32) di header PNG
ISO_DATE_LEN = len("YYYY-MM-DD")
THUMB_LEBAR = 144  # px: 2x lebar tampil .tshot (72px), tetap tajam di PDF; ±20 KB per case, bukan screenshot utuh
THUMB_TIMEOUT = 300  # detik per panggilan PowerShell (satu kelompok) atau per file sips
THUMB_PER_PANGGILAN = 50  # path per panggilan PowerShell: env Windows dibatasi ±32 KB
THUMB_DIR = "thumb"  # di dalam shots/ sesi: lolos cek img_data
# Windows: perkecil lewat .NET System.Drawing (tanpa dependensi); daftar file lewat env agar path berspasi aman
PS_THUMB = r"""Add-Type -AssemblyName System.Drawing
$w = [int]$env:APK_THUMB_LEBAR
foreach ($f in ($env:APK_THUMB_FILES -split "`n")) {
  try {
    $img = [System.Drawing.Image]::FromFile($f)
    $h = [int][Math]::Max(1, $img.Height * $w / $img.Width)
    $bmp = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.DrawImage($img, 0, 0, $w, $h)
    $bmp.Save((Join-Path $env:APK_THUMB_DIR ([IO.Path]::GetFileName($f))), [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose(); $img.Dispose()
  } catch { }
}"""
BROWSERS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
CSS = (Path(__file__).parent / "report.css").read_text("utf-8")
FONT = ('<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
        '<link href="https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@62..125,300..800&display=swap" rel="stylesheet">')
WADAH_APK, WADAH_IOS = "APK", "app iOS"  # sebutan file yang diaudit per platform
LEDE_TEMUAN = ("diurutkan dari yang paling berat. T adalah temuan saat memakai app di perangkat uji. S adalah temuan dari audit keamanan {wadah}. "
               "Temuan berstatus perlu verifikasi harus dicek orang dulu sebelum jadi tiket.")
LEDE_KATEGORI = ("Setiap kategori berisi ringkasan dari agen AI, lalu semua kasus yang dicoba, termasuk yang aman. "
                 "Baris merah adalah kasus bermasalah.")
RG_CLASS = {regresi.MASIH: "r-fail", regresi.BARU: "r-new", regresi.DIPERBAIKI: "r-pass", regresi.TIDAK_DIUJI: "r-blocked",
            regresi.TIDAK_BISA: "r-blocked"}
LEDE_REGRESI = ("Temuan dicocokkan otomatis per kategori dari judul dan layar, temuan audit dari judulnya. "
                "Sudah diperbaiki berarti kategorinya diuji ulang dan kasus serupa kini aman.")
LEDE_UJI_ULANG = ("Tiap temuan sesi sebelumnya diuji ulang dengan langkah yang sama. Tidak bisa diuji ulang berarti "
                  "langkahnya tidak bisa dijalankan atau belum dicoba. Temuan audit dicocokkan dari judulnya.")
FOOT = "Temuan edge case dicatat agen AI saat memakai aplikasi di perangkat uji. Temuan keamanan terdeteksi otomatis dari file app (APK/app iOS) dan perangkat uji."


def waktu_wib(iso):
    try:
        return datetime.datetime.fromisoformat(iso).astimezone(WIB)
    except (TypeError, ValueError):
        return None


def tgl(dt):
    return f"{dt.day} {BULAN[dt.month - 1]} {dt.year}" if dt else "-"


def tgl_jam(dt):
    return f"{tgl(dt)}, {dt:%H:%M} WIB" if dt else "-"


def angka(n):
    return ANGKA[n] if n < len(ANGKA) else str(n)


def log_tanpa_aktivitas(sesi, line):
    """Catat ke log.txt tanpa menggeser waktu aksi terakhir sesi (sesi_hasil.aktivitas_sesi): membuat laporan sesi lama
    bukan tanda sesi itu sedang dipakai lagi."""
    log = sesi.dir / "log.txt"
    try:
        st = log.stat()
    except OSError:
        st = None
    sesi.log(line)
    if st:
        os.utime(log, (st.st_atime, st.st_mtime))


def png_sesi(path, shots_dir):
    """Path PNG di folder shots/ sesi (hanya header yang dibaca), atau None."""
    p = Path(path or "").resolve()
    try:
        with p.open("rb") as f:
            ok = Path(shots_dir).resolve() in p.parents and f.read(len(PNG_MAGIC)) == PNG_MAGIC
    except OSError:
        return None
    return p if ok else None


def img_data(path, shots_dir):
    """Data URI screenshot; hanya PNG di folder shots/ sesi yang ikut ke laporan."""
    p = png_sesi(path, shots_dir)
    try:
        return DATA_URI_PREFIX + base64.b64encode(p.read_bytes()).decode() if p else ""
    except OSError:
        return ""


def buat_thumbnail(paths, thumb_dir):
    """Perkecil screenshot case ke thumb_dir (lebar THUMB_LEBAR): sips di macOS, System.Drawing di Windows. Tool tidak
    ada/gagal: dilewati, case tampil tanpa gambar (shot_case). Thumbnail yang sudah ada tidak dibuat ulang."""
    todo = list(dict.fromkeys(str(p) for p in paths if not thumbnail_segar(p, thumb_dir / p.name)))
    if not todo:
        return
    try:
        thumb_dir.mkdir(exist_ok=True)
        if shutil.which("sips"):
            for p in todo:
                subprocess.run(["sips", "--resampleWidth", str(THUMB_LEBAR), p, "--out", str(thumb_dir / Path(p).name)],
                               capture_output=True, timeout=THUMB_TIMEOUT)
        elif shutil.which("powershell"):
            for i in range(0, len(todo), THUMB_PER_PANGGILAN):
                env = {**os.environ, "APK_THUMB_LEBAR": str(THUMB_LEBAR), "APK_THUMB_DIR": str(thumb_dir),
                       "APK_THUMB_FILES": "\n".join(todo[i:i + THUMB_PER_PANGGILAN])}
                subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_THUMB], env=env,
                               capture_output=True, timeout=THUMB_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        pass  # laporan tetap jadi, case tanpa gambar


def thumbnail_segar(src, thumb):
    """Thumbnail sudah ada, tidak kosong, dan tidak lebih tua dari screenshot-nya (screenshot ditimpa = buat ulang)."""
    try:
        st = thumb.stat()
        return st.st_size > 0 and st.st_mtime >= Path(src).stat().st_mtime
    except OSError:
        return False


def shot_case(path, shots_dir):
    """Data URI thumbnail bukti case (buat_thumbnail); kosong bila thumbnail tidak ada/basi atau screenshot bukan PNG
    di shots/ sesi. Tidak jatuh ke screenshot utuh: 40+ PNG utuh membuat HTML puluhan MB dan cetak PDF timeout."""
    thumb = Path(shots_dir) / THUMB_DIR / Path(path or "").name
    return png_sesi(path, shots_dir) and thumbnail_segar(path, thumb) and img_data(thumb, shots_dir) or ""


def thumbnail_case(cases, shots):
    """Case + data URI thumbnail-nya ("shot"); case yang screenshot-nya ada tapi thumbnail gagal dicatat di stderr."""
    ada = [Path(c["screenshot"]) for c in cases if png_sesi(c.get("screenshot"), shots)]
    buat_thumbnail(ada, shots / THUMB_DIR)
    bukti = [{**c, "shot": shot_case(c.get("screenshot"), shots)} for c in cases]  # hanya PNG di shots/ sesi
    tanpa = len(ada) - sum(bool(c["shot"]) for c in bukti)
    if tanpa:
        print(f"Catatan: {tanpa} case tampil tanpa screenshot (thumbnail tidak bisa dibuat: sips/PowerShell tidak ada "
              f"atau gagal); screenshot utuh tetap di {shots}", file=sys.stderr)
    return bukti


def png_size(uri):
    """(lebar, tinggi) dari data URI PNG; (0, 0) bila header terpotong."""
    head = base64.b64decode(uri[len(DATA_URI_PREFIX):][:PNG_HEAD_B64] + "==")
    return struct.unpack(">II", head[PNG_SIZE]) if len(head) >= PNG_SIZE.stop else (0, 0)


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


def anchor(kode):
    return e(str(kode).lower())


temuan_of = regresi.temuan_of


def hitung(cases):
    return {k: sum(1 for c in cases if c["hasil"] == k) for k in CASE_LABEL}


def steps_html(steps, perintah=False):
    """Langkah bernomor; perintah terminal (adb/aapt/..) ditampilkan monospace bila perintah=True."""
    li = lambda s: f"<span>{e(s)}</span>" if perintah and RE_PERINTAH.match(s) else e(s)
    return '<ol class="steps">' + "".join(f"<li>{li(s)}</li>" for s in steps) + "</ol>" if steps else ""


def pair(kiri, kanan, cls=("", "")):  # cls: atribut class siap pakai, mis. ' class="exp"'
    """Dua kolom (Seharusnya | Yang terjadi, atau Bukti | Yang perlu dilakukan): (judul, isi)."""
    col = lambda c, item: f'<div{c}><h4>{item[0]}</h4><p>{e(item[1]) or "-"}</p></div>'
    return f'<div class="pair">{col(cls[0], kiri)}{col(cls[1], kanan)}</div>'


# ---------- Kepala laporan ----------

def uji_ulang(s):
    return s.get("mode") == regresi.UJI_ULANG


def ios(s):
    return s.get("platform") == PLATFORM_IOS


def wadah(s):
    """Sebutan file yang diaudit: APK (Android) atau app iOS."""
    return WADAH_IOS if ios(s) else WADAH_APK


def sebutan_perangkat(s):
    """Label baris perangkat di meta laporan: HP Android atau Simulator iOS."""
    return "Simulator uji" if ios(s) else "HP uji"


def label_hp(s, pemisah=", "):
    """'Infinix X6728, Android 15' atau 'iPhone 15 (Simulator), iOS 17.2' (pemisah model dan sistem operasi)."""
    os_ = f"iOS {s.get('ios', '-')}" if ios(s) else f"Android {s.get('android', '-')}"
    return f"{s.get('model', '-')}{pemisah}{os_}"


def masthead(s):
    env = ENV_LABEL.get(s.get("lingkungan"), "")
    versi = f" <span>{e(s.get('versi'))}</span>" if s.get("versi") else ""
    badge = f'<span class="env">{env}</span>' if env else ""
    kind = "Laporan uji ulang temuan sebelumnya" if uji_ulang(s) else "Laporan pengujian edge case"
    return (f'<header class="mast"><p class="kind">{kind} dan audit keamanan {wadah(s)}</p>'
            f"<h1>{e(s['app'])}{versi}</h1>{badge}</header>")


def kalimat_audit(audit, s):
    if not audit:
        return ""
    high = [i["title"] for i in audit if i["severity"] == "high"]
    if not high:
        return f"Audit {wadah(s)} tidak menemukan masalah tinggi."
    return f"Audit {wadah(s)} menemukan {angka(len(high))} masalah tinggi: {e('; '.join(high))}."


def verdict(s, cases, audit):
    """Kalimat pembuka: jumlah test case bermasalah/tidak bisa diuji (+ alasannya), lalu kesimpulan sesi
    (record.py kesimpulan) atau, bila belum ada, masalah tinggi dari audit."""
    by = hitung(cases)
    alasan = f" karena {e(s['alasan_blocked'])}" if s.get("alasan_blocked") else ""
    tail = f", dan {by['blocked']} lagi tidak bisa diuji{alasan}" if by["blocked"] else ""
    extra = e(s.get("kesimpulan")) or kalimat_audit(audit, s)
    return f'<p class="verdict"><b>{by["fail"]} dari {len(cases)} test case bermasalah</b>{tail}. {extra}</p>'


def verdict_uji_ulang(s, reg, audit):
    """Kalimat pembuka laporan uji ulang: status temuan app sesi sebelumnya."""
    extra = e(s.get("kesimpulan")) or kalimat_audit(audit, s)
    if not reg:
        return f'<p class="verdict"><b>Data sesi sebelumnya tidak terbaca</b>, status temuan lama tidak bisa ditentukan. {extra}</p>'
    rows = [r for r in reg[1] if r["lama"] and r["lama"]["kategori"] != regresi.AUDIT]
    n = {st: sum(1 for r in rows if r["status"] == st) for st in regresi.STATUS_UJI_ULANG}
    return (f'<p class="verdict"><b>Dari {len(rows)} temuan app sebelumnya, {n[regresi.MASIH]} masih ada</b>, '
            f"{n[regresi.DIPERBAIKI]} sudah diperbaiki, dan {n[regresi.TIDAK_BISA]} tidak bisa diuji ulang. {extra}</p>")


def matrix_row(name, cases):
    cells = "".join(f'<a class="cell c-{e(c["hasil"])}" href="#{anchor(c["kode"])}" title="{e(c["kode"])}: {e(c["judul"])} '
                    f'({CASE_LABEL[c["hasil"]]})"><span class="sr">{e(c["kode"])} {CASE_LABEL[c["hasil"]]}</span></a>'
                    for c in cases)
    fail = hitung(cases)["fail"]
    note = f"{len(cases)} kasus" + (f", <b>{fail} bermasalah</b>" if fail else "")
    return (f'<div class="mrow"><a class="mlabel" href="#{e(name)}">{e(KATEGORI_LABEL.get(name, name))}</a>'
            f'<div class="cells">{cells}</div><span class="mnote">{note}</span></div>')


def matrix(groups, cases):
    by = hitung(cases)
    rows = "".join(matrix_row(name, cs) for name, cs in groups if cs)
    legend = "".join(f'<span><i class="c-{k}"></i>{lbl}, {by[k]}</span>' for k, lbl in CASE_LABEL.items())
    return (f'<section class="matrix" aria-label="Hasil {len(cases)} test case per kategori">{rows}'
            f'<div class="legend">{legend}</div></section>')


def meta(s, progress, items):
    sev = {k: sum(1 for f in items if f["sev"] == k) for k, _ in SEVERITY}
    temuan = ", ".join(f"{n} {lbl.lower()}" for (k, lbl), n in zip(SEVERITY, sev.values()) if n) or "Tidak ada"
    selesai = sum(1 for p in progress.values() if p.get("selesai"))
    rows = [("Package", s["package"]), (f"File {wadah(s)}", Path(s["apk"]).name), (sebutan_perangkat(s), label_hp(s)),
            ("Mulai", tgl_jam(waktu_wib(s.get("mulai")))),
            ("Kategori", f"{selesai} selesai dari {len(progress)}"),
            ("Durasi aktif", f"{sum(p.get('menit', 0) for p in progress.values()):.0f} menit"),
            ("Temuan", temuan), ("Laporan dibuat", tgl_jam(now_wib()))]
    return '<dl class="meta">' + "".join(f"<div><dt>{k}</dt><dd>{e(v)}</dd></div>" for k, v in rows) + "</dl>"


# ---------- Dibanding pengujian sebelumnya ----------

def rg_cell(f, link):
    if not f:
        return "<td>-</td>"
    kode = f'<a href="#{anchor(f["kode"])}">{e(f["kode"])}</a>' if link else e(f["kode"])
    return f'<td><b>{kode}</b> {e(f["judul"])}</td>'


def status_tampil(status, rows, mode_uji_ulang):
    """Mode penuh: semua status (juga yang 0). Uji ulang: Baru/Tidak diuji ulang (audit) hanya bila ada."""
    opsional = (regresi.BARU, regresi.TIDAK_DIUJI) if mode_uji_ulang else ()
    return [st for st in status if st not in opsional or any(r["status"] == st for r in rows)]


def regresi_section(reg, mode_uji_ulang=False):
    """Bagian 'Dibanding pengujian sebelumnya'; kosong bila tidak ada sesi sebelumnya untuk package ini."""
    if not reg:
        return ""
    prev, rows = reg
    status, lede = (regresi.STATUS_UJI_ULANG, LEDE_UJI_ULANG) if mode_uji_ulang else (regresi.STATUS, LEDE_REGRESI)
    d = prev.data
    lama = f"{tgl_jam(waktu_wib(d.get('mulai')))}, versi {d.get('versi') or '-'}, {label_hp(d, ' ')}"
    counts = "".join(f'<span><span class="res {RG_CLASS[st]}">{st}</span> {sum(1 for r in rows if r["status"] == st)}</span>'
                     for st in status_tampil(status, rows, mode_uji_ulang))
    body = "".join(f'<tr>{rg_cell(r["lama"], False)}{rg_cell(r["baru"], True)}<td><span class="res {RG_CLASS[r["status"]]}">'
                   f'{r["status"]}</span></td></tr>' for r in rows)
    return (f'<section class="rg-sec" aria-labelledby="h-rg"><h2 id="h-rg">Dibanding pengujian sebelumnya</h2>'
            f'<p class="lede">Sesi sebelumnya: {e(lama)}. {lede}</p><div class="rgsum">{counts}</div>'
            f'<table class="rg"><thead><tr><th>Temuan sebelumnya</th><th>Temuan sekarang</th><th>Status</th></tr></thead>'
            f"<tbody>{body}</tbody></table></section>")


# ---------- Temuan ----------

def logcat_html(teks):
    """Potongan logcat temuan (record.py temuan --logcat): bisa dilipat di HTML, dicetak terbuka di PDF."""
    if not teks:
        return ""
    n = len(teks.splitlines())
    return f'<details class="log"><summary>Potongan logcat ({n} baris)</summary><pre>{e(teks)}</pre></details>'


def html_cetak(html):
    """Versi HTML untuk PDF: blok logcat yang terlipat dibuka agar isinya ikut tercetak."""
    return html.replace('<details class="log">', '<details class="log" open>')


def item_app(f, shots_dir, tc_links):
    tcs = tc_links.get(f["kode"], [])
    tclink = ('<p class="tclink">Test case: ' + ", ".join(f'<a href="#{anchor(t)}">{e(t)}</a>' for t in tcs) + "</p>") if tcs else ""
    kolom = pair(("Seharusnya", f["expected"]), ("Yang terjadi", f["actual"]), (EXP_CLASS, ACT_CLASS))
    body = f"<h4>Langkah</h4>{steps_html(f['langkah'])}{kolom}{logcat_html(f.get('logcat'))}{tclink}"
    src = f"{KATEGORI_LABEL.get(f['kategori'], f['kategori'])} di layar {f['layar']}"
    return {"kode": f["kode"], "sev": f["tingkat"], "src": src, "judul": f["judul"], "status": STATUS_T, "body": body,
            "shot": img_data(f.get("screenshot"), shots_dir)}


def item_audit(n, i, sumber="Audit keamanan APK"):
    body = (f"{pair(('Bukti', i['evidence']), ('Yang perlu dilakukan', i['recommendation']))}"
            f"<h4>Cara cek ulang</h4>{steps_html(i['steps'], perintah=True)}")
    return {"kode": f"S-{n:02d}", "sev": i["severity"], "src": sumber, "judul": i["title"],
            "status": STATUS_S, "body": body, "shot": ""}


def finding_html(f):
    label = dict(SEVERITY).get(f["sev"], f["sev"])
    w, h = png_size(f["shot"]) if f["shot"] else (0, 0)
    fig = (f'<figure class="shot"><img src="{f["shot"]}" alt="Screenshot {e(f["kode"])}" width="{w}" height="{h}" '
           f'loading="lazy"><figcaption>Layar saat temuan dicatat</figcaption></figure>') if f["shot"] else ""
    cls = f"finding sev-{e(f['sev'])}" + (" has-shot" if fig else "")
    return (f'<article class="{cls}" id="{anchor(f["kode"])}"><header class="fhead"><span class="fid">{e(f["kode"])}</span>'
            f'<span class="sev">{e(label)}</span><span class="fsrc">{e(f["src"])}</span><span class="fstatus">{f["status"]}</span>'
            f'</header><div class="fgrid"><div class="fbody"><h3>{e(f["judul"])}</h3>{f["body"]}</div>{fig}</div></article>')


def urut_temuan(items):
    """Paling berat dulu; dalam tingkat yang sama temuan audit (S) sebelum temuan app (T), lalu urutan catat."""
    return sorted(items, key=lambda f: (SEV_RANK.get(f["sev"], len(SEVERITY)), not f["kode"].startswith("S")))


def findings_section(items, sebutan=WADAH_APK):
    if not items:
        return '<section class="findings-sec"><h2 id="h-findings">Temuan</h2><p class="lede">Tidak ada temuan.</p></section>'
    return (f'<section class="findings-sec" aria-labelledby="h-findings"><h2 id="h-findings">Temuan</h2>'
            f'<p class="lede">{angka(len(items)).capitalize()} temuan, {LEDE_TEMUAN.format(wadah=sebutan)}</p>'
            + "".join(finding_html(f) for f in urut_temuan(items)) + "</section>")


# ---------- Test case per kategori ----------

def tc_row(c):
    """Satu baris test case; screenshot bukti (juga case pass) tampil sebagai thumbnail di kolom hasil.
    Case lama tanpa langkah/expected/screenshot memakai catatan sebagai yang terjadi."""
    h = c["hasil"]
    layar = f'<span class="scr">Layar {e(c["layar"])}</span>' if c.get("layar") else ""
    exp = f'<span class="k">Seharusnya</span>{e(c["expected"])}' if c.get("expected") else ""
    ea = f'{exp}<span class="k">Yang terjadi</span>{e(c.get("actual") or c.get("catatan")) or "-"}'
    tofind = "".join(f'<a class="tofind" href="#{anchor(t)}">Lihat {e(t)}</a>' for t in temuan_of(c))
    lebar, tinggi = png_size(c["shot"]) if c.get("shot") else (0, 0)
    shot = (f'<img class="tshot" src="{c["shot"]}" alt="Screenshot {e(c["kode"])}" width="{lebar}" height="{tinggi}" '
            'loading="lazy">' if c.get("shot") else "")
    return (f'<tr class="row-{e(h)}" id="{anchor(c["kode"])}"><td class="tid">{e(c["kode"])}</td>'
            f'<td class="ttl"><strong>{e(c["judul"])}</strong>{layar}</td><td>{steps_html(c.get("langkah")) or "-"}</td>'
            f'<td class="ea">{ea}</td><td class="tres"><span class="res r-{e(h)}">{CASE_LABEL[h]}</span>{tofind}{shot}</td></tr>')


def kategori_html(name, p, cases):
    by = hitung(cases)
    state = f"{p.get('menit', 0)} menit" if p.get("selesai") else "belum selesai"
    counts = "".join(f", {by[k]} {lbl.lower()}" for k, lbl in CASE_LABEL.items() if by[k])
    note = f'<p class="aisum"><span class="k2">Ringkasan dari agen AI</span>{e(p["ringkasan"])}</p>' if p.get("ringkasan") else ""
    table = ('<table class="tc"><thead><tr><th>No</th><th>Test case</th><th>Langkah</th><th>Seharusnya dan yang terjadi</th>'
             '<th>Hasil</th></tr></thead><tbody>' + "".join(tc_row(c) for c in cases) + "</tbody></table>") if cases else ""
    return (f'<section class="cat" id="{e(name)}"><header class="cathead"><h3>{e(KATEGORI_LABEL.get(name, name))}</h3>'
            f'<span class="catmeta"><code>{e(name)}</code> {state}{counts}</span></header>{note}{table}</section>')


def kategori_section(groups, progress):
    body = "".join(kategori_html(name, progress.get(name, {}), cs) for name, cs in groups)
    body = body or '<p class="lede">Belum ada kategori edge case yang dijalankan.</p>'
    return (f'<section class="cats-sec" aria-labelledby="h-cats"><h2 id="h-cats">Semua test case per kategori</h2>'
            f'<p class="lede">{LEDE_KATEGORI}</p>{body}</section>')


# ---------- Rakit ----------

def load_cases(sesi):
    """Test case dengan kode TC-nn (case lama tanpa kode diberi nomor urut)."""
    return [dict(c, kode=c.get("kode") or f"TC-{n:02d}") for n, c in enumerate(sesi.read_jsonl("cases.jsonl"), 1)]


def group_cases(cases, progress):
    """[(kategori, cases)] urut KATEGORI; kategori yang dijalankan tetap tampil walau tanpa test case."""
    names = [k for k in SEMUA_KATEGORI if k in progress or any(c["kategori"] == k for c in cases)]
    return [(k, [c for c in cases if c["kategori"] == k]) for k in names]


def build_items(sesi, cases, audit):
    tc_links = {}
    for c in cases:
        for t in temuan_of(c):
            tc_links.setdefault(t, []).append(c["kode"])
    app = [item_app(f, sesi.dir / "shots", tc_links) for f in sesi.read_jsonl("findings.jsonl")]
    return app + [item_audit(n, i, f"Audit keamanan {wadah(sesi.data)}") for n, i in enumerate(audit, 1)]


def catatan_jeda(progress):
    """Catatan kaki otomatis untuk kategori yang terjeda karena HP terputus."""
    out = []
    for name, p in progress.items():
        jeda = p.get("jeda") or []
        if jeda:
            out.append(f"Kategori {KATEGORI_LABEL.get(name, name)} terjeda {angka(len(jeda))} kali ({sum(jeda):.0f} menit) "
                       "karena HP terputus; durasinya memakai waktu aktif saja.")
    return out


def footer(s, progress):
    notes = "".join(f"<p>{e(n)}</p>" for n in (s.get("catatan_laporan") or []) + catatan_jeda(progress))
    return f'<footer class="foot"><p>{FOOT}</p>{notes}</footer>'


def isi_utama(sesi, s, cases, progress):
    """Isi <main>. Mode uji ulang: hasil uji ulang (bagian regresi) tepat setelah kalimat pembuka."""
    audit = load_audit(sesi)
    shots = sesi.dir / "shots"
    bukti = thumbnail_case(cases, shots)
    groups, items = group_cases(bukti, progress), build_items(sesi, cases, audit)
    reg = regresi.regresi(sesi, regresi.sesi_sebelumnya(sesi))
    ringkas = f"{matrix(groups, cases)}\n{meta(s, progress, items)}\n"
    if uji_ulang(s):
        head = f"{verdict_uji_ulang(s, reg, audit)}\n{regresi_section(reg, True)}\n{ringkas}"
    else:
        head = f"{verdict(s, cases, audit)}\n{ringkas}{regresi_section(reg)}"
    return f"{head}{findings_section(items, wadah(s))}\n{kategori_section(groups, progress)}"


def render(sesi):
    s = dict(sesi.data)
    cases, progress = load_cases(sesi), sesi.progress()
    env = ENV_LABEL.get(s.get("lingkungan"), "").lower()
    jenis = "Uji Ulang" if uji_ulang(s) else "Pengujian"
    foot = css_text(f"{s['app']} {s.get('versi', '')}, laporan {jenis.lower()} {env} {tgl(waktu_wib(s.get('mulai')))}")
    title = f"Laporan {jenis} {e(s['app'])} {e(s.get('versi', ''))}".strip()
    return (f'<!DOCTYPE html>\n<html lang="id">\n<head>\n<meta charset="utf-8">\n'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>{title}</title>\n{FONT}\n'
            f'<style>\n{CSS.replace("@@FOOT@@", foot)}</style>\n</head>\n<body>\n<div class="sheet">\n{masthead(s)}\n<main>\n'
            f"{isi_utama(sesi, s, cases, progress)}\n</main>\n{footer(s, progress)}\n</div>\n</body>\n</html>\n")


def browser():
    cands = [os.environ.get("REPORT_PDF_BROWSER")] + BROWSERS
    cands += [shutil.which(n) for n in ("msedge", "google-chrome", "chromium", "chromium-browser", "chrome")]
    return next((c for c in cands if c and Path(c).is_file()), None)


def print_pdf(exe, html, html_path, pdf_path):
    """Cetak html (versi cetak, file sementara) ke pdf_path; html_path = HTML laporan untuk pesan gagal."""
    profile = tempfile.mkdtemp(prefix="apk-edge-pdf-")
    cetak = Path(profile) / "cetak.html"
    cmd = [exe, "--headless", "--disable-gpu", "--no-pdf-header-footer", f"--user-data-dir={profile}",
           f"--print-to-pdf={pdf_path}", cetak.as_uri()]
    try:
        cetak.write_text(html_cetak(html), "utf-8")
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
    tgl_mulai = (s.get("mulai") or now_wib().isoformat())[:ISO_DATE_LEN]
    jenis = "Uji-Ulang" if uji_ulang(s) else "Pengujian"  # uji ulang sehari dengan uji penuh tidak saling timpa
    plat = "-iOS" if ios(s) else ""  # app Flutter: laporan iOS tidak menimpa laporan Android yang sama
    return f"Laporan-{jenis}-{app}{versi}{plat}{env}-{tgl_mulai}"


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
    print_pdf(exe, html, html_path, pdf_path)
    log_tanpa_aktivitas(sesi, "laporan PDF dibuat")
    print(f"PDF: {pdf_path}")


if __name__ == "__main__":
    main(cli)
