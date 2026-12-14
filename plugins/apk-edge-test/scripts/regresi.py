"""Status regresi: temuan sesi ini dibanding sesi sebelumnya untuk package yang sama.

Sesi sebelumnya = folder di ~/.apk-edge-test/sesi dengan package sama dan waktu mulai paling akhir sebelum sesi ini
(versi APK, HP, dan lingkungan boleh beda). Temuan dicocokkan per kategori lewat kemiripan kata judul + layar;
temuan audit (S) lewat judul yang sama. Status: Masih ada, Baru, Sudah diperbaiki, Tidak diuji ulang.
"""
import datetime
import json
import re

from common import SESI_DIR, WIB, Sesi

MASIH, BARU, DIPERBAIKI, TIDAK_DIUJI = "Masih ada", "Baru", "Sudah diperbaiki", "Tidak diuji ulang"
STATUS = [MASIH, BARU, DIPERBAIKI, TIDAK_DIUJI]
AUDIT = "audit"  # kategori semu untuk temuan audit keamanan (S)
MIN_SKOR = 0.4  # kemiripan minimum agar dua temuan dianggap masalah yang sama
BONUS_LAYAR = 0.2  # tambahan skor bila layarnya sama
MIN_KATA_SAMA = 2  # minimal kata judul yang sama
MIN_KATA = 3  # kata lebih pendek (di, ke, qr) diabaikan saat membandingkan judul
KATA_UMUM = {"yang", "dan", "dengan", "saat", "lalu", "atau", "untuk", "dari", "pada", "ini", "itu", "app", "layar"}
ISO_DATE_LEN = len("YYYY-MM-DD")
RE_KATA = re.compile(r"[a-z0-9]+")
RE_KURUNG = re.compile(r"\(.*?\)")


def _mulai(data):
    """Waktu mulai sesi (aware; tanpa zona dianggap WIB agar bisa dibandingkan), atau None."""
    try:
        t = datetime.datetime.fromisoformat(data.get("mulai") or "")
    except (TypeError, ValueError, AttributeError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=WIB)


def sesi_sebelumnya(sesi, root=SESI_DIR):
    """Sesi package yang sama dengan waktu mulai paling akhir sebelum sesi ini, atau None."""
    now = _mulai(sesi.data)
    if not now:
        return None
    best = None
    for path in root.glob("*/session.json"):
        if path.parent.resolve() == sesi.dir.resolve():
            continue
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        t = _mulai(data)
        if data.get("package") == sesi.pkg and t and t < now and (not best or t > best[0]):
            best = (t, path.parent)
    return Sesi(best[1]) if best else None


def kata(text):
    return {w for w in RE_KATA.findall(str(text or "").lower()) if len(w) >= MIN_KATA and w not in KATA_UMUM}


def layar_inti(text):
    """'Scan QR (Check QR)' dan 'Scan QR' dianggap layar yang sama."""
    return " ".join(RE_KATA.findall(RE_KURUNG.sub("", str(text or "")).lower()))


def skor(a, b):
    """0..1.2: overlap kata judul (dibagi judul terpendek) + bonus layar sama; 0 bila kategori beda."""
    if a["kategori"] != b["kategori"]:
        return 0.0
    ka, kb = kata(a["judul"]), kata(b["judul"])
    if not ka or not kb:
        return 0.0
    sama = len(ka & kb)
    if sama < min(MIN_KATA_SAMA, len(ka), len(kb)):  # satu kata umum layar (mis. "login") belum berarti masalah sama
        return 0.0
    bonus = BONUS_LAYAR if layar_inti(a.get("layar")) == layar_inti(b.get("layar")) else 0.0
    return sama / min(len(ka), len(kb)) + bonus


def pasangkan(lama, baru):
    """Pasangan (i_lama, i_baru) paling mirip lebih dulu, tiap temuan dipakai sekali."""
    cands = sorted(((skor(a, b), i, j) for i, a in enumerate(lama) for j, b in enumerate(baru)), reverse=True)
    used_i, used_j, pairs = set(), set(), {}
    for s, i, j in cands:
        if s >= MIN_SKOR and i not in used_i and j not in used_j:
            used_i.add(i)
            used_j.add(j)
            pairs[i] = j
    return pairs


def status_hilang(f, cases, diuji):
    """Temuan lama yang tidak muncul lagi: diperbaiki bila kategorinya diuji dan case mirip lulus."""
    if f["kategori"] == AUDIT:
        return DIPERBAIKI if AUDIT in diuji else TIDAK_DIUJI
    hasil = {c["hasil"] for c in cases if skor(f, c) >= MIN_SKOR}
    if f["kategori"] in diuji and hasil == {"pass"}:  # ada case mirip yang masih fail/blocked = belum pasti diperbaiki
        return DIPERBAIKI
    return TIDAK_DIUJI


def judul_audit(sesi):
    """Judul temuan audit; None bila audit.json tidak ada atau rusak (audit dianggap tidak dijalankan)."""
    try:
        issues = json.loads((sesi.dir / "audit.json").read_text("utf-8"))["issues"]
        return [i["title"] for i in issues]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def temuan_sesi(sesi):
    """Temuan app (T) + audit (S) dalam satu bentuk {kode, kategori, layar, judul}."""
    app = [{k: f.get(k, "") for k in ("kode", "kategori", "layar", "judul")} for f in sesi.read_jsonl("findings.jsonl")]
    return app + [{"kode": f"S-{n:02d}", "kategori": AUDIT, "layar": "", "judul": t}
                  for n, t in enumerate(judul_audit(sesi) or [], 1)]


def bandingkan(lama, baru, cases, diuji):
    """[{lama, baru, status}]: temuan sekarang (Masih ada/Baru) urut catat, lalu temuan lama yang hilang.
    diuji = kategori yang selesai di sesi ini (+ AUDIT bila audit dijalankan)."""
    pairs = pasangkan(lama, baru)
    by_baru = {j: i for i, j in pairs.items()}
    rows = [{"lama": lama[by_baru[j]] if j in by_baru else None, "baru": b, "status": MASIH if j in by_baru else BARU}
            for j, b in enumerate(baru)]
    rows += [{"lama": a, "baru": None, "status": status_hilang(a, cases, diuji)}
             for i, a in enumerate(lama) if i not in pairs]
    return rows


def regresi(sesi, prev):
    """(sesi_lama, rows) untuk laporan; None bila tidak ada sesi sebelumnya."""
    if not prev:
        return None
    try:
        lama = temuan_sesi(prev)
    except (ValueError, AttributeError):  # findings.jsonl sesi lama rusak: laporan tanpa bagian regresi
        return None
    diuji = {k for k, p in sesi.progress().items() if p.get("selesai")}
    if judul_audit(sesi) is not None:
        diuji.add(AUDIT)
    return prev, bandingkan(lama, temuan_sesi(sesi), sesi.read_jsonl("cases.jsonl"), diuji)


def catatan_setup(sesi, root=SESI_DIR):
    """Teks untuk output setup: temuan sesi sebelumnya yang harus diuji ulang lebih dulu."""
    prev = sesi_sebelumnya(sesi, root)
    if not prev:
        return "Sesi sebelumnya: tidak ada (laporan tanpa bagian regresi)"
    try:
        items = [f for f in temuan_sesi(prev) if f["kategori"] != AUDIT]
    except (ValueError, AttributeError):
        return f"Sesi sebelumnya: {prev.dir.name} tidak terbaca (findings.jsonl rusak); laporan tanpa bagian regresi"
    lines = "".join(f"\n  {f['kode']} [{f['kategori']}] {f['judul']} (layar {f['layar']})" for f in items)
    return (f"Sesi sebelumnya: {prev.dir.name} ({str(prev.data.get('mulai'))[:ISO_DATE_LEN]}), {len(items)} temuan. "
            f"Uji ulang dulu di kategorinya sebelum eksplorasi:{lines or ' -'}")
