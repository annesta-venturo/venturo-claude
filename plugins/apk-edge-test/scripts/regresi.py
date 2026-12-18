"""Status regresi: temuan sesi ini dibanding sesi sebelumnya untuk package yang sama.

Sesi sebelumnya = folder di ~/.apk-edge-test/sesi dengan package sama dan waktu mulai paling akhir sebelum sesi ini
(versi APK, HP, dan lingkungan boleh beda). Temuan dicocokkan per kategori lewat kemiripan kata judul + layar;
temuan audit (S) hanya bila kata judulnya sama persis (angka diabaikan). Status: Masih ada, Baru, Sudah diperbaiki, Tidak diuji ulang.
Mode uji ulang (device.py setup --uji-ulang): temuan app lama dinilai dari case `record.py case uji-ulang --ulang T-xx`.
"""
import datetime
import json
import re
from pathlib import Path

from common import SESI_DIR, WIB, Gagal
from sesi_hasil import Sesi

MASIH, BARU, DIPERBAIKI, TIDAK_DIUJI = "Masih ada", "Baru", "Sudah diperbaiki", "Tidak diuji ulang"
TIDAK_BISA = "Tidak bisa diuji ulang"  # mode uji ulang: case blocked atau temuan lama belum dicoba
STATUS = [MASIH, BARU, DIPERBAIKI, TIDAK_DIUJI]
STATUS_UJI_ULANG = [MASIH, DIPERBAIKI, TIDAK_BISA, BARU, TIDAK_DIUJI]
UJI_ULANG = "uji-ulang"  # mode sesi dan nama kategorinya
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


def daftar_sesi(pkg, sebelum, kecuali, root=SESI_DIR, platform=None):
    """[(folder, data)] sesi penuh package pkg di platform yang sama (None = Android) yang mulai sebelum `sebelum`
    (folder `kecuali` dilewati), terbaru dulu. Bundle id iOS bisa sama dengan package Android (app Flutter), jadi
    platform ikut dicocokkan. Sesi uji ulang dilewati: isinya hanya temuan yang masih ada, jadi tidak bisa jadi
    pembanding lengkap."""
    calon = []
    for path in root.glob("*/session.json"):
        if path.parent.resolve() == Path(kecuali).resolve():
            continue
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or data.get("mode") == UJI_ULANG:
            continue
        t = _mulai(data)
        if data.get("package") == pkg and data.get("platform") == platform and t and t < sebelum:
            calon.append((t, path.parent, data))
    calon.sort(key=lambda c: c[0], reverse=True)
    return [(folder, data) for _, folder, data in calon]


def cari_sesi(pkg, sebelum, kecuali, root=SESI_DIR, platform=None):
    """Sesi penuh package pkg (platform sama) dengan waktu mulai paling akhir sebelum `sebelum`, atau None."""
    calon = daftar_sesi(pkg, sebelum, kecuali, root, platform)
    return Sesi(calon[0][0]) if calon else None


def sesi_sebelumnya(sesi, root=SESI_DIR):
    """Sesi penuh package yang sama dengan waktu mulai paling akhir sebelum sesi ini, atau None. Sesi uji ulang
    memakai sesi yang dicatat saat setup (`uji_ulang.dari`) bila foldernya masih ada."""
    dari = (sesi.data.get("uji_ulang") or {}).get("dari")
    if dari and (root / dari / "session.json").exists():
        return Sesi(root / dari)
    now = _mulai(sesi.data)
    return cari_sesi(sesi.pkg, now, sesi.dir, root, sesi.data.get("platform")) if now else None


def temuan_uji_ulang(info, mulai, folder, root=SESI_DIR, lingkungan=None):
    """(sesi sebelumnya, temuan app lengkap dengan langkahnya) untuk setup --uji-ulang; Gagal bila tidak ada.
    `info` = keterangan app dari setup (package, dan platform untuk iOS).
    Sesi tanpa temuan (mis. dibatalkan) dilewati; sesi dengan lingkungan yang sama didahulukan."""
    platform = info.get("platform")
    calon = daftar_sesi(info["package"], _mulai({"mulai": mulai}), folder, root, platform)
    if not calon:
        di = " di iOS" if platform else ""  # sesi Android dengan bundle id sama tidak dipakai untuk iOS, dan sebaliknya
        raise Gagal(f"--uji-ulang: belum ada sesi sebelumnya untuk package ini{di}. Jalankan mode penuh dulu (tanpa --uji-ulang).")
    if lingkungan:  # stabil: dalam tiap kelompok tetap terbaru dulu
        calon.sort(key=lambda c: c[1].get("lingkungan") != lingkungan)
    for path, _ in calon:
        prev = Sesi(path)
        try:
            temuan = prev.read_jsonl("findings.jsonl")
        except ValueError:
            raise Gagal(f"--uji-ulang: findings.jsonl sesi {prev.dir.name} rusak") from None
        if temuan:
            return prev, temuan
    raise Gagal("--uji-ulang: tidak ada sesi sebelumnya yang punya temuan app untuk diuji ulang")


def catatan_uji_ulang(prev, temuan):
    """Output setup --uji-ulang: tiap temuan lama dengan langkah reproduksinya."""
    lines = [f"MODE UJI ULANG: {len(temuan)} temuan dari sesi {prev.dir.name}. Ulangi langkah tiap temuan, lalu "
             'record.py case uji-ulang pass|fail|blocked "<judul>" --ulang T-xx ... (fail: catat temuan dulu dengan '
             "--kategori kategori aslinya, lalu case --temuan).",
             "Diuji ulang:"]
    for f in temuan:
        lines.append(f"{f.get('kode')} [{f.get('tingkat', '-')}] [{f.get('kategori')}] {f.get('judul')} "
                     f"(layar {f.get('layar', '-')})")
        lines += [f"  {n}. {step}" for n, step in enumerate(f.get("langkah") or [], 1)]
        lines.append(f"  Seharusnya: {f.get('expected', '-')}\n  Sebelumnya terjadi: {f.get('actual', '-')}")
    return "\n".join(lines)


def kata(text):
    return {w for w in RE_KATA.findall(str(text or "").lower()) if len(w) >= MIN_KATA and w not in KATA_UMUM}


def tanpa_angka(words):
    return {w for w in words if not w.isdigit()}


def layar_inti(text):
    """'Scan QR (Check QR)' dan 'Scan QR' dianggap layar yang sama."""
    return " ".join(RE_KATA.findall(RE_KURUNG.sub("", str(text or "")).lower()))


def skor(a, b):
    """0..1.2: overlap kata judul (dibagi judul terpendek) + bonus layar sama; 0 bila kategori beda.
    Temuan audit: 1 hanya bila kata judulnya sama persis tanpa angka. Judul audit tetap per pemeriksaan, jadi judul
    yang sekadar mirip (komponen app vs komponen bawaan library) adalah pemeriksaan lain."""
    if a["kategori"] != b["kategori"]:
        return 0.0
    ka, kb = kata(a["judul"]), kata(b["judul"])
    if a["kategori"] == AUDIT:
        return 1.0 if ka and tanpa_angka(ka) == tanpa_angka(kb) else 0.0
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


def temuan_of(case):
    """Kode temuan yang ditautkan ke test case (record.py case --temuan); data lama: string tunggal atau kosong."""
    v = case.get("temuan") or []
    return [v] if isinstance(v, str) else list(v)


def status_ulang(hasil):
    """Status temuan lama dari hasil case --ulang-nya: fail = masih ada, pass = diperbaiki, lainnya = tidak bisa."""
    if "fail" in hasil:
        return MASIH
    return DIPERBAIKI if "pass" in hasil else TIDAK_BISA


def hasil_ulang(cases, kode_baru):
    """Dari case --ulang: {kode lama: {hasil}} dan {kode lama: [kode temuan sekarang yang ditautkan]}."""
    hasil, tautan = {}, {}
    for c in cases:
        for k in c.get("ulang") or []:
            hasil.setdefault(k, set()).add(c["hasil"])
            tautan.setdefault(k, []).extend(t for t in temuan_of(c) if t in kode_baru)
    return hasil, tautan


def pisah_audit(fs):
    """(temuan app, temuan audit)."""
    return [f for f in fs if f["kategori"] != AUDIT], [f for f in fs if f["kategori"] == AUDIT]


def bandingkan_uji_ulang(lama, baru, cases, diuji):
    """Mode uji ulang: temuan app lama dinilai dari case --ulang (temuan sekarang yang ditautkan case itu ikut tampil),
    temuan app sekarang tanpa tautan = Baru, temuan audit tetap dicocokkan lewat judul."""
    (lama_app, lama_audit), (baru_app, baru_audit) = pisah_audit(lama), pisah_audit(baru)
    by_kode = {f["kode"]: f for f in baru_app}
    hasil, tautan = hasil_ulang(cases, by_kode)
    rows = []
    for f in lama_app:
        link = tautan.get(f["kode"])
        rows.append({"lama": f, "baru": by_kode[link[0]] if link else None, "status": status_ulang(hasil.get(f["kode"], set()))})
    dipakai = {r["baru"]["kode"] for r in rows if r["baru"]}
    rows += [{"lama": None, "baru": f, "status": BARU} for f in baru_app if f["kode"] not in dipakai]
    return rows + bandingkan(lama_audit, baru_audit, [], diuji)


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
    fn = bandingkan_uji_ulang if sesi.data.get("mode") == UJI_ULANG else bandingkan
    return prev, fn(lama, temuan_sesi(sesi), sesi.read_jsonl("cases.jsonl"), diuji)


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
