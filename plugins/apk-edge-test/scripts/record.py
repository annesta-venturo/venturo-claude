"""Catat kemajuan, test case, dan temuan sesi apk-edge-test.

  record.py status                       kategori selesai / berjalan / belum
  record.py mulai <kategori>             tandai kategori mulai (batas waktu dihitung dari sini)
  record.py case <kategori> pass|fail|blocked "<judul>" --langkah "1" --langkah "2" --expected E --actual A
                 [--layar L] [--catatan ..] [--temuan T-01]
  record.py temuan --kategori K --judul J --tingkat high|medium|low|info --layar L
                   --langkah "1" --langkah "2" --expected E --actual A [--shot path] [--logcat]
  record.py selesai <kategori> "<ringkasan 1-3 kalimat>"
  record.py kesimpulan "<1-2 kalimat untuk pembuka laporan>" [--alasan "<kenapa case tidak bisa diuji>"]
                       [--catatan "<catatan kaki>"]
"""
import argparse
import re
import time
from pathlib import Path

from common import (CRASH_FILE, CRASH_MAKS_BARIS, DETIK_PER_MENIT, LIMIT_MENIT, PNG_MAGIC, Gagal, Sesi, main, now_wib,
                    samarkan_rahasia)

RE_KODE_TEMUAN = re.compile(r"T-\d{2,}")
KATEGORI = ["edge-input", "edge-interaksi", "edge-jaringan", "edge-navigasi",
            "edge-siklus", "edge-destruktif", "edge-keamanan"]


def check_kategori(name):
    if name not in KATEGORI:
        raise Gagal(f"kategori tidak dikenal: {name}. Pilihan: {', '.join(KATEGORI)}")


def normal_hp(sesi):
    """Jaringan nyala, potret, dan izin yang dicabut deny-permissions diberikan lagi."""
    dev = sesi.device()
    dev.reset_state()
    sesi.data.pop("layar_wh", None)  # rotasi kembali potret: swipe menunggu `device.py layar` berikutnya
    sesi.save()
    sesi.grant_back(dev)


def cmd_status(sesi, _):
    prog = sesi.progress()
    for k in KATEGORI:
        p = prog.get(k, {})
        if p.get("selesai"):
            state = "selesai"
        elif p.get("mulai"):
            state = f"berjalan {(time.time() - p['mulai']) / DETIK_PER_MENIT:.0f}/{LIMIT_MENIT} menit"
        else:
            state = "belum"
        print(f"{k}: {state}")
    print(f"temuan: {len(sesi.read_jsonl('findings.jsonl'))}, test case: {len(sesi.read_jsonl('cases.jsonl'))}")


def cmd_mulai(sesi, a):
    check_kategori(a.kategori)
    if a.kategori == "edge-destruktif":
        sesi.cek_destruktif("kategori edge-destruktif")
    normal_hp(sesi)  # tiap kategori mulai dari HP normal
    prog = sesi.progress()
    prog.setdefault(a.kategori, {})["mulai"] = time.time()
    prog[a.kategori].pop("selesai", None)
    sesi.save_progress(prog)
    sesi.log(f"mulai {a.kategori}")
    print(f"OK mulai {a.kategori} (HP direset, batas {LIMIT_MENIT} menit)")


def cmd_case(sesi, a):
    """Test case lengkap (langkah, seharusnya, yang terjadi) untuk bagian Detail Test Case di laporan."""
    check_kategori(a.kategori)
    kode = f"TC-{len(sesi.read_jsonl('cases.jsonl')) + 1:02d}"
    rec = {"kode": kode, "kategori": a.kategori, "hasil": a.hasil, "judul": a.judul, "layar": a.layar or "",
           "expected": a.expected, "actual": a.actual, "catatan": a.catatan or ""}
    rec = {k: sesi.mask(v) if isinstance(v, str) else v for k, v in rec.items()}
    rec["langkah"] = [sesi.mask(s) for s in a.langkah]
    if a.temuan:
        rec["temuan"] = cek_temuan(sesi, a.temuan)
    sesi.append_jsonl("cases.jsonl", rec)
    sesi.log(f"case {kode} {a.kategori} {a.hasil}: {a.judul}")
    print(f"OK case {kode} dicatat ({a.hasil})")


def cek_temuan(sesi, kode):
    """--temuan harus kode temuan yang sudah dicatat (T-01): baris case di laporan menaut ke kartu temuannya."""
    ada = {f["kode"] for f in sesi.read_jsonl("findings.jsonl")}
    salah = [k for k in kode if not RE_KODE_TEMUAN.fullmatch(k) or k not in ada]
    if salah:
        raise Gagal(f"--temuan tidak dikenal: {sesi.mask(', '.join(salah))}. Catat dulu dengan `record.py temuan`; yang ada: "
                    f"{', '.join(sorted(ada)) or '-'}")
    return list(dict.fromkeys(kode))  # --temuan ganda disimpan sekali


def cek_shot(sesi, shot):
    """--shot hanya PNG di folder shots/ sesi (file lain tidak boleh ikut ke laporan)."""
    path = Path(shot).resolve()
    shots = (sesi.dir / "shots").resolve()
    if shots not in path.parents or not path.is_file() or not is_png(path):
        raise Gagal(f"--shot harus file PNG hasil `device.py layar` di {shots}")
    return path


def is_png(path):
    try:
        with open(path, "rb") as f:
            return f.read(len(PNG_MAGIC)) == PNG_MAGIC
    except OSError:
        return False


def potongan_logcat(sesi):
    """Bukti logcat temuan: potongan dari peringatan CRASH TERDETEKSI terakhir (sekali pakai), atau baris crash
    terakhir di logcat HP. Maks CRASH_MAKS_BARIS baris, password/token disamarkan."""
    path = sesi.dir / CRASH_FILE
    if path.exists():
        teks = path.read_text("utf-8")
        path.unlink()
        return teks
    lines = sesi.device().crash_lines(sesi.pkg)[-CRASH_MAKS_BARIS:]
    if not lines:
        raise Gagal("--logcat: tidak ada baris crash/ANR/error Flutter di logcat HP")
    return sesi.mask(samarkan_rahasia("\n".join(lines)))


def cmd_temuan(sesi, a):
    check_kategori(a.kategori)
    n = len(sesi.read_jsonl("findings.jsonl")) + 1
    if a.shot:
        shot = str(cek_shot(sesi, a.shot))
    else:
        path = sesi.shot_path(f"temuan-{n:02d}")
        sesi.device().screenshot(path)
        shot = str(path)
    rec = {"kode": f"T-{n:02d}", "kategori": a.kategori, "judul": a.judul, "tingkat": a.tingkat,
           "layar": a.layar, "langkah": a.langkah, "expected": a.expected, "actual": a.actual,
           "screenshot": str(Path(shot).resolve()), "waktu": now_wib().isoformat(timespec="seconds")}
    if a.logcat:
        rec["logcat"] = potongan_logcat(sesi)
    rec["langkah"] = [sesi.mask(s) for s in rec["langkah"]]
    sesi.append_jsonl("findings.jsonl", {k: sesi.mask(v) if isinstance(v, str) else v for k, v in rec.items()})
    sesi.log(f"temuan {rec['kode']} [{a.tingkat}] {a.judul}")
    print(f"OK temuan {rec['kode']} dicatat, screenshot {shot}")


def cmd_selesai(sesi, a):
    check_kategori(a.kategori)
    normal_hp(sesi)
    prog = sesi.progress()
    p = prog.setdefault(a.kategori, {})
    p.update(selesai=time.time(), ringkasan=sesi.mask(a.ringkasan))
    p["menit"] = round((p["selesai"] - p.get("mulai", p["selesai"])) / DETIK_PER_MENIT, 1)
    sesi.save_progress(prog)
    sesi.log(f"selesai {a.kategori}: {a.ringkasan}")
    sisa = [k for k in KATEGORI if not prog.get(k, {}).get("selesai")]
    print(f"OK {a.kategori} selesai ({p['menit']} menit), HP direset. Belum: {', '.join(sisa) or '-'}")


def cmd_kesimpulan(sesi, a):
    """Kalimat pembuka laporan (setelah jumlah test case bermasalah) dan catatan kaki, mis. kategori berhenti lebih awal."""
    sesi.data["kesimpulan"] = sesi.mask(a.kesimpulan)
    if a.alasan is not None:  # tanpa --alasan/--catatan: nilai sebelumnya dipertahankan
        sesi.data["alasan_blocked"] = sesi.mask(a.alasan)
    if a.catatan is not None:
        sesi.data["catatan_laporan"] = [sesi.mask(c) for c in a.catatan]
    sesi.save()
    print("OK kesimpulan laporan disimpan")


def build_parser():
    p = argparse.ArgumentParser(prog="record.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    s = sub.add_parser("mulai")
    s.add_argument("kategori")
    s.set_defaults(fn=cmd_mulai)
    s = sub.add_parser("case")
    s.add_argument("kategori")
    s.add_argument("hasil", choices=["pass", "fail", "blocked"])
    s.add_argument("judul")
    s.add_argument("--langkah", action="append", required=True)
    s.add_argument("--expected", required=True)
    s.add_argument("--actual", required=True)
    s.add_argument("--layar")
    s.add_argument("--catatan")
    s.add_argument("--temuan", action="append")
    s.set_defaults(fn=cmd_case)
    s = sub.add_parser("temuan")
    for name in ("kategori", "judul", "layar", "expected", "actual"):
        s.add_argument(f"--{name}", required=True)
    s.add_argument("--tingkat", required=True, choices=["high", "medium", "low", "info"])
    s.add_argument("--langkah", action="append", required=True)
    s.add_argument("--shot")
    s.add_argument("--logcat", action="store_true", help="lampirkan potongan logcat crash (maks 30 baris, tersamar)")
    s.set_defaults(fn=cmd_temuan)
    s = sub.add_parser("selesai")
    s.add_argument("kategori")
    s.add_argument("ringkasan")
    s.set_defaults(fn=cmd_selesai)
    s = sub.add_parser("kesimpulan")
    s.add_argument("kesimpulan")
    s.add_argument("--alasan")
    s.add_argument("--catatan", action="append")
    s.set_defaults(fn=cmd_kesimpulan)
    return p


def cli(argv):
    a = build_parser().parse_args(argv)
    a.fn(Sesi.aktif(), a)


if __name__ == "__main__":
    main(cli)
