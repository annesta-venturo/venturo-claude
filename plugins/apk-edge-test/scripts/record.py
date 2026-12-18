"""Catat kemajuan, test case, dan temuan sesi apk-edge-test.

  record.py status                       kategori selesai / berjalan / belum
  (sesi setup --uji-ulang: satu kategori `uji-ulang`; case memakai --ulang T-xx = kode temuan sesi sebelumnya)
  record.py mulai <kategori>             tandai kategori mulai (batas waktu dihitung dari sini)
  record.py lanjut <kategori>            lanjutkan kategori yang berjalan/dijeda (HP terputus) tanpa mengulang case
  record.py case <kategori> pass|fail|blocked "<judul>" --langkah "1" --langkah "2" --expected E --actual A
                 [--layar L] [--catatan ..] [--temuan T-01] [--ulang T-03] [--shot path | --tanpa-shot]
                                        screenshot bukti otomatis (layar saat case dicatat) bila tanpa --shot;
                                        --tanpa-shot: layar menampilkan password/token (screenshot tidak disamarkan)
  record.py temuan --kategori K --judul J --tingkat high|medium|low|info --layar L
                   --langkah "1" --langkah "2" --expected E --actual A [--shot path | --tanpa-shot] [--logcat]
  record.py selesai <kategori> "<ringkasan 1-3 kalimat>"
  record.py kesimpulan "<1-2 kalimat untuk pembuka laporan>" [--alasan "<kenapa case tidak bisa diuji>"]
                       [--catatan "<catatan kaki>"]
"""
import argparse
import re
import time
from pathlib import Path

from common import (CRASH_FILE, CRASH_MAKS_BARIS, LIMIT_MENIT, PNG_MAGIC, Gagal, Terputus, main, menit_aktif, now_wib,
                    samarkan_rahasia, tutup_jeda)
from regresi import UJI_ULANG
from sesi_hasil import Sesi

RE_KODE_TEMUAN = re.compile(r"T-\d{2,}")
KATEGORI = ["edge-input", "edge-interaksi", "edge-jaringan", "edge-navigasi",
            "edge-siklus", "edge-destruktif", "edge-keamanan"]
MENIT_PER_TEMUAN, MENIT_UJI_ULANG = 3, (5, 25)  # batas kategori uji-ulang: 3 menit per temuan, min 5, maks 25


def kategori_sesi(sesi):
    """Kategori yang dijalankan sesi ini: mode uji ulang hanya punya kategori `uji-ulang`."""
    return [UJI_ULANG] if sesi.data.get("mode") == UJI_ULANG else KATEGORI


def check_kategori(name, pilihan=KATEGORI):
    if name not in pilihan:
        raise Gagal(f"kategori tidak dikenal: {name}. Pilihan: {', '.join(pilihan)}")


def batas_uji_ulang(sesi):
    lo, hi = MENIT_UJI_ULANG
    return max(lo, min(hi, MENIT_PER_TEMUAN * len(sesi.data["uji_ulang"]["temuan"])))


def normal_hp(sesi):
    """Jaringan nyala, potret, dan izin yang dicabut deny-permissions diberikan lagi."""
    dev = sesi.device()
    dev.reset_state()
    sesi.data.pop("layar_wh", None)  # rotasi kembali potret: swipe menunggu `layar` berikutnya
    sesi.save()
    sesi.grant_back(dev)


def batas(p):
    return p.get("batas_menit", LIMIT_MENIT)


def cmd_status(sesi, _):
    prog = sesi.progress()
    for k in kategori_sesi(sesi):
        p = prog.get(k, {})
        if p.get("selesai"):
            state = "selesai"
        elif p.get("jeda_mulai"):
            state = f"dijeda (HP terputus) di {menit_aktif(p):.0f}/{batas(p)} menit aktif: record.py lanjut {k}"
        elif p.get("mulai"):
            state = f"berjalan {menit_aktif(p):.0f}/{batas(p)} menit aktif"
        else:
            state = "belum"
        print(f"{k}: {state}")
    print(f"temuan: {len(sesi.read_jsonl('findings.jsonl'))}, test case: {len(sesi.read_jsonl('cases.jsonl'))}")


def cmd_mulai(sesi, a):
    check_kategori(a.kategori, kategori_sesi(sesi))
    if a.kategori in sesi.berjalan():
        raise Gagal(f"kategori {a.kategori} sedang berjalan: lanjutkan dengan record.py lanjut {a.kategori}, "
                    f"atau tutup dulu dengan record.py selesai {a.kategori}")
    if a.kategori == "edge-destruktif":
        sesi.cek_destruktif("kategori edge-destruktif")
    normal_hp(sesi)  # tiap kategori mulai dari HP normal
    (sesi.dir / CRASH_FILE).unlink(missing_ok=True)  # potongan crash kategori lain tidak ikut ke temuan kategori ini
    prog = sesi.progress()
    prog[a.kategori] = {"mulai": time.time()}  # mulai ulang: jeda dan selesai lama dibuang
    if a.kategori == UJI_ULANG:
        prog[a.kategori]["batas_menit"] = batas_uji_ulang(sesi)
    sesi.save_progress(prog)
    sesi.log(f"mulai {a.kategori}")
    print(f"OK mulai {a.kategori} (HP direset, batas {batas(prog[a.kategori])} menit)")


def cmd_lanjut(sesi, a):
    """Lanjutkan kategori yang berjalan setelah HP terputus/sesi Claude terhenti: jeda ditutup (waktu jeda tidak
    memotong batas), HP dinormalkan lagi, dan case yang sudah dicatat ditampilkan agar tidak diulang."""
    check_kategori(a.kategori, kategori_sesi(sesi))
    if a.kategori not in sesi.berjalan():
        raise Gagal(f"kategori {a.kategori} tidak sedang berjalan; pakai record.py mulai {a.kategori}")
    sesi.jeda(sesi.aktivitas_terakhir())  # terhenti tanpa HP terputus (Esc, Claude mati): jeda sejak aksi terakhir
    prog = sesi.progress()
    p = prog[a.kategori]
    sesi.device().ping()  # HP masih terputus = GAGAL di sini, jeda tetap berjalan
    normal_hp(sesi)
    jeda = tutup_jeda(p)
    sesi.save_progress(prog)
    sesi.log(f"lanjut {a.kategori} (jeda {jeda:.1f} menit)")
    sisa = batas(p) - menit_aktif(p)
    cases = [c for c in sesi.read_jsonl("cases.jsonl") if c["kategori"] == a.kategori]
    daftar = "".join(f"\n  {c['kode']} {c['hasil']}: {c['judul']}" for c in cases) or " -"
    print(f"OK lanjut {a.kategori} (HP dinormalkan, jeda {jeda:.0f} menit tidak dihitung), sisa {max(sisa, 0):.0f} menit."
          f"\nCase yang sudah dicatat (jangan diulang):{daftar}")
    if sisa <= 0:
        print(f"Waktu kategori habis: catat case terakhir lalu record.py selesai {a.kategori}.")


def cmd_case(sesi, a):
    """Test case lengkap (langkah, seharusnya, yang terjadi) untuk bagian Detail Test Case di laporan."""
    check_kategori(a.kategori, kategori_sesi(sesi))
    kode = f"TC-{len(sesi.read_jsonl('cases.jsonl')) + 1:02d}"
    rec = {"kode": kode, "kategori": a.kategori, "hasil": a.hasil, "judul": a.judul, "layar": a.layar or "",
           "expected": a.expected, "actual": a.actual, "catatan": a.catatan or ""}
    rec = {k: sesi.mask(v) if isinstance(v, str) else v for k, v in rec.items()}
    rec["langkah"] = [sesi.mask(s) for s in a.langkah]
    if a.temuan:
        rec["temuan"] = cek_temuan(sesi, a.temuan)
    if a.ulang:
        rec["ulang"] = cek_ulang(sesi, a.ulang)
    terputus = None
    try:
        rec["screenshot"] = "" if a.tanpa_shot else bukti_case(sesi, a.shot, kode)
    except Terputus as e:  # case tetap tersimpan (tanpa screenshot), lalu HP TERPUTUS menjeda kategori
        rec["screenshot"], terputus = "", e
    sesi.append_jsonl("cases.jsonl", rec)
    sesi.log(f"case {kode} {a.kategori} {a.hasil}: {a.judul}")
    print(f"OK case {kode} dicatat ({a.hasil})" + (f", screenshot {rec['screenshot']}" if rec["screenshot"] else ""))
    if terputus:
        raise terputus


def bukti_case(sesi, shot, kode):
    """Screenshot bukti test case (juga yang pass): --shot, atau layar saat case dicatat. Screenshot gagal (mis. layar
    FLAG_SECURE) tidak membatalkan case; HP/Simulator terputus dilempar lagi sebagai Terputus oleh cmd_case."""
    if shot:
        return str(cek_shot(sesi, shot))
    path = sesi.shot_path(f"case-{kode.lower()}")
    try:
        sesi.device().screenshot(path)
    except Terputus:
        raise
    except Gagal as e:
        print(f"Catatan: screenshot case gagal ({e}); case tetap dicatat tanpa screenshot")
        return ""
    return str(path.resolve())


def cek_temuan(sesi, kode):
    """--temuan harus kode temuan yang sudah dicatat (T-01): baris case di laporan menaut ke kartu temuannya."""
    ada = {f["kode"] for f in sesi.read_jsonl("findings.jsonl")}
    salah = [k for k in kode if not RE_KODE_TEMUAN.fullmatch(k) or k not in ada]
    if salah:
        raise Gagal(f"--temuan tidak dikenal: {sesi.mask(', '.join(salah))}. Catat dulu dengan `record.py temuan`; yang ada: "
                    f"{', '.join(sorted(ada)) or '-'}")
    return list(dict.fromkeys(kode))  # --temuan ganda disimpan sekali


def cek_ulang(sesi, kode):
    """--ulang hanya untuk sesi --uji-ulang dan harus kode temuan sesi sebelumnya yang sedang diuji ulang."""
    daftar = (sesi.data.get("uji_ulang") or {}).get("temuan")
    if not daftar:
        raise Gagal("--ulang hanya untuk sesi `device.py setup --uji-ulang`")
    salah = [k for k in kode if k not in daftar]
    if salah:
        raise Gagal(f"--ulang tidak dikenal: {sesi.mask(', '.join(salah))}. Temuan yang diuji ulang: {', '.join(daftar)}")
    return list(dict.fromkeys(kode))


def cek_shot(sesi, shot):
    """--shot hanya PNG di folder shots/ sesi (file lain tidak boleh ikut ke laporan)."""
    path = Path(shot).resolve()
    shots = (sesi.dir / "shots").resolve()
    if shots not in path.parents or not path.is_file() or not is_png(path):
        raise Gagal(f"--shot harus file PNG hasil `layar` (device.py/ios.py) di {shots}")
    return path


def is_png(path):
    try:
        with open(path, "rb") as f:
            return f.read(len(PNG_MAGIC)) == PNG_MAGIC
    except OSError:
        return False


def potongan_logcat(sesi):
    """Bukti logcat temuan: potongan dari peringatan CRASH TERDETEKSI terakhir (dihapus setelah temuan tersimpan),
    atau baris crash terakhir di logcat HP. Maks CRASH_MAKS_BARIS baris, password/token disamarkan."""
    path = sesi.dir / CRASH_FILE
    if path.exists():
        return path.read_text("utf-8")
    lines = sesi.crash_sejak_clear(sesi.device())[-CRASH_MAKS_BARIS:]  # iOS: crash sebelum sesi tidak ikut
    if not lines:
        raise Gagal("--logcat: tidak ada baris crash/ANR/error Flutter di logcat HP")
    return sesi.mask(samarkan_rahasia("\n".join(lines)))


def cmd_temuan(sesi, a):
    check_kategori(a.kategori)
    n = len(sesi.read_jsonl("findings.jsonl")) + 1
    if a.tanpa_shot:
        shot = ""
    elif a.shot:
        shot = str(cek_shot(sesi, a.shot))
    else:
        path = sesi.shot_path(f"temuan-{n:02d}")
        sesi.device().screenshot(path)
        shot = str(path)
        print("Catatan: tanpa --shot, bukti temuan = layar SAAT INI. Dialog/toast yang sudah hilang: catat ulang dengan "
              "--shot <frame tap-rekam>. Screenshot tidak disamarkan: jangan rekam layar berisi token/HTTP inspector.")
    rec = {"kode": f"T-{n:02d}", "kategori": a.kategori, "judul": a.judul, "tingkat": a.tingkat,
           "layar": a.layar, "langkah": a.langkah, "expected": a.expected, "actual": a.actual,
           "screenshot": str(Path(shot).resolve()) if shot else "", "waktu": now_wib().isoformat(timespec="seconds")}
    if a.logcat:
        rec["logcat"] = potongan_logcat(sesi)
    rec["langkah"] = [sesi.mask(s) for s in rec["langkah"]]
    sesi.append_jsonl("findings.jsonl", {k: sesi.mask(v) if isinstance(v, str) else v for k, v in rec.items()})
    # sekali pakai, juga untuk temuan tanpa --logcat: potongan crash lama tidak menempel ke temuan lain
    (sesi.dir / CRASH_FILE).unlink(missing_ok=True)
    sesi.log(f"temuan {rec['kode']} [{a.tingkat}] {a.judul}")
    print(f"OK temuan {rec['kode']} dicatat, screenshot {shot or '-'}")


def cmd_selesai(sesi, a):
    check_kategori(a.kategori, kategori_sesi(sesi))
    normal_hp(sesi)
    prog = sesi.progress()
    p = prog.setdefault(a.kategori, {})
    now = time.time()
    tutup_jeda(p, now)
    p.setdefault("mulai", now)
    p.update(selesai=now, ringkasan=sesi.mask(a.ringkasan))
    p["menit"] = round(menit_aktif(p), 1)  # waktu aktif: jeda HP terputus tidak dihitung
    sesi.save_progress(prog)
    sesi.log(f"selesai {a.kategori}: {a.ringkasan}")
    sisa = [k for k in kategori_sesi(sesi) if not prog.get(k, {}).get("selesai")]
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
    s = sub.add_parser("lanjut")
    s.add_argument("kategori")
    s.set_defaults(fn=cmd_lanjut)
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
    s.add_argument("--ulang", action="append", help="kode temuan sesi sebelumnya yang diuji ulang (mode --uji-ulang)")
    bukti = s.add_mutually_exclusive_group()
    bukti.add_argument("--shot", help="screenshot bukti dari shots/ sesi (default: layar saat case dicatat)")
    bukti.add_argument("--tanpa-shot", action="store_true",
                       help="tanpa screenshot: layar sedang menampilkan password/token (screenshot tidak disamarkan)")
    s.set_defaults(fn=cmd_case)
    s = sub.add_parser("temuan")
    for name in ("kategori", "judul", "layar", "expected", "actual"):
        s.add_argument(f"--{name}", required=True)
    s.add_argument("--tingkat", required=True, choices=["high", "medium", "low", "info"])
    s.add_argument("--langkah", action="append", required=True)
    bukti = s.add_mutually_exclusive_group()
    bukti.add_argument("--shot")
    bukti.add_argument("--tanpa-shot", action="store_true",
                       help="tanpa screenshot: layar menampilkan token/password (screenshot tidak disamarkan)")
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
