"""Cek regresi.py: cari sesi sebelumnya dan pencocokan temuan: python -m unittest discover tests"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import record  # noqa: E402
import regresi  # noqa: E402
import report  # noqa: E402
import security_audit as sa  # noqa: E402
import sesi_hasil  # noqa: E402


def temuan(kode, kategori, layar, judul):
    return {"kode": kode, "kategori": kategori, "layar": layar, "judul": judul}


def buat_sesi(root, nama, pkg, mulai):
    d = Path(root) / nama
    d.mkdir()
    (d / "session.json").write_text(json.dumps({"package": pkg, "mulai": mulai, "app": "NJS", "apk": "a.apk"}))
    return sesi_hasil.Sesi(d)


class Regresi(unittest.TestCase):
    def test_sesi_sebelumnya(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            buat_sesi(root, "lama", "a.b", "2026-12-09T10:00:00+07:00")
            buat_sesi(root, "kemarin", "a.b", "2026-12-10T10:00:00+07:00")
            buat_sesi(root, "lain", "x.y", "2026-12-10T12:00:00+07:00")
            buat_sesi(root, "besok", "a.b", "2026-12-12T10:00:00+07:00")
            (root / "rusak").mkdir()
            (root / "rusak" / "session.json").write_text("{")
            kini = buat_sesi(root, "kini", "a.b", "2026-12-11T10:00:00+07:00")
            self.assertEqual(regresi.sesi_sebelumnya(kini, root).dir.name, "kemarin")
            pertama = buat_sesi(root, "pertama", "baru.app", "2026-12-11T10:00:00+07:00")
            self.assertIsNone(regresi.sesi_sebelumnya(pertama, root))
            self.assertIsNone(regresi.regresi(pertama, None))

    def test_sesi_ios_tidak_dibanding_dengan_android(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            buat_sesi(root, "android", "a.b", "2026-12-10T10:00:00+07:00")
            ios_ = buat_sesi(root, "ios", "a.b", "2026-12-11T10:00:00+07:00")
            ios_.data["platform"] = common.PLATFORM_IOS
            ios_.save()
            self.assertIsNone(regresi.sesi_sebelumnya(ios_, root))  # bundle id sama, platform beda
            android = buat_sesi(root, "android-2", "a.b", "2026-12-12T10:00:00+07:00")
            self.assertEqual(regresi.sesi_sebelumnya(android, root).dir.name, "android")

    def test_bandingkan_status(self):
        lama = [temuan("T-01", "edge-input", "Login", "Field login menerima isian spasi saja tanpa validasi klien"),
                temuan("T-02", "edge-input", "Login", "Email/password sangat panjang memicu dialog error generik"),
                temuan("T-03", "edge-destruktif", "Scan QR (Check QR)", "Izin kamera ditolak: layar scan diam tanpa penjelasan"),
                temuan("T-04", "edge-keamanan", "Raccoon View", "Network inspector aktif: token login tampil utuh"),
                temuan("S-01", regresi.AUDIT, "", "APK bisa di-debug")]
        baru = [temuan("T-01", "edge-input", "Login", "Email/password sangat panjang memicu dialog error yang menutup sendiri"),
                temuan("T-02", "edge-input", "Login", "Login menerima email/password hanya spasi tanpa validasi klien"),
                temuan("T-03", "edge-destruktif", "Scan QR", "Scan QR diam tanpa pesan saat izin kamera ditolak"),
                temuan("T-04", "edge-jaringan", "Home", "Home offline menampilkan data kosong")]
        cases = [{"kategori": regresi.AUDIT, "hasil": "pass", "judul": "-"}]
        rows = regresi.bandingkan(lama, baru, cases, {"edge-input", "edge-destruktif", regresi.AUDIT})
        got = [((r["lama"] or {}).get("kode"), (r["baru"] or {}).get("kode"), r["status"]) for r in rows]
        self.assertEqual(got, [("T-02", "T-01", regresi.MASIH), ("T-01", "T-02", regresi.MASIH),
                               ("T-03", "T-03", regresi.MASIH), (None, "T-04", regresi.BARU),
                               ("T-04", None, regresi.TIDAK_DIUJI), ("S-01", None, regresi.DIPERBAIKI)])

    def test_diperbaiki_butuh_case_lulus(self):
        f = temuan("T-01", "edge-input", "Login", "Login tanpa validasi email kosong")
        lulus = [{"kategori": "edge-input", "hasil": "pass", "judul": "Login dengan email kosong", "layar": "Login"}]
        self.assertEqual(regresi.status_hilang(f, lulus, {"edge-input"}), regresi.DIPERBAIKI)
        self.assertEqual(regresi.status_hilang(f, lulus, set()), regresi.TIDAK_DIUJI)
        self.assertEqual(regresi.status_hilang(f, [], {"edge-input"}), regresi.TIDAK_DIUJI)

    def test_audit_tidak_dijalankan_dan_case_campuran(self):
        s = temuan("S-01", regresi.AUDIT, "", "APK bisa di-debug")
        self.assertEqual(regresi.status_hilang(s, [], {"edge-input"}), regresi.TIDAK_DIUJI)
        f = temuan("T-01", "edge-input", "Login", "Login email kosong tanpa validasi")
        campur = [{"kategori": "edge-input", "hasil": h, "judul": "Login email kosong", "layar": "Login"} for h in ("pass", "fail")]
        self.assertEqual(regresi.status_hilang(f, campur, {"edge-input"}), regresi.TIDAK_DIUJI)
        beda = temuan("T-09", "edge-input", "Login", "Login lambat sekali")
        self.assertEqual(regresi.skor(f, beda), 0.0)  # hanya "login" yang sama

    def test_judul_sama_layar_beda_tidak_mengalahkan_layar_sama(self):
        lama = [temuan("T-01", "edge-input", "Checkout", "Crash saat tombol bayar ditekan")]
        baru = [temuan("T-01", "edge-input", "Profil", "Crash saat tombol bayar ditekan"),
                temuan("T-02", "edge-input", "Checkout", "Crash saat tombol bayar ditekan cepat")]
        self.assertEqual(regresi.pasangkan(lama, baru), {0: 1})

    def test_komponen_library_bukan_komponen_app(self):
        lama = [temuan("S-01", regresi.AUDIT, "", "1 komponen app bisa dibuka app lain tanpa izin")]
        opened = [{"kind": "activity", "name": "com.google.firebase.auth.internal.GenericIdpActivity"}]
        baru = [temuan("S-01", regresi.AUDIT, "", i["title"]) for i in sa.component_issues(opened)]
        rows = regresi.bandingkan(lama, baru, [], {regresi.AUDIT})  # komponen app diperbaiki, Firebase ditambah
        self.assertEqual([r["status"] for r in rows], [regresi.BARU, regresi.DIPERBAIKI])
        app_lib = [{"kind": "activity", "name": "id.x.DeepLink"}, {"kind": "service", "name": "id.x.Sync"}] + opened
        dua = [temuan(f"S-0{n}", regresi.AUDIT, "", i["title"]) for n, i in enumerate(sa.component_issues(app_lib), 1)]
        rows = regresi.bandingkan(lama, dua, [], {regresi.AUDIT})  # jumlah komponen app berubah: tetap temuan sama
        self.assertEqual([(r["baru"]["kode"], r["status"]) for r in rows], [("S-01", regresi.MASIH), ("S-02", regresi.BARU)])
        rows = regresi.bandingkan(dua, dua[:1], [], {regresi.AUDIT})  # library (Firebase) dihapus dari app
        self.assertEqual([(r["lama"]["kode"], r["status"]) for r in rows], [("S-01", regresi.MASIH), ("S-02", regresi.DIPERBAIKI)])

    def test_waktu_tanpa_zona_dan_session_aneh(self):
        with tempfile.TemporaryDirectory() as tmp:
            buat_sesi(tmp, "naif", "a.b", "2026-12-10T10:00:00")
            (Path(tmp) / "list").mkdir()
            (Path(tmp) / "list" / "session.json").write_text("[]")
            kini = buat_sesi(tmp, "kini", "a.b", "2026-12-11T10:00:00+07:00")
            self.assertEqual(regresi.sesi_sebelumnya(kini, Path(tmp)).dir.name, "naif")

    def test_laporan_regresi(self):
        with tempfile.TemporaryDirectory() as tmp:
            lama = buat_sesi(tmp, "lama", "a.b", "2026-12-10T10:00:00+07:00")
            lama.append_jsonl("findings.jsonl", temuan("T-01", "edge-input", "Login", "Login spasi tanpa validasi"))
            kini = buat_sesi(tmp, "kini", "a.b", "2026-12-11T10:00:00+07:00")
            html = report.regresi_section(regresi.regresi(kini, lama))
            self.assertIn("Dibanding pengujian sebelumnya", html)
            self.assertIn("10 Des 2026, 10:00 WIB", html)
            self.assertIn(regresi.TIDAK_DIUJI, html)
            self.assertIn("Uji ulang dulu", regresi.catatan_setup(kini, Path(tmp)))
        self.assertEqual(report.regresi_section(None), "")



def sesi_uji_ulang(tmp):
    """Sesi penuh kemarin dengan 3 temuan + sesi uji ulang hari ini."""
    lama = buat_sesi(tmp, "penuh", "a.b", "2026-12-11T10:00:00+07:00")
    for kode, judul in (("T-01", "Login spasi tanpa validasi"), ("T-02", "Scan QR diam"), ("T-03", "Back keluar app")):
        lama.append_jsonl("findings.jsonl", dict(temuan(kode, "edge-input", "Login", judul), langkah=["Buka login", "Isi spasi"],
                                                 expected="Ditolak", actual="Diterima", tingkat="medium"))
    kini = buat_sesi(tmp, "kini", "a.b", "2026-12-15T10:00:00+07:00")
    kini.data.update(mode=regresi.UJI_ULANG, uji_ulang={"dari": "penuh", "temuan": ["T-01", "T-02", "T-03"]})
    kini.save()
    return lama, kini


class UjiUlang(unittest.TestCase):
    def test_setup_butuh_sesi_dengan_temuan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(common.Gagal):
                regresi.temuan_uji_ulang({"package": "a.b"}, "2026-12-15T10:00:00+07:00", Path(tmp) / "x", Path(tmp))
            buat_sesi(tmp, "bersih", "a.b", "2026-12-10T10:00:00+07:00")
            with self.assertRaises(common.Gagal):  # sesi sebelumnya tanpa temuan
                regresi.temuan_uji_ulang({"package": "a.b"}, "2026-12-15T10:00:00+07:00", Path(tmp) / "x", Path(tmp))
            sesi_uji_ulang(tmp)
            batal = buat_sesi(tmp, "batal", "a.b", "2026-12-14T10:00:00+07:00")  # sesi lebih baru tanpa temuan
            batal.data["lingkungan"] = "production"
            batal.save()
            prev, items = regresi.temuan_uji_ulang({"package": "a.b"}, "2026-12-15T10:00:00+07:00", Path(tmp) / "kini", Path(tmp))
            self.assertEqual((prev.dir.name, len(items)), ("penuh", 3))
            batal.append_jsonl("findings.jsonl", temuan("T-01", "edge-input", "Login", "Prod"))
            prev, _ = regresi.temuan_uji_ulang({"package": "a.b"}, "2026-12-15T10:00:00+07:00", Path(tmp) / "kini", Path(tmp))
            self.assertEqual(prev.dir.name, "batal")  # terbaru yang punya temuan
            lama = sesi_hasil.Sesi(Path(tmp) / "penuh")
            lama.data["lingkungan"] = "staging"
            lama.save()
            prev, _ = regresi.temuan_uji_ulang({"package": "a.b"}, "2026-12-15T10:00:00+07:00", Path(tmp) / "kini", Path(tmp),
                                               lingkungan="staging")
            self.assertEqual(prev.dir.name, "penuh")  # lingkungan sama didahulukan
            teks = regresi.catatan_uji_ulang(prev, items)
            self.assertIn("MODE UJI ULANG: 3 temuan", teks)
            self.assertIn("  2. Isi spasi", teks)
            self.assertIn("Sebelumnya terjadi: Diterima", teks)

    def test_status_dari_case_ulang(self):
        with tempfile.TemporaryDirectory() as tmp:
            lama, kini = sesi_uji_ulang(tmp)
            kini.append_jsonl("findings.jsonl", temuan("T-01", "edge-input", "Login", "Login spasi masih diterima"))
            kini.append_jsonl("findings.jsonl", temuan("T-02", "edge-navigasi", "Home", "Crash saat rotasi"))
            for hasil, ulang, tm in (("fail", "T-01", ["T-01"]), ("pass", "T-02", []), ("blocked", "T-03", [])):
                kini.append_jsonl("cases.jsonl", {"kategori": regresi.UJI_ULANG, "hasil": hasil, "judul": "x",
                                                  "ulang": [ulang], "temuan": tm})
            rows = regresi.regresi(kini, lama)[1]
            got = [((r["lama"] or {}).get("kode"), (r["baru"] or {}).get("kode"), r["status"]) for r in rows]
            self.assertEqual(got, [("T-01", "T-01", regresi.MASIH), ("T-02", None, regresi.DIPERBAIKI),
                                   ("T-03", None, regresi.TIDAK_BISA), (None, "T-02", regresi.BARU)])
            self.assertEqual(regresi.status_ulang(set()), regresi.TIDAK_BISA)  # belum dicoba

    def test_laporan_uji_ulang(self):
        with tempfile.TemporaryDirectory() as tmp:
            lama, kini = sesi_uji_ulang(tmp)
            kini.append_jsonl("cases.jsonl", {"kode": "TC-01", "kategori": regresi.UJI_ULANG, "hasil": "pass",
                                              "judul": "Login spasi", "ulang": ["T-01"]})
            kini.save_progress({regresi.UJI_ULANG: {"mulai": 1, "selesai": 601, "menit": 10.0, "batas_menit": 9}})
            with mock.patch.object(regresi, "sesi_sebelumnya", return_value=lama):
                html = report.render(kini)
            self.assertIn("<title>Laporan Uji Ulang NJS", html)
            self.assertIn("Dari 3 temuan app sebelumnya, 0 masih ada</b>, 1 sudah diperbaiki, dan 2 tidak bisa diuji ulang", html)
            self.assertLess(html.index("Dibanding pengujian sebelumnya"), html.index('class="matrix"'))
            self.assertIn(">Uji ulang<", html)
            self.assertNotIn(">Baru</span>", html)  # tidak ada temuan baru: status opsional disembunyikan
            self.assertTrue(report.nama_file(kini.data).startswith("Laporan-Uji-Ulang-NJS"))

    def test_sesi_uji_ulang_bukan_pembanding_uji_penuh(self):
        with tempfile.TemporaryDirectory() as tmp:
            lama, kini = sesi_uji_ulang(tmp)
            penuh = buat_sesi(tmp, "penuh-lagi", "a.b", "2026-12-16T10:00:00+07:00")
            self.assertEqual(regresi.sesi_sebelumnya(penuh, Path(tmp)).dir.name, "penuh")
            self.assertEqual(regresi.sesi_sebelumnya(kini, Path(tmp)).dir.name, "penuh")  # dari uji_ulang.dari
        self.assertIn("tidak terbaca", report.verdict_uji_ulang({}, None, []))

    def test_record_uji_ulang(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, kini = sesi_uji_ulang(tmp)
            self.assertEqual(record.kategori_sesi(kini), [regresi.UJI_ULANG])
            self.assertEqual(record.batas_uji_ulang(kini), 9)
            self.assertEqual(record.cek_ulang(kini, ["T-02", "T-02"]), ["T-02"])
            with self.assertRaises(common.Gagal):
                record.cek_ulang(kini, ["T-09"])
            with self.assertRaises(common.Gagal):
                record.check_kategori("edge-input", record.kategori_sesi(kini))
            kini.data = {}
            self.assertEqual(record.kategori_sesi(kini), record.KATEGORI)  # mode penuh tidak berubah
            with self.assertRaises(common.Gagal):
                record.cek_ulang(kini, ["T-01"])


if __name__ == "__main__":
    unittest.main()
