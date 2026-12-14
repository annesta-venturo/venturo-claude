"""Cek regresi.py: cari sesi sebelumnya dan pencocokan temuan: python -m unittest discover tests"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import regresi  # noqa: E402
import report  # noqa: E402


def temuan(kode, kategori, layar, judul):
    return {"kode": kode, "kategori": kategori, "layar": layar, "judul": judul}


def buat_sesi(root, nama, pkg, mulai):
    d = Path(root) / nama
    d.mkdir()
    (d / "session.json").write_text(json.dumps({"package": pkg, "mulai": mulai, "app": "NJS", "apk": "a.apk"}))
    return common.Sesi(d)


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


if __name__ == "__main__":
    unittest.main()
