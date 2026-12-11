"""Cek report.py: laporan terisi, password tersamar: python -m unittest discover tests"""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import record  # noqa: E402
import report  # noqa: E402


class Report(unittest.TestCase):
    def test_report_masks_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            akun = Path(tmp) / "akun.json"
            akun.write_text(json.dumps({"email": "qa@x.id", "password": "Rahasia123"}))
            sesi_dir = Path(tmp) / "sesi"
            sesi_dir.mkdir()
            (sesi_dir / "session.json").write_text(json.dumps({"app": "NJS QC", "package": "a.b", "apk": "njs.apk",
                                                                "account_file": str(akun), "mulai": "2026-12-10T09:00:00+07:00"}))
            sesi = common.Sesi(sesi_dir)
            sesi.append_jsonl("findings.jsonl", {"kode": "T-01", "kategori": "edge-input", "judul": "Login Rahasia123",
                                                 "tingkat": "high", "layar": "Login", "langkah": ["a"], "expected": "x", "actual": "y"})
            sesi.append_jsonl("cases.jsonl", {"kategori": "edge-input", "hasil": "fail", "judul": "Nama 300 karakter", "catatan": ""})
            sesi.save_progress({"edge-input": {"mulai": 1, "selesai": 61, "menit": 1.0, "ringkasan": "ok"}})
            html = sesi.mask(report.render(sesi))
        self.assertIn("Nama 300 karakter", html)
        self.assertIn("T-01", html)
        self.assertNotIn("Rahasia123", html)

    def test_css_dan_gambar_aman(self):
        self.assertEqual(report.css_text('A"b\'c\\d</style>'), "Abcd/style")
        with tempfile.TemporaryDirectory() as tmp:
            shots = Path(tmp) / "shots"
            shots.mkdir()
            key = shots / "id_rsa"
            key.write_text("-----BEGIN PRIVATE KEY-----")
            self.assertEqual(report.img_data(key, shots), "")
            luar = Path(tmp) / "luar.png"
            luar.write_bytes(common.PNG_MAGIC + b"x")
            self.assertEqual(report.img_data(luar, shots), "")
            png = shots / "a.png"
            png.write_bytes(common.PNG_MAGIC + b"x")
            self.assertTrue(report.img_data(png, shots).startswith("data:image/png;base64,"))

    def test_mask_html_tidak_merusak_gambar(self):
        sesi = mock.Mock()
        sesi.account.return_value = {"password": "a&b"}
        html = "pw a&b dan a&amp;b <img src=\"data:image/png;base64,QWEmYgab+/=\">"
        self.assertEqual(report.mask_html(sesi, html), "pw *** dan *** <img src=\"data:image/png;base64,QWEmYgab+/=\">")

    def test_shot_hanya_dari_folder_sesi(self):
        with tempfile.TemporaryDirectory() as tmp:
            sesi = common.Sesi.__new__(common.Sesi)
            sesi.dir = Path(tmp) / "sesi"
            (sesi.dir / "shots").mkdir(parents=True)
            ok = sesi.dir / "shots" / "a.png"
            ok.write_bytes(common.PNG_MAGIC)
            self.assertEqual(record.cek_shot(sesi, str(ok)), ok.resolve())
            luar = Path(tmp) / "id_rsa"
            luar.write_bytes(common.PNG_MAGIC)
            for bad in (luar, sesi.dir / "shots" / ".." / ".." / "id_rsa"):
                with self.assertRaises(common.Gagal):
                    record.cek_shot(sesi, str(bad))

    def test_detail_test_case(self):
        baru = {"kode": "TC-01", "kategori": "edge-input", "hasil": "fail", "judul": "Login 300 karakter", "layar": "Login",
                "langkah": ["Buka Login", "Isi email 300 karakter"], "expected": "Pesan validasi", "actual": "Dialog <error>"}
        lama = {"kategori": "edge-input", "hasil": "pass", "judul": "Cari kosong", "catatan": "Semua data tampil"}
        html = report.test_case_section([baru, lama])
        for teks in ("TC-01", "<li>Isi email 300 karakter</li>", "Pesan validasi", "Dialog &lt;error&gt;", "Layar: Login",
                     "TC-02", "Semua data tampil", "Bermasalah", "Aman"):
            self.assertIn(teks, html)
        args = record.build_parser().parse_args(["case", "edge-input", "pass", "x", "--langkah", "a", "--expected", "b",
                                                 "--actual", "c"])
        self.assertEqual((args.langkah, args.expected, args.actual), (["a"], "b", "c"))
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            record.build_parser().parse_args(["case", "edge-input", "pass", "x"])

    def test_nama_file(self):
        s = {"app": "NJS QC", "versi": "1.0.7", "mulai": "2026-12-10T09:00:00+07:00"}
        self.assertEqual(report.nama_file(s), "Laporan-Pengujian-NJS-QC-v1.0.7-2026-12-10")
        s["lingkungan"] = "staging"
        self.assertEqual(report.nama_file(s), "Laporan-Pengujian-NJS-QC-v1.0.7-Staging-2026-12-10")
        s.pop("lingkungan")
        s["versi"] = "1/../../x:y"
        self.assertEqual(report.nama_file(s), "Laporan-Pengujian-NJS-QC-v1-..-..-x-y-2026-12-10")


if __name__ == "__main__":
    unittest.main()
