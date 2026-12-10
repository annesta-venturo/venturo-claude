"""Cek report.py: laporan terisi, password tersamar: python -m unittest discover tests"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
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

    def test_nama_file(self):
        s = {"app": "NJS QC", "versi": "1.0.7", "mulai": "2026-12-10T09:00:00+07:00"}
        self.assertEqual(report.nama_file(s), "Laporan-Pengujian-NJS-QC-v1.0.7-2026-12-10")


if __name__ == "__main__":
    unittest.main()
