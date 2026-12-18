"""Cek report.py: laporan terisi, password tersamar: python -m unittest discover tests"""
import base64
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import record  # noqa: E402
import report  # noqa: E402
import sesi_hasil  # noqa: E402

BUAT_THUMBNAIL = report.buat_thumbnail


def setUpModule():  # tes laporan tidak memanggil sips/PowerShell sungguhan (lambat, beda per OS)
    patcher = mock.patch.object(report, "buat_thumbnail")
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


class Report(unittest.TestCase):
    def test_thumbnail_dipakai_bila_ada(self):
        with tempfile.TemporaryDirectory() as tmp:
            shots = Path(tmp) / "shots"
            (shots / report.THUMB_DIR).mkdir(parents=True)
            utuh, kecil = common.PNG_MAGIC + b"utuh" * 50, common.PNG_MAGIC + b"kecil"
            (shots / "case-tc-01.png").write_bytes(utuh)
            self.assertEqual(report.shot_case(shots / "case-tc-01.png", shots), "")  # tanpa thumbnail: bukan PNG utuh
            (shots / report.THUMB_DIR / "case-tc-01.png").write_bytes(kecil)
            self.assertIn(base64.b64encode(kecil).decode(), report.shot_case(shots / "case-tc-01.png", shots))
            os.utime(shots / "case-tc-01.png", (2e9, 2e9))  # screenshot ditimpa setelah thumbnail dibuat
            self.assertEqual(report.shot_case(shots / "case-tc-01.png", shots), "")
            (shots / report.THUMB_DIR / "luar.png").write_bytes(kecil)
            self.assertEqual(report.shot_case(Path(tmp) / "luar.png", shots), "")  # bukan screenshot sesi

    def test_laporan_tidak_menghidupkan_sesi_lama(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "a.b", "mulai": "2026-12-17T09:00:00+07:00"}))
            (Path(tmp) / "log.txt").write_text("09:00:00 tap\n")
            os.utime(Path(tmp) / "log.txt", (1e9, 1e9))
            sesi = sesi_hasil.Sesi(tmp)
            with redirect_stdout(io.StringIO()):
                report.log_tanpa_aktivitas(sesi, "laporan PDF dibuat")
            self.assertEqual(sesi_hasil.aktivitas_sesi(tmp), 1e9)  # sesi.log biasa menggeser ke sekarang
            self.assertIn("laporan PDF dibuat", (Path(tmp) / "log.txt").read_text())

    def test_thumbnail_tanpa_tool_dilewati(self):
        with tempfile.TemporaryDirectory() as tmp:
            png = Path(tmp) / "a.png"
            png.write_bytes(common.PNG_MAGIC)
            with mock.patch.object(report.shutil, "which", return_value=None), \
                    mock.patch.object(report.subprocess, "run") as run:
                BUAT_THUMBNAIL([png], Path(tmp) / "thumb")
            run.assert_not_called()
            with mock.patch.object(report.shutil, "which", side_effect=lambda t: t if t == "sips" else None), \
                    mock.patch.object(report.subprocess, "run", side_effect=OSError("rusak")):
                BUAT_THUMBNAIL([png], Path(tmp) / "thumb")  # gagal: laporan tetap jadi

    def test_report_masks_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            akun = Path(tmp) / "akun.json"
            akun.write_text(json.dumps({"email": "qa@x.id", "password": "Rahasia123"}))
            sesi_dir = Path(tmp) / "sesi"
            sesi_dir.mkdir()
            (sesi_dir / "session.json").write_text(json.dumps({"app": "NJS QC", "package": "a.b", "apk": "njs.apk",
                                                                "account_file": str(akun), "mulai": "2026-12-10T09:00:00+07:00"}))
            sesi = sesi_hasil.Sesi(sesi_dir)
            sesi.append_jsonl("findings.jsonl", {"kode": "T-01", "kategori": "edge-input", "judul": "Login Rahasia123",
                                                 "tingkat": "high", "layar": "Login", "langkah": ["a"], "expected": "x", "actual": "y"})
            sesi.append_jsonl("cases.jsonl", {"kategori": "edge-input", "hasil": "fail", "judul": "Nama 300 karakter", "catatan": ""})
            sesi.save_progress({"edge-input": {"mulai": 1, "selesai": 61, "menit": 1.0, "ringkasan": "ok"}})
            html = sesi.mask(report.render(sesi))
        self.assertIn("Nama 300 karakter", html)
        self.assertIn("T-01", html)
        self.assertNotIn("Rahasia123", html)

    def test_screenshot_case_pass_ikut_laporan(self):
        with tempfile.TemporaryDirectory() as tmp:
            sesi_dir = Path(tmp) / "sesi"
            (sesi_dir / "shots").mkdir(parents=True)
            (sesi_dir / "session.json").write_text(json.dumps({"app": "NJS", "package": "a.b", "apk": "njs.apk",
                                                                "mulai": "2026-12-10T09:00:00+07:00"}))
            sesi = sesi_hasil.Sesi(sesi_dir)
            png = sesi_dir / "shots" / "case-tc-01.png"
            png.write_bytes(common.PNG_MAGIC + b"\x00" * 20)
            sesi.device = mock.Mock()
            sesi.device.return_value.screenshot.side_effect = lambda p: Path(p).write_bytes(common.PNG_MAGIC + b"x")
            sesi.save_progress({"edge-input": {"mulai": 1}})
            a = mock.Mock(kategori="edge-input", hasil="pass", judul="Login kosong", layar="Login", langkah=["Tap Login"],
                          expected="Pesan wajib isi", actual="Pesan tampil", catatan=None, temuan=None, ulang=None, shot=None, tanpa_shot=False)
            with redirect_stdout(io.StringIO()):
                record.cmd_case(sesi, a)
            self.assertTrue(sesi.read_jsonl("cases.jsonl")[0]["screenshot"].endswith("case-tc-01.png"))
            (sesi_dir / "shots" / report.THUMB_DIR).mkdir()
            (sesi_dir / "shots" / report.THUMB_DIR / "case-tc-01.png").write_bytes(common.PNG_MAGIC + b"t")  # buat_thumbnail
            html = report.render(sesi)
        self.assertIn('class="tshot"', html)  # case pass punya bukti screenshot
        self.assertIn("data:image/png;base64,", html)

    def test_screenshot_case_gagal_tidak_membatalkan_case(self):
        sesi = mock.Mock()
        sesi.shot_path.return_value = Path("x.png")
        sesi.device.return_value.screenshot.side_effect = common.Gagal("FLAG_SECURE")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(record.bukti_case(sesi, None, "TC-01"), "")
        sesi.device.return_value.screenshot.side_effect = common.Terputus("HP TERPUTUS")
        with self.assertRaises(common.Terputus):
            record.bukti_case(sesi, None, "TC-01")

    def test_case_tanpa_shot(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "a.b"}))
            sesi = sesi_hasil.Sesi(tmp)
            sesi.device = mock.Mock()
            sesi.save_progress({"edge-keamanan": {"mulai": 1}})
            a = record.build_parser().parse_args(["case", "edge-keamanan", "pass", "Toggle tampilkan password",
                                                  "--langkah", "Tap ikon mata", "--expected", "x", "--actual", "y",
                                                  "--tanpa-shot"])
            with redirect_stdout(io.StringIO()):
                record.cmd_case(sesi, a)
            sesi.device.return_value.screenshot.assert_not_called()  # password tampil tidak masuk laporan
            self.assertEqual(sesi.read_jsonl("cases.jsonl")[0]["screenshot"], "")
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            record.build_parser().parse_args(["case", "edge-input", "pass", "x", "--langkah", "a", "--expected", "b",
                                              "--actual", "c", "--shot", "s.png", "--tanpa-shot"])

    def test_case_tetap_tersimpan_saat_terputus(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "a.b"}))
            sesi = sesi_hasil.Sesi(tmp)
            sesi.save_progress({"edge-input": {"mulai": 1}})
            sesi.device = mock.Mock()
            sesi.device.return_value.screenshot.side_effect = common.Terputus("HP TERPUTUS")
            a = mock.Mock(kategori="edge-input", hasil="pass", judul="X", layar="", langkah=["a"], expected="e",
                          actual="b", catatan=None, temuan=None, ulang=None, shot=None, tanpa_shot=False)
            with redirect_stdout(io.StringIO()), self.assertRaises(common.Terputus):
                record.cmd_case(sesi, a)
            self.assertEqual(sesi.read_jsonl("cases.jsonl")[0]["screenshot"], "")  # tidak perlu dicatat ulang

    def test_logcat_terlipat_di_html_terbuka_di_pdf(self):
        blok = report.logcat_html("E/x: <FATAL>\nE/y: Process: a.b")
        self.assertIn('<details class="log"><summary>Potongan logcat (2 baris)', blok)
        self.assertIn("&lt;FATAL&gt;", blok)
        self.assertIn('<details class="log" open>', report.html_cetak(blok))
        self.assertEqual(report.logcat_html(""), "")

    def test_temuan_logcat_dari_peringatan_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            sesi = sesi_hasil.Sesi.__new__(sesi_hasil.Sesi)
            sesi.dir, sesi.data = Path(tmp), {"package": "a.b"}
            (sesi.dir / common.CRASH_FILE).write_text("E/x: FATAL EXCEPTION", "utf-8")
            self.assertEqual(record.potongan_logcat(sesi), "E/x: FATAL EXCEPTION")
            self.assertTrue((sesi.dir / common.CRASH_FILE).exists())  # baru dihapus setelah temuan tersimpan
            (sesi.dir / common.CRASH_FILE).unlink()
            sesi.device = mock.Mock(return_value=mock.Mock(crash_lines=mock.Mock(return_value=[])))
            with self.assertRaises(common.Gagal):
                record.potongan_logcat(sesi)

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
            sesi = sesi_hasil.Sesi.__new__(sesi_hasil.Sesi)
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
                "langkah": ["Buka Login", "Isi email 300 karakter"], "expected": "Pesan validasi", "actual": "Dialog <error>",
                "temuan": ["T-02"]}
        lama = {"kode": "TC-02", "kategori": "edge-input", "hasil": "pass", "judul": "Cari kosong", "catatan": "Semua data tampil"}
        html = report.kategori_html("edge-input", {"selesai": 2, "menit": 1.5, "ringkasan": "ok"}, [baru, lama])
        for teks in ('id="tc-01"', "<li>Isi email 300 karakter</li>", "Pesan validasi", "Dialog &lt;error&gt;", "Layar Login",
                     'href="#t-02">Lihat T-02', "Semua data tampil", "Bermasalah", "Aman", "1.5 menit, 1 aman, 1 bermasalah"):
            self.assertIn(teks, html)
        args = record.build_parser().parse_args(["case", "edge-input", "pass", "x", "--langkah", "a", "--expected", "b",
                                                 "--actual", "c", "--temuan", "T-01"])
        self.assertEqual((args.langkah, args.expected, args.actual, args.temuan), (["a"], "b", "c", ["T-01"]))
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            record.build_parser().parse_args(["case", "edge-input", "pass", "x"])

    def test_cek_temuan(self):
        sesi = mock.Mock()
        sesi.read_jsonl.return_value = [{"kode": "T-01"}]
        self.assertEqual(record.cek_temuan(sesi, ["T-01", "T-01"]), ["T-01"])
        for bad in (["T-09"], ["S-01"], ["<b>"]):
            with self.assertRaises(common.Gagal):
                record.cek_temuan(sesi, bad)

    def test_cmd_kesimpulan_pertahankan_nilai_lama(self):
        sesi = mock.Mock()
        sesi.data = {"alasan_blocked": "butuh QR", "catatan_laporan": ["x"]}
        sesi.mask.side_effect = lambda t: t.replace("Rahasia123", "***")
        record.cmd_kesimpulan(sesi, record.build_parser().parse_args(["kesimpulan", "Baru Rahasia123"]))
        self.assertEqual(sesi.data, {"kesimpulan": "Baru ***", "alasan_blocked": "butuh QR", "catatan_laporan": ["x"]})
        record.cmd_kesimpulan(sesi, record.build_parser().parse_args(["kesimpulan", "a", "--alasan", "b", "--catatan", "c"]))
        self.assertEqual((sesi.data["alasan_blocked"], sesi.data["catatan_laporan"]), ("b", ["c"]))

    def test_kesimpulan_dan_matriks(self):
        cases = [{"kode": "TC-01", "kategori": "edge-input", "hasil": "fail", "judul": "a"},
                 {"kode": "TC-02", "kategori": "edge-input", "hasil": "blocked", "judul": "b"},
                 {"kode": "TC-03", "kategori": "edge-jaringan", "hasil": "pass", "judul": "c"}]
        audit = [{"severity": "high", "title": "APK bisa di-debug"}]
        self.assertIn("<b>1 dari 3 test case bermasalah</b>, dan 1 lagi tidak bisa diuji karena butuh QR. "
                      "Audit APK menemukan satu masalah tinggi: APK bisa di-debug.",
                      report.verdict({"alasan_blocked": "butuh QR"}, cases, audit))
        self.assertIn("lagi tidak bisa diuji. Ringkas.</p>", report.verdict({"kesimpulan": "Ringkas."}, cases, audit))
        groups = report.group_cases(cases, {"edge-siklus": {"mulai": 1}})
        self.assertEqual([g for g, _ in groups], ["edge-input", "edge-jaringan", "edge-siklus"])
        html = report.matrix(groups, cases)
        for teks in ('class="cell c-fail" href="#tc-01"', "2 kasus, <b>1 bermasalah</b>", "Aman, 1", "Tidak bisa diuji, 1"):
            self.assertIn(teks, html)

    def test_urut_temuan_dan_ukuran_gambar(self):
        items = [{"kode": "T-01", "sev": "low"}, {"kode": "S-02", "sev": "info"}, {"kode": "T-02", "sev": "medium"},
                 {"kode": "S-01", "sev": "low"}, {"kode": "S-03", "sev": "high"}]
        self.assertEqual([f["kode"] for f in report.urut_temuan(items)], ["S-03", "T-02", "S-01", "T-01", "S-02"])
        png = common.PNG_MAGIC + b"\0\0\0\rIHDR" + struct.pack(">II", 720, 1600) + b"\x08\x02\0\0\0"
        uri = report.DATA_URI_PREFIX + base64.b64encode(png).decode()
        self.assertEqual(report.png_size(uri), (720, 1600))
        self.assertEqual(report.png_size(report.DATA_URI_PREFIX + "iVBO"), (0, 0))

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
