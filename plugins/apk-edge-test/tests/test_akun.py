"""Cek akun.py dan penyimpanan akun uji (tanpa HP): python -m unittest discover tests"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import akun  # noqa: E402
import common  # noqa: E402
import sesi_hasil  # noqa: E402


def setUpModule():  # akun.cli bisa membaca APK_PLATFORM: os.environ dikembalikan setelah modul tes
    patcher = mock.patch.dict(os.environ)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


class Akun(unittest.TestCase):
    def test_akun_samar_dan_path(self):
        self.assertEqual(akun.samar("qa.njs@contoh.id"), "qa***@contoh.id")
        self.assertTrue(str(common.akun_path("a.b")).endswith("a.b.json"))

    def test_akun_tidak_bisa_diketik_ditolak(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(akun, "akun_path", lambda pkg, platform=None: Path(tmp) / f"{pkg}.json"):
            for pw in ("rahasia😀", "a%sb"):
                with self.assertRaises(common.Gagal):
                    akun.simpan_akun("a.b", "qa@x.id", pw)

    def test_akun_file_baru_0600(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(akun, "akun_path", lambda pkg, platform=None: Path(tmp) / f"{pkg}.json"):
            path = akun.simpan_akun("a.b", "qa@x.id", "lama")
            path = akun.simpan_akun("a.b", "qa@x.id", "Rahasia123\n")
            self.assertEqual(json.loads(path.read_text("utf-8"))["password"], "Rahasia123")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_akun_google_tanpa_password(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(akun, "akun_path", lambda pkg, platform=None: Path(tmp) / f"{pkg}.json"):
            with redirect_stdout(io.StringIO()) as out:
                akun.cli(["--paket", "a.b", "--google", "qa.tim@gmail.com"])
            data = json.loads((Path(tmp) / "a.b.json").read_text("utf-8"))
            with self.assertRaises(common.Gagal):
                akun.simpan_google("a.b", "bukan-email")
        self.assertEqual(data, {"email": "qa.tim@gmail.com", "google": True})
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(akun, "akun_path", lambda pkg, platform=None: Path(tmp) / f"{pkg}.json"):
            path = akun.simpan_google("a.b", "qa@gmail.com")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertIn("Masuk dengan Google", out.getvalue())
        self.assertNotIn("qa.tim@", out.getvalue())  # email tersamar
        self.assertIn("--akun password", akun.petunjuk_login({"email": "qa@x.id", "password": "x"}))

    def test_akun_google_ditolak_di_sesi_ios(self):
        sesi = mock.Mock(pkg="a.b", data={"platform": common.PLATFORM_IOS})
        with mock.patch.object(akun.Sesi, "aktif", return_value=sesi), \
                self.assertRaisesRegex(common.Gagal, "hanya untuk Android"):
            akun.cli(["--google", "qa.tim@gmail.com"])
        with mock.patch.dict(os.environ, {common.ENV_PLATFORM: common.PLATFORM_IOS}), \
                self.assertRaisesRegex(common.Gagal, "hanya untuk Android"):
            akun.cli(["--paket", "a.b", "--google", "qa.tim@gmail.com"])

    def test_akun_ios_terpisah_dari_android(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(common.Path, "home", return_value=Path(tmp)):
            ios_sesi = mock.Mock(pkg="a.b", data={"platform": common.PLATFORM_IOS})
            akun_ios = lambda: sesi_hasil.Sesi.account(ios_sesi)  # noqa: E731
            akun.simpan_google("a.b", "qa@gmail.com")  # sesi Android
            self.assertEqual(akun_ios(), {})  # akun Google Android tidak dipakai di Simulator: BELUM ADA
            akun.simpan_akun("a.b", "qa@x.id", "Rahasia1")
            self.assertEqual(akun_ios()["email"], "qa@x.id")  # akun email + password Android dipakai bersama
            with mock.patch.object(akun.Sesi, "aktif", return_value=ios_sesi), \
                    mock.patch.object(akun.sys, "stdin", io.StringIO("Rahasia2")), redirect_stdout(io.StringIO()):
                akun.cli(["--email", "ios@x.id"])
            self.assertEqual(akun_ios()["email"], "ios@x.id")
            self.assertEqual(common.baca_akun(common.akun_path("a.b"))["email"], "qa@x.id")  # Android tidak tertimpa
            with mock.patch.object(akun.Sesi, "aktif", return_value=ios_sesi), redirect_stdout(io.StringIO()) as out:
                akun.cli(["--hapus"])
                akun.cli(["--hapus"])  # sudah tidak punya akun iOS: akun Android yang dipakai disebut, tidak dihapus
            self.assertIn("APK_PLATFORM=android akun.py --paket a.b --hapus", out.getvalue())
            self.assertEqual(akun_ios()["email"], "qa@x.id")
            with mock.patch.dict(os.environ, {common.ENV_PLATFORM: "iOS"}), \
                    self.assertRaisesRegex(common.Gagal, "tidak dikenal"):
                akun.cli(["--paket", "a.b", "--google", "q@gmail.com"])  # salah ketik tidak jadi akun Android
            akun.simpan_google("a.b", "qa@gmail.com")  # akun Android jadi Google: tidak dipakai iOS
            with mock.patch.object(akun.Sesi, "aktif", return_value=ios_sesi), redirect_stdout(io.StringIO()) as out:
                akun.cli(["--hapus"])
            self.assertNotIn("APK_PLATFORM=android", out.getvalue())  # tidak menyuruh menghapus akun Google Android


if __name__ == "__main__":
    unittest.main()
