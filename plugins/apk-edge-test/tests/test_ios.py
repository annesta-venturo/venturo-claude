"""Cek ios.py tanpa Mac (xcrun/AXe/idb di-mock): python -m unittest discover tests"""
import io
import json
import plistlib
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import ios  # noqa: E402
import report  # noqa: E402

BOOTED = json.dumps({"devices": {
    "com.apple.CoreSimulator.SimRuntime.iOS-17-2": [{"udid": "U1", "name": "iPhone 15", "state": "Booted"},
                                                    {"udid": "U2", "name": "iPad", "state": "Shutdown"}]}})


def buat_app(folder, **extra):
    app = Path(folder) / "Runner.app"
    app.mkdir(parents=True)
    plist = {"CFBundleIdentifier": "id.qtrust.njs-qc", "CFBundleDisplayName": "NJS QC", "CFBundleShortVersionString": "1.0.7",
             "CFBundleSupportedPlatforms": ["iPhoneSimulator"], **extra}
    (app / "Info.plist").write_bytes(plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))
    return app


class Simulator(unittest.TestCase):
    def test_simulator_menyala_dan_pilihan(self):
        self.assertEqual(ios.simulator_menyala(BOOTED), [("U1", "iPhone 15", "17.2")])
        with mock.patch.object(ios, "run", return_value=BOOTED.encode()), mock.patch.dict(ios.os.environ, {}, clear=True):
            self.assertEqual(ios.pilih_simulator()[0], "U1")
        kosong = json.dumps({"devices": {}}).encode()
        with mock.patch.object(ios, "run", return_value=kosong), self.assertRaises(common.Gagal):
            ios.pilih_simulator()

    def test_simulator_mati_jadi_terputus(self):
        gagal = common.Gagal("simctl io U1: Invalid device: U1")
        with mock.patch.object(ios, "run", side_effect=gagal), self.assertRaises(common.Terputus):
            ios.IosDevice("U1").ping()

    def test_perintah_ui_axe_dan_idb(self):
        for tool, want in (("axe", ["axe", "tap", "-x", "10", "-y", "20", "--udid", "U1"]),
                           ("idb", ["idb", "ui", "tap", "10", "20", "--udid", "U1"])):
            with mock.patch.object(ios.shutil, "which", side_effect=lambda n, t=tool: n if n == t else None), \
                    mock.patch.object(ios, "run", return_value=b"") as run:
                ios.IosDevice("U1").ui("tap", 10, 20)
            self.assertEqual(run.call_args[0][0], want)
        with mock.patch.object(ios.shutil, "which", return_value=None), self.assertRaises(common.Gagal):
            ios.ui_tool()

    def test_app_berjalan(self):
        out = "PID\tStatus\tLabel\n123\t0\tUIKitApplication:id.qtrust.njs-qc[ab12][rb-legacy]\n-\t0\tUIKitApplication:lain[1]\n"
        dev = ios.IosDevice("U1")
        with mock.patch.object(dev, "simctl", return_value=out):
            self.assertTrue(dev.is_running("id.qtrust.njs-qc"))
            self.assertFalse(dev.is_running("lain"))  # PID '-' = tidak berjalan

    def test_crash_ips(self):
        with tempfile.TemporaryDirectory() as tmp:
            ips = Path(tmp) / "Runner-2026-12-15-101500.ips"
            ips.write_text(json.dumps({"bundleID": "id.qtrust.njs-qc", "bug_type": "309"}) + "\n" +
                           json.dumps({"exception": {"type": "EXC_CRASH", "signal": "SIGABRT"}}))
            line = ios.baris_crash_ips(ips, "id.qtrust.njs-qc")
            self.assertRegex(line, r"^\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} iOS crash id\.qtrust\.njs-qc: EXC_CRASH SIGABRT")
            self.assertTrue(common.RE_CRASH_BERAT.search(line))
            self.assertIsNone(ios.baris_crash_ips(ips, "app.lain"))
            (Path(tmp) / "rusak.ips").write_text("bukan json")
            self.assertIsNone(ios.baris_crash_ips(Path(tmp) / "rusak.ips", "id.qtrust.njs-qc"))
            jetsam = Path(tmp) / "JetsamEvent.ips"
            jetsam.write_text(json.dumps({"bundleID": "id.qtrust.njs-qc", "bug_type": "298"}) + "\n{}")
            self.assertIsNone(ios.baris_crash_ips(jetsam, "id.qtrust.njs-qc"))  # bukan crash

    def test_ketik_aman_dan_pesan_gagal_tanpa_teks(self):
        with mock.patch.object(ios.shutil, "which", side_effect=lambda n: n if n == "axe" else None), \
                mock.patch.object(ios, "run", return_value=b"") as run:
            ios.IosDevice("U1").ui("text", "-Rahasia1")
        self.assertEqual(run.call_args[0][0], ["axe", "type", "--udid", "U1", "--", "-Rahasia1"])
        gagal = common.Gagal("axe type --udid U1: Error: element not found")
        with mock.patch.object(ios.shutil, "which", return_value="axe"), mock.patch.object(ios, "run", side_effect=gagal), \
                self.assertRaises(common.Gagal) as ctx:
            ios.IosDevice("U1").ui("text", "Rahasia1")
        self.assertNotIn("Rahasia1", str(ctx.exception))
        self.assertIn("element not found", str(ctx.exception))

    def test_simulator_mati_saat_check_false_dan_penjaga_android(self):
        dev = ios.IosDevice("U1")
        with mock.patch.object(ios, "run", side_effect=common.Gagal("simctl spawn: Unable to lookup in current state: Shutdown")), \
                self.assertRaises(common.Terputus):
            dev.is_running("id.x")
        with mock.patch.object(ios, "run", side_effect=common.Gagal("simctl get_app_container: No such app")):
            self.assertFalse(dev.terpasang("id.x"))  # error biasa: tidak terpasang
        with self.assertRaises(common.Gagal):
            dev.shell("input tap 1 1")  # device.py dipanggil di sesi iOS


class DaftarElemen(unittest.TestCase):
    def test_idb_daftar_datar(self):
        out = json.dumps([{"type": "Application", "frame": {"x": 0, "y": 0, "width": 393, "height": 852}},
                          {"type": "TextField", "AXLabel": "Email", "frame": {"x": 20, "y": 100, "width": 300, "height": 40}},
                          {"type": "SecureTextField", "AXLabel": "Password", "AXValue": "Rahasia1",
                           "frame": {"x": 20, "y": 160, "width": 300, "height": 40}},
                          {"type": "Other", "frame": {"x": 0, "y": 0, "width": 10, "height": 10}}])
        els, ukuran = ios.parse_ui(out)
        self.assertEqual(ukuran, [393, 852])
        self.assertEqual([(e["class"], e["x"], e["y"], e["editable"]) for e in els],
                         [("TextField", 170, 120, True), ("SecureTextField", 170, 180, True)])
        self.assertNotIn("Rahasia1", ios.device.summary(els))  # isi field password tidak ditampilkan

    def test_axe_pohon_dan_frame_string(self):
        out = json.dumps([{"type": "Application", "frame": "{{0, 0}, {390, 844}}", "children": [
            {"type": "Button", "AXLabel": "Login", "frame": "{{20, 700}, {350, 50}}", "children": []}]}])
        els, ukuran = ios.parse_ui(out)
        self.assertEqual((ukuran, els[0]["desc"], els[0]["clickable"], els[0]["y"]), ([390, 844], "Login", True, 725))
        baris = 'peringatan tool\n{"type": "Application", "frame": {"x": 0, "y": 0, "width": 1, "height": 1}}\n'
        self.assertEqual(ios.parse_ui(baris), ([], [1, 1]))  # idb lama: satu objek JSON per baris
        tanpa_root = json.dumps([{"type": "Button", "AXLabel": "OK", "frame": {"x": 0, "y": 0, "width": 10, "height": 10}}])
        self.assertEqual((len(ios.parse_ui(tanpa_root)[0]), ios.parse_ui(tanpa_root)[1]), (1, None))
        with self.assertRaises(common.Gagal):
            ios.parse_ui("Error: Simulator not booted")


class AppIos(unittest.TestCase):
    def test_info_plist(self):
        with tempfile.TemporaryDirectory() as tmp:
            info = ios.app_info(buat_app(tmp))
        self.assertEqual((info["package"], info["app"], info["versi"], info["platform"]),
                         ("id.qtrust.njs-qc", "NJS QC", "1.0.7", "ios"))
        self.assertTrue(str(common.akun_path(info["package"])).endswith("id.qtrust.njs-qc.json"))  # bundle id boleh '-'

    def test_build_iphone_dan_bundle_aneh_ditolak(self):
        for extra in ({"CFBundleSupportedPlatforms": ["iPhoneOS"]}, {"CFBundleIdentifier": "a;b"}):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(common.Gagal):
                ios.app_info(buat_app(tmp, **extra))

    def test_zip_diekstrak(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = buat_app(Path(tmp) / "src")
            zpath = Path(tmp) / "NJS.zip"
            with zipfile.ZipFile(zpath, "w") as z:
                z.write(app / "Info.plist", "Payload/Runner.app/Info.plist")
            with mock.patch.object(ios, "APP_DIR", Path(tmp) / "ekstrak"):
                hasil = ios.siapkan_app(zpath)
            self.assertEqual((hasil.name, hasil.parent.name), ("Runner.app", "Payload"))
            (Path(tmp) / "bukan.txt").write_text("x")
            with self.assertRaises(common.Gagal):
                ios.siapkan_app(Path(tmp) / "bukan.txt")
            with mock.patch.object(ios, "APP_DIR", Path(tmp) / "ekstrak"), mock.patch.object(ios, "APP_MAKS", 1), \
                    self.assertRaises(common.Gagal):
                ios.siapkan_app(zpath)  # zip bomb ditolak sebelum diekstrak

    def test_zip_rusak_dan_chmod_di_luar_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "rusak.zip"
            zpath.write_bytes(b"PK\x03\x04" + b"x" * 40)
            dst = Path(tmp) / "out"
            with mock.patch.object(ios.zipfile, "ZipFile", side_effect=zipfile.BadZipFile("rusak")), \
                    self.assertRaisesRegex(common.Gagal, "tidak bisa diekstrak"):
                ios.ekstrak(zpath, dst)
            self.assertFalse(dst.exists())  # folder setengah jadi dihapus
            luar = Path(tmp) / "luar.sh"
            luar.write_text("x")
            zpath = Path(tmp) / "slip.zip"
            with zipfile.ZipFile(zpath, "w") as z:
                info = zipfile.ZipInfo("../luar.sh")
                info.external_attr = 0o755 << ios.MODE_SHIFT
                z.writestr(info, "y")
            with mock.patch.object(Path, "chmod") as chmod:
                ios.ekstrak(zpath, dst)
            chmod.assert_not_called()  # entri '..' tidak mengubah izin file di luar folder ekstrak

    def test_simctl_macet_tidak_dibaca_app_mati(self):
        dev = ios.IosDevice("U1")
        with mock.patch.object(ios, "run", side_effect=common.TimeoutGagal("perintah terlalu lama")), \
                self.assertRaises(common.TimeoutGagal):
            dev.is_running("com.x")
        with mock.patch.object(ios, "run", side_effect=common.Gagal("exit 1")):
            self.assertFalse(dev.is_running("com.x"))  # exit code bukan 0 tetap dibaca kosong

    def test_tool_tidak_ada_jadi_gagal(self):
        with self.assertRaisesRegex(common.Gagal, "tidak bisa dijalankan"):
            common.run(["tool-yang-tidak-ada-apk-edge"])

    def test_plist_xml_rusak_jadi_gagal(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "X.app"
            app.mkdir()
            (app / "Info.plist").write_text("<?xml version='1.0'?><plist><dict><key>a</key>")
            with self.assertRaises(common.Gagal):
                ios.baca_plist(app)


class AuditIos(unittest.TestCase):
    def test_info_plist_ats_dan_scheme(self):
        p = {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True,
                                        "NSExceptionDomains": {"api.contoh.id": {"NSExceptionAllowsInsecureHTTPLoads": True}}},
             "CFBundleURLTypes": [{"CFBundleURLSchemes": ["njsqc", "fb123"]}]}
        self.assertEqual([i["severity"] for i in ios.ats_issues(p)], ["medium", "low"])
        self.assertIn("fb123, njsqc", ios.scheme_issues(p)[0]["evidence"])
        self.assertEqual(ios.ats_issues({}) + ios.scheme_issues({}), [])

    def test_get_task_allow_dan_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = buat_app(tmp)
            ent = plistlib.dumps({"Entitlements": {"get-task-allow": True}})
            (app / "embedded.mobileprovision").write_bytes(b"\x30\x82CMS" + ent + b"\x00sig")
            (app / "config.json").write_text('{"aws": "AKIAABCDEFGHIJKLMNOP"}')
            issues = ios.entitlement_issues(app) + ios.secret_app(app)
        self.assertEqual(issues[0]["severity"], "high")
        self.assertTrue(any("di dalam app iOS" in i["title"] for i in issues[1:]))

    def test_aksi_tidak_didukung_dan_ketik(self):
        a = ios.build_parser().parse_args(["network", "off"])
        with self.assertRaises(common.Gagal):
            a.fn(a)
        sesi = mock.Mock(data={"platform": "ios"})
        with mock.patch.object(ios, "aktif", return_value=(sesi, mock.Mock())), \
                mock.patch.object(ios.device, "teks_ketik", return_value=("café", "ketik")), self.assertRaises(common.Gagal):
            ios.cmd_ketik(mock.Mock())


class SesiIos(unittest.TestCase):
    def test_sesi_ios_pakai_simulator_dan_reset_menutup_app(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "id.x", "serial": "U1", "platform": "ios",
                                                                "izin_dicabut": ["all"]}))
            sesi = common.Sesi(tmp)
            dev = sesi.device()
            self.assertIsInstance(dev, ios.IosDevice)
            with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), \
                    mock.patch.object(dev, "simctl", return_value="") as simctl, redirect_stdout(io.StringIO()):
                ios.cmd_reset(None)
            perintah = [c[0][:2] for c in simctl.call_args_list]
            self.assertEqual(perintah, [("privacy", "U1"), ("terminate", "U1")])
            self.assertEqual(sesi.data["izin_dicabut"], [])

    def test_laporan_label_ios(self):
        s = {"platform": "ios", "model": "iPhone 15 (Simulator)", "ios": "17.2"}
        self.assertEqual(report.label_hp(s), "iPhone 15 (Simulator), iOS 17.2")
        self.assertEqual(report.label_hp({"model": "Infinix", "android": "15"}), "Infinix, Android 15")
        self.assertIn("audit keamanan app iOS", report.masthead({**s, "app": "NJS"}))


if __name__ == "__main__":
    unittest.main()
