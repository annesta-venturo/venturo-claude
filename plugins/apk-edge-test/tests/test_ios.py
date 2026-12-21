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
import device  # noqa: E402
import input_teks  # noqa: E402
import ios  # noqa: E402
import ios_audit  # noqa: E402
import ios_crash  # noqa: E402
import ios_elemen  # noqa: E402
import layar  # noqa: E402
import report  # noqa: E402
import security_audit as audit  # noqa: E402
import sesi_hasil  # noqa: E402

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


def setUpModule():  # cli memanggil jadi_platform (mengubah os.environ): tidak bocor ke modul tes lain
    patcher = mock.patch.dict(common.os.environ)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


class Simulator(unittest.TestCase):
    def test_simulator_menyala_dan_pilihan(self):
        self.assertEqual(ios.simulator_menyala(BOOTED), [("U1", "iPhone 15", "17.2")])
        with mock.patch.object(ios, "run", return_value=BOOTED.encode()), mock.patch.dict(ios.os.environ, {}, clear=True):
            self.assertEqual(ios.pilih_simulator()[0], "U1")
        kosong = json.dumps({"devices": {}}).encode()
        with mock.patch.object(ios, "run", return_value=kosong), self.assertRaises(common.Gagal):
            ios.pilih_simulator()
        with mock.patch.object(ios, "run", return_value=BOOTED.encode()), \
                mock.patch.dict(ios.os.environ, {"IOS_UDID": "LAIN"}, clear=True), \
                self.assertRaisesRegex(common.Gagal, "IOS_UDID=LAIN tidak menyala"):
            ios.pilih_simulator()

    def test_pasang_axe_lewat_brew(self):
        ada = {"brew": "/opt/homebrew/bin/brew"}
        with mock.patch.object(ios.shutil, "which", side_effect=lambda n: ada.get(n)), \
                self.assertRaisesRegex(common.Gagal, "cek --pasang-axe"):
            ios.ui_tool()  # belum ada AXe: pesan menyuruh tanya user lalu --pasang-axe
        with mock.patch.object(ios.shutil, "which", return_value=None), self.assertRaisesRegex(common.Gagal, "brew.sh"):
            ios.pasang_axe()  # tanpa Homebrew: petunjuk pasang Homebrew, tidak menjalankan apa pun

        def pasang(cmd, **_):
            ada["axe"] = "/opt/homebrew/bin/axe"
            return b""
        with mock.patch.object(ios.shutil, "which", side_effect=lambda n: ada.get(n)), \
                mock.patch.object(ios, "run", side_effect=pasang) as run, redirect_stdout(io.StringIO()):
            ios.pasang_axe()
            self.assertEqual(run.call_args[0][0], ["/opt/homebrew/bin/brew", "install", ios.AXE_FORMULA])
            ios.pasang_axe()  # sudah terpasang: tidak menjalankan brew lagi
        run.assert_called_once()

    def test_cek_tanpa_opsi_tidak_memasang(self):
        with mock.patch.object(ios.shutil, "which", side_effect=lambda n: "/usr/bin/xcrun" if n == "xcrun" else None), \
                mock.patch.object(ios, "pasang_axe") as pasang, mock.patch.object(ios, "pilih_simulator") as sim, \
                self.assertRaises(common.Gagal):
            ios.cli(["cek"])
        pasang.assert_not_called()  # tanpa persetujuan user (--pasang-axe) tidak ada yang dipasang
        sim.assert_not_called()  # AXe yang belum ada disebut sebelum cek Simulator

    def test_pointer_ios_terpisah(self):
        with mock.patch.dict(common.os.environ, {"ANDROID_SERIAL": "R58"}, clear=True):
            self.assertEqual(sesi_hasil.pointer_path(common.PLATFORM_IOS).name, ".sesi-aktif-ios")
        with mock.patch.dict(common.os.environ, {"IOS_UDID": "U1", common.ENV_PLATFORM: common.PLATFORM_IOS}, clear=True):
            self.assertEqual(sesi_hasil.pointer_path().name, ".sesi-aktif-ios-u1")
            self.assertEqual(sesi_hasil.pointer_path(common.PLATFORM_ANDROID).name, ".sesi-aktif")

    def test_skrip_android_menolak_sesi_ios(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "id.x", "serial": "U1", "platform": "ios"}))
            with mock.patch.dict(common.os.environ, {"APK_SESI": tmp}, clear=True), \
                    mock.patch.object(device, "simpan_ukuran_layar") as ukuran, \
                    self.assertRaisesRegex(common.Gagal, "sesi aktif adalah iOS"):
                device.cli(["layar"])
            ukuran.assert_not_called()  # ditolak sebelum ukuran layar (piksel) menimpa layar_wh (point)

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
            line = ios_crash.baris_crash_ips(ips, "id.qtrust.njs-qc")
            self.assertRegex(line, r"^\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} iOS crash id\.qtrust\.njs-qc: EXC_CRASH SIGABRT")
            self.assertTrue(common.RE_CRASH_BERAT.search(line))
            self.assertIsNone(ios_crash.baris_crash_ips(ips, "app.lain"))
            (Path(tmp) / "rusak.ips").write_text("bukan json")
            self.assertIsNone(ios_crash.baris_crash_ips(Path(tmp) / "rusak.ips", "id.qtrust.njs-qc"))
            jetsam = Path(tmp) / "JetsamEvent.ips"
            jetsam.write_text(json.dumps({"bundleID": "id.qtrust.njs-qc", "bug_type": "298"}) + "\n{}")
            self.assertIsNone(ios_crash.baris_crash_ips(jetsam, "id.qtrust.njs-qc"))  # bukan crash
            sim = Path(tmp) / "sim.ips"
            sim.write_text(json.dumps({"bundleID": "id.x", "bug_type": "309"}) + "\n" +  # slash ter-escape seperti .ips asli
                           json.dumps({"procPath": "/Users/q/Library/Developer/CoreSimulator/Devices/UDID-A/data/x"})
                           .replace("/", "\\/"))
            self.assertIsNotNone(ios_crash.baris_crash_ips(sim, "id.x", "UDID-A"))
            self.assertIsNone(ios_crash.baris_crash_ips(sim, "id.x", "UDID-B"))  # crash Simulator lain
            self.assertIsNotNone(ios_crash.baris_crash_ips(ips, "id.qtrust.njs-qc", "UDID-B"))  # tanpa path Simulator: tetap
            self.assertFalse(common.RE_CRASH_BERAT.search("12-16 10:00:00.000 I/flutter: iOS crash reporter off"))

    def test_ketik_aman_dan_pesan_gagal_tanpa_teks(self):
        with mock.patch.object(ios.shutil, "which", side_effect=lambda n: n if n == "axe" else None), \
                mock.patch.object(ios, "run", return_value=b"") as run:
            ios.IosDevice("U1").ui("text", "-Rahasia1")
        self.assertEqual(run.call_args[0][0], ["axe", "type", "--stdin", "--udid", "U1"])  # password tidak di argv (ps)
        self.assertEqual(run.call_args[1]["masukan"], b"-Rahasia1")
        gagal = common.Gagal("axe type --udid U1: Error: element not found")
        with mock.patch.object(ios.shutil, "which", return_value="axe"), mock.patch.object(ios, "run", side_effect=gagal), \
                self.assertRaises(common.Gagal) as ctx:
            ios.IosDevice("U1").ui("text", "Rahasia1")
        self.assertNotIn("Rahasia1", str(ctx.exception))
        self.assertIn("catat case ini blocked", str(ctx.exception))
        gagal_tap = common.Gagal("axe tap: Error: element not found")
        with mock.patch.object(ios.shutil, "which", return_value="axe"), \
                mock.patch.object(ios, "run", side_effect=gagal_tap), self.assertRaises(common.Gagal) as ctx:
            ios.IosDevice("U1").ui("tap", 1, 2)
        self.assertIn("element not found", str(ctx.exception))  # aksi selain ketik tetap menampilkan pesan tool
        gema = common.Gagal("axe type: failed to type 'Rahasia1'")  # stderr tool mengulang teks yang diketik
        with mock.patch.object(ios.shutil, "which", return_value="axe"), mock.patch.object(ios, "run", side_effect=gema), \
                self.assertRaises(common.Gagal) as ctx:
            ios.IosDevice("U1").ui("text", "Rahasia1")
        self.assertNotIn("Rahasia1", str(ctx.exception))
        with mock.patch.object(ios.shutil, "which", side_effect=lambda n: n if n == "axe" else None), \
                mock.patch.object(ios, "run", return_value=b"") as run:
            ios.IosDevice("U1").ui("text", ios.UDID)  # teks yang kebetulan sama dengan penanda tetap diketik apa adanya
        self.assertEqual(run.call_args[0][0], ["axe", "type", "--stdin", "--udid", "U1"])
        self.assertEqual(run.call_args[1]["masukan"], ios.UDID.encode())

    def test_simulator_mati_saat_check_false_dan_penjaga_android(self):
        dev = ios.IosDevice("U1")
        with mock.patch.object(ios, "run", side_effect=common.Gagal("simctl spawn: Unable to lookup in current state: Shutdown")), \
                self.assertRaises(common.Terputus):
            dev.is_running("id.x")
        with mock.patch.object(ios, "run", side_effect=common.Gagal("simctl get_app_container: No such app")):
            self.assertFalse(dev.terpasang("id.x"))  # error biasa: tidak terpasang
        with self.assertRaises(common.Gagal):
            dev.shell("input tap 1 1")  # device.py dipanggil di sesi iOS

    def test_simulator_mati_dengan_pesan_error_lain(self):
        """Xcode 27: screenshot Simulator mati gagal 'Timeout waiting for screen surfaces', bukan 'state: Shutdown'."""
        def simctl(booted):
            def fake(cmd, **_kw):
                if "list" in cmd:
                    return booted.encode()
                raise common.Gagal("simctl io U1 screenshot: Timeout waiting for screen surfaces")
            return fake

        mati = json.dumps({"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-17-2": []}})
        with mock.patch.object(ios, "run", side_effect=simctl(mati)), self.assertRaises(common.Terputus):
            ios.IosDevice("U1").screenshot("x.png")
        with mock.patch.object(ios.shutil, "which", return_value="axe"), \
                mock.patch.object(ios, "run", side_effect=simctl(mati)), self.assertRaises(common.Terputus):
            ios.IosDevice("U1").ui("tap", 1, 1)
        with mock.patch.object(ios, "run", side_effect=simctl(BOOTED)), self.assertRaises(common.Gagal) as ctx:
            ios.IosDevice("U1").screenshot("x.png")  # Simulator masih menyala: error asli, bukan Terputus
        self.assertNotIsInstance(ctx.exception, common.Terputus)
        self.assertIn("screen surfaces", str(ctx.exception))
        with mock.patch.object(ios, "run", side_effect=simctl(mati)), self.assertRaises(common.Terputus):
            ios.IosDevice("U1").terpasang("id.x")  # check=False juga: Simulator mati tidak dibaca 'tidak terpasang'
        with mock.patch.object(ios, "run", side_effect=simctl(BOOTED)):
            self.assertFalse(ios.IosDevice("U1").terpasang("id.x"))  # Simulator menyala: error biasa
        with mock.patch.object(ios, "run", side_effect=simctl("bukan json")), self.assertRaises(common.Gagal) as ctx:
            ios.IosDevice("U1").screenshot("x.png")  # daftar tidak terbaca: error asli tetap tampil
        self.assertNotIsInstance(ctx.exception, common.Terputus)
        aneh = json.dumps({"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-27-2": None}})
        with mock.patch.object(ios, "run", side_effect=simctl(aneh)), self.assertRaises(common.Gagal) as ctx:
            ios.IosDevice("U1").screenshot("x.png")  # bentuk JSON aneh: error asli, bukan traceback TypeError
        self.assertIn("screen surfaces", str(ctx.exception))


class DaftarElemen(unittest.TestCase):
    def test_idb_daftar_datar(self):
        out = json.dumps([{"type": "Application", "frame": {"x": 0, "y": 0, "width": 393, "height": 852}},
                          {"type": "TextField", "AXLabel": "Email", "frame": {"x": 20, "y": 100, "width": 300, "height": 40}},
                          {"type": "SecureTextField", "AXLabel": "Password", "AXValue": "Rahasia1",
                           "frame": {"x": 20, "y": 160, "width": 300, "height": 40}},
                          {"type": "Other", "frame": {"x": 0, "y": 0, "width": 10, "height": 10}}])
        els, ukuran = ios_elemen.parse_ui(out)
        self.assertEqual(ukuran, [393, 852])
        self.assertEqual([(e["class"], e["x"], e["y"], e["editable"]) for e in els],
                         [("TextField", 170, 120, True), ("SecureTextField", 170, 180, True)])
        self.assertNotIn("Rahasia1", layar.summary(els))  # isi field password tidak ditampilkan

    def test_axe_pohon_dan_frame_string(self):
        out = json.dumps([{"type": "Application", "frame": "{{0, 0}, {390, 844}}", "children": [
            {"type": "Button", "AXLabel": "Login", "frame": "{{20, 700}, {350, 50}}", "children": []}]}])
        els, ukuran = ios_elemen.parse_ui(out)
        self.assertEqual((ukuran, els[0]["desc"], els[0]["clickable"], els[0]["y"]), ([390, 844], "Login", True, 725))
        baris = 'peringatan tool\n{"type": "Application", "frame": {"x": 0, "y": 0, "width": 1, "height": 1}}\n'
        self.assertEqual(ios_elemen.parse_ui(baris), ([], [1, 1]))  # idb lama: satu objek JSON per baris
        tanpa_root = json.dumps([{"type": "Button", "AXLabel": "OK", "frame": {"x": 0, "y": 0, "width": 10, "height": 10}}])
        self.assertEqual((len(ios_elemen.parse_ui(tanpa_root)[0]), ios_elemen.parse_ui(tanpa_root)[1]), (1, [10, 10]))  # ukuran dari frame terjauh
        with self.assertRaises(common.Gagal):
            ios_elemen.parse_ui("Error: Simulator not booted")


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

    def test_zip_diekstrak_dan_disimpan_di_folder_sesi(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = buat_app(Path(tmp) / "src")
            zpath = Path(tmp) / "Runner.zip"
            with zipfile.ZipFile(zpath, "w") as z:
                z.write(app / "Info.plist", "Payload/Runner.app/Info.plist")
            hasil = ios.siapkan_app(zpath, Path(tmp) / "t1")
            self.assertEqual((hasil.name, hasil.parent.name), ("Runner.app", "Payload"))
            self.assertEqual(ios.siapkan_app(app, Path(tmp) / "t3"), app.resolve())  # .app langsung dipakai
            (Path(tmp) / "bukan.txt").write_text("x")
            with self.assertRaises(common.Gagal):
                ios.siapkan_app(Path(tmp) / "bukan.txt", Path(tmp) / "t4")
            with mock.patch.object(ios, "APP_MAKS", 1), self.assertRaises(common.Gagal):
                ios.siapkan_app(zpath, Path(tmp) / "t5")  # zip bomb ditolak sebelum diekstrak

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

    def test_hapus_teks_sampai_field_kosong(self):
        def layar(*isi):
            return [{"text": t, "editable": True} for t in isi] + [{"text": "Simpan", "editable": False}], None
        sesi, dev = mock.Mock(), mock.Mock()
        dev.elements.side_effect = [layar("", "a" * 300), layar("", "a" * 200), layar("", "a" * 100), layar("", ""),
                                    layar("", "")]
        with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), mock.patch.object(ios, "selesai_aksi") as ok:
            ios.cmd_hapus_teks(None)
        jumlah = [len(c[0][1]) for c in dev.ui.call_args_list]
        self.assertTrue(all(n <= ios.KEYS_PER_PERINTAH for n in jumlah))  # AXe: "must not exceed 100 keys"
        self.assertEqual(sum(jumlah), 400)  # 300 karakter terhapus semua, bukan berhenti di 200
        self.assertIn("field kosong", ok.call_args[0][2])
        dev.elements.side_effect = [layar(""), layar("")]
        with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), mock.patch.object(ios, "selesai_aksi") as ok:
            ios.cmd_hapus_teks(None)
        self.assertIn("tidak berubah", ok.call_args[0][2])
        dev.elements.side_effect = [layar(str(n)) for n in range(ios.HAPUS_PUTARAN_MAKS)] + [layar("")]
        with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), mock.patch.object(ios, "selesai_aksi") as ok:
            ios.cmd_hapus_teks(None)  # kosong tepat di putaran terakhir: OK, bukan GAGAL
        dev.elements.side_effect = [layar("rahasia1"), layar("rahasia"), layar("rahasia")]
        with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), mock.patch.object(ios, "selesai_aksi") as ok, \
                mock.patch.object(ios, "HAPUS_PUTARAN_MAKS", 2):
            ios.cmd_hapus_teks(None)
        self.assertNotIn("rahasia", ok.call_args[0][2])  # isi field tidak dicetak, panjangnya saja
        dev.elements.side_effect = [layar(str(n)) for n in range(ios.HAPUS_PUTARAN_MAKS + 1)]
        with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), self.assertRaisesRegex(common.Gagal, "belum kosong"):
            ios.cmd_hapus_teks(None)  # isi terus berubah: GAGAL, bukan OK

    def test_ui_timeout_dan_ukuran_nol(self):
        with mock.patch.object(ios.shutil, "which", return_value="axe"), \
                mock.patch.object(ios, "run", side_effect=common.TimeoutGagal("perintah terlalu lama (> 120 dtk)")), \
                self.assertRaisesRegex(common.TimeoutGagal, "terlalu lama"):
            ios.IosDevice("U1").ui("text", "Rahasia1")  # timeout tetap TimeoutGagal, bukan "tap field dulu"
        kosong = [{"type": "Application", "frame": {"x": 0, "y": 0, "width": 0, "height": 0}}]
        self.assertIsNone(ios_elemen.ukuran_layar(kosong))  # bukan [0, 0]: swipe/back minta layar lagi

    def test_crash_sejak_clear_abaikan_baris_tanpa_waktu(self):
        sesi = sesi_hasil.Sesi.__new__(sesi_hasil.Sesi)
        sesi.data = {"package": "id.x", "crash_clear": "01-01 00:00:00.000"}
        dev = mock.Mock(crash_lines=mock.Mock(return_value=["", "baris aneh", "01-02 08:00:00.000 iOS crash id.x: X (a.ips)"]))
        self.assertEqual(sesi.crash_sejak_clear(dev), ["01-02 08:00:00.000 iOS crash id.x: X (a.ips)"])
        sesi.data = {"package": "id.x"}  # Android tanpa penanda: semua baris logcat apa adanya
        self.assertEqual(len(sesi.crash_sejak_clear(dev)), 3)

    def test_terputus_tidak_ditelan_check_false(self):
        with mock.patch.object(ios, "run", side_effect=common.Terputus("HP TERPUTUS dari adb")), \
                self.assertRaises(common.Terputus) as ctx:
            ios.IosDevice("U1").is_running("com.x")
        self.assertEqual(str(ctx.exception), ios.PESAN_TERPUTUS_IOS)  # bukan pesan kabel USB Android
        with mock.patch.object(ios_crash, "mtime", return_value=0):
            self.assertIsNone(ios_crash.baris_crash_ips(Path("hilang.ips"), "com.x"))  # file dipindah saat dipindai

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
                ios_audit.baca_plist(app)


class AuditIos(unittest.TestCase):
    def test_info_plist_ats_dan_scheme(self):
        p = {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True,
                                        "NSExceptionDomains": {"api.contoh.id": {"NSExceptionAllowsInsecureHTTPLoads": True}}},
             "CFBundleURLTypes": [{"CFBundleURLSchemes": ["njsqc", "fb123"]}]}
        self.assertEqual([i["severity"] for i in ios_audit.ats_issues(p)], ["medium", "low"])
        self.assertIn("fb123, njsqc", ios_audit.scheme_issues(p)[0]["evidence"])
        self.assertEqual(ios_audit.ats_issues({}) + ios_audit.scheme_issues({}), [])

    def test_info_plist_tipe_aneh_tidak_traceback(self):
        aneh = {"NSAppTransportSecurity": True, "CFBundleURLTypes": ["myscheme", {"CFBundleURLSchemes": ["ok"]},
                                                                         {"CFBundleURLSchemes": "myapp"}]}
        self.assertEqual(ios_audit.ats_issues(aneh), [])
        self.assertEqual(ios_audit.scheme_issues(aneh)[0]["evidence"], "myapp, ok")  # string tunggal = satu scheme
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "X.app"
            app.mkdir()
            (app / "Info.plist").write_bytes(plistlib.dumps(["bukan", "dict"]))
            with self.assertRaisesRegex(common.Gagal, "bukan dictionary"):
                ios_audit.baca_plist(app)
            (app / "embedded.mobileprovision").write_bytes(b"x" + plistlib.dumps({"Entitlements": ["aneh"]}) + b"y")
            self.assertEqual(ios_audit.entitlement_issues(app), [])

    def test_kill_gagal_tidak_dicatat_berhasil(self):
        sesi = mock.Mock(pkg="id.x")
        dev = mock.Mock(is_running=mock.Mock(return_value=True))
        with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), mock.patch.object(ios, "KILL_JEDA", 0), \
                self.assertRaisesRegex(common.Gagal, "blocked"):
            ios.cmd_kill(None)
        dev.is_running.side_effect = [True, True, False, True]  # PID masih terdaftar sesaat setelah terminate
        with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), mock.patch.object(ios, "KILL_JEDA", 0), \
                mock.patch.object(ios, "selesai_aksi"):
            ios.cmd_kill(None)
        dev.launch.assert_called_once()

    def test_prefs_bukan_dict_dilewati(self):
        with tempfile.TemporaryDirectory() as tmp:
            pref = Path(tmp) / "Library" / "Preferences" / "id.x.plist"
            pref.parent.mkdir(parents=True)
            pref.write_bytes(plistlib.dumps(["bukan", "dict"]))
            dev = mock.Mock(serial="U1", simctl=mock.Mock(return_value=tmp))
            self.assertEqual(ios_audit.storage_issues(mock.Mock(pkg="id.x"), dev), [])

    def test_app_disimpan_di_folder_sesi_dan_gagal_tidak_merusak(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = mock.Mock(lingkungan="staging", uji_ulang=False)
            folder = Path(tmp) / "sesi"
            with mock.patch.object(ios.device, "sesi_folder", return_value=folder), \
                    mock.patch.object(ios.device, "tulis_sesi", side_effect=lambda _a, app, *_: app):
                src = buat_app(Path(tmp) / "src1")
                dipasang = ios.pasang_ke_sesi(a, src, {}, None, True)
            self.assertEqual(dipasang, folder / "app" / src.name)  # path final yang dicatat di session.json
            self.assertTrue((dipasang / "Info.plist").is_file())
            (folder / "session.json").write_text("{}")  # sesi lanjutan: salinan lama dipertahankan bila gagal
            (dipasang / "penanda-lama").write_text("x")
            with mock.patch.object(ios.device, "sesi_folder", return_value=folder), \
                    mock.patch.object(ios.device, "tulis_sesi", side_effect=common.Gagal("akun tidak ada")), \
                    self.assertRaises(common.Gagal):
                ios.pasang_ke_sesi(a, buat_app(Path(tmp) / "src2"), {}, None, True)
            self.assertTrue((dipasang / "penanda-lama").is_file())
            self.assertFalse((folder / "app-baru").exists())
            baru = Path(tmp) / "sesi-baru"
            with mock.patch.object(ios.device, "sesi_folder", return_value=baru), \
                    mock.patch.object(ios.device, "tulis_sesi", side_effect=common.Gagal("akun tidak ada")), \
                    self.assertRaises(common.Gagal):
                ios.pasang_ke_sesi(a, buat_app(Path(tmp) / "src3"), {}, None, True)
            self.assertFalse(baru.exists())  # sesi baru yang gagal tidak meninggalkan folder
            asli_replace = ios.os.replace

            def replace_terkunci(src, dst):
                if Path(src).name == "app-baru":
                    raise PermissionError("folder dipakai program lain")
                asli_replace(src, dst)
            with mock.patch.object(ios.device, "sesi_folder", return_value=folder), \
                    mock.patch.object(ios.device, "tulis_sesi", side_effect=lambda _a, app, *_: app) as tulis, \
                    mock.patch.object(ios.os, "replace", side_effect=replace_terkunci), \
                    self.assertRaisesRegex(common.Gagal, "gagal menyimpan .app"):
                ios.pasang_ke_sesi(a, buat_app(Path(tmp) / "src4"), {}, None, True)
            tulis.assert_not_called()  # session.json tidak ditulis ke .app yang gagal dipasang
            self.assertTrue((dipasang / "penanda-lama").is_file())  # salinan lama dikembalikan

    def test_setup_install_dari_folder_sesi(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = buat_app(Path(tmp) / "src")
            zpath = Path(tmp) / "Runner.zip"
            with zipfile.ZipFile(zpath, "w") as z:
                z.write(src / "Info.plist", "Payload/Runner.app/Info.plist")
            sesi_dir = Path(tmp) / "sesi"
            (sesi_dir / "shots").mkdir(parents=True)
            dev = mock.Mock(serial="U1")
            dev.crash_lines.return_value = []

            def tulis(_a, app, info, _dev, _folder=None):
                (sesi_dir / "session.json").write_text(json.dumps({**info, "apk": str(app), "model": "iPhone", "ios": "17"}))
                return sesi_hasil.Sesi(sesi_dir)
            a = mock.Mock(app=str(zpath), lingkungan="staging", uji_ulang=False)
            env = {k: v for k, v in common.os.environ.items() if k not in ("ANDROID_SERIAL", "IOS_UDID")}
            with mock.patch.dict(common.os.environ, env, clear=True), \
                    mock.patch.object(ios, "pilih_simulator", return_value=("U1", "iPhone", "17")), \
                    mock.patch.object(ios, "IosDevice", return_value=dev), \
                    mock.patch.object(ios.device, "sesi_folder", return_value=sesi_dir), \
                    mock.patch.object(ios.device, "tulis_sesi", side_effect=tulis), \
                    mock.patch.object(ios.device, "cetak_akun_dan_lanjutan"), redirect_stdout(io.StringIO()):
                ios.cmd_setup(a)
            dipasang = Path(dev.simctl.call_args_list[0][0][2])
            self.assertEqual(dipasang, sesi_dir / "app" / "Runner.app")
            self.assertTrue((dipasang / "Info.plist").is_file())  # bukan path tmp yang sudah dihapus

    def test_get_task_allow_dan_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = buat_app(tmp)
            ent = plistlib.dumps({"Entitlements": {"get-task-allow": True}})
            (app / "embedded.mobileprovision").write_bytes(b"\x30\x82CMS" + ent + b"\x00sig")
            (app / "config.json").write_text('{"aws": "AKIAABCDEFGHIJKLMNOP"}')
            issues = ios_audit.entitlement_issues(app) + ios_audit.secret_app(app)
        self.assertEqual(issues[0]["severity"], "high")
        self.assertTrue(any("di dalam app iOS" in i["title"] for i in issues[1:]))

    def test_file_besar_dipindai_per_potongan(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = buat_app(tmp)
            (app / "kernel_blob.bin").write_bytes(b"x" * 90 + b"AKIAABCDEFGHIJKLMNOP" + b"x" * 90)
            with mock.patch.object(audit, "MAX_ENTRY", 100), mock.patch.object(audit, "CHUNK_OVERLAP", 40):
                issues = ios_audit.secret_app(app)  # key terbelah di batas potongan pertama
        self.assertTrue(any("AKIAAB" in json.dumps(i) for i in issues))

    def test_engine_flutter_dikecualikan_di_semua_os(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = buat_app(tmp)
            (app / "Frameworks" / "Flutter.framework").mkdir(parents=True)
            (app / "Frameworks" / "Flutter.framework" / "Flutter").write_bytes(b"http://api.engine-test.com")
            nama = [n for n, _, _ in ios_audit.isi_app(app)]
            self.assertIn("Frameworks/Flutter.framework/Flutter", nama)  # bukan Frameworks\\Flutter.framework di Windows
            self.assertFalse(any("engine-test" in json.dumps(i) for i in ios_audit.secret_app(app)))

    def test_file_tak_terbaca_dilewati(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = buat_app(tmp)
            (app / "config.json").write_text('{"aws": "AKIAABCDEFGHIJKLMNOP"}')
            with mock.patch.object(Path, "open", side_effect=PermissionError("ditolak")):
                self.assertEqual(list(ios_audit.isi_app(app)), [])  # bukan traceback
            with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("ditolak")):
                (app / "embedded.mobileprovision").write_text("x")
                self.assertEqual(ios_audit.entitlement_issues(app), [])

    def test_aksi_tidak_didukung_dan_ketik(self):
        a = ios.build_parser().parse_args(["network", "off"])
        with self.assertRaises(common.Gagal):
            a.fn(a)
        sesi = mock.Mock(data={"platform": "ios"})
        with mock.patch.object(ios, "aktif", return_value=(sesi, mock.Mock())), \
                mock.patch.object(input_teks, "teks_ketik", return_value=("café", "ketik")), self.assertRaises(common.Gagal):
            ios.cmd_ketik(mock.Mock())


class SesiIos(unittest.TestCase):
    def test_sesi_ios_pakai_simulator_dan_reset_menutup_app(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "id.x", "serial": "U1", "platform": "ios",
                                                                "izin_dicabut": ["all"]}))
            sesi = sesi_hasil.Sesi(tmp)
            dev = sesi.device()
            self.assertIsInstance(dev, ios.IosDevice)
            with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), \
                    mock.patch.object(dev, "simctl", return_value="") as simctl, redirect_stdout(io.StringIO()):
                ios.cmd_reset(None)
            perintah = [c[0][:2] for c in simctl.call_args_list if c[0][0] != "spawn"]  # spawn = cek app berjalan
            self.assertEqual(perintah, [("privacy", "U1"), ("terminate", "U1")])
            self.assertEqual(sesi.data["izin_dicabut"], [])

    def test_laporan_label_ios(self):
        s = {"platform": "ios", "model": "iPhone 15 (Simulator)", "ios": "17.2"}
        self.assertEqual(report.label_hp(s), "iPhone 15 (Simulator), iOS 17.2")
        self.assertEqual(report.label_hp({"model": "Infinix", "android": "15"}), "Infinix, Android 15")
        self.assertIn("audit keamanan app iOS", report.masthead({**s, "app": "NJS"}))
        dasar = {"app": "NJS QC", "versi": "1.0.7", "lingkungan": "staging", "mulai": "2026-12-16T09:00:00+07:00"}
        self.assertEqual(report.nama_file({**dasar, "platform": "ios"}), "Laporan-Pengujian-NJS-QC-v1.0.7-iOS-Staging-2026-12-16")
        self.assertNotEqual(report.nama_file(dasar), report.nama_file({**dasar, "platform": "ios"}))

    def test_crash_tidak_ikut_penanda_cek_otomatis(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "id.x", "platform": "ios", "serial": "U1",
                                                                "crash_clear": "01-01 00:00:00.000",
                                                                "crash_sampai": "01-03 00:00:00.000"}))
            sesi = sesi_hasil.Sesi(tmp)
            pertama = "01-02 08:00:00.000 iOS crash id.x: EXC_BAD_ACCESS (a.ips)"  # sudah dilaporkan cek otomatis
            dev = mock.Mock(crash_lines=mock.Mock(return_value=[pertama]))
            with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), redirect_stdout(io.StringIO()) as out:
                ios.cli(["crash"])
            self.assertIn("EXC_BAD_ACCESS", out.getvalue())

    def test_reset_izin_membuka_lagi_app_yang_tertutup(self):
        dev = ios.IosDevice("U1")
        with mock.patch.object(dev, "is_running", side_effect=[True, False]), \
                mock.patch.object(dev, "simctl") as simctl, mock.patch.object(dev, "launch") as launch:
            dev.grant("id.x", [])
        simctl.assert_called_once_with("privacy", "U1", "reset", "all", "id.x")
        launch.assert_called_once_with("id.x")
        with mock.patch.object(dev, "is_running", return_value=False), mock.patch.object(dev, "simctl"), \
                mock.patch.object(dev, "launch") as launch:
            dev.grant("id.x", [])  # app memang tidak berjalan: tidak dibuka
        launch.assert_not_called()
        with mock.patch.object(dev, "is_running", side_effect=[True, True, False]), mock.patch.object(dev, "simctl"), \
                mock.patch.object(dev, "launch") as launch, mock.patch.object(ios.time, "sleep"):
            dev.grant("id.x", [])  # PID lama masih terdaftar sesaat: ditunggu, lalu dibuka lagi
        launch.assert_called_once_with("id.x")
        with mock.patch.object(dev, "is_running", return_value=True), mock.patch.object(dev, "simctl"), \
                mock.patch.object(dev, "launch") as launch, mock.patch.object(ios.time, "sleep"):
            dev.grant("id.x", [])  # app tidak ditutup privacy reset: tidak di-launch ulang
        launch.assert_not_called()

    def test_app_lama_basi_tidak_dipasang_lagi(self):
        with tempfile.TemporaryDirectory() as tmp:
            siap, dst, lama = (Path(tmp) / n for n in ("app-baru", "app", "app-lama"))
            for d, isi in ((siap, "baru"), (dst, "kini"), (lama, "basi")):
                d.mkdir()
                (d / "v").write_text(isi)
            tertukar = []
            with mock.patch.object(ios.shutil, "rmtree"), self.assertRaises(OSError):
                ios.tukar_app(siap, dst, lama, tertukar)  # app-lama basi tidak terhapus: replace gagal
            self.assertEqual(tertukar, [])  # pemanggil tidak memasang app-lama basi
            self.assertEqual((dst / "v").read_text(), "kini")

    def test_crash_clear_menggeser_penanda(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "id.x", "serial": "U1", "platform": "ios",
                                                                "crash_sampai": "01-01 00:00:00.000", "crash_sidik": ["x"]}))
            sesi = sesi_hasil.Sesi(tmp)
            (Path(tmp) / common.CRASH_FILE).write_text("crash lama")
            lama = "01-02 08:00:00.000 iOS crash id.x: EXC_CRASH SIGABRT (a.ips)"
            dev = mock.Mock(crash_lines=mock.Mock(return_value=[lama]))
            with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), redirect_stdout(io.StringIO()) as out:
                ios.cli(["crash", "--clear"])
            self.assertIn("EXC_CRASH", out.getvalue())  # sebelum clear masih tampil
            self.assertNotEqual(sesi.data["crash_sampai"], "01-01 00:00:00.000")
            self.assertNotIn("crash_sidik", sesi.data)
            self.assertFalse((Path(tmp) / common.CRASH_FILE).exists())
            self.assertEqual(sesi.data["crash_clear"], sesi.data["crash_sampai"])
            sesi.data["crash_clear"] = "06-01 00:00:00.000"  # sesudah clear: crash lama tidak tampil lagi
            with mock.patch.object(ios, "aktif", return_value=(sesi, dev)), redirect_stdout(io.StringIO()) as out:
                ios.cli(["crash"])
            self.assertNotIn("EXC_CRASH", out.getvalue())


if __name__ == "__main__":
    unittest.main()
