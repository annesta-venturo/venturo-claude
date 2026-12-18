"""Cek parsing device.py, destruct.py, common.py (tanpa HP): python -m unittest discover tests"""
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import destruct  # noqa: E402
import device  # noqa: E402
import input_teks  # noqa: E402
import layar  # noqa: E402
import record  # noqa: E402
import sesi_hasil  # noqa: E402


def setUpModule():  # cli memanggil jadi_platform (mengubah os.environ): tidak bocor ke modul tes lain
    patcher = mock.patch.dict(os.environ)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


class DeviceParsing(unittest.TestCase):
    def test_wm_size_prefers_override(self):
        self.assertEqual(common.parse_wm_size("Physical size: 1080x2400\nOverride size: 720x1600"), (720, 1600))
        self.assertEqual(common.parse_wm_size("Physical size: 1080x2460"), (1080, 2460))
        with self.assertRaises(common.Gagal):
            common.parse_wm_size("error")

    def test_badging(self):
        out = ("package: name='to.njs.njs_qc' versionCode='5' versionName='1.0.7'\napplication-label:'NJS QC'\n"
               "launchable-activity: name='to.njs.njs_qc.MainActivity'  label=''\n")
        self.assertEqual(common.parse_badging(out),
                         {"package": "to.njs.njs_qc", "activity": "to.njs.njs_qc.MainActivity", "app": "NJS QC", "versi": "1.0.7"})
        with self.assertRaises(common.Gagal):
            common.parse_badging("bukan apk")

    def test_devices_status(self):
        rows = common.parse_devices("List of devices attached\n14670405BJ014312\tunauthorized\n\n")
        self.assertEqual(rows, [("14670405BJ014312", "unauthorized")])

    def test_escape_and_swipe(self):
        self.assertEqual(input_teks.escape_input("a b&c'"), "a%sb\\&c\\'")
        for bad in ("x\nreboot", "a\tb"):
            with self.assertRaises(common.Gagal):
                input_teks.escape_input(bad)
        self.assertEqual(device.swipe_coords("up", 1000, 2000), (500, 1600, 500, 400))

    def test_enter_dan_tap_beruntun(self):
        sesi = mock.Mock(data={})
        with mock.patch.object(device, "sesi_android", return_value=sesi), mock.patch.object(device, "act") as act:
            device.cli(["enter"])
            self.assertEqual(act.call_args[0][1:], ("enter", "input keyevent 66"))
            device.cli(["tap", "10", "20", "--ulang", "5"])
            label, cmd = act.call_args[0][1:]
            self.assertEqual(cmd.count("input tap 10 20 &"), 1)  # satu perintah shell, tap di background
            self.assertIn("-lt 5 ]", cmd)  # tanpa `seq` (tidak ada di Android lama)
            self.assertIn("5x", label)
            device.cli(["tap", "10", "20"])
            self.assertEqual(act.call_args[0][2], "input tap 10 20")
            with self.assertRaises(common.Gagal):
                device.cli(["tap", "10", "20", "--ulang", "0"])

    def test_ketik_teks_diawali_strip(self):
        self.assertEqual(device.build_parser().parse_args(["ketik", "--", "-x"]).teks, "-x")

    def test_snapshot_hp_asli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hp-asli.json"
            dev = mock.Mock(serial="s")
            with mock.patch.object(device, "hp_asli_path", return_value=path):
                path.write_text('{"stay_on_while_plugged_in": "0"')  # terpotong
                self.assertIsNone(device.baca_hp_asli(path))
                dev.snapshot_settings.return_value = {"stay_on_while_plugged_in": "2"}
                device.simpan_hp_asli(dev)  # snapshot rusak diganti
                self.assertEqual(device.baca_hp_asli(path), {"stay_on_while_plugged_in": "2"})
                dev.snapshot_settings.return_value = {"stay_on_while_plugged_in": "7"}
                with redirect_stdout(io.StringIO()):
                    device.simpan_hp_asli(dev)  # HP masih mode uji: snapshot lama dipertahankan
                self.assertEqual(device.baca_hp_asli(path), {"stay_on_while_plugged_in": "2"})
                dev.snapshot_settings.return_value = {"stay_on_while_plugged_in": "1"}
                device.simpan_hp_asli(dev)  # sudah normal lagi (diubah user): snapshot basi diganti
                self.assertEqual(device.baca_hp_asli(path), {"stay_on_while_plugged_in": "1"})

    def test_nama_aneh_ditolak(self):
        with self.assertRaises(common.Gagal):
            common.parse_badging("package: name='a.b;reboot'\n")
        out = "package: name='a.b'\nlaunchable-activity: name='a.b.Main$Inner'  label=''\n"
        self.assertEqual(common.parse_badging(out)["activity"], "a.b.Main$Inner")
        with self.assertRaises(common.Gagal):
            common.to_int("abc", "detik")

    def test_restore_setelan_hp(self):
        orig = {"stay_on_while_plugged_in": "0", "hide_error_dialogs": "null", "accelerometer_rotation": "1",
                "user_rotation": "0", "wifi_on": "1", "mobile_data": "0", "airplane_mode_on": "0"}
        cmd = common.restore_cmd(orig)
        for want in ("settings put global stay_on_while_plugged_in 0", "settings delete global hide_error_dialogs",
                     "settings put system accelerometer_rotation 1", "svc wifi enable", "svc data disable",
                     "airplane-mode disable"):
            self.assertIn(want, cmd)

    def test_animasi_mati_selama_sesi_lalu_dikembalikan(self):
        for key in ("animator_duration_scale", "transition_animation_scale", "window_animation_scale"):
            self.assertIn(f"settings put global {key} 0", device.mode_uji_cmd())
            self.assertIn(key, [k for _, k in common.HP_SETTINGS])  # ikut snapshot setelan asli
        cmd = common.restore_cmd({"animator_duration_scale": "0.5", "window_animation_scale": "null"})
        self.assertIn("settings put global animator_duration_scale 0.5", cmd)
        self.assertIn("settings delete global window_animation_scale", cmd)  # default HP: dikembalikan ke default

    def test_restore_null_tidak_dinyalakan_paksa(self):
        cmd = common.restore_cmd({"wifi_on": "null", "mobile_data": "null", "airplane_mode_on": "0"})
        self.assertNotIn("svc wifi", cmd)
        self.assertNotIn("svc data", cmd)
        self.assertIn("airplane-mode disable", cmd)

    def test_input_dan_argumen(self):
        for bad in ("héllo", "emoji 😀", "50%s"):
            with self.assertRaises(common.Gagal):
                input_teks.escape_input(bad)
        self.assertEqual(destruct.clamp(None, destruct.MONKEY_EVENT), 200)
        self.assertEqual(destruct.clamp(0, destruct.MONKEY_EVENT), 50)
        self.assertEqual(destruct.clamp(9999, destruct.MONKEY_EVENT), 500)
        with self.assertRaises(common.Gagal):
            common.akun_path("../../x")
        builds = [Path("bt/9.0.0/aapt"), Path("bt/34.0.0/aapt"), Path("bt/30.0.3/aapt")]
        self.assertEqual(sorted(builds, key=common.version_key)[-1].parent.name, "34.0.0")

    def test_mask_password_tidak_merusak_teks(self):
        self.assertEqual(common.mask_password("pin 1234 di 12345", "1234"), "pin *** di 12345")
        self.assertEqual(common.mask_password("pw=Rahasia123,", "Rahasia123"), "pw=***,")
        self.assertEqual(common.mask_password("xRahasia123y", "Rahasia123"), "x***y")  # panjang: tetap disamarkan
        self.assertEqual(common.mask_password("teks", ""), "teks")

    def test_production_baca_saja(self):
        sesi = sesi_hasil.Sesi.__new__(sesi_hasil.Sesi)
        sesi.data = {"lingkungan": "production"}
        with self.assertRaises(common.Gagal):
            sesi.cek_destruktif("monkey")
        sesi.data["izin_destruktif"] = True
        sesi.cek_destruktif("monkey")
        sesi.data = {"lingkungan": "staging"}
        sesi.cek_destruktif("monkey")
        sesi.data = {}  # sesi lama tanpa keterangan lingkungan: fail-closed
        with self.assertRaises(common.Gagal):
            sesi.cek_destruktif("monkey")

    def test_radio_dan_pointer(self):
        self.assertTrue(common.radios_off(["1", "1", "1"]))  # wifi nyala tapi mode pesawat
        self.assertTrue(common.radios_off(["0", "0", "0"]))  # Android < 11: svc wifi/data disable
        self.assertFalse(common.radios_off(["1", "0", "0"]))
        self.assertFalse(common.radios_off(["error"]))
        with mock.patch.dict(os.environ, {"ANDROID_SERIAL": "192.168.1.5:5555"}):
            self.assertEqual(sesi_hasil.pointer_path().name, ".sesi-aktif-192-168-1-5-5555")
        with mock.patch.dict(os.environ, clear=True):
            self.assertEqual(sesi_hasil.pointer_path().name, ".sesi-aktif")

    def test_wireless_serial(self):
        dev = common.Device.__new__(common.Device)
        for serial, want in (("14670405BJ014312", False), ("192.168.1.5:5555", True),
                             ("adb-1467-x._adb-tls-connect._tcp", True)):
            dev.serial = serial
            self.assertEqual(dev.wireless, want)

    def test_hierarchy_hides_password(self):
        xml = ('<hierarchy><node class="android.widget.EditText" text="Rahasia1" password="true" '
               'clickable="true" bounds="[0,0][100,50]"/><node class="android.view.View" text="" bounds="[0,0][9,9]"/></hierarchy>')
        els = layar.parse_hierarchy(xml)
        self.assertEqual(len(els), 1)
        self.assertNotIn("Rahasia1", layar.summary(els))

    def test_monkey_online_diberi_panduan(self):
        sesi, dev = mock.Mock(baca_saja=False, pkg="a.b"), mock.Mock()
        dev.shell.return_value = "Events injected: 50"
        dev.offline.return_value = False
        self.assertIn("network off", destruct.monkey(sesi, dev, mock.Mock(arg="50")))
        dev.offline.return_value = True
        self.assertNotIn("network off", destruct.monkey(sesi, dev, mock.Mock(arg="50")))

    def test_temuan_tanpa_shot_diberi_peringatan(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "a.b"}))
            sesi = sesi_hasil.Sesi(tmp)
            sesi.device = mock.Mock()
            a = record.build_parser().parse_args(["temuan", "--kategori", "edge-input", "--judul", "x", "--layar", "L",
                                                  "--expected", "e", "--actual", "a", "--tingkat", "low", "--langkah", "s"])
            with redirect_stdout(io.StringIO()) as out:
                record.cmd_temuan(sesi, a)
        self.assertIn("layar SAAT INI", out.getvalue())

    def test_temuan_token_di_layar_tanpa_screenshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "a.b"}))
            sesi = sesi_hasil.Sesi(tmp)
            sesi.device = mock.Mock()
            a = record.build_parser().parse_args(["temuan", "--kategori", "edge-keamanan", "--judul", "Token tampil",
                                                  "--layar", "L", "--expected", "e", "--actual", "a", "--tingkat",
                                                  "high", "--langkah", "s", "--tanpa-shot"])
            with redirect_stdout(io.StringIO()):
                record.cmd_temuan(sesi, a)
            sesi.device.return_value.screenshot.assert_not_called()
            self.assertEqual(sesi.read_jsonl("findings.jsonl")[0]["screenshot"], "")

    def test_crash_and_monkey(self):
        log = ("E/AndroidRuntime: FATAL EXCEPTION: main\nE/AndroidRuntime: Process: a.b, PID: 1\n"
               "E/ActivityManager: ANR in a.b\nI/flutter: [ERROR] Unhandled Exception: x\nI/Other: ok\n")
        self.assertEqual(len(common.filter_crash(log, "a.b")), 4)
        self.assertEqual(destruct.monkey_problems("// CRASH: a.b\n:Sending x\n"), ["// CRASH: a.b"])
        dump = "  android.permission.CAMERA: granted=true\n  android.permission.CAMERA: granted=true\n"
        self.assertEqual(destruct.granted_permissions(dump), ["android.permission.CAMERA"])


class OutputJujur(unittest.TestCase):
    """FEI-129: aksi tidak menjawab OK polos bila hasilnya tidak sesuai."""

    def test_network_on_menunggu_internet(self):
        dev = mock.Mock()
        dev.network_values.return_value = ["1", "1", "0"]
        dev.shell.side_effect = ["", "ONLINE"]
        self.assertIn("internet sudah tersambung", destruct.network_on(dev))
        dev.shell.side_effect = ["", ""]
        self.assertIn("BELUM tersambung", destruct.network_on(dev))

    @unittest.skipUnless(shutil.which("sh"), "butuh sh + grep")
    def test_validated_hanya_jaringan_internet(self):
        ims = "NetworkAgentInfo{ni{MOBILE[LTE] CONNECTED extra: ims} Capabilities: IMS&NOT_METERED&TRUSTED&VALIDATED&FOREGROUND"
        wifi = "NetworkAgentInfo{ni{WIFI CONNECTED} Capabilities: NOT_METERED&INTERNET&NOT_RESTRICTED&VALIDATED&FOREGROUND"
        portal = "NetworkAgentInfo{ni{WIFI CONNECTED} Capabilities: INTERNET&NOT_RESTRICTED&CAPTIVE_PORTAL&FOREGROUND"
        for dump, lolos in ((ims, False), (wifi, True), (portal, False), (f"{ims}\n{wifi}", True)):
            hasil = subprocess.run(["sh", "-c", destruct.VALIDATED_SARING], input=dump.encode(), check=False)
            self.assertEqual(hasil.returncode == 0, lolos, dump)

    def test_rotate_app_terkunci_potret(self):
        def png(w, h):
            return common.PNG_MAGIC + b"\x00\x00\x00\rIHDR" + struct.pack(">II", w, h)
        sesi, dev = mock.Mock(data={}), mock.Mock()
        dev.screen_size.return_value = (1080, 2400)
        dev.run.return_value = png(1080, 2400)
        a = mock.Mock(arg="landscape")
        self.assertIn("app tetap portrait", destruct.rotate(sesi, dev, a))
        dev.run.return_value = png(2400, 1080)
        self.assertIn("layar diputar ke landscape", destruct.rotate(sesi, dev, a))
        dev.run.return_value = b"error"
        self.assertIn("tidak bisa dicek", destruct.rotate(sesi, dev, a))  # bukan traceback struct.error
        self.assertIn("user_rotation 1", dev.shell.call_args[0][0])
        dev.screen_size.return_value = (2560, 1600)  # tablet yang bawaannya landscape
        dev.run.return_value = png(2560, 1600)
        self.assertIn("layar diputar ke landscape", destruct.rotate(sesi, dev, a))
        self.assertIn("user_rotation 0", dev.shell.call_args[0][0])
        tablet = common.Device.__new__(common.Device)
        with mock.patch.object(common.Device, "screen_size", return_value=(2560, 1600)), \
                mock.patch.object(common.Device, "shell") as shell:
            tablet.reset_state()
        self.assertIn("user_rotation 1", shell.call_args[0][0])  # potret di tablet yang bawaannya landscape
        dev.screen_size.side_effect = common.Gagal("ukuran layar tidak terbaca")
        destruct.rotate(sesi, dev, mock.Mock(arg="portrait"))
        self.assertIn("user_rotation 0", dev.shell.call_args[0][0])  # dianggap bawaan portrait

    def test_deny_menyuruh_layar_dan_kill_tidak_langsung_divonis(self):
        sesi, dev = mock.Mock(data={}, pkg="a.b"), mock.Mock()
        dev.shell.return_value = ""
        self.assertIn("`device.py layar` dulu", destruct.deny_permissions(sesi, dev, None))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "a.b"}))
            s = sesi_hasil.Sesi(tmp)
            dev = mock.Mock()
            dev.is_running.side_effect = [False, True]  # proses app belum ada sesaat setelah launch
            dev.run.return_value = b""
            with mock.patch.object(common.time, "sleep"):
                self.assertTrue(s.berjalan_app(dev))
            dev.is_running.side_effect = None
            dev.is_running.return_value = False
            with mock.patch.object(common.time, "sleep"):
                self.assertFalse(s.berjalan_app(dev))
            self.assertEqual(dev.is_running.call_count, 2 + sesi_hasil.ALIVE_CEK)


class TapRekam(unittest.TestCase):
    def test_pilih_frame_hanya_yang_berubah(self):
        self.assertEqual(device.pilih_frame([1000, 1002, 1300, 1301, 1000, 1001]), [0, 2, 4, 5])
        self.assertEqual(device.pilih_frame([1000, 1010, 1000]), [0, 1, 2])  # toast kecil (1%) tetap tersimpan
        self.assertEqual(device.pilih_frame([]), [])
        self.assertEqual(device.pilih_frame([0, 0, 50]), [0, 2])

    def test_rekam_cmd_tap_dulu_lalu_screencap(self):
        cmd = device.rekam_cmd(10, 20, 4)
        self.assertLess(cmd.index("input tap 10 20"), cmd.index("screencap -p"))
        self.assertIn("+ 4 ))", cmd)
        self.assertNotIn("uiautomator", cmd)
        a = device.build_parser().parse_args(["tap-rekam", "3", "--detik", "2", "--nama", "login"])
        self.assertEqual((a.pos, a.detik, a.nama), (["3"], 2, "login"))

    def test_tarik_frame_simpan_yang_berbeda(self):
        def pull(*args, **_):
            for i, size in enumerate((1000, 1001, 3000)):
                (Path(args[-1]) / f"f{i:03d}.png").write_bytes(common.PNG_MAGIC + b"x" * size)
            (Path(args[-1]) / "f999.png").write_bytes(b"bukan png")
        with tempfile.TemporaryDirectory() as tmp:
            sesi = sesi_hasil.Sesi.__new__(sesi_hasil.Sesi)
            sesi.dir = Path(tmp)
            dev = mock.Mock()
            dev.run.side_effect = pull
            basi = sesi.shot_path("login-05")
            basi.parent.mkdir(parents=True)
            basi.write_bytes(common.PNG_MAGIC)
            shots, total = device.tarik_frame(dev, sesi, "login")
            self.assertFalse(basi.exists())
            self.assertEqual(([p.name for p in shots], total), (["login-01.png", "login-02.png"], 3))
            dev.shell.assert_called_once()
            self.assertTrue(all(p.read_bytes().startswith(common.PNG_MAGIC) for p in shots))


class LayarDanReset(unittest.TestCase):
    def test_dump_ui_dihentikan_setelah_batas_waktu(self):
        dev = mock.Mock()
        dev.shell.side_effect = [common.TimeoutGagal("perintah terlalu lama"), ""]
        with mock.patch.dict(os.environ, {}, clear=True):  # env dev APK_EDGE_DUMP_DETIK tidak memengaruhi test
            self.assertIsNone(layar.dump_ui(dev))
        self.assertEqual(dev.shell.call_args_list[0][1]["timeout"], layar.DUMP_TIMEOUT)
        self.assertIn("pkill -x uiautomator", dev.shell.call_args_list[1][0][0])  # tidak bertabrakan dengan dump berikutnya
        dev.shell.side_effect = [common.TimeoutGagal("dump"), common.TimeoutGagal("pkill")]  # HP sangat lambat
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(layar.dump_ui(dev))  # tetap screenshot saja, bukan GAGAL

    def test_batas_dump_dari_env(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(layar.batas_dump(), layar.DUMP_TIMEOUT)
        with mock.patch.dict(os.environ, {layar.ENV_DUMP: "20"}):
            self.assertEqual(layar.batas_dump(), 20)
            self.assertIn("20 detik", layar.tanpa_elemen())
        for salah in ("abc", "0"):
            with mock.patch.dict(os.environ, {layar.ENV_DUMP: salah}), self.assertRaises(common.Gagal):
                layar.batas_dump()

    def test_dump_ui_layar_biasa_dan_hp_terputus(self):
        dev = mock.Mock()
        dev.shell.return_value = "UI hierchary dumped to: /sdcard/window_dump.xml"
        dev.run.return_value = b"<hierarchy/>"
        self.assertEqual(layar.dump_ui(dev), "<hierarchy/>")
        dev.shell.side_effect = common.Terputus("HP TERPUTUS")
        with self.assertRaises(common.Terputus):
            layar.dump_ui(dev)

    def test_layar_kamera_tanpa_daftar_elemen(self):
        with tempfile.TemporaryDirectory() as tmp:
            sesi = mock.Mock(dir=Path(tmp))
            sesi.shot_path.return_value = Path(tmp) / "x.png"
            sesi.mask.side_effect = lambda t: t
            out = io.StringIO()
            with mock.patch.object(device.Sesi, "aktif", return_value=sesi), \
                    mock.patch.object(device, "simpan_ukuran_layar"), \
                    mock.patch.object(device, "dump_ui", return_value=None), redirect_stdout(out):
                device.cmd_layar(mock.Mock(nama="scan"))
            self.assertIn("daftar elemen tidak tersedia", out.getvalue())
            self.assertEqual(json.loads((Path(tmp) / "ui-terakhir.json").read_text()), [])

    def test_folder_sesi_ios_terpisah_dari_android(self):
        info = {"package": "com.njs.qc", "versi": "1.0"}
        android = device.sesi_folder(info, "staging")
        ios_ = device.sesi_folder({**info, "platform": common.PLATFORM_IOS}, "staging")
        self.assertNotEqual(android, ios_)  # bundle id iOS = package Android: sesi tidak saling menimpa
        self.assertIn("-ios-staging-", ios_.name)

    def test_reset_menutup_app_tanpa_uninstall(self):
        sesi = mock.Mock(pkg="com.njs.qc")
        dev = sesi.device.return_value
        sesi.grant_back.return_value = 0
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(device.Sesi, "aktif", return_value=sesi), \
                mock.patch.object(device, "hp_asli_path", return_value=Path(tmp) / "hp.json"), \
                redirect_stdout(io.StringIO()) as out:
            device.cmd_reset(None)
        cmds = " | ".join(c[0][0] for c in dev.shell.call_args_list)
        self.assertIn("am force-stop com.njs.qc", cmds)
        self.assertNotIn("uninstall", cmds)
        dev.run.assert_not_called()
        self.assertIn("app com.njs.qc ditutup", out.getvalue())


if __name__ == "__main__":
    unittest.main()
