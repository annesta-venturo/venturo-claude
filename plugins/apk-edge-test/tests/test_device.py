"""Cek parsing device.py, destruct.py, common.py (tanpa HP): python -m unittest discover tests"""
import base64
import io
import json
import os
import struct
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import akun  # noqa: E402
import common  # noqa: E402
import destruct  # noqa: E402
import device  # noqa: E402
import record  # noqa: E402
import report  # noqa: E402


def setUpModule():  # cli memanggil jadi_platform (mengubah os.environ): tidak bocor ke modul tes lain
    patcher = mock.patch.dict(os.environ)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def ui_field(teks, hint=""):
    """Dump UI berisi satu EditText fokus."""
    return (f'<hierarchy><node class="android.widget.EditText" focused="true" text="{teks}" hint="{hint}" '
            'bounds="[0,0][10,10]"/></hierarchy>')


def shell_sdk_13(cmd, **_):
    """dev.shell palsu untuk Android 13+: cek SDK keycombination menjawab YA."""
    return "YA" if cmd.endswith("echo YA") else ""


def jalankan_hapus(sesi, **dump):
    """Output `device.py hapus-teks` dengan dump UI palsu (side_effect/return_value)."""
    with mock.patch.object(device, "sesi_android", return_value=sesi), mock.patch.object(device, "dump_ui", **dump), \
            redirect_stdout(io.StringIO()) as out:
        device.cmd_hapus_teks(None)
    return out.getvalue()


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
        self.assertEqual(device.escape_input("a b&c'"), "a%sb\\&c\\'")
        for bad in ("x\nreboot", "a\tb"):
            with self.assertRaises(common.Gagal):
                device.escape_input(bad)
        self.assertEqual(device.swipe_coords("up", 1000, 2000), (500, 1600, 500, 400))

    def test_hapus_teks_select_all_lalu_cadangan_del(self):
        cmd = device.hapus_teks_cmd()
        self.assertIn("-ge 33 ]; then input keycombination 113 29; input keyevent 67; else", cmd)
        self.assertEqual(cmd.split("input keyevent 123 ")[1].split(";")[0].split(), ["67"] * device.CLEAR_KEYS)

    def test_hapus_teks_cek_field_kosong(self):
        sesi = mock.Mock()
        dev = sesi.device.return_value
        dev.shell.side_effect = shell_sdk_13
        self.assertIn("field kosong", jalankan_hapus(sesi, side_effect=[ui_field("a" * 299), ui_field("")]))
        self.assertIn("keycombination 113 67", dev.shell.call_args_list[2][0][0])  # Ctrl+Backspace, bukan 299 DEL
        dev.shell.reset_mock()
        out = jalankan_hapus(sesi, side_effect=[ui_field("a b"), ui_field("a b"), ui_field("")])
        self.assertEqual(dev.shell.call_args_list[3][0][0].split()[3:], ["67"] * 3)  # Ctrl+Backspace ditolak: DEL
        self.assertIn("field kosong", out)
        dev.shell.reset_mock()
        dev.shell.side_effect = None
        dev.shell.return_value = ""  # Android < 13: tanpa putaran Ctrl+Backspace (dan dump UI-nya)
        self.assertIn("field kosong", jalankan_hapus(sesi, side_effect=[ui_field("a b"), ui_field("")]))
        self.assertEqual(dev.shell.call_args_list[2][0][0].split()[3:], ["67"] * 3)
        self.assertIn("field kosong", jalankan_hapus(sesi, return_value=ui_field("Cari", hint="Cari")))  # hanya hint
        self.assertIn("tidak bisa dicek", jalankan_hapus(sesi, return_value=None))  # layar bergerak: terus terang

    def test_hapus_teks_gagal_atau_placeholder(self):
        sesi = mock.Mock()
        sesi.device.return_value.shell.return_value = ""
        with self.assertRaisesRegex(common.Gagal, "masih berisi 5 karakter"):  # masih berkurang tapi tetap berisi
            jalankan_hapus(sesi, side_effect=[ui_field("rahasia"), ui_field("rahasi"), ui_field("rahas")])
        out = jalankan_hapus(sesi, return_value=ui_field("Email"))  # placeholder di `text` tanpa atribut hint
        self.assertIn("PERINGATAN: field masih menampilkan 5 karakter", out)
        sesi.device.return_value.shell.side_effect = shell_sdk_13
        out = jalankan_hapus(sesi, side_effect=[ui_field("hello worl")] + [ui_field("Masukkan email")] * 3)
        self.assertIn("PERINGATAN", out)  # Flutter: placeholder baru muncul setelah Ctrl+Backspace, bukan GAGAL
        sesi.device.return_value.shell.side_effect = None  # Android < 13, 1200 karakter: DEL terakhir mengosongkan
        out = jalankan_hapus(sesi, side_effect=[ui_field("a" * 700), ui_field("a" * 200), ui_field("Masukkan email")])
        self.assertIn("PERINGATAN", out)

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

    def test_jumlah_ctrl_backspace(self):
        self.assertIn("-lt 2 ]", device.hapus_kata_cmd("a" * 300))  # satu kata + 1 cadangan
        self.assertIn("-lt 4 ]", device.hapus_kata_cmd("kata, satu"))  # kata, koma, kata + 1 cadangan
        self.assertIn(f"-lt {device.KATA_MAKS} ]", device.hapus_kata_cmd("a " * 1000))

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
                device.escape_input(bad)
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
        sesi = common.Sesi.__new__(common.Sesi)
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
            self.assertEqual(common.pointer_path().name, ".sesi-aktif-192-168-1-5-5555")
        with mock.patch.dict(os.environ, clear=True):
            self.assertEqual(common.pointer_path().name, ".sesi-aktif")

    def test_wireless_serial(self):
        dev = common.Device.__new__(common.Device)
        for serial, want in (("14670405BJ014312", False), ("192.168.1.5:5555", True),
                             ("adb-1467-x._adb-tls-connect._tcp", True)):
            dev.serial = serial
            self.assertEqual(dev.wireless, want)

    def test_hierarchy_hides_password(self):
        xml = ('<hierarchy><node class="android.widget.EditText" text="Rahasia1" password="true" '
               'clickable="true" bounds="[0,0][100,50]"/><node class="android.view.View" text="" bounds="[0,0][9,9]"/></hierarchy>')
        els = device.parse_hierarchy(xml)
        self.assertEqual(len(els), 1)
        self.assertNotIn("Rahasia1", device.summary(els))

    def test_akun_samar_dan_path(self):
        self.assertEqual(akun.samar("qa.njs@contoh.id"), "qa***@contoh.id")
        self.assertTrue(str(common.akun_path("a.b")).endswith("a.b.json"))

    def test_akun_tidak_bisa_diketik_ditolak(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(akun, "akun_path", lambda pkg: Path(tmp) / f"{pkg}.json"):
            for pw in ("rahasia😀", "a%sb"):
                with self.assertRaises(common.Gagal):
                    akun.simpan_akun("a.b", "qa@x.id", pw)

    def test_akun_file_baru_0600(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(akun, "akun_path", lambda pkg: Path(tmp) / f"{pkg}.json"):
            path = akun.simpan_akun("a.b", "qa@x.id", "lama")
            path = akun.simpan_akun("a.b", "qa@x.id", "Rahasia123\n")
            self.assertEqual(json.loads(path.read_text("utf-8"))["password"], "Rahasia123")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_akun_google_tanpa_password(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(akun, "akun_path", lambda pkg: Path(tmp) / f"{pkg}.json"):
            with redirect_stdout(io.StringIO()) as out:
                akun.cli(["--paket", "a.b", "--google", "qa.tim@gmail.com"])
            data = json.loads((Path(tmp) / "a.b.json").read_text("utf-8"))
            with self.assertRaises(common.Gagal):
                akun.simpan_google("a.b", "bukan-email")
        self.assertEqual(data, {"email": "qa.tim@gmail.com", "google": True})
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(akun, "akun_path", lambda pkg: Path(tmp) / f"{pkg}.json"):
            path = akun.simpan_google("a.b", "qa@gmail.com")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertIn("Masuk dengan Google", out.getvalue())
        self.assertNotIn("qa.tim@", out.getvalue())  # email tersamar
        self.assertIn("--akun password", akun.petunjuk_login({"email": "qa@x.id", "password": "x"}))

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
            sesi = common.Sesi(tmp)
            sesi.device = mock.Mock()
            a = record.build_parser().parse_args(["temuan", "--kategori", "edge-input", "--judul", "x", "--layar", "L",
                                                  "--expected", "e", "--actual", "a", "--tingkat", "low", "--langkah", "s"])
            with redirect_stdout(io.StringIO()) as out:
                record.cmd_temuan(sesi, a)
        self.assertIn("layar SAAT INI", out.getvalue())

    def test_temuan_token_di_layar_tanpa_screenshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "session.json").write_text(json.dumps({"package": "a.b"}))
            sesi = common.Sesi(tmp)
            sesi.device = mock.Mock()
            a = record.build_parser().parse_args(["temuan", "--kategori", "edge-keamanan", "--judul", "Token tampil",
                                                  "--layar", "L", "--expected", "e", "--actual", "a", "--tingkat",
                                                  "high", "--langkah", "s", "--tanpa-shot"])
            with redirect_stdout(io.StringIO()):
                record.cmd_temuan(sesi, a)
            sesi.device.return_value.screenshot.assert_not_called()
            self.assertEqual(sesi.read_jsonl("findings.jsonl")[0]["screenshot"], "")

    def test_ketik_tanpa_field_fokus_diperingatkan(self):
        with mock.patch.object(device, "field_fokus", return_value={}):
            self.assertIn("tidak ada field teks yang fokus", device.cek_ketik(None, "abc"))
        with mock.patch.object(device, "field_fokus", return_value=None):
            self.assertEqual(device.cek_ketik(None, "abc"), "")  # dump tidak tersedia: tidak bisa dicek, bukan peringatan

    def test_akun_google_ditolak_di_sesi_ios(self):
        sesi = mock.Mock(pkg="a.b", data={"platform": common.PLATFORM_IOS})
        with mock.patch.object(akun.Sesi, "aktif", return_value=sesi), \
                self.assertRaisesRegex(common.Gagal, "hanya untuk Android"):
            akun.cli(["--google", "qa.tim@gmail.com"])

    def test_crash_and_monkey(self):
        log = ("E/AndroidRuntime: FATAL EXCEPTION: main\nE/AndroidRuntime: Process: a.b, PID: 1\n"
               "E/ActivityManager: ANR in a.b\nI/flutter: [ERROR] Unhandled Exception: x\nI/Other: ok\n")
        self.assertEqual(len(common.filter_crash(log, "a.b")), 4)
        self.assertEqual(destruct.monkey_problems("// CRASH: a.b\n:Sending x\n"), ["// CRASH: a.b"])
        dump = "  android.permission.CAMERA: granted=true\n  android.permission.CAMERA: granted=true\n"
        self.assertEqual(destruct.granted_permissions(dump), ["android.permission.CAMERA"])


LOG_CRASH = ("12-15 08:00:01.000 E/AndroidRuntime( 9): FATAL EXCEPTION: main\n"
             "12-15 08:00:01.000 E/AndroidRuntime( 9): Process: a.b, PID: 9\n")


def sesi_crash(tmp, logcat):
    sesi = common.Sesi.__new__(common.Sesi)
    sesi.dir, sesi.data = Path(tmp), {"package": "a.b"}
    (sesi.dir / "session.json").write_text("{}")
    sesi.mask = lambda t: t
    dev = mock.Mock()
    dev.crash_lines.side_effect = lambda pkg: common.filter_crash(logcat[0], pkg)
    dev.is_running.return_value = True
    return sesi, dev


class OutputJujur(unittest.TestCase):
    """FEI-129: aksi tidak menjawab OK polos bila hasilnya tidak sesuai."""

    def test_ketik_membandingkan_isi_field(self):
        ui = '<hierarchy><node class="android.widget.EditText" focused="true" text="{}" password="{}"/></hierarchy>'
        sesi = mock.Mock(data={})
        sesi.mask.side_effect = lambda t: t
        a = device.build_parser().parse_args(["ketik", "<script>&;--"])
        for isi, pw, peringatan in (("&lt;script&gt;&amp;;--", "false", False), ("&lt;scr", "false", True),
                                    ("", "true", False)):
            with mock.patch.object(device, "sesi_android", return_value=sesi), \
                    mock.patch.object(device, "dump_ui", return_value=ui.format(isi, pw)), \
                    redirect_stdout(io.StringIO()) as out:
                device.cmd_ketik(a)
            self.assertEqual("PERINGATAN" in out.getvalue(), peringatan, isi)

    def test_ketik_field_bermask_tanpa_peringatan(self):
        for diketik, isi, peringatan in (("08123456789", "0812-3456-789", False), ("1000000", "Rp 1.000.000", False),
                                         ("08123456789", "0812-345", True), ("!!!", "", True), ("-500", "500", True),
                                         ("' OR 1=1 --", "OR11", True), ("a b", "ab", True)):  # karakter dibuang app
            with mock.patch.object(device, "field_fokus", return_value={"text": isi}):
                self.assertEqual(bool(device.cek_ketik(None, diketik)), peringatan, isi)

    def test_network_on_menunggu_internet(self):
        dev = mock.Mock()
        dev.network_values.return_value = ["1", "1", "0"]
        dev.shell.side_effect = ["", "ONLINE"]
        self.assertIn("internet sudah tersambung", destruct.network_on(dev))
        dev.shell.side_effect = ["", ""]
        self.assertIn("BELUM tersambung", destruct.network_on(dev))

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
            s = common.Sesi(tmp)
            dev = mock.Mock()
            dev.is_running.side_effect = [False, True]  # proses app belum ada sesaat setelah launch
            dev.run.return_value = b""
            with mock.patch.object(common.time, "sleep"):
                self.assertTrue(s.berjalan_app(dev))
            dev.is_running.side_effect = None
            dev.is_running.return_value = False
            with mock.patch.object(common.time, "sleep"):
                self.assertFalse(s.berjalan_app(dev))
            self.assertEqual(dev.is_running.call_count, 2 + common.ALIVE_CEK)


class CrashOtomatis(unittest.TestCase):
    def test_crash_app_lain_tidak_ikut(self):
        log = ("E/AndroidRuntime: FATAL EXCEPTION: main\nE/AndroidRuntime: Process: com.lain, PID: 3\n"
               "E/AndroidRuntime: FATAL EXCEPTION: main\nE/AndroidRuntime: Process: a.bc, PID: 4\n")
        self.assertEqual(common.filter_crash(log, "a.b"), [])

    def test_crash_baru_sekali_lalu_diam(self):
        logcat = [LOG_CRASH]
        with tempfile.TemporaryDirectory() as tmp:
            sesi, dev = sesi_crash(tmp, logcat)
            note = sesi.alive_note(dev)
            self.assertIn("CRASH TERDETEKSI", note)
            self.assertIn("Process: a.b", (sesi.dir / common.CRASH_FILE).read_text("utf-8"))
            self.assertEqual(sesi.alive_note(dev), "app hidup")  # crash yang sama tidak diulang
            logcat[0] += "12-15 08:00:09.000 I/flutter ( 9): RenderFlex overflowed by 3 pixels\n"
            self.assertEqual(sesi.alive_note(dev), "app hidup")  # overflow layout bukan crash
            logcat[0] += "12-15 08:00:10.000 E/ActivityManager( 1): ANR in a.b\n"
            self.assertIn("ANR in a.b", sesi.alive_note(dev))

    def test_crash_setelah_kill_tetap_dilaporkan(self):
        with tempfile.TemporaryDirectory() as tmp:
            sesi, dev = sesi_crash(tmp, [LOG_CRASH])
            self.assertIn("CRASH TERDETEKSI", sesi.alive_note(dev))  # mis. SecurityException saat relaunch
        self.assertFalse(hasattr(destruct, "SENGAJA_MATI"))

    def test_baris_milidetik_sama_dengan_penanda_tidak_hilang(self):
        logcat = [LOG_CRASH]
        with tempfile.TemporaryDirectory() as tmp:
            sesi, dev = sesi_crash(tmp, logcat)
            self.assertIn("CRASH TERDETEKSI", sesi.alive_note(dev))
            logcat[0] += "12-15 08:00:01.000 E/ActivityManager( 1): ANR in a.b\n"  # ditulis belakangan, ms sama
            self.assertIn("ANR in a.b", sesi.alive_note(dev))
            self.assertEqual(sesi.alive_note(dev), "app hidup")  # tidak dilaporkan ulang
            self.assertNotIn("FATAL", json.dumps(sesi.data))  # yang disimpan sidik, bukan isi baris

    def test_native_crash_paket_panjang_dan_trace_berhenti(self):
        native = "12-15 08:00:04.000 F/libc ( 9): Fatal signal 6 (SIGABRT), tid 12 (RenderThread), pid 9 (.venturo.njs.qc)\n"
        self.assertEqual(len(common.filter_crash(native, "com.venturo.njs.qc")), 1)
        self.assertEqual(common.filter_crash(native.replace(".venturo", ".lain.app"), "com.venturo.njs.qc"), [])
        self.assertEqual(len(common.filter_crash(native, "com.venturo.njs.qc", {"50"})), 1)  # app sudah hidup lagi
        log = (LOG_CRASH + "12-15 08:00:01.000 E/AndroidRuntime( 9): java.lang.IllegalStateException: boom\n"
               "12-15 08:00:05.000 D/AndroidRuntime( 77): >>>>>> START com.android.internal.os.RuntimeInit <<<<<<\n"
               "12-15 08:00:05.000 D/AndroidRuntime( 9): sisa\n")
        lines = common.filter_crash(log, "a.b")
        self.assertIn("IllegalStateException", lines[-1])
        self.assertNotIn("RuntimeInit", "\n".join(lines))

    def test_stack_trace_anr_dan_native_crash(self):
        log = (LOG_CRASH + "12-15 08:00:01.000 E/AndroidRuntime( 9): java.lang.IllegalStateException: boom\n"
               "12-15 08:00:02.000 E/AndroidRuntime( 7): FATAL EXCEPTION: main\n"
               "12-15 08:00:02.000 E/AndroidRuntime( 7): Process: a.bc, PID: 7\n"
               "12-15 08:00:02.000 E/AndroidRuntime( 7): java.lang.Lain\n"
               "12-15 08:00:03.000 E/ActivityManager( 1): ANR in a.bc\n"
               "12-15 08:00:04.000 F/libc ( 9): Fatal signal 11 (SIGSEGV), pid 9 (a.b)\n")
        lines = common.filter_crash(log, "a.b")
        self.assertIn("IllegalStateException", "\n".join(lines))
        self.assertNotIn("Lain", "\n".join(lines))
        self.assertNotIn("ANR in a.bc", "\n".join(lines))
        self.assertTrue(common.RE_CRASH_BERAT.search(lines[-1]))

    def test_baris_tanpa_waktu_tidak_membekukan_penanda(self):
        with tempfile.TemporaryDirectory() as tmp:
            sesi, dev = sesi_crash(tmp, ["zz AndroidRuntime tanpa waktu\n" + LOG_CRASH])
            self.assertIn("CRASH TERDETEKSI", sesi.alive_note(dev))
            self.assertEqual(sesi.data["crash_sampai"], "12-15 08:00:01.000")

    def test_flutter_app_lain_dan_pergantian_tahun(self):
        log = ("12-15 08:00:01.000 I/flutter ( 50): Unhandled Exception: app lain\n"
               "12-15 08:00:02.000 I/flutter ( 9): Unhandled Exception: app ini\n")
        self.assertEqual([l[-7:] for l in common.filter_crash(log, "a.b", {"9"})], ["app ini"])
        self.assertEqual(len(common.filter_crash(log, "a.b", set())), 2)  # app mati: PID tidak diketahui
        self.assertTrue(common.lebih_baru("01-01 00:00:01.000", "12-31 23:59:59.000"))
        self.assertFalse(common.lebih_baru("12-31 23:59:59.000", "01-01 00:00:01.000"))
        self.assertTrue(common.lebih_baru("12-15 08:00:02.000", "12-15 08:00:01.000"))
        dev = mock.Mock()
        dev.shell = mock.Mock(return_value="9\n--pid--\n" + log)
        self.assertEqual(len(common.Device.crash_lines(dev, "a.b")), 1)

    def test_samarkan_rahasia(self):
        teks = ('Authorization: Bearer abc.def-123 token=xyz789 {"password":"Rahasia1"} '
                "jwt eyJhbGciOi.eyJzdWIi.c2lnbmF0dXJl selesai")
        hasil = common.samarkan_rahasia(teks)
        for bocor in ("abc.def-123", "xyz789", "Rahasia1", "eyJhbGciOi"):
            self.assertNotIn(bocor, hasil)
        escaped = common.samarkan_rahasia('{\\"password\\":\\"Rahasia1\\"} Authorization: Basic dXNlcjpwYXNz otp=1234')
        for bocor in ("Rahasia1", "dXNlcjpwYXNz", "1234"):
            self.assertNotIn(bocor, escaped)
        self.assertIn("Bearer ***", hasil)
        self.assertTrue(hasil.endswith("selesai"))
        header = common.samarkan_rahasia('{"Authorization":"rawtoken"} Authorization: raw2\nCookie: session=c1; x=c2\n'
                                         "set-cookie: sid=c3; Path=/\nsession_id=c4 ok")
        daftar = common.samarkan_rahasia('{"set-cookie":["sid=c5; Path=/"],"authorization":["raw6"]}')
        for bocor in ("rawtoken", "raw2", "c1", "c2", "c3", "c4", "c5", "raw6"):
            self.assertNotIn(bocor, header + daftar)
        self.assertTrue(header.endswith("ok"))


def sesi_jeda(tmp, prog):
    d = Path(tmp)
    (d / "session.json").write_text(json.dumps({"package": "a.b", "serial": "x"}))
    sesi = common.Sesi(d)
    sesi.save_progress(prog)
    return sesi


class HpTerputus(unittest.TestCase):
    def test_adb_terputus_dikenali_juga_tanpa_check(self):
        for err in (b"error: device 'ABC' not found", b"error: no devices/emulators found", b"error: device offline"):
            hasil = mock.Mock(returncode=1, stdout=b"", stderr=err)
            with mock.patch.object(common.subprocess, "run", return_value=hasil), self.assertRaises(common.Terputus):
                common.run(["adb", "shell", "x"], check=False)
        hasil = mock.Mock(returncode=1, stdout=b"", stderr=b"pm: unknown")
        with mock.patch.object(common.subprocess, "run", return_value=hasil):
            self.assertEqual(common.run(["adb", "shell", "x"], check=False), b"")

    def test_waktu_jeda_tidak_dihitung(self):
        p = {"mulai": 1000}
        self.assertEqual(common.menit_aktif(p, now=1600), 10)
        p["jeda_mulai"] = 1300
        self.assertEqual(common.menit_aktif(p, now=9999), 5)  # dijeda: waktu berhenti
        self.assertEqual(common.tutup_jeda(p, now=1900), 10)
        self.assertEqual(common.menit_aktif(p, now=2200), 10)  # 20 menit berlalu, 10 di antaranya jeda
        self.assertEqual((p["jeda"], common.tutup_jeda(p)), ([10.0], 0.0))

    def test_terputus_menjeda_kategori_berjalan(self):
        with tempfile.TemporaryDirectory() as tmp:
            sesi = sesi_jeda(tmp, {"edge-input": {"mulai": 1, "selesai": 2}, "edge-siklus": {"mulai": 100}})
            with mock.patch.object(common.Sesi, "aktif", return_value=sesi):
                pesan = common.jeda_kategori()
            self.assertIn("record.py lanjut edge-siklus", pesan)
            prog = sesi.progress()
            self.assertIn("jeda_mulai", prog["edge-siklus"])
            self.assertNotIn("jeda_mulai", prog["edge-input"])
            self.assertIn("masih dijeda", sesi.over_limit())

    def test_lanjut_tanpa_mengulang_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = time.time()
            sesi = sesi_jeda(tmp, {"edge-siklus": {"mulai": now - 900, "jeda_mulai": now - 600}})
            sesi.append_jsonl("cases.jsonl", {"kode": "TC-01", "kategori": "edge-siklus", "hasil": "pass", "judul": "Rotasi"})
            sesi.device = mock.Mock()
            out = io.StringIO()
            with redirect_stdout(out):
                record.cmd_lanjut(sesi, mock.Mock(kategori="edge-siklus"))
            self.assertIn("TC-01 pass: Rotasi", out.getvalue())
            self.assertIn("sisa 10 menit", out.getvalue())  # 15 - 5 menit aktif
            p = sesi.progress()["edge-siklus"]
            self.assertNotIn("jeda_mulai", p)
            sesi.device.return_value.reset_state.assert_called_once()
            with self.assertRaises(common.Gagal):
                record.cmd_lanjut(sesi, mock.Mock(kategori="edge-input"))  # belum mulai
            self.assertNotIn("jeda_mulai", sesi.progress()["edge-siklus"])  # kategori lain tidak ikut dijeda
            with self.assertRaises(common.Gagal):  # mulai ulang kategori berjalan akan membuang waktu & jeda
                record.cmd_mulai(sesi, mock.Mock(kategori="edge-siklus"))

    def test_lanjut_setelah_esc_tidak_menghitung_jeda(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = time.time()
            sesi = sesi_jeda(tmp, {"edge-siklus": {"mulai": now - 900}})
            log = sesi.dir / "log.txt"
            log.write_text("aksi terakhir\n")
            os.utime(log, (now - 600, now - 600))  # Esc 10 menit lalu, tanpa HP terputus
            sesi.device = mock.Mock()
            out = io.StringIO()
            with redirect_stdout(out):
                record.cmd_lanjut(sesi, mock.Mock(kategori="edge-siklus"))
            self.assertIn("sisa 10 menit", out.getvalue())
            self.assertEqual(sesi.progress()["edge-siklus"]["jeda"], [10.0])

    def test_setup_ulang_menjeda_sejak_aksi_terakhir(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = time.time()
            sesi = sesi_jeda(tmp, {"edge-siklus": {"mulai": now - 900}, "edge-input": {"mulai": 1, "selesai": 2}})
            self.assertEqual(sesi.jeda(now - 600), ["edge-siklus"])
            sesi.log("setup ulang")  # log baru tidak menggeser awal jeda
            sesi.jeda(sesi.aktivitas_terakhir())
            self.assertEqual(sesi.progress()["edge-siklus"]["jeda_mulai"], now - 600)
            self.assertNotIn("jeda_mulai", sesi.progress()["edge-input"])

    def test_laporan_catat_jeda(self):
        notes = report.catatan_jeda({"edge-siklus": {"jeda": [2.0, 3.4]}, "edge-input": {}})
        self.assertEqual(notes, ["Kategori Siklus hidup app terjeda dua kali (5 menit) karena HP terputus; "
                                 "durasinya memakai waktu aktif saja."])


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
            sesi = common.Sesi.__new__(common.Sesi)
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


class KetikNonAscii(unittest.TestCase):
    def test_jalur_ime(self):
        for teks in ("café", "😀", "مرحبا", "a\u200bb", "a%sb"):
            self.assertTrue(device.perlu_ime(teks), teks)
        self.assertFalse(device.perlu_ime("biasa 123"))
        self.assertFalse(common.has_control("a\u200bb"))
        self.assertTrue(common.has_control("a\nb"))

    def test_ketik_ime_cmd(self):
        cmd = device.ketik_ime_cmd("café 😀", "com.x/.Ime")
        b64 = base64.b64encode("café 😀".encode()).decode()
        self.assertIn(f"ADB_INPUT_B64 --es msg {b64}", cmd)
        self.assertLess(cmd.index("ime set com.android.adbkeyboard/.AdbIME"), cmd.index("am broadcast"))
        self.assertLess(cmd.index("mBoundToMethod=true"), cmd.index("am broadcast"))
        self.assertLess(cmd.index("am broadcast"), cmd.index("default_input_method"))  # hanya untuk diagnosis
        self.assertTrue(cmd.endswith("ime set com.x/.Ime >/dev/null"))
        self.assertNotIn("; ime set com.x", device.ketik_ime_cmd("é", ""))

    def test_ketik_ime_butuh_keyboard_dan_kembali(self):
        sesi = mock.Mock()
        dev = sesi.device.return_value
        sesi.mask.side_effect = lambda t: t
        dev.shell.side_effect = ["", "com.x/.Ime"]
        with self.assertRaises(common.Gagal):
            device.ketik_ime(sesi, "ketik", "é")
        dev.shell.reset_mock()
        dev.shell.side_effect = ["package:com.android.adbkeyboard", "com.x/.Ime", "IME_OK"]
        with redirect_stdout(io.StringIO()) as out, mock.patch.object(device, "field_fokus", return_value={"text": "abc"}):
            device.ketik_ime(sesi, "ketik", "😀abc")
        self.assertTrue(dev.shell.call_args_list[2][0][0].endswith("ime set com.x/.Ime >/dev/null"))
        self.assertIn("PERINGATAN", out.getvalue())  # emoji dibuang app: tidak dicatat "emoji diterima"
        dev.shell.side_effect = ["package:com.android.adbkeyboard", "com.x/.Ime", ""]  # IME diblokir: tidak terketik
        with self.assertRaisesRegex(common.Gagal, "diblokir"):
            device.ketik_ime(sesi, "ketik", "é")
        dev.shell.side_effect = ["package:com.android.adbkeyboard", "com.x/.Ime", device.IME_TANPA_FOKUS]
        with self.assertRaisesRegex(common.Gagal, "tap field"):
            device.ketik_ime(sesi, "ketik", "é")
        for bad in ("é\n", "a\udcff"):
            with self.assertRaises(common.Gagal):
                device.ketik_ime(sesi, "ketik", bad)

    def test_restore_keyboard_dan_snapshot_lama(self):
        cmd = common.restore_cmd({"default_input_method": "com.x/.Ime", "enabled_input_methods": "com.x/.Ime"})
        self.assertIn("settings put secure default_input_method com.x/.Ime", cmd)
        self.assertNotIn("delete", cmd)  # key yang tidak ada di snapshot lama tidak dihapus

    def test_snapshot_lama_dilengkapi_keyboard(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hp.json"
            path.write_text(json.dumps({"stay_on_while_plugged_in": "0", "wifi_on": "1"}))
            dev = mock.Mock(serial="x")
            dev.snapshot_settings.return_value = {"stay_on_while_plugged_in": "7", "wifi_on": "0",
                                                  "default_input_method": "com.x/.Ime"}
            with mock.patch.object(device, "hp_asli_path", return_value=path), redirect_stdout(io.StringIO()):
                device.simpan_hp_asli(dev)
            self.assertEqual(json.loads(path.read_text()), {"stay_on_while_plugged_in": "0", "wifi_on": "1",
                                                            "default_input_method": "com.x/.Ime"})


class LayarDanReset(unittest.TestCase):
    def test_dump_ui_dihentikan_setelah_batas_waktu(self):
        dev = mock.Mock()
        dev.shell.side_effect = [common.TimeoutGagal("perintah terlalu lama"), ""]
        with mock.patch.dict(os.environ, {}, clear=True):  # env dev APK_EDGE_DUMP_DETIK tidak memengaruhi test
            self.assertIsNone(device.dump_ui(dev))
        self.assertEqual(dev.shell.call_args_list[0][1]["timeout"], device.DUMP_TIMEOUT)
        self.assertIn("pkill -x uiautomator", dev.shell.call_args_list[1][0][0])  # tidak bertabrakan dengan dump berikutnya
        dev.shell.side_effect = [common.TimeoutGagal("dump"), common.TimeoutGagal("pkill")]  # HP sangat lambat
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(device.dump_ui(dev))  # tetap screenshot saja, bukan GAGAL

    def test_pointer_per_platform(self):
        with tempfile.TemporaryDirectory() as tmp:
            ios_dir, android_dir = Path(tmp) / "ios", Path(tmp) / "android"
            for d, data in ((ios_dir, {"platform": common.PLATFORM_IOS}), (android_dir, {})):
                d.mkdir()
                (d / "session.json").write_text(json.dumps(data))
            with mock.patch.object(common, "SESI_DIR", Path(tmp)), mock.patch.dict(os.environ, {}, clear=True):
                common.pointer_path(common.PLATFORM_ANDROID).write_text(str(android_dir))
                common.pointer_path(common.PLATFORM_IOS).write_text(str(ios_dir))
                with self.assertRaisesRegex(common.Gagal, "sama-sama sedang dipakai"):
                    common.Sesi.aktif()  # dua sesi yang sama-sama dipakai: record.py tanpa APK_PLATFORM tidak menebak
                os.utime(android_dir / "session.json", (1e9, 1e9))  # sesi Android lama, belum di-reset
                with redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(common.Sesi.aktif().dir, ios_dir)  # sesi yang ditinggal dilewati
                self.assertIn("APK_PLATFORM=android", err.getvalue())
                common.jadi_platform(common.PLATFORM_ANDROID)  # cli device.py
                self.assertEqual(common.sesi_android().dir, android_dir)  # bukan sesi iOS yang setup belakangan
                common.lepas_pointer(common.Sesi(ios_dir))  # sesi lain: pointer Android tetap
                self.assertEqual(common.Sesi.aktif().dir, android_dir)
                common.lepas_pointer(common.Sesi(android_dir))  # reset Android
                os.environ.pop(common.ENV_PLATFORM)
                self.assertEqual(common.Sesi.aktif().dir, ios_dir)  # tinggal satu sesi aktif: dipakai
                os.environ[common.ENV_PLATFORM] = "iOS"
                with self.assertRaisesRegex(common.Gagal, "tidak dikenal"):
                    common.pointer_path()  # salah ketik tidak diam-diam jadi Android

    def test_batas_dump_dari_env(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(device.batas_dump(), device.DUMP_TIMEOUT)
        with mock.patch.dict(os.environ, {device.ENV_DUMP: "20"}):
            self.assertEqual(device.batas_dump(), 20)
            self.assertIn("20 detik", device.tanpa_elemen())
        for salah in ("abc", "0"):
            with mock.patch.dict(os.environ, {device.ENV_DUMP: salah}), self.assertRaises(common.Gagal):
                device.batas_dump()

    def test_dump_ui_layar_biasa_dan_hp_terputus(self):
        dev = mock.Mock()
        dev.shell.return_value = "UI hierchary dumped to: /sdcard/window_dump.xml"
        dev.run.return_value = b"<hierarchy/>"
        self.assertEqual(device.dump_ui(dev), "<hierarchy/>")
        dev.shell.side_effect = common.Terputus("HP TERPUTUS")
        with self.assertRaises(common.Terputus):
            device.dump_ui(dev)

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
