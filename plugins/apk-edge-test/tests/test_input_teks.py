"""Cek ketik dan hapus-teks Android (input_teks.py, tanpa HP): python -m unittest discover tests"""
import base64
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import device  # noqa: E402
import input_teks  # noqa: E402


def ui_field(teks, hint=""):
    """Dump UI berisi satu EditText fokus."""
    return (f'<hierarchy><node class="android.widget.EditText" focused="true" text="{teks}" hint="{hint}" '
            'bounds="[0,0][10,10]"/></hierarchy>')


def shell_sdk_13(cmd, **_):
    """dev.shell palsu untuk Android 13+: cek SDK keycombination menjawab YA."""
    return "YA" if cmd.endswith("echo YA") else ""


def jalankan_hapus(sesi, **dump):
    """Output `device.py hapus-teks` dengan dump UI palsu (side_effect/return_value)."""
    with mock.patch.object(input_teks, "sesi_android", return_value=sesi), mock.patch.object(input_teks, "dump_ui", **dump), \
            redirect_stdout(io.StringIO()) as out:
        input_teks.cmd_hapus_teks(None)
    return out.getvalue()


class HapusTeks(unittest.TestCase):
    def test_hapus_teks_select_all_lalu_cadangan_del(self):
        cmd = input_teks.hapus_teks_cmd()
        self.assertIn("-ge 33 ]; then input keycombination 113 29; input keyevent 67; else", cmd)
        self.assertEqual(cmd.split("input keyevent 123 ")[1].split(";")[0].split(), ["67"] * input_teks.CLEAR_KEYS)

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

    def test_jumlah_ctrl_backspace(self):
        self.assertIn("-lt 2 ]", input_teks.hapus_kata_cmd("a" * 300))  # satu kata + 1 cadangan
        self.assertIn("-lt 4 ]", input_teks.hapus_kata_cmd("kata, satu"))  # kata, koma, kata + 1 cadangan
        self.assertIn(f"-lt {input_teks.KATA_MAKS} ]", input_teks.hapus_kata_cmd("a " * 1000))


class KetikIsiField(unittest.TestCase):
    def test_ketik_membandingkan_isi_field(self):
        ui = '<hierarchy><node class="android.widget.EditText" focused="true" text="{}" password="{}"/></hierarchy>'
        sesi = mock.Mock(data={})
        sesi.mask.side_effect = lambda t: t
        a = device.build_parser().parse_args(["ketik", "<script>&;--"])
        for isi, pw, peringatan in (("&lt;script&gt;&amp;;--", "false", False), ("&lt;scr", "false", True),
                                    ("", "true", False)):
            with mock.patch.object(input_teks, "sesi_android", return_value=sesi), \
                    mock.patch.object(input_teks, "dump_ui", return_value=ui.format(isi, pw)), \
                    redirect_stdout(io.StringIO()) as out:
                input_teks.cmd_ketik(a)
            self.assertEqual("PERINGATAN" in out.getvalue(), peringatan, isi)

    def test_ketik_field_bermask_tanpa_peringatan(self):
        for diketik, isi, peringatan in (("08123456789", "0812-3456-789", False), ("1000000", "Rp 1.000.000", False),
                                         ("08123456789", "0812-345", True), ("!!!", "", True), ("-500", "500", True),
                                         ("' OR 1=1 --", "OR11", True), ("a b", "ab", True)):  # karakter dibuang app
            with mock.patch.object(input_teks, "field_fokus", return_value={"text": isi}):
                self.assertEqual(bool(input_teks.cek_ketik(None, diketik)), peringatan, isi)


class KetikNonAscii(unittest.TestCase):
    def test_jalur_ime(self):
        for teks in ("café", "😀", "مرحبا", "a\u200bb", "a%sb"):
            self.assertTrue(input_teks.perlu_ime(teks), teks)
        self.assertFalse(input_teks.perlu_ime("biasa 123"))
        self.assertFalse(common.has_control("a\u200bb"))
        self.assertTrue(common.has_control("a\nb"))

    def test_ketik_ime_cmd(self):
        cmd = input_teks.ketik_ime_cmd("café 😀", "com.x/.Ime")
        b64 = base64.b64encode("café 😀".encode()).decode()
        self.assertIn(f"ADB_INPUT_B64 --es msg {b64}", cmd)
        self.assertLess(cmd.index("ime set com.android.adbkeyboard/.AdbIME"), cmd.index("am broadcast"))
        self.assertLess(cmd.index("mBoundToMethod=true"), cmd.index("am broadcast"))
        self.assertLess(cmd.index("am broadcast"), cmd.index("default_input_method"))  # hanya untuk diagnosis
        self.assertTrue(cmd.endswith("ime set com.x/.Ime >/dev/null"))
        self.assertNotIn("; ime set com.x", input_teks.ketik_ime_cmd("é", ""))

    def test_ketik_ime_butuh_keyboard_dan_kembali(self):
        sesi = mock.Mock()
        dev = sesi.device.return_value
        sesi.mask.side_effect = lambda t: t
        dev.shell.side_effect = ["", "com.x/.Ime"]
        with self.assertRaises(common.Gagal):
            input_teks.ketik_ime(sesi, "ketik", "é")
        dev.shell.reset_mock()
        dev.shell.side_effect = ["package:com.android.adbkeyboard", "com.x/.Ime", "IME_OK"]
        with redirect_stdout(io.StringIO()) as out, mock.patch.object(input_teks, "field_fokus", return_value={"text": "abc"}):
            input_teks.ketik_ime(sesi, "ketik", "😀abc")
        self.assertTrue(dev.shell.call_args_list[2][0][0].endswith("ime set com.x/.Ime >/dev/null"))
        self.assertIn("PERINGATAN", out.getvalue())  # emoji dibuang app: tidak dicatat "emoji diterima"
        dev.shell.side_effect = ["package:com.android.adbkeyboard", "com.x/.Ime", ""]  # IME diblokir: tidak terketik
        with self.assertRaisesRegex(common.Gagal, "diblokir"):
            input_teks.ketik_ime(sesi, "ketik", "é")
        dev.shell.side_effect = ["package:com.android.adbkeyboard", "com.x/.Ime", input_teks.IME_TANPA_FOKUS]
        with self.assertRaisesRegex(common.Gagal, "tap field"):
            input_teks.ketik_ime(sesi, "ketik", "é")
        for bad in ("é\n", "a\udcff"):
            with self.assertRaises(common.Gagal):
                input_teks.ketik_ime(sesi, "ketik", bad)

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


if __name__ == "__main__":
    unittest.main()
