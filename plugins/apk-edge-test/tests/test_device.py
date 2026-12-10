"""Cek parsing device.py, destruct.py, common.py (tanpa HP): python -m unittest discover tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import akun  # noqa: E402
import common  # noqa: E402
import destruct  # noqa: E402
import device  # noqa: E402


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
        self.assertEqual(device.swipe_coords("up", 1000, 2000), (500, 1600, 500, 400))

    def test_hierarchy_hides_password(self):
        xml = ('<hierarchy><node class="android.widget.EditText" text="Rahasia1" password="true" '
               'clickable="true" bounds="[0,0][100,50]"/><node class="android.view.View" text="" bounds="[0,0][9,9]"/></hierarchy>')
        els = device.parse_hierarchy(xml)
        self.assertEqual(len(els), 1)
        self.assertNotIn("Rahasia1", device.summary(els))

    def test_akun_samar_dan_path(self):
        self.assertEqual(akun.samar("qa.njs@contoh.id"), "qa***@contoh.id")
        self.assertTrue(str(common.akun_path("a.b")).endswith("a.b.json"))

    def test_crash_and_monkey(self):
        log = ("E/AndroidRuntime: FATAL EXCEPTION: main\nE/AndroidRuntime: Process: a.b, PID: 1\n"
               "E/ActivityManager: ANR in a.b\nI/flutter: [ERROR] Unhandled Exception: x\nI/Other: ok\n")
        self.assertEqual(len(device.filter_crash(log, "a.b")), 4)
        self.assertEqual(destruct.monkey_problems("// CRASH: a.b\n:Sending x\n"), ["// CRASH: a.b"])
        dump = "  android.permission.CAMERA: granted=true\n  android.permission.CAMERA: granted=true\n"
        self.assertEqual(destruct.granted_permissions(dump), ["android.permission.CAMERA"])


if __name__ == "__main__":
    unittest.main()
