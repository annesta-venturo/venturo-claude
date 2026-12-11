"""Cek security_audit.py (port security_test.go): python -m unittest discover tests"""
import json
import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import security_audit as sa  # noqa: E402


MANIFEST = ("N: android=http://schemas.android.com/apk/res/android\r\n"
            "  E: manifest (line=2)\r\n"
            "    E: uses-sdk (line=7)\r\n"
            "      A: android:targetSdkVersion(0x01010270)=(type 0x10)0x1e\r\n"
            "    E: application (line=10)\r\n"
            "      A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff\r\n"
            "      A: android:usesCleartextTraffic(0x010104ec)=(type 0x12)0xffffffff\r\n"
            "      E: activity (line=12)\r\n"
            '        A: android:name(0x01010003)="a.b.MainActivity" (Raw: "a.b.MainActivity")\r\n'
            "        A: android:exported(0x01010010)=(type 0x12)0xffffffff\r\n"
            "        E: intent-filter (line=13)\r\n"
            "          E: action (line=14)\r\n"
            '            A: android:name(0x01010003)="android.intent.action.MAIN" (Raw: "android.intent.action.MAIN")\r\n'
            "      E: activity (line=20)\r\n"
            '        A: android:name(0x01010003)="a.b.DeepLink" (Raw: "a.b.DeepLink")\r\n'
            "        E: intent-filter (line=21)\r\n"
            "      E: receiver (line=30)\r\n"
            '        A: android:name(0x01010003)="a.b.Dump" (Raw: "a.b.Dump")\r\n'
            '        A: android:permission(0x01010006)="android.permission.DUMP" (Raw: "android.permission.DUMP")\r\n'
            "        A: android:exported(0x01010010)=(type 0x12)0xffffffff\r\n")


def png_of(rgb, size=64):
    """PNG RGBA polos dengan filter Sub/Up/Paeth bergantian agar unfilter teruji."""
    raw = b""
    for y in range(size):
        ftype = (0, 1, 2, 4)[y % 4]
        line = bytes(rgb) + b"\xff"
        if ftype == 0 or (ftype in (2, 4) and y == 0):
            raw += b"\x00" + line * size
        elif ftype == 1:
            raw += b"\x01" + line + b"\x00" * 4 * (size - 1)
        else:  # baris sama dengan baris atas: selisih nol
            raw += bytes([ftype]) + b"\x00" * 4 * size
    chunk = lambda k, d: struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


class SecurityAudit(unittest.TestCase):
    def test_manifest(self):
        m = sa.parse_manifest(MANIFEST)
        self.assertTrue(m["debuggable"])
        self.assertEqual(m["targetSdk"], 30)
        self.assertEqual([c["name"] for c in sa.open_components(m)], ["a.b.DeepLink"])
        titles = " | ".join(i["title"] for i in sa.manifest_issues(m))
        for want in ("di-debug", "Backup", "HTTP tanpa enkripsi", "1 komponen"):
            self.assertIn(want, titles)

    def test_secrets_masked(self):
        found = sa.find_secrets("lib/libapp.so", b"key=AKIAABCDEFGHIJKLMNOP url=http://api.contoh.id/v1 ns=http://schemas.android.com/x")
        self.assertEqual({(s["kind"], s["value"]) for s in found},
                         {("AWS access key", "AKIAAB***"), (sa.HTTP_KIND, "http://api.contoh.id")})

    def test_http_hanya_server(self):
        noise = (b"http://schemas.android.com/apk/res/android http://pest.w3.org/ http://schemas.xmlsoap.org/soap/ "
                 b"http://www.css http://javax.xml.XMLConstants/feature http://g.co/dev/x http://127.0.0.1:8080 "
                 b"http://10.0.2.2:8969/stream ") * 20
        data = noise + b"http://api.contoh.id/v1?token=abc http://api.contoh.id/v2 http://192.168.1.10:8000/api"
        found = [s["value"] for s in sa.find_secrets("lib/arm64-v8a/libapp.so", data)]
        self.assertEqual(found, ["http://api.contoh.id", "http://api.contoh.id", "http://192.168.1.10:8000"])
        self.assertEqual(sa.find_secrets("META-INF/NOTICE", b"http://api.contoh.id"), [])

    def test_password_never_leaks(self):
        prefs = '<map><string name="pw">Rahasia123</string><string name="t">eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.abcdefghijklmno</string></map>'
        issues = sa.storage_issues(prefs, "Rahasia123", True) + sa.log_issues("I/flutter: Rahasia123 Bearer abcdefghijklmnopqrstuvwxyz", "Rahasia123")
        self.assertEqual(len(issues), 4)
        self.assertNotIn("Rahasia123", json.dumps(issues))
        self.assertEqual(sa.storage_issues(prefs, "Rahasia123", False), [])

    def test_log_hanya_pid_app(self):
        log = ("I/ActivityManager(  900): Start proc 4321:a.b/u0a12 for activity\n"
               "I/flutter ( 4321): Bearer milik-app-ini\n"
               "I/flutter ( 5555): Bearer milik-app-flutter-lain\n"
               "I/flutter ( 7777): masih jalan\n")
        lines = sa.app_log_lines(log, "a.b", ["7777"])
        self.assertIn("milik-app-ini", lines)
        self.assertIn("masih jalan", lines)
        self.assertNotIn("app-flutter-lain", lines)

    def test_flag_secure(self):
        self.assertEqual(sa.screenshot_issues(png_of((0, 0, 0))), [])
        self.assertEqual(len(sa.screenshot_issues(png_of((250, 250, 250)))), 1)
        self.assertEqual(sa.png_mean_luma(png_of((90, 120, 150))), 120)


if __name__ == "__main__":
    unittest.main()
