"""Cek security_audit.py (port security_test.go): python -m unittest discover tests"""
import io
import json
import struct
import sys
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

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

    def test_entri_apk_besar_per_potongan(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("assets/flutter_assets/kernel_blob.bin", b"x" * 90 + b"AKIAABCDEFGHIJKLMNOP" + b"x" * 90)
        with zipfile.ZipFile(buf) as z, mock.patch.object(sa, "MAX_ENTRY", 100), \
                mock.patch.object(sa, "CHUNK_OVERLAP", 40):
            isi = list(sa.apk_entries(z))
        self.assertGreater(len(isi), 1)
        self.assertTrue(any(sa.find_secrets(nama, data, terpotong) for nama, data, terpotong in isi))

    def test_url_terpotong_di_batas_potongan_dibuang(self):
        data = b"x" * 63 + b" http://api.contoh.id " + b"x" * 70  # potongan pertama berakhir di "http://api.conto"
        with mock.patch.object(sa, "MAX_ENTRY", 80), mock.patch.object(sa, "CHUNK_OVERLAP", 40):
            isi = list(sa.potongan(io.BufferedReader(io.BytesIO(data))))
        self.assertEqual([t for _, t in isi], [True, False])
        urls = {s["raw"] for d, t in isi for s in sa.find_secrets("lib/libapp.so", d, t)}
        self.assertEqual(urls, {"http://api.contoh.id"})  # bukan juga "http://api.conto"
        with mock.patch.object(sa, "CHUNK_OVERLAP", 40):
            port = sa.find_secrets("lib/a.so", b"x" * 10 + b" http://api.contoh.id:", True)  # :8080 di potongan berikutnya
        self.assertEqual(port, [])

    def test_file_besar_dipindai_terakhir(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("assets/model.bin", b"x" * 6000)
            z.writestr("classes.dex", b"AKIAABCDEFGHIJKLMNOP")
        with zipfile.ZipFile(buf) as z, mock.patch.object(sa, "MAX_ENTRY", 1000), mock.patch.object(sa, "MAX_TOTAL", 5000):
            isi = [nama for nama, _, _ in sa.apk_entries(z)]
        self.assertEqual(isi, ["classes.dex", None])  # dex terbaca sebelum batas total habis oleh file besar

    def test_host_berawalan_sama_tidak_hilang(self):
        apk = io.BytesIO()
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("lib/arm64-v8a/libapp.so", b"http://10.0.0.1/a http://10.0.0.15/b http://api.x.co http://api.x.com")
        urls = {s["value"] for s in sa.scan_apk(apk)[0]}
        self.assertTrue({"http://10.0.0.1", "http://10.0.0.15", "http://api.x.co", "http://api.x.com"} <= urls)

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
        self.assertEqual(found, ["http://api.contoh.id", "http://192.168.1.10:8000"])
        self.assertEqual(sa.find_secrets("META-INF/NOTICE", b"http://api.contoh.id"), [])
        # endpoint berulang tidak menghabiskan jatah: IP di belakangnya tetap terdeteksi
        many = b"http://api.contoh.id/x " * 12 + b"http://10.1.2.3:8000/api http://999.1.1.1/"
        self.assertEqual([s["value"] for s in sa.find_secrets("classes.dex", many)],
                         ["http://api.contoh.id", "http://10.1.2.3:8000"])

    def test_http_bawaan_flutter_bukan_endpoint(self):
        teks = b"http://dartbug.com/1 http://en.wikipedia.org/x http://labs.creativecommons.org http://scripts.sil.org"
        self.assertEqual(sa.find_secrets("Frameworks/App.framework/flutter_assets/isolate_snapshot_data", teks), [])
        mesin = "Frameworks/Flutter.framework/Flutter"
        self.assertEqual(sa.find_secrets(mesin, b"http://api.contoh.id"), [])  # engine Flutter iOS, bukan kode app
        self.assertEqual(sa.find_secrets("Frameworks/Flutter.framework/Headers/FlutterEngine.h", b"http://x.contoh.id"), [])
        http = sa.secret_issues(sa.find_secrets("lib/libapp.so", b"http://api.contoh.id"), "app iOS")[0]
        self.assertIn("Pakai HTTPS", http["recommendation"])
        self.assertNotIn("APK", http["recommendation"])  # saran HTTP tidak bicara secret/APK
        aws = sa.secret_issues(sa.find_secrets("x", b"AKIAABCDEFGHIJKLMNOP"), "app iOS")[0]
        self.assertTrue(aws["recommendation"].endswith("app iOS."))

    def test_secret_unik_meski_awalan_sama(self):
        data = b"AKIAABCDEFGHIJKLMNOP AKIAABCDEFGHIJKLMNOQ"
        found = sa.find_secrets("classes.dex", data)
        self.assertEqual([s["value"] for s in found], ["AKIAAB***", "AKIAAB***"])

    def test_manifest_resource_queries_provider(self):
        tree = ("    E: application (line=1)\r\n"
                "      A: android:debuggable(0x0101000f)=@0x7f050001\r\n"
                "      E: provider (line=2)\r\n"
                '        A: android:name(0x01010003)="a.b.Prov" (Raw: "a.b.Prov")\r\n'
                "        A: android:exported(0x01010010)=(type 0x12)0xffffffff\r\n"
                '        A: android:readPermission(0x01010007)="a.b.READ" (Raw: "a.b.READ")\r\n'
                "      E: provider (line=4)\r\n"
                '        A: android:name(0x01010003)="a.b.Aman" (Raw: "a.b.Aman")\r\n'
                "        A: android:exported(0x01010010)=@0x7f050002\r\n"
                '        A: android:readPermission(0x01010007)="a.b.READ" (Raw: "a.b.READ")\r\n'
                '        A: android:writePermission(0x01010008)="a.b.WRITE" (Raw: "a.b.WRITE")\r\n'
                "      E: receiver (line=3)\r\n"
                '        A: android:name(0x01010003)="a.b.Recv" (Raw: "a.b.Recv")\r\n'
                "        A: android:exported(0x01010010)=(type 0x12)0xffffffff\r\n"
                "    E: queries (line=9)\r\n"
                "      E: intent (line=10)\r\n"
                "        E: action (line=11)\r\n"
                '          A: android:name(0x01010003)="android.intent.action.MAIN" (Raw: "android.intent.action.MAIN")\r\n')
        m = sa.parse_manifest(tree)
        self.assertEqual(m["debuggable"], sa.RESOURCE_REF)
        # readPermission saja = masih bisa ditulis app lain; read + write = terlindungi; <queries> bukan launcher
        self.assertEqual([c["name"] for c in sa.open_components(m)], ["a.b.Prov", "a.b.Recv"])
        titles = [i["title"] for i in sa.manifest_issues(m)]
        self.assertTrue(any("nilai resource" in t for t in titles))
        self.assertFalse(any("di-debug" in t for t in titles))

    def test_komponen_firebase_auth_jadi_info(self):
        opened = [{"kind": "activity", "name": "com.google.firebase.auth.internal.GenericIdpActivity"},
                  {"kind": "activity", "name": "a.b.DeepLink"}]
        issues = sa.component_issues(opened)
        self.assertEqual([(i["severity"], i["title"][:1]) for i in issues], [("medium", "1"), ("info", "1")])
        self.assertNotIn("firebase", issues[0]["evidence"])
        self.assertEqual([i["severity"] for i in sa.component_issues(opened[:1])], ["info"])

    def test_password_pendek_tidak_jadi_temuan_palsu(self):
        log = "I/flutter ( 12345): selesai 1234ms"
        self.assertEqual(sa.log_issues(log, "1234"), [])
        self.assertEqual(len(sa.log_issues("I/flutter: pw 1234", "1234")), 1)
        prefs = '<map><string name="pw">a&amp;b</string></map>'
        self.assertEqual(len(sa.storage_issues(prefs, "a&b", True)), 1)

    def test_password_never_leaks(self):
        prefs = '<map><string name="pw">Rahasia123</string><string name="t">eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.abcdefghijklmno</string></map>'
        issues = sa.storage_issues(prefs, "Rahasia123", True) + sa.log_issues("I/flutter: Rahasia123 Bearer abcdefghijklmnopqrstuvwxyz", "Rahasia123")
        self.assertEqual(len(issues), 4)
        self.assertNotIn("Rahasia123", json.dumps(issues))
        self.assertEqual(sa.storage_issues(prefs, "Rahasia123", False), [])
        sandi, token = sa.storage_issues(prefs, "Rahasia123", True)  # teks Android sama dengan sebelum ada iOS
        self.assertIn("(flutter_secure_storage / Android Keystore)", sandi["recommendation"])
        self.assertIn("bukan SharedPreferences biasa", token["recommendation"])
        self.assertEqual(token["title"], "Token login tersimpan polos di shared_preferences")
        token["steps"].append("x")
        self.assertNotIn("x", sa.PENYIMPANAN_ANDROID["langkah"])  # konstanta modul tidak ikut berubah

    def test_log_hanya_pid_app(self):
        log = ("I/ActivityManager(  900): Start proc 4321:a.b/u0a12 for activity\n"
               "I/flutter ( 4321): Bearer milik-app-ini\n"
               "I/flutter ( 5555): Bearer milik-app-flutter-lain\n"
               "I/flutter ( 7777): masih jalan\n")
        log += ("I/ActivityManager(  900): Start proc 5555:a.b.other/u0a13 for activity\n"
                "I/Other: a.b.other token\n"
                "I/ActivityManager(  900): Start proc 6666:a.b:remote/u0a12 for service\n"
                "I/flutter ( 6666): proses remote app\n"
                "I/Other: crash di a.b.\n")
        lines = sa.app_log_lines(log, "a.b", ["7777"])
        self.assertIn("milik-app-ini", lines)
        self.assertIn("masih jalan", lines)
        self.assertNotIn("app-flutter-lain", lines)
        self.assertNotIn("a.b.other token", lines)
        self.assertIn("proses remote app", lines)
        self.assertIn("crash di a.b.", lines)

    def test_flag_secure(self):
        self.assertEqual(sa.screenshot_issues(png_of((0, 0, 0))), [])
        self.assertEqual(len(sa.screenshot_issues(png_of((250, 250, 250)))), 1)
        self.assertEqual(sa.png_mean_luma(png_of((90, 120, 150))), 120)
        self.assertEqual(sa.png_mean_luma(png_of((90, 120, 150)) + b"xx"), 120)  # sampah setelah IEND diabaikan
        terpotong = png_of((250, 250, 250))
        idat = terpotong.index(b"IDAT")
        ihdr_ok = terpotong[:idat - 4]
        raw = zlib.compress(b"\x00" * 10)
        rusak = ihdr_ok + struct.pack(">I", len(raw)) + b"IDAT" + raw + b"\x00" * 4
        self.assertEqual(sa.screenshot_issues(rusak), [])


if __name__ == "__main__":
    unittest.main()
