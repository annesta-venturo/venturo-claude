"""Cek sesi_hasil.py: crash otomatis, jeda saat HP terputus, pointer sesi per platform (tanpa HP):
python -m unittest discover tests"""
import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import destruct  # noqa: E402
import record  # noqa: E402
import report  # noqa: E402
import sesi_hasil  # noqa: E402


LOG_CRASH = ("12-15 08:00:01.000 E/AndroidRuntime( 9): FATAL EXCEPTION: main\n"
             "12-15 08:00:01.000 E/AndroidRuntime( 9): Process: a.b, PID: 9\n")


def sesi_crash(tmp, logcat):
    sesi = sesi_hasil.Sesi.__new__(sesi_hasil.Sesi)
    sesi.dir, sesi.data = Path(tmp), {"package": "a.b"}
    (sesi.dir / "session.json").write_text("{}")
    sesi.mask = lambda t: t
    dev = mock.Mock()
    dev.crash_lines.side_effect = lambda pkg: common.filter_crash(logcat[0], pkg)
    dev.is_running.return_value = True
    return sesi, dev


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
    sesi = sesi_hasil.Sesi(d)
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
            with mock.patch.object(sesi_hasil.Sesi, "aktif", return_value=sesi):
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


class PointerSesi(unittest.TestCase):
    def test_pointer_per_platform(self):
        with tempfile.TemporaryDirectory() as tmp:
            ios_dir, android_dir = Path(tmp) / "ios", Path(tmp) / "android"
            for d, data in ((ios_dir, {"platform": common.PLATFORM_IOS}), (android_dir, {})):
                d.mkdir()
                (d / "session.json").write_text(json.dumps(data))
            with mock.patch.object(sesi_hasil, "SESI_DIR", Path(tmp)), mock.patch.dict(os.environ, {}, clear=True):
                sesi_hasil.pointer_path(common.PLATFORM_ANDROID).write_text(str(android_dir))
                sesi_hasil.pointer_path(common.PLATFORM_IOS).write_text(str(ios_dir))
                with self.assertRaisesRegex(common.Gagal, "sama-sama sedang dipakai"):
                    sesi_hasil.Sesi.aktif()  # dua sesi yang sama-sama dipakai: record.py tanpa APK_PLATFORM tidak menebak
                os.utime(android_dir / "session.json", (1e9, 1e9))  # sesi Android lama, belum di-reset
                with redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(sesi_hasil.Sesi.aktif().dir, ios_dir)  # sesi yang ditinggal dilewati
                self.assertIn("APK_PLATFORM=android", err.getvalue())
                common.jadi_platform(common.PLATFORM_ANDROID)  # cli device.py
                self.assertEqual(sesi_hasil.sesi_android().dir, android_dir)  # bukan sesi iOS yang setup belakangan
                sesi_hasil.lepas_pointer(sesi_hasil.Sesi(ios_dir))  # sesi lain: pointer Android tetap
                self.assertEqual(sesi_hasil.Sesi.aktif().dir, android_dir)
                sesi_hasil.lepas_pointer(sesi_hasil.Sesi(android_dir))  # reset Android
                os.environ.pop(common.ENV_PLATFORM)
                self.assertEqual(sesi_hasil.Sesi.aktif().dir, ios_dir)  # tinggal satu sesi aktif: dipakai
                os.environ[common.ENV_PLATFORM] = "iOS"
                with self.assertRaisesRegex(common.Gagal, "tidak dikenal"):
                    sesi_hasil.pointer_path()  # salah ketik tidak diam-diam jadi Android


if __name__ == "__main__":
    unittest.main()
