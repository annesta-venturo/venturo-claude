"""Cek qr.py: matriks sama dengan referensi, PNG valid: python -m unittest discover tests"""
import hashlib
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import qr  # noqa: E402

# (mask, sisi, sha256 matriks) dari library referensi `qrcode` 8.2 (mode byte, level M, mask dipaksa sama)
REFERENSI = {"QC-NJS-0001": (3, 21, "553d179229f4cd3d2199b7b7934c7bdb020c70568c58e686b88bdd59486d3a41"),
             "z" * 150: (5, 49, "33ad30302e13664e2793777aefe1aeb390e4306e7b29ee5dde9a03b5996926fd"),
             "ab" * 106: (6, 57, "8cf5ae9bc6c17176cf63b480484be85a0433d99beab8d5dc0ff29705b825f59e")}


def sidik(m):
    return len(m), hashlib.sha256("".join("1" if c else "0" for r in m for c in r).encode()).hexdigest()


class QrUji(unittest.TestCase):
    def test_sama_dengan_referensi(self):
        for teks, (mask, sisi, sha) in REFERENSI.items():
            self.assertEqual(sidik(qr.buat_qr(teks, mask)), (sisi, sha), teks[:12])

    def test_mask_otomatis_penalti_terkecil(self):
        teks = "QC-NJS-0001"
        skor = [qr.penalti(qr.buat_qr(teks, k)) for k in range(len(qr.MASKS))]
        self.assertEqual(qr.penalti(qr.buat_qr(teks)), min(skor))

    def test_versi_dan_batas(self):
        self.assertEqual(len(qr.buat_qr("a")), 21)  # versi 1
        self.assertEqual(len(qr.buat_qr("a" * 213)), 57)  # versi 10, kapasitas penuh
        with self.assertRaises(common.Gagal):
            qr.buat_qr("a" * 214)
        self.assertEqual(len(qr.buat_qr("é😀")), 21)  # UTF-8

    def test_png_valid(self):
        m = qr.buat_qr("QC-NJS-0001")
        png = qr.png_qr(m)
        self.assertTrue(png.startswith(common.PNG_MAGIC))
        w, h = struct.unpack(">II", png[16:24])
        self.assertEqual((w, h), (w, w))
        self.assertGreater(w, 700)  # cukup besar dibaca kamera dari layar laptop
        self.assertEqual(w % (len(m) + 2 * qr.TEPI), 0)


if __name__ == "__main__":
    unittest.main()
