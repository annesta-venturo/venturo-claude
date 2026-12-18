"""Gambar QR uji (PNG) dari isi yang diberikan user, untuk test case yang butuh scan QR fisik.

  qr.py "<isi QR>" [--nama nama] [--tanpa-buka]      isi diawali '-': qr.py -- "-isi"

QR disimpan ke shots/qr-<nama>.png di folder sesi lalu dibuka di laptop: user mengarahkan kamera belakang HP ke
layar laptop sampai app membacanya. Encoder QR ditulis dengan stdlib saja (mode byte, koreksi error M,
versi 1-10, isi maks 213 byte); alur mengikuti referensi Project Nayuki (QR Code generator, MIT).
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import zlib

from common import PNG_MAGIC, Gagal, main, slug
from sesi_hasil import Sesi

TOTAL_CODEWORDS = [26, 44, 70, 100, 134, 172, 196, 242, 292, 346]  # versi 1-10
ECC_PER_BLOK = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26]  # level M
JUMLAH_BLOK = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5]
ALIGNMENT = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]]
VERSI_MAKS = len(TOTAL_CODEWORDS)
BIT_BYTE = 8
UKURAN_PER_VERSI, UKURAN_DASAR = 4, 17  # sisi matriks = 4 * versi + 17 modul
VERSI_INFO_MIN = 7  # versi 7+ menyimpan info versi di matriks
VERSI_PANJANG_16 = 10  # versi 10+ memakai 16 bit untuk panjang isi mode byte
BIT_PANJANG = (8, 16)
MODE_BYTE, BIT_MODE = 0b0100, 4
LEVEL_M, BIT_MASK = 0b00, 3  # format info = level koreksi (2 bit) + nomor mask (3 bit)
PAD = (0xEC, 0x11)
GF_POLY, GF_GENERATOR = 0x11D, 2
FORMAT_POLY, FORMAT_DERAJAT, FORMAT_XOR = 0x537, 10, 0x5412
VERSI_POLY, VERSI_DERAJAT = 0x1F25, 12
TERMINATOR_MAKS = 4
TIMING = 6  # baris/kolom pola timing
FINDER_PUSAT, FINDER_RADIUS, FINDER_TERANG = 3, 4, (2, 4)
ALIGN_RADIUS, ALIGN_TERANG = 2, (1,)
VERSI_KOLOM = 3  # info versi: blok 6x3 di dekat finder kanan atas dan kiri bawah
VERSI_JARAK = 11  # kolom pertama blok info versi = sisi - 11
# posisi 15 bit format info (bit 0 dulu); koordinat negatif dihitung dari sisi kanan/bawah matriks
FORMAT_POS_1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8),
                (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
FORMAT_POS_2 = [(-1, 8), (-2, 8), (-3, 8), (-4, 8), (-5, 8), (-6, 8), (-7, 8), (-8, 8),
                (8, -7), (8, -6), (8, -5), (8, -4), (8, -3), (8, -2), (8, -1)]
MODUL_GELAP = (8, -8)  # selalu gelap
TEPI = 4  # modul putih di sekeliling QR (quiet zone)
LEBAR_PX = 800  # lebar gambar kira-kira, agar mudah dibaca kamera dari layar laptop
PNG_BIT_DEPTH, PNG_GRAYSCALE = 8, 0
PENALTI_RUN_MIN, PENALTI_BLOK, PENALTI_FINDER, PENALTI_SEIMBANG = 5, 3, 40, 10
SEIMBANG_PERSEN, SEIMBANG_LANGKAH, PERSEN = 50, 5, 100  # penalti tiap 5% gelap menjauh dari 50%
RE_RUN = re.compile(r"0{5,}|1{5,}")
RE_FINDER = re.compile(r"(?=10111010000|00001011101)")
MASKS = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
         lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
         lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
         lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0]


# ---------- data ----------

def kapasitas(ver):
    """Jumlah codeword data (tanpa ECC) untuk versi ver, level M."""
    return TOTAL_CODEWORDS[ver - 1] - ECC_PER_BLOK[ver - 1] * JUMLAH_BLOK[ver - 1]


def bit_panjang(ver):
    return BIT_PANJANG[ver >= VERSI_PANJANG_16]


def muat(ver, n):
    """Isi n byte muat di versi ver (mode + panjang + isi)."""
    return BIT_MODE + bit_panjang(ver) + BIT_BYTE * n <= kapasitas(ver) * BIT_BYTE


def pilih_versi(data):
    for ver in range(1, VERSI_MAKS + 1):
        if muat(ver, len(data)):
            return ver
    maks = (kapasitas(VERSI_MAKS) * BIT_BYTE - BIT_MODE - bit_panjang(VERSI_MAKS)) // BIT_BYTE
    raise Gagal(f"isi QR terlalu panjang ({len(data)} byte); maksimal {maks} byte")


def ke_bit(val, n):
    return [(val >> i) & 1 for i in reversed(range(n))]


def codewords_data(data, ver):
    """Mode byte + panjang + isi + terminator + padding, sebagai list byte sepanjang kapasitas(ver)."""
    bits = ke_bit(MODE_BYTE, BIT_MODE) + ke_bit(len(data), bit_panjang(ver))
    bits += [b for byte in data for b in ke_bit(byte, BIT_BYTE)]
    cap = kapasitas(ver) * BIT_BYTE
    bits += [0] * min(TERMINATOR_MAKS, cap - len(bits))
    bits += [0] * (-len(bits) % BIT_BYTE)
    out = [int("".join(map(str, bits[i:i + BIT_BYTE])), 2) for i in range(0, len(bits), BIT_BYTE)]
    return out + [PAD[i % len(PAD)] for i in range(cap // BIT_BYTE - len(out))]


# ---------- Reed-Solomon ----------

def rs_kali(x, y):
    """Perkalian di GF(2^8) dengan polinom 0x11D."""
    z = 0
    for i in reversed(range(BIT_BYTE)):
        z = (z << 1) ^ ((z >> (BIT_BYTE - 1)) * GF_POLY)
        z ^= ((y >> i) & 1) * x
    return z


def rs_pembagi(derajat):
    hasil, akar = [0] * (derajat - 1) + [1], 1
    for _ in range(derajat):
        for j in range(derajat):
            hasil[j] = rs_kali(hasil[j], akar)
            if j + 1 < derajat:
                hasil[j] ^= hasil[j + 1]
        akar = rs_kali(akar, GF_GENERATOR)
    return hasil


def rs_sisa(data, pembagi):
    hasil = [0] * len(pembagi)
    for b in data:
        faktor = b ^ hasil.pop(0)
        hasil.append(0)
        for i, coef in enumerate(pembagi):
            hasil[i] ^= rs_kali(coef, faktor)
    return hasil


def tambah_ecc(data, ver):
    """Bagi data ke blok, tambah ECC tiap blok, lalu selang-seling (interleave) sesuai standar."""
    nblok, ecc, total = JUMLAH_BLOK[ver - 1], ECC_PER_BLOK[ver - 1], TOTAL_CODEWORDS[ver - 1]
    pendek, len_pendek = nblok - total % nblok, total // nblok
    pembagi, blok, k = rs_pembagi(ecc), [], 0
    for i in range(nblok):
        n = len_pendek - ecc + (0 if i < pendek else 1)
        isi = data[k:k + n]
        k += n
        blok.append(isi + ([0] if i < pendek else []) + rs_sisa(isi, pembagi))  # [0] = posisi kosong blok pendek
    return [b[i] for i in range(len(blok[0])) for j, b in enumerate(blok) if i != len_pendek - ecc or j >= pendek]


def bch(data, poly, derajat):
    """data diikuti sisa pembagian BCH (format info dan info versi)."""
    rem = data
    for _ in range(derajat):
        rem = (rem << 1) ^ ((rem >> (derajat - 1)) * poly)
    return data << derajat | rem


# ---------- matriks ----------

class Matriks:
    def __init__(self, ver):
        self.ver, self.n = ver, UKURAN_PER_VERSI * ver + UKURAN_DASAR
        self.m = [[False] * self.n for _ in range(self.n)]
        self.fungsi = [[False] * self.n for _ in range(self.n)]

    def set(self, x, y, gelap):
        """Modul pola fungsi; koordinat negatif dihitung dari sisi kanan/bawah."""
        x, y = x % self.n, y % self.n
        self.m[y][x], self.fungsi[y][x] = gelap, True

    def kotak(self, cx, cy, radius, terang):
        """Pola persegi konsentris: modul pada jarak di `terang` putih (finder/alignment)."""
        for dy in range(-radius, radius + 1):
            for dx in range(-radius, radius + 1):
                if 0 <= cx + dx < self.n and 0 <= cy + dy < self.n:
                    self.set(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in terang)

    def pola_fungsi(self):
        jauh = self.n - 1 - FINDER_PUSAT
        for i in range(self.n):
            self.set(TIMING, i, i % 2 == 0)
            self.set(i, TIMING, i % 2 == 0)
        for cx, cy in ((FINDER_PUSAT, FINDER_PUSAT), (jauh, FINDER_PUSAT), (FINDER_PUSAT, jauh)):
            self.kotak(cx, cy, FINDER_RADIUS, FINDER_TERANG)
        pos = ALIGNMENT[self.ver - 1]
        pojok = {(pos[0], pos[0]), (pos[0], pos[-1]), (pos[-1], pos[0])} if pos else set()  # bertumpuk finder
        for a, b in ((a, b) for a in pos for b in pos if (a, b) not in pojok):
            self.kotak(a, b, ALIGN_RADIUS, ALIGN_TERANG)
        self.format(0)
        self.versi()

    def format(self, mask):
        bits = bch(LEVEL_M << BIT_MASK | mask, FORMAT_POLY, FORMAT_DERAJAT) ^ FORMAT_XOR
        for i, (p1, p2) in enumerate(zip(FORMAT_POS_1, FORMAT_POS_2)):
            self.set(*p1, (bits >> i) & 1 == 1)
            self.set(*p2, (bits >> i) & 1 == 1)
        self.set(*MODUL_GELAP, True)

    def versi(self):
        if self.ver < VERSI_INFO_MIN:
            return
        bits = bch(self.ver, VERSI_POLY, VERSI_DERAJAT)
        for i in range(VERSI_DERAJAT + VERSI_KOLOM * 2):
            a, b, gelap = self.n - VERSI_JARAK + i % VERSI_KOLOM, i // VERSI_KOLOM, (bits >> i) & 1 == 1
            self.set(a, b, gelap)
            self.set(b, a, gelap)

    def isi(self, codewords):
        """Tulis bit data zig-zag dari pojok kanan bawah, dua kolom sekaligus, melewati pola fungsi."""
        bits = [b == 1 for c in codewords for b in ke_bit(c, BIT_BYTE)]
        urutan = [(kanan - j, self.n - 1 - v if (kanan + 1) & 2 == 0 else v)
                  for kanan in kolom_kanan(self.n) for v in range(self.n) for j in range(2)]
        sel = [(x, y) for x, y in urutan if not self.fungsi[y][x]]
        for (x, y), b in zip(sel, bits):
            self.m[y][x] = b

    def dengan_mask(self, mask):
        salin = Matriks(self.ver)
        salin.m = [[v ^ (not f and MASKS[mask](x, y)) for x, (v, f) in enumerate(zip(row, frow))]
                   for y, (row, frow) in enumerate(zip(self.m, self.fungsi))]
        salin.fungsi = self.fungsi
        salin.format(mask)
        return salin


def kolom_kanan(n):
    """Kolom kanan tiap pasangan kolom data, dari kanan ke kiri; kolom 6 (timing) dilewati."""
    kanan = n - 1
    while kanan >= 1:
        if kanan == TIMING:
            kanan -= 1
        yield kanan
        kanan -= 2


# ---------- pilih mask ----------

def penalti_garis(lines):
    """Run warna sama >= 5 modul dan pola mirip finder di tiap baris/kolom."""
    run = sum(len(r) - (PENALTI_RUN_MIN - PENALTI_BLOK) for line in lines for r in RE_RUN.findall(line))
    return run + PENALTI_FINDER * sum(len(RE_FINDER.findall(line)) for line in lines)


def penalti_blok(rows):
    n = len(rows)
    sama = sum(1 for y in range(n - 1) for x in range(n - 1)
               if rows[y][x] == rows[y][x + 1] == rows[y + 1][x] == rows[y + 1][x + 1])
    return PENALTI_BLOK * sama


def penalti(m):
    """Skor penalti mask (aturan run, blok 2x2, pola mirip finder, keseimbangan gelap/terang)."""
    rows = ["".join("1" if c else "0" for c in r) for r in m]
    cols = ["".join(r[i] for r in rows) for i in range(len(rows))]
    persen = sum(r.count("1") for r in rows) * PERSEN // (len(rows) ** 2)
    seimbang = PENALTI_SEIMBANG * (abs(persen - SEIMBANG_PERSEN) // SEIMBANG_LANGKAH)
    return penalti_garis(rows + cols) + penalti_blok(rows) + seimbang


def buat_qr(teks, mask=None):
    """Matriks QR (list baris bool) untuk teks; mask None = mask dengan penalti terkecil."""
    data = teks.encode("utf-8")
    ver = pilih_versi(data)
    mat = Matriks(ver)
    mat.pola_fungsi()
    mat.isi(tambah_ecc(codewords_data(data, ver), ver))
    pilihan = [mat.dengan_mask(k) for k in (range(len(MASKS)) if mask is None else [mask])]
    return min(pilihan, key=lambda q: penalti(q.m)).m


def png_qr(m):
    """PNG grayscale hitam-putih dengan quiet zone, lebar kira-kira LEBAR_PX."""
    n = len(m) + 2 * TEPI
    skala = max(1, LEBAR_PX // n)
    blank = [False] * n
    baris = [blank] * TEPI + [[False] * TEPI + r + [False] * TEPI for r in m] + [blank] * TEPI
    raw = b"".join((b"\x00" + b"".join((b"\x00" if c else b"\xff") * skala for c in r)) * skala for r in baris)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    ihdr = struct.pack(">IIBBBBB", n * skala, n * skala, PNG_BIT_DEPTH, PNG_GRAYSCALE, 0, 0, 0)
    return PNG_MAGIC + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def buka(path):
    """Buka gambar QR di penampil gambar bawaan laptop."""
    if sys.platform == "win32":
        os.startfile(path)  # path buatan skrip sendiri
    else:
        subprocess.run(["open" if sys.platform == "darwin" else "xdg-open", str(path)], check=False)


def cli(argv):
    p = argparse.ArgumentParser(prog="qr.py")
    p.add_argument("isi", help="isi QR uji dari user (mis. kode QR staging)")
    p.add_argument("--nama", default="uji")
    p.add_argument("--tanpa-buka", action="store_true")
    a = p.parse_args(argv)
    if not a.isi:
        raise Gagal("isi QR kosong")
    sesi = Sesi.aktif()
    path = sesi.shot_path(f"qr-{slug(a.nama)}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png_qr(buat_qr(a.isi)))
    sesi.log(f"qr {path.name}")
    if not a.tanpa_buka:
        try:
            buka(path)
        except OSError as err:
            raise Gagal(f"QR tersimpan di {path} tapi tidak bisa dibuka otomatis ({err}); buka file itu manual") from None
    print(f"OK QR uji: {path}\nMinta user mengarahkan kamera belakang HP ke QR di layar laptop (jarak ±20-30 cm, "
          "kecerahan layar penuh), lalu `layar` untuk melihat hasil scan.")


if __name__ == "__main__":
    main(cli)
