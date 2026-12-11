"""Simpan akun uji (email + password) yang diberikan user, di luar folder hasil.

  printf '%s' '<password>' | akun.py --email <email> [--paket <package>]
  akun.py --hapus [--paket ..]

Claude menanyakan akun ke user di terminal Claude, lalu menyimpannya dengan
perintah ini. Password dibaca dari stdin (UTF-8, bukan argumen, agar tidak terlihat
di daftar proses). File: ~/.apk-edge-test/akun/<package>.json, dibuat dengan izin
0600 sejak awal (macOS/Linux; di Windows mengikuti izin folder profil user).
Password tidak pernah dicetak; log, temuan, dan laporan memakai ***.
"""
import argparse
import json
import os
import sys

from common import Gagal, Sesi, akun_path, main, untypeable

PRIVATE_FILE_MODE = 0o600  # hanya pemilik yang bisa baca/tulis


def simpan_akun(pkg, email, password):
    """Tulis ke file sementara 0600 lalu ganti atomik: akun lama tetap utuh bila penulisan gagal."""
    email, password = email.strip(), password.rstrip("\r\n")  # spasi di password dipertahankan
    if not email or not password:
        raise Gagal("email dan password akun uji wajib diisi")
    reason = untypeable(email) or untypeable(password)
    if reason:
        raise Gagal(f"email/password {reason}: tidak bisa diketik ke app lewat adb. "
                    "Pakai akun uji lain, atau login manual di HP lalu lanjut tanpa akun.")
    path = akun_path(pkg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps({"email": email, "password": password}))
    os.replace(tmp, path)
    return path


def samar(email):
    name, _, domain = (email or "").partition("@")
    return f"{name[:2]}***@{domain}" if domain else f"{name[:2]}***"


def cli(argv):
    p = argparse.ArgumentParser(prog="akun.py")
    p.add_argument("--paket", help="package app (default: sesi aktif)")
    p.add_argument("--email")
    p.add_argument("--hapus", action="store_true")
    a = p.parse_args(argv)
    pkg = a.paket or Sesi.aktif().pkg
    if a.hapus:
        akun_path(pkg).unlink(missing_ok=True)
        print(f"Akun uji {pkg} dihapus.")
        return
    if sys.stdin.isatty():
        raise Gagal("password dibaca dari stdin: printf '%s' '<password>' | akun.py --email <email>")
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")  # Windows: default cp1252 merusak password non-ASCII
    simpan_akun(pkg, a.email or "", sys.stdin.read())
    print(f"Akun uji tersimpan untuk {pkg} (email {samar(a.email)}). Login: device.py ketik --akun email / --akun password")


if __name__ == "__main__":
    main(cli)
