"""Simpan akun uji (email + password) yang diberikan user, di luar folder hasil.

  printf '%s' '<password>' | akun.py --email <email> [--paket <package>]
  akun.py --hapus [--paket ..]

Claude menanyakan akun ke user di terminal Claude, lalu menyimpannya dengan
perintah ini. Password dibaca dari stdin (bukan argumen, agar tidak terlihat di
daftar proses). File: ~/.apk-edge-test/akun/<package>.json, dibuat langsung
dengan izin 0600. Password tidak pernah dicetak; log, temuan, dan laporan memakai ***.
"""
import argparse
import json
import os
import sys

from common import Gagal, Sesi, akun_path, main

PRIVATE_FILE_MODE = 0o600  # hanya pemilik yang bisa baca/tulis


def simpan_akun(pkg, email, password):
    email, password = email.strip(), password.strip()
    if not email or not password:
        raise Gagal("email dan password akun uji wajib diisi")
    path = akun_path(pkg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)  # O_CREAT|O_EXCL: file baru selalu 0600 sejak dibuat
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps({"email": email, "password": password}))
    return path


def samar(email):
    name, _, domain = email.partition("@")
    return f"{name[:2]}***@{domain}" if domain else f"{email[:2]}***"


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
    simpan_akun(pkg, a.email or "", sys.stdin.read())
    print(f"Akun uji tersimpan untuk {pkg} (email {samar(a.email)}). Login: device.py ketik --akun email / --akun password")


if __name__ == "__main__":
    main(cli)
