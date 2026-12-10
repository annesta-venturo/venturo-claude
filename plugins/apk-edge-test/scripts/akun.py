"""Simpan akun uji (email + password) yang diberikan user, di luar folder hasil.

  akun.py --email <email> --password <password> [--paket <package>]
  akun.py --hapus [--paket ..]

Claude menanyakan akun ke user di terminal Claude, lalu menyimpannya dengan
perintah ini. File: ~/.apk-edge-test/akun/<package>.json (hanya bisa dibaca
user). Password tidak pernah dicetak; log, temuan, dan laporan memakai ***.
"""
import argparse
import json
import os

from common import Gagal, Sesi, akun_path, main


def simpan_akun(pkg, email, password):
    email, password = email.strip(), password.strip()
    if not email or not password:
        raise Gagal("email dan password akun uji wajib diisi")
    path = akun_path(pkg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"email": email, "password": password}), "utf-8")
    os.chmod(path, 0o600)
    return path


def samar(email):
    name, _, domain = email.partition("@")
    return f"{name[:2]}***@{domain}" if domain else f"{email[:2]}***"


def cli(argv):
    p = argparse.ArgumentParser(prog="akun.py")
    p.add_argument("--paket", help="package app (default: sesi aktif)")
    p.add_argument("--email")
    p.add_argument("--password")
    p.add_argument("--hapus", action="store_true")
    a = p.parse_args(argv)
    pkg = a.paket or Sesi.aktif().pkg
    if a.hapus:
        akun_path(pkg).unlink(missing_ok=True)
        print(f"Akun uji {pkg} dihapus.")
        return
    simpan_akun(pkg, a.email or "", a.password or "")
    print(f"Akun uji tersimpan untuk {pkg} (email {samar(a.email)}). Login: device.py ketik --akun email / --akun password")


if __name__ == "__main__":
    main(cli)
