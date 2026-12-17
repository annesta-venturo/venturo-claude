"""Simpan akun uji (email + password) yang diberikan user, di luar folder hasil.

  printf '%s' '<password>' | akun.py --email <email> [--paket <package>]
  akun.py --google <email> [--paket ..]     login "Masuk dengan Google" (akun sudah ada di HP, tanpa password)
  akun.py --hapus [--paket ..]

Claude menanyakan akun ke user di terminal Claude, lalu menyimpannya dengan
perintah ini. Password dibaca dari stdin (UTF-8, bukan argumen, agar tidak terlihat
di daftar proses). File: ~/.apk-edge-test/akun/<package>.json (sesi iOS: <package>-ios.json; selama
belum ada, sesi iOS memakai akun email + password Android app yang sama), dibuat dengan izin
0600 sejak awal (macOS/Linux; di Windows mengikuti izin folder profil user).
Password tidak pernah dicetak; log, temuan, dan laporan memakai ***.
"""
import argparse
import json
import os
import sys

from common import ENV_PLATFORM, PLATFORM_IOS, Gagal, Sesi, akun_path, main, untypeable

PRIVATE_FILE_MODE = 0o600  # hanya pemilik yang bisa baca/tulis


def simpan_akun(pkg, email, password, platform=None):
    """Tulis ke file sementara 0600 lalu ganti atomik: akun lama tetap utuh bila penulisan gagal."""
    email, password = email.strip(), password.rstrip("\r\n")  # spasi di password dipertahankan
    if not email or not password:
        raise Gagal("email dan password akun uji wajib diisi")
    reason = untypeable(email) or untypeable(password)
    if reason:
        raise Gagal(f"email/password {reason}: tidak bisa diketik ke app lewat adb. "
                    "Pakai akun uji lain, atau login manual di HP lalu lanjut tanpa akun.")
    return tulis_akun(pkg, {"email": email, "password": password}, platform)


def tulis_akun(pkg, data, platform=None):
    path = akun_path(pkg, platform)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data))
    os.replace(tmp, path)
    return path


def simpan_google(pkg, email):
    """Akun login Google: hanya email (dipilih di dialog akun Google HP), tanpa password."""
    email = email.strip()
    if "@" not in email:
        raise Gagal("--google butuh email akun Google, mis. qa.tim@gmail.com")
    return tulis_akun(pkg, {"email": email, "google": True})


def petunjuk_login(akun):
    """Cara login dengan akun uji tersimpan (output setup dan akun.py)."""
    if akun.get("google"):
        return (f"Google {samar(akun.get('email'))}: tap tombol Masuk dengan Google lalu pilih akun itu di dialog HP "
                "(tanpa password; akun harus sudah ada di HP)")
    return f"{samar(akun.get('email'))} (login: ketik --akun email / --akun password)"


def samar(email):
    name, _, domain = (email or "").partition("@")
    return f"{name[:2]}***@{domain}" if domain else f"{name[:2]}***"


def cli(argv):
    p = argparse.ArgumentParser(prog="akun.py")
    p.add_argument("--paket", help="package app (default: sesi aktif)")
    p.add_argument("--email")
    p.add_argument("--google", metavar="EMAIL", help="Android: akun login Google yang sudah ada di HP (tanpa password)")
    p.add_argument("--hapus", action="store_true")
    a = p.parse_args(argv)
    sesi = None if a.paket else Sesi.aktif()
    pkg = a.paket or sesi.pkg
    platform = sesi.data.get("platform") if sesi else os.environ.get(ENV_PLATFORM)  # --paket: APK_PLATFORM=ios
    if a.hapus:
        akun_path(pkg, platform).unlink(missing_ok=True)
        print(f"Akun uji {pkg} dihapus.")
        return
    if a.google is not None:
        if platform == PLATFORM_IOS:
            raise Gagal("--google hanya untuk Android: iOS Simulator tidak punya akun Google di perangkat, login Google "
                        "meminta password. Simpan email + password akun itu: printf '%s' '<password>' | akun.py --email ..")
        simpan_google(pkg, a.google)
        print(f"Akun uji tersimpan untuk {pkg}: {petunjuk_login({'email': a.google.strip(), 'google': True})}")
        return
    if sys.stdin.isatty():
        raise Gagal("password dibaca dari stdin: printf '%s' '<password>' | akun.py --email <email>")
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")  # Windows: default cp1252 merusak password non-ASCII
    simpan_akun(pkg, a.email or "", sys.stdin.read(), platform)
    print(f"Akun uji tersimpan untuk {pkg} (email {samar(a.email)}). Login: device.py ketik --akun email / --akun password")


if __name__ == "__main__":
    main(cli)
