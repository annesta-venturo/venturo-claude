"""Simpan akun uji (email + password) yang diberikan user, di luar folder hasil.

  printf '%s' '<password>' | akun.py --email <email> [--paket <package>]
  akun.py --google <email> [--paket ..]     Android: login "Masuk dengan Google" (akun sudah ada di HP, tanpa password)
  akun.py --hapus [--paket ..]
  (tanpa --paket: akun platform sesi aktif; --paket: akun Android, kecuali APK_PLATFORM=ios di depan perintah)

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

from common import ENV_PLATFORM, PLATFORM_ANDROID, PLATFORM_IOS, Gagal, akun_path, baca_akun, main, untypeable
from sesi_hasil import Sesi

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


def paket_platform(paket):
    """(package, platform akun): dari sesi aktif, atau --paket + APK_PLATFORM (tanpa itu: akun Android)."""
    if not paket:
        sesi = Sesi.aktif()
        return sesi.pkg, sesi.data.get("platform")
    platform = os.environ.get(ENV_PLATFORM)
    if platform not in (None, PLATFORM_ANDROID, PLATFORM_IOS):
        raise Gagal(f"{ENV_PLATFORM}={platform!r} tidak dikenal; pakai `android` atau `ios`")
    return paket, platform


def cli_google(pkg, email, platform):
    if platform == PLATFORM_IOS:
        raise Gagal("--google hanya untuk Android: iOS Simulator tidak punya akun Google di perangkat, login Google "
                    "meminta password. Simpan email + password akun itu: printf '%s' '<password>' | akun.py --email ..")
    path = simpan_google(pkg, email)
    print(f"Akun uji tersimpan untuk {pkg} ({path.name}): {petunjuk_login({'email': email.strip(), 'google': True})}")


def hapus_akun(pkg, platform):
    """Hapus akun uji platform ini. iOS tanpa akun iOS memakai akun Android: disebut, tidak diaku terhapus."""
    path = akun_path(pkg, platform)
    android = akun_path(pkg)
    if platform == PLATFORM_IOS and not path.exists() and android.exists() and not baca_akun(android).get("google"):
        print(f"Sesi iOS {pkg} tidak punya akun sendiri; yang dipakai akun Android ({android.name}). "
              f"Hapus akun itu: {ENV_PLATFORM}=android akun.py --paket {pkg} --hapus")
        return
    path.unlink(missing_ok=True)
    print(f"Akun uji {pkg} dihapus ({path.name}).")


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
    pkg, platform = paket_platform(a.paket)
    if a.hapus:
        hapus_akun(pkg, platform)
        return
    if a.google is not None:
        cli_google(pkg, a.google, platform)
        return
    if sys.stdin.isatty():
        raise Gagal("password dibaca dari stdin: printf '%s' '<password>' | akun.py --email <email>")
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")  # Windows: default cp1252 merusak password non-ASCII
    path = simpan_akun(pkg, a.email or "", sys.stdin.read(), platform)
    skrip = "ios.py" if platform == PLATFORM_IOS else "device.py"
    print(f"Akun uji tersimpan untuk {pkg} ({path.name}, email {samar(a.email)}). "
          f"Login: {skrip} ketik --akun email / --akun password")


if __name__ == "__main__":
    main(cli)
