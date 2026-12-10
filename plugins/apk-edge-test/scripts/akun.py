"""Minta akun uji (email + password) ke user, simpan di luar folder hasil.

  akun.py [--paket <package>]   tampilkan form akun uji (ganti akun yang tersimpan)
  akun.py --hapus [--paket ..]  hapus akun uji tersimpan

Form muncul sebagai jendela kecil (password tersamar); tanpa layar grafis,
ditanyakan di terminal. Password tidak pernah dicetak dan tidak lewat chat
Claude. File: ~/.apk-edge-test/akun/<package>.json (hanya bisa dibaca user).
"""
import argparse
import getpass
import json
import os
import sys

from common import Gagal, Sesi, akun_path, main


def form_gui(pkg):
    """Jendela form akun; None bila user memilih Lewati / menutup jendela."""
    import tkinter as tk

    result = {}
    root = tk.Tk()
    root.title("Akun uji apk-edge-test")
    root.attributes("-topmost", True)
    tk.Label(root, text=f"Akun uji staging yang VALID untuk {pkg}\nDipakai Claude untuk login saat testing.",
             justify="left").grid(row=0, column=0, columnspan=2, padx=12, pady=(12, 8), sticky="w")
    entries = {}
    for row, (key, label, show) in enumerate((("email", "Email / username", ""), ("password", "Password", "*")), 1):
        tk.Label(root, text=label).grid(row=row, column=0, padx=12, pady=4, sticky="w")
        entries[key] = tk.Entry(root, width=34, show=show)
        entries[key].grid(row=row, column=1, padx=12, pady=4)

    def simpan(_=None):
        result.update({k: e.get().strip() for k, e in entries.items()})
        root.destroy()

    tk.Button(root, text="Simpan", command=simpan).grid(row=3, column=1, padx=12, pady=12, sticky="e")
    tk.Button(root, text="Lewati (tanpa login)", command=root.destroy).grid(row=3, column=0, padx=12, pady=12, sticky="w")
    root.bind("<Return>", simpan)
    entries["email"].focus_force()
    root.mainloop()
    return result or None


def form_terminal(pkg):
    print(f"Akun uji staging yang VALID untuk {pkg} (kosongkan email untuk lewati):")
    email = input("Email / username: ").strip()
    if not email:
        return None
    return {"email": email, "password": getpass.getpass("Password (tidak tampil): ").strip()}


def minta_akun(pkg):
    """Tanya akun ke user lalu simpan. Kembalikan path file, atau None bila dilewati."""
    try:
        data = form_gui(pkg)
    except Exception:  # tanpa layar grafis / tkinter: pakai terminal
        if not sys.stdin.isatty():
            raise Gagal("form akun tidak bisa ditampilkan. Minta user menjalankan di terminalnya sendiri: "
                        f"python3 akun.py --paket {pkg}")
        data = form_terminal(pkg)
    if not data:
        return None
    if not data.get("email") or not data.get("password"):
        raise Gagal("email dan password akun uji wajib diisi. Ulangi akun.py.")
    path = akun_path(pkg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), "utf-8")
    os.chmod(path, 0o600)
    return path


def samar(email):
    name, _, domain = email.partition("@")
    return f"{name[:2]}***@{domain}" if domain else f"{email[:2]}***"


def cli(argv):
    p = argparse.ArgumentParser(prog="akun.py")
    p.add_argument("--paket", help="package app (default: sesi aktif)")
    p.add_argument("--hapus", action="store_true")
    a = p.parse_args(argv)
    pkg = a.paket or Sesi.aktif().pkg
    if a.hapus:
        akun_path(pkg).unlink(missing_ok=True)
        print(f"Akun uji {pkg} dihapus.")
        return
    path = minta_akun(pkg)
    if not path:
        print("Akun uji dilewati: testing tanpa login (edge case di layar login saja).")
        return
    print(f"Akun uji tersimpan untuk {pkg} (email {samar(json.loads(path.read_text('utf-8'))['email'])}).")


if __name__ == "__main__":
    main(cli)
