"""Persiapan HP dan aksi dasar untuk skill apk-edge-test.

Pemakaian (dari folder kerja user; laporan ke ./hasil/, data kerja ke ~/.apk-edge-test/sesi/<app>-<tanggal>/):
  device.py cek                         cek adb, aapt, HP tersambung
  device.py setup <apk> --lingkungan staging|production [--izin-destruktif] [--timpa-app-terpasang]
                   [--akun f.json] [--hapus-versi-lama]
  device.py layar [nama]                screenshot + daftar elemen UI
  device.py tap <x> <y> | tap <n>       tap koordinat / elemen nomor n dari `layar` (tanpa '#')
  device.py ketik <teks> | ketik -- <-teks> | ketik --akun email|password
  device.py hapus-teks | back | buka
  device.py reset                       akhir sesi: setelan HP dan izin app dikembalikan seperti sebelum setup
  device.py swipe up|down|left|right | swipe <x1> <y1> <x2> <y2>
  device.py crash [--clear]             baris crash/ANR/error Flutter sejak clear terakhir
"""
import argparse
import json
import os
import re
import shlex
import struct
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from akun import samar
from common import (HASIL_DIR, SESI_DIR, Device, Gagal, Sesi, aapt_path, hp_asli_path, main, now_wib,
                    parse_badging, pick_device, pointer_path, run, slug, to_int, untypeable)

LAUNCH_WAIT = 5  # detik tunggu app selesai membuka layar pertama
CLEAR_KEYS = 500  # jumlah DEL pengosong field di Android < 13 (tanpa `input keycombination`)
SDK_KEYCOMBINATION = 33  # Android 13: `input keycombination` (Ctrl+A) tersedia
PNG_SIZE = slice(16, 24)  # lebar, tinggi di header IHDR PNG
SWIPE_MS = 300
SWIPE_FRACTION_Y, SWIPE_FRACTION_X = 0.3, 0.35  # jarak swipe relatif tinggi/lebar layar
SWIPE_COORDS = 4  # x1 y1 x2 y2
ERROR_TAIL = 300  # karakter terakhir output adb yang ditampilkan saat install gagal
STAY_ON_ALL_SOURCES = 7  # layar tetap menyala saat dicas lewat AC/USB/wireless
KEY_MOVE_END, KEY_DEL, KEY_BACK, KEY_CTRL_LEFT, KEY_A = 123, 67, 4, 113, 29  # keycode Android
DIRECTIONS = ("up", "down", "left", "right")
RE_INSTALL_FAIL = re.compile(r"Failure \[[^\]]+\]|INSTALL_[A-Z_]+")
NEED_UNINSTALL = ("INSTALL_FAILED_UPDATE_INCOMPATIBLE", "INSTALL_FAILED_VERSION_DOWNGRADE")


# ---------- setup ----------

def apk_info(apk):
    out = run([aapt_path(), "dump", "badging", str(apk)]).decode("utf-8", "replace")
    return parse_badging(out)


def install(dev, apk, pkg, hapus_lama):
    out = dev.run("install", "-r", "-g", str(apk), timeout=600, check=False).decode("utf-8", "replace")
    if "Success" in out:
        return
    reason = RE_INSTALL_FAIL.search(out)
    reason = reason.group(0) if reason else out.strip()[-ERROR_TAIL:]
    if any(k in reason for k in NEED_UNINSTALL):
        if not hapus_lama:
            raise Gagal(f"versi {pkg} di HP tidak bisa ditimpa ({reason}). Versi lama harus di-uninstall dan "
                        "datanya di HP ikut terhapus. Minta konfirmasi user, lalu ulangi dengan --hapus-versi-lama.")
        dev.run("uninstall", pkg, check=False)
        return install(dev, apk, pkg, False)
    raise Gagal(f"install APK gagal: {reason}")


def sesi_folder(info, lingkungan):
    """Satu folder per package + versi + lingkungan + tanggal: APK berlabel sama atau
    staging/production di hari yang sama tidak bercampur."""
    versi = f"-v{slug(info['versi'])}" if info["versi"] else ""
    return SESI_DIR / f"{slug(info['package'])}{versi}-{lingkungan}-{now_wib():%Y-%m-%d}"


def baca_hp_asli(path):
    """Snapshot setelan asli HP; None bila tidak ada atau rusak (mis. file terpotong)."""
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None


def simpan_hp_asli(dev):
    """Dipanggil tepat sebelum skrip mengubah setelan HP. Snapshot lama dipakai lagi hanya bila HP masih
    dalam mode uji (sesi sebelumnya belum `reset`); selain itu snapshot basi/rusak diganti setelan sekarang."""
    path = hp_asli_path(dev.serial)
    now = dev.snapshot_settings()
    if baca_hp_asli(path) and now["stay_on_while_plugged_in"] == str(STAY_ON_ALL_SOURCES):
        waktu = datetime.fromtimestamp(path.stat().st_mtime)
        print(f"Catatan: HP masih dalam mode uji dari sesi sebelumnya; `reset` akan mengembalikan setelan asli "
              f"dari snapshot {waktu:%Y-%m-%d %H:%M}.")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(now), "utf-8")
    os.replace(tmp, path)  # atomik: file tidak pernah setengah tertulis


def cek_terpasang(dev, pkg, a, baru):
    """APK production menimpa app yang sudah ada di HP = tes jalan di data asli; wajib konfirmasi user."""
    if not baru or a.lingkungan != "production" or a.timpa_app_terpasang:
        return
    if dev.shell(f"pm path {shlex.quote(pkg)}", check=False):
        raise Gagal(f"{pkg} sudah terpasang di HP dan akan ditimpa (data/login asli di HP ikut terpakai). "
                    "Minta konfirmasi user, lalu ulangi dengan --timpa-app-terpasang.")


def tulis_sesi(a, apk, info, dev):
    """Buat/lanjutkan folder sesi; setelan asli HP disimpan untuk `device.py reset`."""
    folder = sesi_folder(info, a.lingkungan)
    session = folder / "session.json"
    baru = not session.exists()
    cek_terpasang(dev, info["package"], a, baru)
    (folder / "shots").mkdir(parents=True, exist_ok=True)
    data = {"mulai": now_wib().isoformat()} if baru else json.loads(session.read_text("utf-8"))
    data.update(info, apk=str(apk), serial=dev.serial, out_dir=str(HASIL_DIR.resolve()), model=dev.shell("getprop ro.product.model"),
                android=dev.shell("getprop ro.build.version.release"), lingkungan=a.lingkungan, izin_destruktif=a.izin_destruktif)
    if a.akun:  # tanpa --akun: sesi lanjutan tetap memakai file akun sebelumnya
        akun_file = Path(a.akun).resolve()
        if not akun_file.is_file():
            raise Gagal(f"file akun uji tidak ada: {akun_file}")
        data["account_file"] = str(akun_file)
    w, h = dev.screen_size()
    data.update(width=w, height=h)
    session.write_text(json.dumps(data, indent=2, ensure_ascii=False), "utf-8")
    pointer_path().write_text(str(folder.resolve()), "utf-8")
    return Sesi(folder)


def pasang_dan_buka(dev, sesi, apk, hapus_lama):
    simpan_hp_asli(dev)
    dev.shell(f"settings put global stay_on_while_plugged_in {STAY_ON_ALL_SOURCES}; "
              "settings put global hide_error_dialogs 1", check=False)
    dev.reset_state()
    install(dev, apk, sesi.pkg, hapus_lama)
    dev.run("logcat", "-c", check=False)
    dev.launch(sesi.pkg, sesi.data["activity"])
    dev.wait(LAUNCH_WAIT)
    simpan_ukuran_layar(sesi, dev.screenshot(sesi.shot_path("000-buka")))
    sesi.log("app terpasang dan dibuka")


def cmd_setup(a):
    apk = Path(a.apk).resolve()
    if not apk.is_file():
        raise Gagal(f"file APK tidak ada: {apk}")
    info = apk_info(apk)
    dev = Device(pick_device())
    sesi = tulis_sesi(a, apk, info, dev)
    data = sesi.data
    sesi.log(f"setup {apk.name} ({a.lingkungan}) di {data['model']} ({dev.serial})")
    try:
        pasang_dan_buka(dev, sesi, apk, a.hapus_versi_lama)
    except Gagal as e:
        raise Gagal(f"{e}\nSetelan HP sudah diubah untuk tes; kembalikan dengan `device.py reset`.") from None
    print(f"Sesi: {sesi.dir}\nApp: {info['app']} ({info['package']})\nHP: {data['model']} Android "
          f"{data['android']}, layar {data['width']}x{data['height']}\nScreenshot: {sesi.shot_path('000-buka')}\n{sesi.alive_note(dev)}")
    akun = sesi.account()
    print(f"Akun uji: {samar(akun.get('email'))} (login: ketik --akun email / --akun password)" if akun
          else "Akun uji: BELUM ADA. Tanya user di chat, lalu simpan via stdin: printf '%s' '<password>' | akun.py --email .. "
               "(atau lanjut tanpa login)")
    if sesi.baca_saja:
        print("PRODUCTION BACA-SAJA: jangan tekan Simpan/Kirim/Hapus; monkey, kill, dan edge-destruktif ditolak skrip.")
    done = [k for k, v in sesi.progress().items() if v.get("selesai")]
    if done:
        print(f"Lanjutan sesi: kategori selesai = {', '.join(done)}")


# ---------- layar ----------

RE_BOUNDS = re.compile(r"^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$")


def parse_hierarchy(xml_text):
    """Elemen bermakna (teks/desc/id/clickable/editable) dari XML uiautomator."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise Gagal(f"UI hierarchy tidak valid: {e}")
    out = []
    for n in root.iter("node"):
        g = n.get
        clickable, editable = g("clickable") == "true", "EditText" in g("class", "")
        m = RE_BOUNDS.match(g("bounds", ""))
        if not m or not (g("text") or g("content-desc") or g("resource-id") or clickable or editable):
            continue
        x1, y1, x2, y2 = map(int, m.groups())
        if x2 > x1 and y2 > y1:
            out.append({"n": len(out) + 1, "text": g("text", ""), "desc": g("content-desc", ""),
                        "id": g("resource-id", ""), "class": g("class", "").rsplit(".", 1)[-1],
                        "clickable": clickable, "editable": editable, "password": g("password") == "true",
                        "x": (x1 + x2) // 2, "y": (y1 + y2) // 2})
    return out


def summary(elements):
    if not elements:
        return "(tidak ada elemen terbaca: mungkin loading, atau UI tanpa label aksesibilitas; lihat screenshot)"
    lines = []
    for e in elements:
        s = f"#{e['n']} {e['class']}"
        if e["text"] and not e["password"]:  # isi field password tidak pernah ditampilkan
            s += f" text={e['text']!r}"
        if e["desc"]:
            s += f" desc={e['desc']!r}"
        if e["id"]:
            s += f" id={e['id']}"
        s += f" ({e['x']},{e['y']})"
        s += "".join(f" {k}" for k in ("clickable", "editable", "password") if e[k])
        lines.append(s)
    return "\n".join(lines)


def simpan_ukuran_layar(sesi, png):
    """Ukuran layar yang benar-benar tampil (setelah rotasi; app terkunci portrait tetap portrait) untuk swipe."""
    sesi.data["layar_wh"] = list(struct.unpack(">II", png[PNG_SIZE]))
    sesi.save()


def cmd_layar(a):
    sesi = Sesi.aktif()
    dev = sesi.device()
    name = a.nama or f"{now_wib():%H%M%S}"
    path = sesi.shot_path(slug(name))
    simpan_ukuran_layar(sesi, dev.screenshot(path))
    xml_text = ""
    if dev.shell("uiautomator dump /sdcard/window_dump.xml", check=False).find("dumped") >= 0:
        try:
            xml_text = dev.run("exec-out", "cat", "/sdcard/window_dump.xml").decode("utf-8", "replace")
        finally:
            dev.shell("rm -f /sdcard/window_dump.xml", check=False)
    elements = parse_hierarchy(xml_text) if xml_text.strip() else []
    (sesi.dir / "ui-terakhir.json").write_text(json.dumps(elements, ensure_ascii=False), "utf-8")
    sesi.log(f"layar {path.name}")
    print(f"Screenshot: {path}\n{sesi.alive_note(dev)}\n{sesi.mask(summary(elements))}")


# ---------- aksi ----------

def escape_input(text):
    """Teks untuk `input text`: spasi jadi %s, karakter shell di-escape. Ditolak (adb tidak bisa
    mengetiknya dengan benar, padahal tetap exit 0): karakter kontrol, non-ASCII, dan urutan '%s'."""
    reason = untypeable(text)
    if reason:
        raise Gagal(f"teks {reason}: adb input text tidak bisa mengetiknya; catat case ini blocked")
    special = "\\'\"&|<>;()$`*?~!#[]{}%"
    return "".join("%s" if c == " " else ("\\" + c if c in special else c) for c in text)


def element_xy(sesi, ref):
    path = sesi.dir / "ui-terakhir.json"
    if not path.exists():
        raise Gagal("belum ada daftar elemen; jalankan `device.py layar` dulu")
    try:
        elements = json.loads(path.read_text("utf-8"))
    except ValueError:
        raise Gagal("daftar elemen rusak; jalankan `device.py layar` lagi") from None
    n = to_int(ref.lstrip("#"), "nomor elemen")
    for e in elements:
        if e["n"] == n:
            return e["x"], e["y"]
    raise Gagal(f"elemen #{n} tidak ada di layar terakhir; jalankan `device.py layar` dulu")


def act(sesi, label, shell_cmd):
    dev = sesi.device()
    dev.shell(shell_cmd)
    sesi.log(label)
    print(f"OK {sesi.mask(label)} | {sesi.alive_note(dev)}")


def cmd_tap(a):
    sesi = Sesi.aktif()
    if len(a.pos) == 1:  # `tap 3` atau `tap '#3'` (# tanpa kutip dibuang shell sebagai komentar)
        x, y = element_xy(sesi, a.pos[0])
    elif len(a.pos) == 2 and not a.pos[0].startswith("#"):
        x, y = (to_int(v, "koordinat") for v in a.pos)
    else:
        raise Gagal("pakai: tap n (elemen dari `layar`) atau tap x y")
    act(sesi, f"tap {x},{y}", f"input tap {x} {y}")


def cmd_ketik(a):
    sesi = Sesi.aktif()
    if a.akun:
        text = sesi.account().get(a.akun)
        if not isinstance(text, str) or not text:
            raise Gagal(f"field {a.akun} tidak ada/bukan teks di file akun uji (setup --akun)")
        label = f"ketik <{a.akun} akun uji>"
    else:
        text, label = a.teks, f"ketik '{a.teks}'"  # bukan repr: backslash ganda lolos dari masking password
    if not text:
        raise Gagal("teks kosong")
    act(sesi, label, f"input text {escape_input(text)}")


def hapus_teks_cmd():
    """Android 13+: Ctrl+A lalu DEL (teks sepanjang apa pun). Android lama tanpa `input keycombination`:
    DEL berulang dari akhir teks, maksimal CLEAR_KEYS karakter."""
    dels = " ".join([str(KEY_DEL)] * CLEAR_KEYS)
    return (f'if [ "$(getprop ro.build.version.sdk)" -ge {SDK_KEYCOMBINATION} ]; then '
            f"input keycombination {KEY_CTRL_LEFT} {KEY_A}; input keyevent {KEY_DEL}; "
            f"else input keyevent {KEY_MOVE_END} {dels}; fi")


def cmd_hapus_teks(_):
    act(Sesi.aktif(), "hapus-teks", hapus_teks_cmd())


def swipe_coords(direction, w, h):
    """Swipe terskala ukuran layar: 'up' = geser konten ke atas (scroll ke bawah)."""
    cx, cy = w // 2, h // 2
    dy, dx = int(h * SWIPE_FRACTION_Y), int(w * SWIPE_FRACTION_X)
    coords = ((cx, cy + dy, cx, cy - dy), (cx, cy - dy, cx, cy + dy), (cx + dx, cy, cx - dx, cy), (cx - dx, cy, cx + dx, cy))
    return dict(zip(DIRECTIONS, coords))[direction]


def cmd_swipe(a):
    sesi = Sesi.aktif()
    if len(a.args) == 1 and a.args[0] in DIRECTIONS:
        if "layar_wh" not in sesi.data:
            raise Gagal("ukuran layar belum diketahui (layar baru diputar); jalankan `device.py layar` dulu")
        w, h = sesi.data["layar_wh"]
        x1, y1, x2, y2 = swipe_coords(a.args[0], w, h)
    elif len(a.args) == SWIPE_COORDS:
        x1, y1, x2, y2 = (to_int(v, "koordinat") for v in a.args)
    else:
        raise Gagal("pakai: swipe up|down|left|right atau swipe x1 y1 x2 y2")
    act(sesi, f"swipe {x1},{y1}->{x2},{y2}", f"input swipe {x1} {y1} {x2} {y2} {SWIPE_MS}")


def cmd_back(_):
    act(Sesi.aktif(), "back", f"input keyevent {KEY_BACK}")


def cmd_buka(_):
    sesi = Sesi.aktif()
    dev = sesi.device()
    dev.launch(sesi.pkg, sesi.data.get("activity", ""))
    dev.wait()
    sesi.log("buka app")
    print(f"OK buka app | {sesi.alive_note(dev)}")


def cmd_reset(_):
    """Akhir sesi: izin yang dicabut `deny-permissions` diberikan lagi, setelan HP kembali seperti sebelum
    sesi pertama di HP ini. Izin yang diberikan otomatis saat install (-g) tidak dicabut."""
    sesi = Sesi.aktif()
    dev = sesi.device()
    dev.shell("true")  # adb putus = GAGAL di sini, sebelum daftar izin/setelan asli dibuang
    perms = sesi.grant_back(dev)
    path = hp_asli_path(dev.serial)
    asli = baca_hp_asli(path)
    if asli:
        dev.restore_settings(asli)
    else:
        dev.reset_state()
        if path.exists():
            print("Peringatan: snapshot setelan asli HP rusak; hanya rotasi/WiFi/data/mode pesawat yang dinormalkan.")
    path.unlink(missing_ok=True)
    sesi.log("reset HP (setelan awal dikembalikan)")
    print(f"OK HP direset: setelan sebelum sesi dikembalikan, {perms} izin app diberikan lagi")


def filter_crash(logcat, pkg, limit=30):
    """Baris crash/ANR milik pkg dan error Flutter dari output logcat."""
    out, fatal = [], False
    flutter = re.compile(r"Unhandled Exception|EXCEPTION CAUGHT BY|overflowed by")
    for line in logcat.splitlines():
        if "FATAL EXCEPTION" in line:
            fatal = True
            out.append(line)
        elif fatal and f"Process: {pkg}" in line:
            out.append(line)
            fatal = False
        elif f"ANR in {pkg}" in line or ("flutter" in line and flutter.search(line)):
            out.append(line)
        if len(out) >= limit:
            break
    return out


def cmd_crash(a):
    sesi = Sesi.aktif()
    dev = sesi.device()
    raw = dev.run("logcat", "-d", "-v", "time", "-b", "crash", "-b", "main", "-b", "system")
    lines = filter_crash(raw.decode("utf-8", "replace"), sesi.pkg)
    if a.clear:
        dev.run("logcat", "-c", check=False)
    print(sesi.mask("\n".join(lines)) if lines else "Tidak ada crash/ANR/error Flutter di logcat.")


def cmd_cek(_):
    print(f"aapt: {aapt_path()}")
    serial = pick_device()
    dev = Device(serial)
    print(f"adb: {dev.adb}\nHP: {dev.shell('getprop ro.product.model')} ({serial}), "
          f"layar {'x'.join(map(str, dev.screen_size()))}")


def build_parser():
    p = argparse.ArgumentParser(prog="device.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cek").set_defaults(fn=cmd_cek)
    s = sub.add_parser("setup")
    s.add_argument("apk")
    s.add_argument("--lingkungan", required=True, choices=["staging", "production"],
                   help="tanya user; production tanpa --izin-destruktif = baca-saja")
    s.add_argument("--izin-destruktif", action="store_true", help="user setuju aksi yang bisa membuat/menghapus data asli")
    s.add_argument("--timpa-app-terpasang", action="store_true")
    s.add_argument("--akun", help="file JSON {\"email\":..,\"password\":..} di luar folder hasil (default: akun.py)")
    s.add_argument("--hapus-versi-lama", action="store_true")
    s.set_defaults(fn=cmd_setup)
    s = sub.add_parser("layar")
    s.add_argument("nama", nargs="?")
    s.set_defaults(fn=cmd_layar)
    s = sub.add_parser("tap")
    s.add_argument("pos", nargs="+")
    s.set_defaults(fn=cmd_tap)
    s = sub.add_parser("ketik")
    s.add_argument("teks", nargs="?")
    s.add_argument("--akun", choices=["email", "password"])
    s.set_defaults(fn=cmd_ketik)
    s = sub.add_parser("swipe")
    s.add_argument("args", nargs="+")
    s.set_defaults(fn=cmd_swipe)
    s = sub.add_parser("crash")
    s.add_argument("--clear", action="store_true")
    s.set_defaults(fn=cmd_crash)
    for name, fn in (("hapus-teks", cmd_hapus_teks), ("back", cmd_back), ("buka", cmd_buka), ("reset", cmd_reset)):
        sub.add_parser(name).set_defaults(fn=fn)
    return p


def cli(argv):
    a = build_parser().parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main(cli)
