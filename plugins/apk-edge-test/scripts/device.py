"""Persiapan HP dan aksi dasar untuk skill apk-edge-test.

Pemakaian (dari folder kerja user; laporan ke ./hasil/, data kerja ke ~/.apk-edge-test/sesi/<app>-<tanggal>/):
  device.py cek                         cek adb, aapt, HP tersambung
  device.py setup <apk> --lingkungan staging|production [--izin-destruktif] [--timpa-app-terpasang]
                   [--akun f.json] [--hapus-versi-lama] [--uji-ulang]
                                        --uji-ulang: sesi hanya menguji ulang temuan sesi sebelumnya (build perbaikan)
  device.py layar [nama]                screenshot + daftar elemen UI (layar kamera: screenshot saja, maks ±10 detik)
  device.py tap <x> <y> | tap <n>       tap koordinat / elemen nomor n dari `layar` (tanpa '#')
  device.py tap-rekam <n> | <x> <y> [--detik 4] [--nama x]
                                        tap lalu screenshot beruntun: tangkap dialog/toast yang hilang dalam 1-2 detik
  device.py ketik <teks> | ketik -- <-teks> | ketik --akun email|password
                                        emoji/non-ASCII/'%s' lewat ADB Keyboard (keyboard HP dikembalikan sesudahnya)
  device.py pasang-keyboard <ADBKeyboard.apk>   pasang ADB Keyboard (github.com/senzhk/ADBKeyBoard) untuk ketik non-ASCII
  device.py hapus-teks | back | buka
  device.py reset                       akhir sesi: setelan HP dan izin app dikembalikan seperti sebelum setup, app ditutup
  device.py swipe up|down|left|right | swipe <x1> <y1> <x2> <y2>
  device.py crash [--clear]             baris crash/ANR/error Flutter sejak clear terakhir (crash baru juga
                                        otomatis dicek setelah tiap aksi: CRASH TERDETEKSI)
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import struct
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from akun import petunjuk_login
import regresi
from common import (ANIMATION_SETTINGS, CRASH_FILE, CRASH_MAKS_BARIS, HASIL_DIR, PLATFORM_ANDROID, PLATFORM_IOS,
                    PNG_MAGIC, PNG_SIZE, SESI_DIR, Device, Gagal, Sesi, Terputus, TimeoutGagal, aapt_path, has_control,
                    hp_asli_path, jadi_platform, lepas_pointer, main, now_wib, parse_badging, pick_device,
                    pointer_path, run, samarkan_rahasia, sesi_android, slug, to_int, untypeable)

LAUNCH_WAIT = 5  # detik tunggu app selesai membuka layar pertama
CLEAR_KEYS = 500  # jumlah DEL pengosong field di Android < 13 (tanpa `input keycombination`)
# field Flutter (Android 15): Ctrl+A hanya menghapus 1 huruf, DEL ±160 ms per huruf (300 huruf = 49 detik), tetapi
# Ctrl+Backspace menghapus satu kata (sampai ±1000 huruf) dalam ±0,3 detik
KATA_PER_HURUF = 1000  # Ctrl+Backspace tambahan per 1000 huruf kata panjang
KATA_MAKS = 200  # batas Ctrl+Backspace per putaran
HAPUS_TIMEOUT = 300  # detik per putaran hapus (DEL 500 huruf Flutter ±80 detik)
RE_KATA = re.compile(r"\w+|[^\w\s]")  # perkiraan batas kata (huruf/angka, atau tanda baca) untuk Ctrl+Backspace
SDK_KEYCOMBINATION = 33  # Android 13: `input keycombination` (Ctrl+A) tersedia
SWIPE_MS = 300
SWIPE_FRACTION_Y, SWIPE_FRACTION_X = 0.3, 0.35  # jarak swipe relatif tinggi/lebar layar
SWIPE_COORDS = 4  # x1 y1 x2 y2
ERROR_TAIL = 300  # karakter terakhir output adb yang ditampilkan saat install gagal
STAY_ON_ALL_SOURCES = 7  # layar tetap menyala saat dicas lewat AC/USB/wireless
KEY_MOVE_END, KEY_DEL, KEY_BACK, KEY_CTRL_LEFT, KEY_A, KEY_ENTER = 123, 67, 4, 113, 29, 66  # keycode Android
TAP_ULANG_MAKS = 20  # `tap --ulang`: batas tap beruntun per perintah
TAP_JEDA = 0.1  # detik antar tap beruntun: `input tap` dijalankan di background, tiap proses ±0,2-0,5 detik
REKAM_DIR_HP = "/sdcard/apk-edge-rekam"  # frame tap-rekam sementara di HP, dihapus setelah ditarik
REKAM_DETIK = 4  # lama rekam default setelah tap
REKAM_MAKS_DETIK = 15
REKAM_TIMEOUT_EXTRA = 30  # detik tambahan untuk adb di atas lama rekam
MIN_BEDA_UKURAN = 0.005  # frame disimpan bila ukuran PNG beda > 0,5% dari frame tersimpan terakhir (toast kecil ikut)
ADB_IME_PKG = "com.android.adbkeyboard"
ADB_IME = f"{ADB_IME_PKG}/.AdbIME"
IME_POLL = 0.5  # detik antar cek keyboard sudah terikat ke field
IME_POLL_MAKS = 20  # pemakaian pertama setelah install bisa >1 detik sampai layanan keyboard terikat
KEYBOARD_INSTALL_TIMEOUT = 180  # detik
IME_OK = "IME_OK"  # penanda dari HP: ADB Keyboard aktif dan teks terkirim
IME_TANPA_FOKUS = "IME_TANPA_FOKUS"  # ADB Keyboard sudah jadi keyboard aktif tapi tidak terikat ke field teks
DIRECTIONS = ("up", "down", "left", "right")
RE_INSTALL_FAIL = re.compile(r"Failure \[[^\]]+\]|INSTALL_[A-Z_]+")
NEED_UNINSTALL = ("INSTALL_FAILED_UPDATE_INCOMPATIBLE", "INSTALL_FAILED_VERSION_DOWNGRADE")
DUMP_HP = "/sdcard/window_dump.xml"
DUMP_TIMEOUT = 8  # detik; uiautomator menunggu UI diam, layar kamera/animasi terus bergerak (bisa ±45 detik)
ENV_DUMP = "APK_EDGE_DUMP_DETIK"  # HP lambat: dump layar biasa butuh > 8 detik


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


def sesi_folder(info, lingkungan, uji_ulang=False):
    """Satu folder per package + versi (+ iOS) + lingkungan + tanggal (+ mode uji ulang): APK berlabel sama,
    Android/iOS, staging/production, atau uji penuh/uji ulang di hari yang sama tidak bercampur."""
    versi = f"-v{slug(info['versi'])}" if info["versi"] else ""
    mode = f"-{regresi.UJI_ULANG}" if uji_ulang else ""
    plat = f"-{PLATFORM_IOS}" if info.get("platform") == PLATFORM_IOS else ""  # app Flutter: bundle id iOS = package Android
    return SESI_DIR / f"{slug(info['package'])}{versi}{plat}-{lingkungan}-{now_wib():%Y-%m-%d}{mode}"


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
    lama = baca_hp_asli(path)
    if lama and now["stay_on_while_plugged_in"] == str(STAY_ON_ALL_SOURCES):
        waktu = datetime.fromtimestamp(path.stat().st_mtime)
        print(f"Catatan: HP masih dalam mode uji dari sesi sebelumnya; `reset` akan mengembalikan setelan asli "
              f"dari snapshot {waktu:%Y-%m-%d %H:%M}.")
        now = {**now, **lama}  # snapshot versi lama tanpa key baru (keyboard): pakai nilai sekarang untuk key itu
        if now == lama:
            return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(now), "utf-8")
    os.replace(tmp, path)  # atomik: file tidak pernah setengah tertulis


def cek_terpasang(dev, pkg, a, baru):
    """APK production menimpa app yang sudah ada di HP = tes jalan di data asli; wajib konfirmasi user."""
    if not baru or a.lingkungan != "production" or a.timpa_app_terpasang:
        return
    if dev.terpasang(pkg):
        raise Gagal(f"{pkg} sudah terpasang di HP dan akan ditimpa (data/login asli di HP ikut terpakai). "
                    "Minta konfirmasi user, lalu ulangi dengan --timpa-app-terpasang.")


def tulis_sesi(a, apk, info, dev, folder=None):
    """Buat/lanjutkan folder sesi (Android dan iOS: dev cukup punya serial, info(), terpasang()). `folder` dari
    pemanggil yang sudah menghitungnya (ios.py menaruh .app di sana): tanggal tidak bergeser lewat tengah malam."""
    folder = folder or sesi_folder(info, a.lingkungan, a.uji_ulang)
    session = folder / "session.json"
    baru = not session.exists()
    cek_terpasang(dev, info["package"], a, baru)
    (folder / "shots").mkdir(parents=True, exist_ok=True)
    data = {"mulai": now_wib().isoformat()} if baru else json.loads(session.read_text("utf-8"))
    data.update(info, apk=str(apk), serial=dev.serial, out_dir=str(HASIL_DIR.resolve()), lingkungan=a.lingkungan,
                izin_destruktif=a.izin_destruktif, **dev.info())
    if a.akun:  # tanpa --akun: sesi lanjutan tetap memakai file akun sebelumnya
        akun_file = Path(a.akun).resolve()
        if not akun_file.is_file():
            raise Gagal(f"file akun uji tidak ada: {akun_file}")
        data["account_file"] = str(akun_file)
    if a.uji_ulang:  # Gagal sebelum session.json ditulis: sesi kosong tidak jadi "sesi sebelumnya"
        prev, temuan = regresi.temuan_uji_ulang(info, data["mulai"], folder, lingkungan=a.lingkungan)
        data.update(mode=regresi.UJI_ULANG, uji_ulang={"dari": prev.dir.name, "temuan": [f.get("kode") for f in temuan]})
    session.write_text(json.dumps(data, indent=2, ensure_ascii=False), "utf-8")
    pointer_path(info.get("platform")).write_text(str(folder.resolve()), "utf-8")
    return Sesi(folder)


def mode_uji_cmd():
    """Setelan HP selama sesi (dikembalikan `reset` dari snapshot simpan_hp_asli): layar tetap menyala, dialog error
    sistem disembunyikan, animasi mati (carousel/transisi tidak membuat dump UI `layar` menunggu idle terus)."""
    animasi = "".join(f"settings put {ns} {key} 0; " for ns, key in ANIMATION_SETTINGS)
    return (f"{animasi}settings put global stay_on_while_plugged_in {STAY_ON_ALL_SOURCES}; "
            "settings put global hide_error_dialogs 1")


def pasang_dan_buka(dev, sesi, apk, hapus_lama):
    simpan_hp_asli(dev)
    dev.shell(mode_uji_cmd(), check=False)
    dev.reset_state()
    install(dev, apk, sesi.pkg, hapus_lama)
    dev.run("logcat", "-c", check=False)
    for key in ("crash_sampai", "crash_sidik"):  # logcat baru dikosongkan: penanda cek crash mulai dari awal
        sesi.data.pop(key, None)
    sesi.save()
    (sesi.dir / CRASH_FILE).unlink(missing_ok=True)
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
    sesi.jeda(sesi.aktivitas_terakhir())  # sesi dilanjutkan: kategori berjalan dijeda sejak aksi terakhir sebelum log ini
    sesi.log(f"setup {apk.name} ({a.lingkungan}) di {data['model']} ({dev.serial})")
    try:
        pasang_dan_buka(dev, sesi, apk, a.hapus_versi_lama)
    except Gagal as e:
        raise Gagal(f"{e}\nSetelan HP sudah diubah untuk tes; kembalikan dengan `device.py reset`.") from None
    print(f"Sesi: {sesi.dir}\nApp: {info['app']} ({info['package']})\nHP: {data['model']} Android "
          f"{data['android']}, layar {data['width']}x{data['height']}\nScreenshot: {sesi.shot_path('000-buka')}\n{sesi.alive_note(dev)}")
    cetak_akun_dan_lanjutan(sesi)


def cetak_akun_dan_lanjutan(sesi):
    """Bagian akhir output setup (Android dan iOS): akun uji, mode baca-saja, kategori yang dilanjutkan, uji ulang."""
    akun = sesi.account()
    print(f"Akun uji: {petunjuk_login(akun)}" if akun
          else "Akun uji: BELUM ADA. Tanya user di chat, lalu simpan via stdin: printf '%s' '<password>' | akun.py --email .. "
               "(login Google: akun.py --google <email>; atau lanjut tanpa login)")
    if sesi.baca_saja:
        print("PRODUCTION BACA-SAJA: jangan tekan Simpan/Kirim/Hapus; monkey, kill, dan edge-destruktif ditolak skrip.")
    done = [k for k, v in sesi.progress().items() if v.get("selesai")]
    if done:
        print(f"Lanjutan sesi: kategori selesai = {', '.join(done)}")
    for k in sesi.berjalan():
        print(f"Kategori {k} belum selesai: lanjutkan dengan record.py lanjut {k} (bukan mulai)")
    print(sesi.mask(catatan_mode(sesi)))


def catatan_mode(sesi):
    """Mode uji ulang: daftar temuan lama + langkahnya; mode penuh: temuan sesi sebelumnya untuk diuji ulang dulu."""
    if sesi.data.get("mode") != regresi.UJI_ULANG:
        return regresi.catatan_setup(sesi)
    asal = SESI_DIR / sesi.data["uji_ulang"]["dari"]  # sesi asal yang dicatat saat setup, bukan sesi terbaru
    if not (asal / "session.json").exists():
        raise Gagal(f"MODE UJI ULANG: sesi asal temuan ({asal.name}) tidak ditemukan lagi")
    prev = Sesi(asal)
    kode = set(sesi.data["uji_ulang"]["temuan"])
    return regresi.catatan_uji_ulang(prev, [f for f in prev.read_jsonl("findings.jsonl") if f.get("kode") in kode])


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


def batas_dump():
    """Batas waktu uiautomator dump (detik): DUMP_TIMEOUT, atau env APK_EDGE_DUMP_DETIK untuk HP lambat."""
    detik = to_int(os.environ.get(ENV_DUMP) or DUMP_TIMEOUT, ENV_DUMP)
    if detik < 1:
        raise Gagal(f"{ENV_DUMP} minimal 1 detik")
    return detik


def tanpa_elemen():
    return (f"(daftar elemen tidak tersedia: dump UI lewat {batas_dump()} detik karena app terus menggerakkan layarnya "
            "sendiri walau animasi HP sudah dimatikan, mis. carousel/banner auto-slide, preview kamera/scan QR, atau "
            "HP lambat. Pakai screenshot + koordinat `tap x y`. "
            f"Layar diam yang selalu begini: set env {ENV_DUMP} lebih besar)")


def dump_ui(dev):
    """XML hierarchy UI; None bila uiautomator lewat DUMP_TIMEOUT (proses di HP dihentikan agar `layar` berikutnya
    tidak bertabrakan). HP terputus tetap GAGAL."""
    try:
        out = dev.shell(f"uiautomator dump {DUMP_HP}", timeout=batas_dump(), check=False)
    except TimeoutGagal:
        # Launcher mengganti nama prosesnya jadi "uiautomator" (setArgV0) tak lama setelah mulai: -x untuk itu,
        # -f untuk proses yang belum sempat berganti nama ([c] = pola tidak cocok dengan shell ini sendiri)
        try:
            dev.shell(f"pkill -x uiautomator; pkill -f '[c]ommands.uiautomator.Launcher'; rm -f {DUMP_HP}",
                      timeout=batas_dump(), check=False)
        except TimeoutGagal:  # HP sangat lambat: tetap kembalikan screenshot saja, bukan GAGAL
            pass
        return None
    if "dumped" not in out:
        return ""
    try:
        return dev.run("exec-out", "cat", DUMP_HP).decode("utf-8", "replace")
    finally:
        dev.shell(f"rm -f {DUMP_HP}", check=False)


def cmd_layar(a):
    batas_dump()  # env batas dump salah: GAGAL sebelum screenshot diambil
    sesi = sesi_android()
    dev = sesi.device()
    name = a.nama or f"{now_wib():%H%M%S}"
    path = sesi.shot_path(slug(name))
    simpan_ukuran_layar(sesi, dev.screenshot(path))
    xml_text = dump_ui(dev)
    elements = parse_hierarchy(xml_text) if xml_text and xml_text.strip() else []
    (sesi.dir / "ui-terakhir.json").write_text(json.dumps(elements, ensure_ascii=False), "utf-8")
    sesi.log(f"layar {path.name}" + (" (tanpa daftar elemen: dump lewat batas waktu)" if xml_text is None else ""))
    daftar = tanpa_elemen() if xml_text is None else summary(elements)
    print(f"Screenshot: {path}\n{sesi.alive_note(dev)}\n{sesi.mask(daftar)}")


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
        raise Gagal("belum ada daftar elemen; jalankan `layar` dulu")
    try:
        elements = json.loads(path.read_text("utf-8"))
    except ValueError:
        raise Gagal("daftar elemen rusak; jalankan `layar` lagi") from None
    n = to_int(ref.lstrip("#"), "nomor elemen")
    for e in elements:
        if e["n"] == n:
            return e["x"], e["y"]
    raise Gagal(f"elemen #{n} tidak ada di layar terakhir; jalankan `layar` dulu")


def act(sesi, label, shell_cmd):
    dev = sesi.device()
    dev.shell(shell_cmd)
    sesi.log(label)
    print(f"OK {sesi.mask(label)} | {sesi.alive_note(dev)}")


def posisi_tap(sesi, pos):
    if len(pos) == 1:  # `tap 3` atau `tap '#3'` (# tanpa kutip dibuang shell sebagai komentar)
        return element_xy(sesi, pos[0])
    if len(pos) == 2 and not pos[0].startswith("#"):
        return tuple(to_int(v, "koordinat") for v in pos)
    raise Gagal("pakai: tap n (elemen dari `layar`) atau tap x y")


def tap_ulang_cmd(x, y, n):
    """n tap beruntun dalam satu perintah shell di HP: tiap `input tap` jalan di background berjarak TAP_JEDA, jadi
    tidak menunggu proses sebelumnya selesai (5 tap < 1 detik); `wait` menunggu semuanya terkirim."""
    return f"i=0; while [ $i -lt {n} ]; do input tap {x} {y} & sleep {TAP_JEDA}; i=$((i+1)); done; wait"


def cmd_tap(a):
    sesi = sesi_android()
    x, y = posisi_tap(sesi, a.pos)
    if not 1 <= a.ulang <= TAP_ULANG_MAKS:
        raise Gagal(f"--ulang harus 1-{TAP_ULANG_MAKS}")
    if a.ulang == 1:
        act(sesi, f"tap {x},{y}", f"input tap {x} {y}")
    else:
        act(sesi, f"tap {x},{y} {a.ulang}x beruntun", tap_ulang_cmd(x, y, a.ulang))


def cmd_enter(_):
    """Tombol Enter/Search keyboard: submit field (mis. pencarian) tanpa tombol di layar."""
    act(sesi_android(), "enter", f"input keyevent {KEY_ENTER}")


def rekam_cmd(x, y, detik):
    """Satu perintah shell di HP: tap lalu screencap ke file secepat HP mampu (±0,3-1 detik per frame, tanpa
    uiautomator dump dan tanpa kirim PNG lewat USB tiap frame) selama `detik`."""
    d = REKAM_DIR_HP
    return (f"rm -rf {d}; mkdir -p {d}; input tap {x} {y}; end=$(( $(date +%s) + {detik} )); i=0; "
            f'while [ "$(date +%s)" -lt "$end" ]; do screencap -p {d}/f$(printf %03d $i).png || break; i=$((i+1)); done')


def pilih_frame(sizes):
    """Indeks frame yang disimpan: frame pertama, tiap frame yang ukurannya beda > MIN_BEDA_UKURAN dari frame
    tersimpan terakhir (dialog/toast muncul atau hilang mengubah ukuran PNG), dan frame terakhir (keadaan akhir)."""
    keep = []
    for i, size in enumerate(sizes):
        last = sizes[keep[-1]] if keep else 0
        if not keep or abs(size - last) > MIN_BEDA_UKURAN * max(last, 1):
            keep.append(i)
    if sizes and keep[-1] != len(sizes) - 1:
        keep.append(len(sizes) - 1)
    return keep


def tarik_frame(dev, sesi, nama):
    """Tarik frame dari HP, simpan yang berbeda ke shots/<nama>-NN.png; frame di HP dihapus."""
    with tempfile.TemporaryDirectory(prefix="apk-edge-rekam-") as tmp:
        try:
            dev.run("pull", f"{REKAM_DIR_HP}/.", tmp)
        except Gagal:
            pass  # folder kosong (screencap gagal/FLAG_SECURE): dilaporkan sebagai 0 frame
        finally:
            dev.shell(f"rm -rf {REKAM_DIR_HP}", check=False)
        frames = sorted(p for p in Path(tmp).rglob("f*.png") if p.read_bytes().startswith(PNG_MAGIC))
        for basi in sesi.shot_path(nama).parent.glob(f"{nama}-[0-9][0-9].png"):
            basi.unlink()  # rekam ulang dengan nama sama: frame lama tidak ikut jadi bukti
        out = []
        for n, i in enumerate(pilih_frame([f.stat().st_size for f in frames]), 1):
            dst = sesi.shot_path(f"{nama}-{n:02d}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(frames[i].read_bytes())
            out.append(dst)
    return out, len(frames)


def cmd_tap_rekam(a):
    sesi = sesi_android()
    x, y = posisi_tap(sesi, a.pos)
    if not 1 <= a.detik <= REKAM_MAKS_DETIK:
        raise Gagal(f"--detik harus 1-{REKAM_MAKS_DETIK}")
    dev = sesi.device()
    try:
        dev.shell(rekam_cmd(x, y, a.detik), timeout=a.detik + REKAM_TIMEOUT_EXTRA)
    except Gagal:
        dev.shell(f"rm -rf {REKAM_DIR_HP}", check=False)  # frame (bisa berisi data layar) tidak tertinggal di HP
        raise
    shots, total = tarik_frame(dev, sesi, slug(a.nama or f"rekam-{now_wib():%H%M%S}"))
    sesi.log(f"tap-rekam {x},{y} {a.detik} detik: {len(shots)} dari {total} frame")
    lines = "".join(f"\n  {p}" for p in shots) or "\n  (tidak ada frame: screencap di HP gagal)"
    print(f"OK tap {x},{y} lalu rekam {a.detik} detik: {len(shots)} frame berbeda dari {total} | {sesi.alive_note(dev)}"
          f"{lines}\nPakai sebagai bukti: record.py temuan ... --shot <path>")


def teks_ketik(sesi, a):
    """(teks, label log) dari argumen `ketik`: teks biasa atau field akun uji (password tidak masuk label)."""
    if a.akun:
        text = sesi.account().get(a.akun)
        if not isinstance(text, str) or not text:
            raise Gagal(f"field {a.akun} tidak ada/bukan teks di file akun uji (setup --akun)")
        return text, f"ketik <{a.akun} akun uji>"
    if not a.teks:
        raise Gagal("teks kosong")
    return a.teks, f"ketik '{a.teks}'"  # bukan repr: backslash ganda lolos dari masking password


def cmd_ketik(a):
    sesi = sesi_android()
    text, label = teks_ketik(sesi, a)
    if perlu_ime(text):
        ketik_ime(sesi, label, text)
        return
    dev = sesi.device()
    dev.shell(f"input text {escape_input(text)}")
    sesi.log(label)
    print(f"OK {sesi.mask(label)}{cek_ketik(dev, text)} | {sesi.alive_note(dev)}")


def perlu_ime(text):
    """Emoji/non-ASCII dan urutan '%s' tidak bisa lewat `adb input text`; dikirim lewat ADB Keyboard."""
    return not text.isascii() or "%s" in text


def ketik_ime_cmd(text, kembali):
    """Aktifkan ADB Keyboard, tunggu sampai layanannya terikat ke field (setelan default_input_method sudah
    berubah sebelum itu, jadi broadcast terlalu cepat hilang diam-diam), kirim teks (base64: aman dari quoting
    shell) dan cetak IME_OK, lalu kembali ke keyboard `kembali`."""
    b64 = base64.b64encode(text.encode("utf-8")).decode()
    back = f"; ime set {shlex.quote(kembali)} >/dev/null" if kembali else ""
    terikat = f'dumpsys input_method | grep "mCurId={ADB_IME} " | grep -q "mBoundToMethod=true"'
    return (f"ime enable {ADB_IME} >/dev/null; ime set {ADB_IME} >/dev/null; i=0; "
            f"until {terikat} || [ $i -ge {IME_POLL_MAKS} ]; do sleep {IME_POLL}; i=$((i+1)); done; "
            f"if {terikat}; then am broadcast -a ADB_INPUT_B64 --es msg {b64} >/dev/null && echo {IME_OK}; "
            f"elif [ \"$(settings get secure default_input_method)\" = {shlex.quote(ADB_IME)} ]; then "
            f"echo {IME_TANPA_FOKUS}; fi{back}")


def bisa_utf8(text):
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:  # surrogate tunggal dari argv berbyte rusak
        return False
    return True


def ketik_ime(sesi, label, text):
    if has_control(text) or not text.isprintable() and not bisa_utf8(text):
        raise Gagal("teks berisi karakter kontrol/byte rusak: tidak bisa diketik; catat case ini blocked")
    dev = sesi.device()
    if f"package:{ADB_IME_PKG}" not in dev.shell(f"pm list packages {ADB_IME_PKG}", check=False).split():
        raise Gagal("emoji/non-ASCII butuh ADB Keyboard di HP: unduh ADBKeyboard.apk dari "
                    "github.com/senzhk/ADBKeyBoard/releases (tanya user dulu), lalu `device.py pasang-keyboard <apk>`. "
                    "Tanpa itu catat case ini blocked")
    asli = dev.shell("settings get secure default_input_method")
    out = dev.shell(ketik_ime_cmd(text, "" if asli in ("null", ADB_IME) else asli))
    if IME_TANPA_FOKUS in out.split():
        raise Gagal("ADB Keyboard sudah aktif tapi tidak terikat ke field teks: belum ada field yang fokus (tap field "
                    "dulu lalu ulangi ketik) atau format dumpsys HP ini berbeda. Bila tetap gagal, catat case ini blocked")
    if IME_OK not in out.split():
        raise Gagal("ADB Keyboard tidak bisa diaktifkan (diblokir HP/kebijakan?); teks tidak terketik. Catat case ini blocked")
    sesi.log(f"{label} (ADB Keyboard)")
    print(f"OK {sesi.mask(label)} (ADB Keyboard){cek_ketik(dev, text)} | {sesi.alive_note(dev)}")


def cmd_pasang_keyboard(a):
    """Pasang ADB Keyboard untuk `ketik` non-ASCII. Keyboard default HP dikembalikan tiap ketikan dan saat `reset`;
    app ADB Keyboard tetap terpasang (hapus manual bila tidak dipakai lagi)."""
    apk = Path(a.apk).resolve()
    if not apk.is_file() or apk_info(apk)["package"] != ADB_IME_PKG:
        raise Gagal(f"bukan APK ADB Keyboard ({ADB_IME_PKG}): {apk}")
    sha = hashlib.sha256(apk.read_bytes()).hexdigest()
    sesi = sesi_android()
    # -r ke ADB Keyboard yang sudah terpasang dengan penanda tangan lain ditolak Android (UPDATE_INCOMPATIBLE)
    sesi.device().run("install", "-r", str(apk), timeout=KEYBOARD_INSTALL_TIMEOUT)
    sesi.log(f"pasang ADB Keyboard sha256={sha}")
    print(f"OK ADB Keyboard terpasang (sha256 {sha}; cocokkan dengan rilis resmi bila perlu); "
          "`ketik` emoji/non-ASCII sekarang bisa dipakai")


def cek_sdk_kombinasi():
    """Tes shell: Android 13+ (SDK_KEYCOMBINATION) yang punya `input keycombination`."""
    return f'[ "$(getprop ro.build.version.sdk)" -ge {SDK_KEYCOMBINATION} ]'


def hapus_teks_cmd():
    """Android 13+: Ctrl+A lalu DEL (teks sepanjang apa pun). Android lama tanpa `input keycombination`:
    DEL berulang dari akhir teks, maksimal CLEAR_KEYS karakter."""
    dels = " ".join([str(KEY_DEL)] * CLEAR_KEYS)
    return (f"if {cek_sdk_kombinasi()}; then "
            f"input keycombination {KEY_CTRL_LEFT} {KEY_A}; input keyevent {KEY_DEL}; "
            f"else input keyevent {KEY_MOVE_END} {dels}; fi")


def field_fokus(dev):
    """Atribut node field teks yang fokus menurut dump UI; None bila tidak bisa dicek (dump lewat batas waktu/gagal,
    atau tidak ada field fokus)."""
    xml_text = dump_ui(dev)
    if not xml_text:
        return None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    return next((n.attrib for n in root.iter("node")
                 if n.get("focused") == "true" and "EditText" in n.get("class", "")), None)


def teks_fokus(dev):
    """Isi field fokus ('' bila kosong atau hanya hint); None bila tidak bisa dicek."""
    node = field_fokus(dev)
    if node is None:
        return None
    teks = node.get("text", "")
    return "" if teks == node.get("hint") else teks


def urut_di(teks, isi):
    """Semua karakter `teks` ada di `isi` dengan urutan sama (karakter mask boleh disisipkan: 0812-3456-789)."""
    sisa = iter(isi)
    return all(c in sisa for c in teks)


def cek_ketik(dev, text):
    """Peringatan bila isi field fokus setelah `ketik` tidak memuat teks yang diketik; '' bila cocok atau tidak bisa
    dicek (field password/dump tidak tersedia). Field bermask (0812-3456-789, Rp 1.000.000) cocok bila teks yang
    diketik ada berurutan di isinya; karakter yang dibuang app (`-500` jadi `500`) tetap PERINGATAN. Panjang saja yang disebut: isi field bisa rahasia."""
    try:
        node = field_fokus(dev)
    except Terputus:
        raise
    except Gagal:  # teks sudah terketik: dump gagal tidak boleh membuat `ketik` diulang (teks dobel)
        return ""
    isi = node.get("text", "") if node is not None else ""
    if node is None or node.get("password") == "true" or urut_di(text, isi):
        return ""
    return (f"\nPERINGATAN: isi field tidak sama dengan teks yang diketik (field {len(isi)} karakter, "
            f"diketik {len(text)}): sebagian tidak terkirim atau dibatasi app. Cek `layar` sebelum mencatat hasil")


def hapus_kata_cmd(sisa):
    """Ctrl+Backspace dari akhir field sebanyak perkiraan jumlah kata `sisa` (berlebih aman: field kosong tidak berubah)."""
    n = min(KATA_MAKS, len(RE_KATA.findall(sisa)) + len(sisa) // KATA_PER_HURUF + 1)
    return (f"input keyevent {KEY_MOVE_END}; i=0; while [ $i -lt {n} ]; do "
            f"input keycombination {KEY_CTRL_LEFT} {KEY_DEL}; i=$((i+1)); done")


def hapus_del_cmd(sisa):
    """DEL sepanjang sisa teks dari akhir field (cadangan bila Ctrl+Backspace tidak didukung field)."""
    return f"input keyevent {KEY_MOVE_END} " + " ".join([str(KEY_DEL)] * min(len(sisa), CLEAR_KEYS))


def hapus_berulang(dev, sisa):
    """Putaran Ctrl+Backspace (Android 13+) lalu DEL dua kali selama field masih berisi; (isi field sesudahnya,
    putaran terakhir masih memendekkan teks dari belakang?). Teks yang benar-benar tersisa tetap awalan teks
    sebelumnya; placeholder yang muncul setelah field kosong bukan, jadi tidak dihitung berkurang."""
    kombinasi = dev.shell(f"{cek_sdk_kombinasi()} && echo YA", check=False) == "YA"
    berkurang = False
    for putaran in (hapus_kata_cmd, hapus_del_cmd, hapus_del_cmd)[not kombinasi:]:
        if not sisa:
            break
        dev.shell(putaran(sisa), timeout=HAPUS_TIMEOUT)
        sebelum, sisa = sisa, teks_fokus(dev)
        berkurang = bool(sisa) and len(sisa) < len(sebelum) and sebelum.startswith(sisa)
    return sisa, berkurang


def catatan_hapus(sisa):
    """Keterangan hasil hapus-teks. Teks yang tidak berkurang sama sekali biasanya placeholder field kosong: dump UI
    sebagian Android menaruhnya di `text` tanpa atribut hint (teks_fokus tidak bisa membedakannya)."""
    if sisa == "":
        return ": field kosong"
    if sisa is None:
        return " (isi field tidak bisa dicek: dump UI tidak tersedia atau tidak ada field fokus)"
    return (f" (PERINGATAN: field masih menampilkan {len(sisa)} karakter yang tidak berkurang saat dihapus: biasanya "
            "placeholder field kosong, atau field tidak bisa diedit. Cek `layar` sebelum mencatat hasil)")


def cmd_hapus_teks(_):
    """Ctrl+A + DEL (hapus_teks_cmd), lalu isi field fokus dicek lewat dump UI: masih berisi = Ctrl+Backspace per kata
    (Android 13+; Android lama tanpa `input keycombination` langsung ke DEL), lalu DEL sepanjang sisa teks. Tetap
    berisi dan putaran terakhir masih mengurangi isi = GAGAL, bukan OK; tidak berkurang lagi = peringatan
    (placeholder)."""
    sesi = sesi_android()
    dev = sesi.device()
    dev.shell(hapus_teks_cmd(), timeout=HAPUS_TIMEOUT)
    sisa, berkurang = hapus_berulang(dev, teks_fokus(dev))
    if sisa and berkurang:  # panjang saja: isi field bisa password
        raise Gagal(f"hapus-teks: field masih berisi {len(sisa)} karakter setelah dihapus berulang; isi lama akan ikut "
                    "terkirim. Catat case ini blocked")
    catatan = catatan_hapus(sisa)
    sesi.log("hapus-teks" + catatan)
    print(f"OK hapus-teks{catatan} | {sesi.alive_note(dev)}")


def swipe_coords(direction, w, h):
    """Swipe terskala ukuran layar: 'up' = geser konten ke atas (scroll ke bawah)."""
    cx, cy = w // 2, h // 2
    dy, dx = int(h * SWIPE_FRACTION_Y), int(w * SWIPE_FRACTION_X)
    coords = ((cx, cy + dy, cx, cy - dy), (cx, cy - dy, cx, cy + dy), (cx + dx, cy, cx - dx, cy), (cx - dx, cy, cx + dx, cy))
    return dict(zip(DIRECTIONS, coords))[direction]


def koordinat_swipe(sesi, args):
    """x1, y1, x2, y2 dari `swipe up|down|left|right` (terskala ukuran layar terakhir) atau `swipe x1 y1 x2 y2`."""
    if len(args) == 1 and args[0] in DIRECTIONS:
        if "layar_wh" not in sesi.data:
            raise Gagal("ukuran layar belum diketahui (layar baru diputar); jalankan `layar` dulu")
        w, h = sesi.data["layar_wh"]
        return swipe_coords(args[0], w, h)
    if len(args) == SWIPE_COORDS:
        return tuple(to_int(v, "koordinat") for v in args)
    raise Gagal("pakai: swipe up|down|left|right atau swipe x1 y1 x2 y2")


def cmd_swipe(a):
    sesi = sesi_android()
    x1, y1, x2, y2 = koordinat_swipe(sesi, a.args)
    act(sesi, f"swipe {x1},{y1}->{x2},{y2}", f"input swipe {x1} {y1} {x2} {y2} {SWIPE_MS}")


def cmd_back(_):
    act(sesi_android(), "back", f"input keyevent {KEY_BACK}")


def cmd_buka(_):
    sesi = sesi_android()
    dev = sesi.device()
    dev.launch(sesi.pkg, sesi.data.get("activity", ""))
    dev.wait()
    sesi.log("buka app")
    print(f"OK buka app | {sesi.alive_note(dev)}")


def cmd_reset(_):
    """Akhir sesi: izin yang dicabut `deny-permissions` diberikan lagi, setelan HP kembali seperti sebelum
    sesi pertama di HP ini, app yang diuji ditutup (force-stop, tidak di-uninstall). Izin yang diberikan
    otomatis saat install (-g) tidak dicabut."""
    sesi = sesi_android()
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
    # sebelum snapshot dihapus: HP putus di sini = reset bisa diulang dengan snapshot yang sama
    dev.shell(f"am force-stop {shlex.quote(sesi.pkg)}", check=False)  # kamera/flash app tidak menyala terus; tidak di-uninstall
    path.unlink(missing_ok=True)
    sesi.log("reset HP (setelan awal dikembalikan, app ditutup)")
    lepas_pointer(sesi)  # sesi selesai: tidak lagi dianggap aktif (laporan: report.py --sesi)
    print(f"OK HP direset: setelan sebelum sesi dikembalikan, {perms} izin app diberikan lagi, app {sesi.pkg} ditutup")


def cmd_crash(a):
    sesi = sesi_android()
    dev = sesi.device()
    lines = dev.crash_lines(sesi.pkg)[-CRASH_MAKS_BARIS:]
    if a.clear:
        dev.run("logcat", "-c", check=False)
    print(sesi.mask(samarkan_rahasia("\n".join(lines))) if lines else "Tidak ada crash/ANR/error Flutter di logcat.")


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
    s.add_argument("--uji-ulang", action="store_true", help="hanya uji ulang temuan sesi sebelumnya (build perbaikan)")
    s.set_defaults(fn=cmd_setup)
    s = sub.add_parser("layar")
    s.add_argument("nama", nargs="?")
    s.set_defaults(fn=cmd_layar)
    s = sub.add_parser("tap")
    s.add_argument("pos", nargs="+")
    s.add_argument("--ulang", type=int, default=1, help=f"tap beruntun di titik yang sama (maks {TAP_ULANG_MAKS})")
    s.set_defaults(fn=cmd_tap)
    s = sub.add_parser("tap-rekam")
    s.add_argument("pos", nargs="+")
    s.add_argument("--detik", type=int, default=REKAM_DETIK)
    s.add_argument("--nama")
    s.set_defaults(fn=cmd_tap_rekam)
    s = sub.add_parser("ketik")
    s.add_argument("teks", nargs="?")
    s.add_argument("--akun", choices=["email", "password"])
    s.set_defaults(fn=cmd_ketik)
    s = sub.add_parser("pasang-keyboard")
    s.add_argument("apk")
    s.set_defaults(fn=cmd_pasang_keyboard)
    s = sub.add_parser("swipe")
    s.add_argument("args", nargs="+")
    s.set_defaults(fn=cmd_swipe)
    s = sub.add_parser("crash")
    s.add_argument("--clear", action="store_true")
    s.set_defaults(fn=cmd_crash)
    for name, fn in (("hapus-teks", cmd_hapus_teks), ("enter", cmd_enter), ("back", cmd_back), ("buka", cmd_buka),
                     ("reset", cmd_reset)):
        sub.add_parser(name).set_defaults(fn=fn)
    return p


def cli(argv):
    a = build_parser().parse_args(argv)
    jadi_platform(PLATFORM_ANDROID)
    a.fn(a)


if __name__ == "__main__":
    main(cli)
