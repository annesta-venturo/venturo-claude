"""Ketik dan hapus teks di field Android (`device.py ketik`, `hapus-teks`): adb input text, ADB Keyboard untuk
emoji/non-ASCII, dan cek isi field yang fokus lewat dump UI."""
import base64
import re
import shlex
import xml.etree.ElementTree as ET

from common import Gagal, Terputus, has_control, untypeable
from layar import dump_ui
from sesi_hasil import sesi_android

CLEAR_KEYS = 500  # jumlah DEL pengosong field di Android < 13 (tanpa `input keycombination`)
# field Flutter (Android 15): Ctrl+A hanya menghapus 1 huruf, DEL ±160 ms per huruf (300 huruf = 49 detik), tetapi
# Ctrl+Backspace menghapus satu kata (sampai ±1000 huruf) dalam ±0,3 detik
KATA_PER_HURUF = 1000  # Ctrl+Backspace tambahan per 1000 huruf kata panjang
KATA_MAKS = 200  # batas Ctrl+Backspace per putaran
HAPUS_TIMEOUT = 300  # detik per putaran hapus (DEL 500 huruf Flutter ±80 detik)
RE_KATA = re.compile(r"\w+|[^\w\s]")  # perkiraan batas kata (huruf/angka, atau tanda baca) untuk Ctrl+Backspace
SDK_KEYCOMBINATION = 33  # Android 13: `input keycombination` (Ctrl+A) tersedia
KEY_MOVE_END, KEY_DEL, KEY_CTRL_LEFT, KEY_A = 123, 67, 113, 29  # keycode Android
ADB_IME_PKG = "com.android.adbkeyboard"
ADB_IME = f"{ADB_IME_PKG}/.AdbIME"
IME_POLL = 0.5  # detik antar cek keyboard sudah terikat ke field
IME_POLL_MAKS = 20  # pemakaian pertama setelah install bisa >1 detik sampai layanan keyboard terikat
IME_OK = "IME_OK"  # penanda dari HP: ADB Keyboard aktif dan teks terkirim
IME_TANPA_FOKUS = "IME_TANPA_FOKUS"  # ADB Keyboard sudah jadi keyboard aktif tapi tidak terikat ke field teks


def escape_input(text):
    """Teks untuk `input text`: spasi jadi %s, karakter shell di-escape. Ditolak (adb tidak bisa
    mengetiknya dengan benar, padahal tetap exit 0): karakter kontrol, non-ASCII, dan urutan '%s'."""
    reason = untypeable(text)
    if reason:
        raise Gagal(f"teks {reason}: adb input text tidak bisa mengetiknya; catat case ini blocked")
    special = "\\'\"&|<>;()$`*?~!#[]{}%"
    return "".join("%s" if c == " " else ("\\" + c if c in special else c) for c in text)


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
    """Ctrl+Backspace (Android 13+) lalu DEL dua kali selama field berisi; (isi akhir, putaran terakhir masih
    memendekkan teks dari belakang?). Placeholder yang muncul setelah field kosong bukan awalan teks lama."""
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
    """Keterangan hasil hapus-teks; sisa yang tidak memendek = placeholder di `text` tanpa atribut hint (sebagian HP)."""
    if sisa == "":
        return ": field kosong"
    if sisa is None:
        return " (isi field tidak bisa dicek: dump UI tidak tersedia atau tidak ada field fokus)"
    return (f" (PERINGATAN: field masih menampilkan {len(sisa)} karakter yang tidak berkurang saat dihapus: biasanya "
            "placeholder field kosong, atau field tidak bisa diedit. Cek `layar` sebelum mencatat hasil)")


def cmd_hapus_teks(_):
    """Ctrl+A + DEL (hapus_teks_cmd), lalu isi field fokus dicek lewat dump UI dan dihapus lagi (hapus_berulang).
    Masih berisi dan masih memendek = GAGAL, bukan OK; tidak memendek lagi = peringatan (placeholder)."""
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
