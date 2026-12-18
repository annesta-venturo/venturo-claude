"""Daftar elemen layar Android dari dump UI uiautomator: `device.py layar` dan cek isi field `ketik`/`hapus-teks`."""
import os
import re
import struct
import xml.etree.ElementTree as ET

from common import PNG_SIZE, Gagal, TimeoutGagal, to_int

DUMP_HP = "/sdcard/window_dump.xml"
DUMP_TIMEOUT = 8  # detik; uiautomator menunggu UI diam, layar kamera/animasi terus bergerak (bisa ±45 detik)
ENV_DUMP = "APK_EDGE_DUMP_DETIK"  # HP lambat: dump layar biasa butuh > 8 detik
RE_BOUNDS = re.compile(r"^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$")


def bermakna(node):
    """Node punya teks, content-desc, atau resource-id yang bisa dipakai menyebut elemennya."""
    return any(node.get(k) for k in ("text", "content-desc", "resource-id"))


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
        if not m or not (bermakna(n) or clickable or editable):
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
