"""Daftar elemen layar iOS Simulator dari output AXe describe-ui / idb describe-all (format layar.summary)."""
import json
import re

from common import Gagal

RE_ANGKA = re.compile(r"-?\d+(?:\.\d+)?")
FRAME_KEYS = ("x", "y", "width", "height")
ROOT = "Application"  # node seluruh layar di describe-ui/describe-all
EDITABLE = {"TextField", "SecureTextField", "TextView", "SearchField"}
CLICKABLE = EDITABLE | {"Button", "Link", "Cell", "Switch", "Tab", "Slider", "MenuItem"}
SECURE = "SecureTextField"


def simpul(data):
    """Semua node ber-frame dari output describe-ui (AXe: pohon children) / describe-all (idb: daftar)."""
    if isinstance(data, list):
        for d in data:
            yield from simpul(d)
    elif isinstance(data, dict):
        if "frame" in data:
            yield data
        yield from simpul(data.get("children") or [])


def bingkai(frame):
    """[x, y, lebar, tinggi] dari frame dict atau string '{{x, y}, {w, h}}'; None bila tidak terbaca."""
    if isinstance(frame, dict):
        return [float(frame.get(k) or 0) for k in FRAME_KEYS]
    nums = RE_ANGKA.findall(str(frame or ""))
    return [float(n) for n in nums[:len(FRAME_KEYS)]] if len(nums) >= len(FRAME_KEYS) else None


def baca_json_ui(out):
    try:
        return json.loads(out)
    except ValueError:  # sebagian versi idb: satu objek JSON per baris
        pass
    rows = []
    for line in out.splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue  # baris log/peringatan tool
    if out.strip() and not rows:
        raise Gagal(f"daftar elemen dari AXe/idb tidak terbaca: {out.strip()[:200]}")
    return rows


def pusat(frame):
    """Titik tengah (x, y) frame berukuran; None bila frame tidak terbaca atau kosong."""
    f = bingkai(frame)
    if not f:
        return None
    x, y, w, h = f
    return (int(x + w / 2), int(y + h / 2)) if w > 0 and h > 0 else None


def elemen(node, n):
    """Node aksesibilitas -> elemen format layar.summary; None bila tidak bermakna atau tanpa ukuran."""
    jenis = str(node.get("type") or node.get("role") or "")
    teks = {k: str(node.get(ax) or "") for k, ax in (("text", "AXValue"), ("desc", "AXLabel"), ("id", "AXUniqueId"))}
    xy = pusat(node.get("frame"))
    if not xy or not (any(teks.values()) or jenis in CLICKABLE):
        return None
    return {"n": n, **teks, "class": jenis, "clickable": jenis in CLICKABLE, "editable": jenis in EDITABLE,
            "password": jenis == SECURE, "x": xy[0], "y": xy[1]}


def ukuran_layar(nodes):
    """[lebar, tinggi] dalam point dari node Application; tanpa node itu (versi AXe/idb lain) dari tepi kanan-bawah
    terjauh semua frame; None bila tidak ada frame sama sekali."""
    root = next((bingkai(n.get("frame")) for n in nodes if n.get("type") == ROOT), None)
    ukuran = [int(v) for v in root[2:]] if root else tepi_terjauh(nodes)
    return ukuran if ukuran and min(ukuran) > 0 else None  # frame kosong/0: swipe tidak memakai ukuran (0, 0)


def tepi_terjauh(nodes):
    """[x, y] tepi kanan-bawah terjauh dari semua frame; None bila tidak ada frame."""
    tepi = [(x + w, y + h) for x, y, w, h in filter(None, (bingkai(n.get("frame")) for n in nodes))]
    return [int(max(t[0] for t in tepi)), int(max(t[1] for t in tepi))] if tepi else None


def parse_ui(out):
    nodes = list(simpul(baca_json_ui(out)))
    els = []
    for node in nodes:
        e = elemen(node, len(els) + 1) if node.get("type") != ROOT else None
        if e:
            els.append(e)
    return els, ukuran_layar(nodes)
