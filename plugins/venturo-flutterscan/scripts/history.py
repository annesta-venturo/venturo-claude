"""Riwayat scan per app, disimpan di laptop (bukan di repo): ID temuan tetap, perbandingan dengan
scan sebelumnya, dan ringkasan untuk /flutterscan-status.

Lokasi: ~/.venturo/flutterscan-history/<app>/<jenis>/{last,prev}.json (jenis: apk, ipa, source, gabungan).
Override dengan env FLUTTERSCAN_HISTORY_DIR (dipakai tes). Hanya stdlib: status bisa dibaca tanpa venv.

  python3 history.py            # status semua app yang pernah di-scan
  python3 history.py testbed    # status app yang nama/paketnya memuat "testbed"
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

SEV = ("critical", "high", "medium", "low", "info")
STALE_DAYS = 7
KIND_LABEL = {"apk": "APK", "ipa": "IPA", "source": "source", "gabungan": "APK+source"}
# nama perangkat yang tak boleh jadi nama file/folder di Windows (juga dengan ekstensi, mis. "nul.app")
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def utf8_console() -> None:
    """Windows: output yang dipipe (mis. dibaca Claude) memakai cp1252 dan crash di karakter non-Latin.
    Paksa UTF-8; karakter yang tetap tak bisa dicetak diganti, bukan menggagalkan scan."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def history_dir() -> Path:
    return Path(os.environ.get("FLUTTERSCAN_HISTORY_DIR") or Path.home() / ".venturo" / "flutterscan-history")


# ---------- ID temuan tetap ----------

def stable_id(prefix: str, category: str | None, location: str | None, title: str | None) -> str:
    """ID dari aturan + lokasi (kunci yang sama dengan merge.py), bukan dari urutan.
    Angka di judul dibuang: "minSdk 24" lalu "minSdk 26" tetap temuan yang sama."""
    key = "|".join((category or "", location or "", re.sub(r"\d+", "#", title or "")))
    return f"{prefix}-{hashlib.sha1(key.encode()).hexdigest()[:6]}"


def unique_id(base: str, taken: set[str]) -> str:
    """Kembar (kategori + lokasi + judul sama) diberi akhiran -2, -3 menurut urutan aturan.
    ponytail: urutan aturan tetap -> ID tetap; kalau kembaran pertama hilang, yang kedua bergeser ID-nya."""
    out, n = base, 1
    while out in taken:
        n += 1
        out = f"{base}-{n}"
    taken.add(out)
    return out


# ---------- simpan + bandingkan ----------

def _now() -> datetime:
    return datetime.now().astimezone()


def _load(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:   # file rusak: anggap belum ada, tapi bilang
        print(f"  (riwayat {path} tak terbaca: {e}; dianggap belum ada)", file=sys.stderr)
        return None


def _folder(app: str) -> str:
    """Nama folder aman di Linux/mac/Windows: karakter terlarang jadi _, tanpa titik di ujung, bukan nama perangkat."""
    name = re.sub(r"[^\w.-]+", "_", app).strip("._") or "app"
    return f"_{name}" if name.split(".")[0].upper() in WINDOWS_RESERVED else name


def entry(kind: str, app: str, name: str | None, score: int | None, items: list[dict], report: str) -> dict:
    """Ringkasan satu scan: cukup untuk status + perbandingan, tanpa evidence (tak ada nilai sensitif)."""
    found = [{"id": x["id"], "severity": x["severity"], "title": x["title"]} for x in items]
    return {"kind": kind, "app": app, "name": name or app, "time": _now().isoformat(timespec="seconds"),
            "score": score, "counts": {s: sum(1 for x in found if x["severity"] == s) for s in SEV},
            "report": report, "findings": found}


def compare(prev: dict | None, cur: dict) -> dict:
    """baru = ada sekarang, tidak ada sebelumnya; beres = ada sebelumnya, hilang sekarang."""
    if not prev:
        return {"previous": None, "new": [], "still": [], "fixed": []}
    old = {f["id"]: f for f in prev["findings"]}
    now = {f["id"] for f in cur["findings"]}
    return {"previous": prev["time"],
            "new": [f for f in cur["findings"] if f["id"] not in old],
            "still": [f["id"] for f in cur["findings"] if f["id"] in old],
            "fixed": [f for i, f in old.items() if i not in now]}


def record(e: dict) -> dict:
    """Simpan scan ini sebagai last.json (yang lama jadi prev.json), kembalikan perbandingannya.
    Gagal menulis tak boleh menggagalkan scan: laporan tetap jadi, perbandingan dikosongkan."""
    d = history_dir() / _folder(e["app"]) / e["kind"]
    last = d / "last.json"
    prev = _load(last)
    try:
        d.mkdir(parents=True, exist_ok=True)
        if prev:
            os.replace(last, d / "prev.json")
        last.write_text(json.dumps(e, indent=1, ensure_ascii=False), encoding="utf-8")
    except OSError as err:
        print(f"  (riwayat scan tak tersimpan di {d}: {err}; perbandingan dilewati)", file=sys.stderr)
        return {**compare(None, e), "error": str(err)}
    return compare(prev, e)


# ---------- tampilan ----------

def _age(time: str, now: datetime) -> tuple[str, bool]:
    t = datetime.fromisoformat(time)
    days = (now.date() - t.astimezone(now.tzinfo).date()).days
    text = "hari ini" if days <= 0 else "kemarin" if days == 1 else f"{days} hari lalu"
    return text, days > STALE_DAYS


def status_row(e: dict, diff: dict, now: datetime) -> str:
    score = f"{e['score']}" if e.get("score") is not None else "tanpa skor"
    counts = ", ".join(f"{e['counts'][s]} {s}" for s in SEV[:4] if e["counts"].get(s)) or "tanpa temuan"
    age, stale = _age(e["time"], now)
    if stale:
        age += f" (sudah lebih dari {STALE_DAYS} hari, scan ulang)"
    change = (f"{len(diff['new'])} baru, {len(diff['fixed'])} beres" if diff["previous"] else "scan pertama")
    return f"{e['name']} [{KIND_LABEL.get(e['kind'], e['kind'])}] {score} | {counts} | {age} | {change}"


def status_lines(query: str | None = None, now: datetime | None = None) -> list[str]:
    """Satu baris per app per jenis scan. App yang tak ada di riwayat = "belum di-scan", BUKAN aman."""
    now = now or _now()
    rows = []
    for last in sorted(history_dir().glob("*/*/last.json")):
        e = _load(last)
        if not e or (query and query.lower() not in f"{e['app']} {e['name']}".lower()):
            continue
        rows.append(status_row(e, compare(_load(last.with_name("prev.json")), e), now))
        rows.append(f"    laporan: {e['report']}")
    if rows:
        return rows
    return [f"{query}: belum di-scan" if query else "Belum ada app yang di-scan."]


def html_block(diff: dict | None) -> str:
    """Blok kecil di atas laporan HTML: apa yang berubah dibanding scan sebelumnya."""
    if not diff or not diff.get("previous"):
        return ""
    esc = html.escape
    when = esc(diff["previous"][:16].replace("T", " "))

    def items(fs: list[dict]) -> str:
        return "".join(f'<li>{esc(f["title"])} ({esc(f["severity"])}, {esc(f["id"])})</li>' for f in fs)

    parts = [f'<div class="notice"><b>Dibanding scan sebelumnya ({when}).</b>'
             f'{len(diff["new"])} baru, {len(diff["fixed"])} beres, {len(diff["still"])} masih ada.']
    if diff["new"]:
        parts.append(f"<br>Baru:<ul>{items(diff['new'])}</ul>")
    if diff["fixed"]:
        parts.append(f"<br>Beres:<ul>{items(diff['fixed'])}</ul>")
    return "".join(parts) + "</div>"


class temp_history_dir:
    """Riwayat di folder sementara (tes), env lama dikembalikan setelahnya."""
    def __enter__(self) -> str:
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("FLUTTERSCAN_HISTORY_DIR")
        os.environ["FLUTTERSCAN_HISTORY_DIR"] = self._tmp.name
        return self._tmp.name

    def __exit__(self, *exc) -> None:
        if self._old is None:
            del os.environ["FLUTTERSCAN_HISTORY_DIR"]
        else:
            os.environ["FLUTTERSCAN_HISTORY_DIR"] = self._old
        self._tmp.cleanup()


def _selfcheck() -> None:
    with temp_history_dir():
        assert stable_id("F", "C", "L", "minSdk 24") == stable_id("F", "C", "L", "minSdk 26"), "angka judul diabaikan"
        assert stable_id("F", "C", "L", "a") != stable_id("F", "C", "L2", "a"), "lokasi beda -> ID beda"
        taken: set[str] = set()
        assert [unique_id("F-x", taken) for _ in range(3)] == ["F-x", "F-x-2", "F-x-3"]
        assert status_lines("testbed") == ["testbed: belum di-scan"], "belum pernah scan != aman"
        a = {"id": "F-a", "severity": "high", "title": "A"}
        b = {"id": "F-b", "severity": "low", "title": "B"}
        c = {"id": "F-c", "severity": "critical", "title": "C"}
        first = record(entry("apk", "com.x.testbed", "Testbed", 70, [a, b], "/r.html"))
        assert first["previous"] is None
        second = record(entry("apk", "com.x.testbed", "Testbed", 50, [b, c], "/r.html"))
        assert ([f["id"] for f in second["new"]], second["still"], [f["id"] for f in second["fixed"]]) == (
            ["F-c"], ["F-b"], ["F-a"]), second
        assert "1 baru" in html_block(second) and html_block(first) == "", "blok hanya bila ada scan sebelumnya"
        row = status_lines("testbed")[0]
        assert row.startswith("Testbed [APK] 50 | 1 critical, 1 low | hari ini | 1 baru, 1 beres"), row
        later = _now() + timedelta(days=STALE_DAYS + 1)
        assert "scan ulang" in status_lines("TESTBED", later)[0], "hasil lama ditandai"
        assert len(status_lines()) == 2 and status_lines("lain") == ["lain: belum di-scan"]
        assert _folder("com.x/../y") == "com.x_.._y" and _folder("待办") == "待办", "aman untuk nama folder"
        assert [_folder(n) for n in ("con", "NUL.app", "com1", "console", "a:b*c?")] == [
            "_con", "_NUL.app", "_com1", "console", "a_b_c"], "nama terlarang Windows"
    print("history selfcheck OK")


if __name__ == "__main__":
    utf8_console()
    if sys.argv[1:] == ["--selfcheck"]:
        _selfcheck()
    else:
        print("\n".join(status_lines(" ".join(sys.argv[1:]) or None)))
