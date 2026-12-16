"""Konfigurasi Android dari source (manifest, network_security_config, gradle) -> temuan.

Fakta disusun dengan kunci yang sama seperti facts.apk_facts, lalu dinilai rules.apply_rules,
jadi vonis source dan APK memakai aturan + CVSS yang sama. Repo hanya DIBACA: tidak ada
gradle/flutter yang dijalankan.

Batas yang dilaporkan jujur:
- Nilai placeholder (`${...}`, diisi manifestPlaceholders saat build) = "tak pasti", bukan aman.
- targetSdk/minSdk `flutter.*` dibaca dari Flutter SDK (local.properties, lalu flutter di PATH);
  tak ketemu = tidak diketahui.
- Komponen dari plugin baru tergabung saat build (manifest merger): hanya terlihat di scan APK.
- Kunci penanda tangan TIDAK dinilai dari gradle (3/10 repo OSS memakai signingConfig debug di
  gradle padahal APK rilisnya ter-sign benar); itu dicek dari sertifikat APK.
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path

from facts import nsc_facts, parse_components
from findings import HIDDEN, Findings, looks_random
from rules import apply_rules

NS = "{http://schemas.android.com/apk/res/android}"
MANIFEST = "android/app/src/main/AndroidManifest.xml"
GRADLE_FILES = ("android/app/build.gradle.kts", "android/app/build.gradle")
FLUTTER_EXT = "packages/flutter_tools/gradle/src/main/kotlin/FlutterExtension.kt"
PLACEHOLDER_RX = re.compile(r"\$\{[^}]+\}")
APP_FLAGS = ("usesCleartextTraffic", "allowBackup", "debuggable", "networkSecurityConfig")
NSC_NAME_RX = re.compile(r"^[A-Za-z0-9_]+$")   # nama resource Android; cegah @xml/../.. keluar dari res/xml
MERGER_NOTE = ("Komponen dan izin dari plugin Flutter baru digabung saat build (manifest merger), "
               "jadi hanya terlihat di scan APK.")


def _sdk_from_flutter(sdk_dir: Path | None, key: str) -> int | None:
    if not sdk_dir:
        return None
    ext = sdk_dir / FLUTTER_EXT
    if not ext.is_file():
        return None
    m = re.search(rf"val {key}\s*:\s*Int\s*=\s*(\d+)", ext.read_text(errors="replace"))
    return int(m.group(1)) if m else None


def _flutter_sdk(app: Path) -> tuple[Path | None, str]:
    """Flutter SDK yang dipakai repo ini: local.properties (dibuat saat build lokal), lalu PATH."""
    lp = app / "android/local.properties"
    if lp.is_file():
        m = re.search(r"^flutter\.sdk=(.+)$", lp.read_text(errors="replace"), re.M)
        if m:
            return Path(m.group(1).strip()), "Flutter SDK dari android/local.properties"
    exe = shutil.which("flutter")
    if exe:
        return (Path(exe).resolve().parent.parent,
                "Flutter SDK di PATH mesin ini (bisa beda dengan yang dipakai build rilis)")
    return None, "Flutter SDK tidak ditemukan"


def _gradle_sdk(app: Path) -> dict:
    """minSdk/targetSdk dari gradle app. Angka literal dipakai; `flutter.*` dibaca dari SDK;
    ekspresi lain (mis. `cond ? 24 : 23`) = tidak diketahui."""
    gradle = next((app / g for g in GRADLE_FILES if (app / g).is_file()), None)
    text = gradle.read_text(errors="replace") if gradle else ""
    sdk_dir, sdk_label = _flutter_sdk(app)
    out = {"gradle": gradle.relative_to(app).as_posix() if gradle else None}
    for name, flutter_key in (("min", "minSdkVersion"), ("target", "targetSdkVersion")):
        m = re.search(rf"^\s*{name}Sdk(?:Version)?\s*=?\s*(.+?)\s*$", text, re.M)
        raw = re.sub(r"\s*(//|/\*).*$", "", m.group(1)) if m else None   # komentar gradle bisa berisi apa saja
        if raw and raw.isdigit():
            out[name], out[name + "_source"] = int(raw), f"{out['gradle']}: {raw}"
        elif raw and raw.startswith("flutter."):
            out[name] = _sdk_from_flutter(sdk_dir, flutter_key)
            out[name + "_source"] = f"{_shown(raw)} -> {out[name] or '?'} ({sdk_label})"
        else:
            out[name], out[name + "_source"] = None, f"tidak terbaca ({_shown(raw) if raw else 'tidak ada'})"
    return out


# bentuk nilai config yang boleh tampil apa adanya; selain ini (komentar, teks bebas) tidak ditampilkan
SHOWN_FORMS = (r"\d+", r"flutter\.\w+", r"\$\{\w+\}", r"@xml/(\w+|\$\{\w+\})", r"[\w.]+\s*\?\s*\d+\s*:\s*\d+")


def _shown(text: str) -> str:
    """Teks dari file repo yang boleh masuk laporan: hanya bentuk di SHOWN_FORMS."""
    ok = any(re.fullmatch(f, text) for f in SHOWN_FORMS) and not looks_random(text)
    return text if ok else HIDDEN


def _parse_manifest(app: Path):
    """Parse manifest repo (tak tepercaya) tanpa entity eksternal / jaringan. XMLSyntaxError diteruskan."""
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    return etree.parse(str(app / MANIFEST), parser).getroot()


def _read_nsc(app: Path, ref: str | None) -> tuple[dict, str | None]:
    """android:networkSecurityConfig="@xml/nama" -> fakta NSC. Kembalikan (fakta, path atau None)."""
    if not ref or not ref.startswith("@xml/") or not NSC_NAME_RX.match(ref[5:]):
        return {}, None
    rel = f"android/app/src/main/res/xml/{ref[5:]}.xml"
    p = app / rel
    return (nsc_facts(p.read_text(errors="replace")), rel) if p.is_file() else ({}, None)


def config_facts(app: Path) -> dict:
    """Fakta konfigurasi dari source, kunci sama dengan apk_facts. `uncertain` = nilai yang baru
    ditentukan saat build (placeholder) atau tak terbaca."""
    mani = _parse_manifest(app)
    app_el = mani.find("application")
    flags, uncertain = {}, []
    for name in APP_FLAGS:
        val = app_el.get(NS + name) if app_el is not None else None
        if val and PLACEHOLDER_RX.search(val):
            uncertain.append({"what": f"android:{name}", "value": _shown(val),
                              "why": "placeholder diisi saat build (manifestPlaceholders); cek nilainya per varian rilis"})
            val = "?"   # bukan None: None berarti "absen = default platform", itu vonis yang salah
        flags[name] = val
    nsc, nsc_path = _read_nsc(app, flags["networkSecurityConfig"])
    if flags["networkSecurityConfig"] not in (None, "?") and not nsc_path:
        uncertain.append({"what": "android:networkSecurityConfig", "value": _shown(flags["networkSecurityConfig"]),
                          "why": "file NSC tidak ditemukan di res/xml"})
    sdk = _gradle_sdk(app)
    for name in ("min", "target"):
        if sdk[name] is None:
            uncertain.append({"what": f"{name}Sdk", "value": sdk[name + "_source"],
                              "why": "aturan yang bergantung versi Android (cleartext default, allowBackup, minSdk) "
                                     "dinilai tanpa angka ini; cek nilainya di APK rilis"})
    comps = parse_components(app_el, NS)
    return {
        **comps,
        "cleartext_attr": flags["usesCleartextTraffic"],
        "allow_backup_attr": flags["allowBackup"],
        "debuggable": flags["debuggable"] == "true",
        "nsc": nsc, "nsc_path": nsc_path,
        "permissions": sorted({e.get(NS + "name") for e in mani.findall("uses-permission") if e.get(NS + "name")}),
        "min_sdk": sdk["min"] or 0, "target_sdk": sdk["target"] or 0, "sdk": sdk,
        "uncertain": uncertain,
    }


def scan(app: Path) -> dict:
    """Temuan konfigurasi dari source. Tanpa manifest -> found=False (bukan "aman")."""
    if not (app / MANIFEST).is_file():
        return {"found": False, "reason": f"{MANIFEST} tidak ada (bukan app Android, atau folder salah)"}
    from lxml import etree
    try:
        facts = config_facts(app)
    except etree.XMLSyntaxError as e:   # manifest rusak tak boleh menggagalkan scan secret/library
        # pesan parser bisa memuat potongan isi file: cukup nomor barisnya
        return {"found": False, "reason": f"{MANIFEST} tidak bisa dibaca (XML rusak di baris {e.lineno}); "
                                          "konfigurasi tidak dicek"}
    F = Findings()
    apply_rules(facts, {}, [], F)
    findings = [{**x, "source": "source-config", "location": _location(x, facts), "rule_location": x["location"]}
                for x in F.items if not x.get("positive")]
    return {"found": True, "manifest": MANIFEST, "application_id": _application_id(app), "app_label": app_label(app), "nsc": facts["nsc_path"], "sdk": facts["sdk"],
            "findings": findings, "uncertain": facts["uncertain"], "notes": [MERGER_NOTE]}


def app_label(app: Path) -> str | None:
    """Nama app dari source: android:label literal / @string/... di strings.xml, lalu `name:` pubspec."""
    from lxml import etree
    label = None
    if (app / MANIFEST).is_file():
        try:
            el = _parse_manifest(app).find("application")
        except etree.XMLSyntaxError:
            el = None
        label = el.get(NS + "label") if el is not None else None
    if label and label.startswith("@string/"):
        strings = app / "android/app/src/main/res/values/strings.xml"
        m = re.search(rf'<string name="{re.escape(label[8:])}">([^<]+)</string>',
                      strings.read_text(errors="replace")) if strings.is_file() else None
        label = m.group(1).strip() if m else None
    if label and not label.startswith(("@", "$")):
        return label
    pub = app / "pubspec.yaml"
    m = re.search(r"^name:\s*(\S+)", pub.read_text(errors="replace"), re.M) if pub.is_file() else None
    return m.group(1) if m else None


def _application_id(app: Path) -> str | None:
    """applicationId literal di gradle app (dipakai mencocokkan repo dengan APK). Variabel = None."""
    gradle = next((app / g for g in GRADLE_FILES if (app / g).is_file()), None)
    m = re.search(r'applicationId\s*=?\s*["\']([\w.]+)["\']', gradle.read_text(errors="replace")) if gradle else None
    return m.group(1) if m else None


def _location(f: dict, facts: dict) -> str:
    """Tunjuk file source tempat perbaikan dilakukan."""
    loc = f.get("location", "")
    if "network_security_config" in loc and facts["nsc_path"]:
        return facts["nsc_path"]
    if f["category"] == "MSTG-RESILIENCE-1" and facts["sdk"]["gradle"]:
        return facts["sdk"]["gradle"]
    return MANIFEST + ("" if loc in ("AndroidManifest", "") or loc.startswith("AndroidManifest") else f" ({loc})")


def _selfcheck() -> None:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        app = Path(d)
        (app / "android/app/src/main/res/xml").mkdir(parents=True)
        (app / MANIFEST).write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<uses-permission android:name="android.permission.WRITE_EXTERNAL_STORAGE"/>'
            '<application android:usesCleartextTraffic="true" android:allowBackup="${allowBackup}" '
            'android:networkSecurityConfig="@xml/nsc">'
            '<activity android:name=".Pay" android:exported="true"/></application></manifest>')
        (app / "android/app/src/main/res/xml/nsc.xml").write_text(
            '<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors>'
            '<certificates src="user"/></trust-anchors></base-config></network-security-config>')
        (app / "android/app/build.gradle.kts").write_text("android {\n  minSdk = 24\n  targetSdk = 35\n}\n")
        rep = scan(app)
        by = {x["title"]: x for x in rep["findings"]}
        assert by["network_security_config mengizinkan HTTP polos"]["cvss"]["score"] == 7.6, by.keys()
        # minSdk>=24: manifest diabaikan saat NSC ada, jadi tak ada temuan manifest dobel
        assert "Lalu lintas HTTP polos diizinkan (bisa disadap)" not in by, by.keys()
        # NSC tanpa atribut cleartext + targetSdk>=28 + minSdk>=24: usesCleartextTraffic=true diabaikan Android
        nsc_file = app / "android/app/src/main/res/xml/nsc.xml"
        nsc_file.write_text(nsc_file.read_text().replace(' cleartextTrafficPermitted="true"', ""))
        assert not any(x["category"] == "MSTG-NETWORK-2" and not x.get("positive") for x in scan(app)["findings"]), \
            "NSC menimpa usesCleartextTraffic mulai API 24"
        assert by["App memercayai sertifikat yang dipasang pengguna (user CA)"]["location"].endswith("nsc.xml")
        assert not any(x["category"] == "MSTG-STORAGE-8" for x in rep["findings"]), "placeholder bukan vonis"
        assert [u["what"] for u in rep["uncertain"]] == ["android:allowBackup"], rep["uncertain"]
        assert any(x["location"].endswith("(.Pay)") for x in rep["findings"]), "komponen ter-ekspor ditunjuk"
        assert rep["sdk"]["target"] == 35 and rep["sdk"]["min"] == 24, rep["sdk"]
        assert all(x["source"] == "source-config" and not x.get("positive") for x in rep["findings"])
        # gradle flutter.* tanpa SDK terbaca -> tidak diketahui (bukan angka karangan)
        (app / "android/app/build.gradle.kts").write_text("android {\n  targetSdk = flutter.targetSdkVersion\n}\n")
        assert _gradle_sdk(app)["target_source"].startswith("flutter.targetSdkVersion ->"), _gradle_sdk(app)
        (app / "android/app/build.gradle.kts").write_text("android {\n  minSdk = a ? 24 : 23\n  targetSdk = 35\n}\n")
        assert [u["what"] for u in scan(app)["uncertain"]] == ["android:allowBackup", "minSdk"], scan(app)["uncertain"]
        (app / "android/app/src/main/res/xml/luar.xml").write_text('<network-security-config><base-config '
                                                                  'cleartextTrafficPermitted="true"/></network-security-config>')
        assert _read_nsc(app, "@xml/../xml/luar") == ({}, None), "@xml/.. tak boleh keluar dari res/xml"
        (app / MANIFEST).write_text('<?xml version="1.0"?><!DOCTYPE m [<!ENTITY x SYSTEM "file:///etc/hostname">]>'
                                    '<manifest><application android:label="&x;"/></manifest>')
        assert scan(app)["found"] is False and "tidak bisa dibaca" in scan(app)["reason"], "manifest rusak/entity -> dilewati"
        (app / MANIFEST).unlink()
        assert scan(app)["found"] is False, "tanpa manifest -> found False"
    print("source_config selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
