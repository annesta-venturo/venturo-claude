"""Checklist kontrol keamanan APK (Flutter dan Android native) untuk bagian konteks laporan.

Kontrol yang tak bisa dicek (kode app tak terbaca) ditandai unknown dengan alasannya, bukan absent."""
from __future__ import annotations

from rules import rasp_view
from rules_dart import READABLE_PKGS_NOT_OBF
from rules_dex import NOT_OBF_MAX_RATIO, OBF_MIN_RATIO
from rules_manifest import cleartext_policy

RASP_PRESENT_NOTE = "ADA → tahan terhadap root/instrumentasi; uji dinamis perlu menangani RASP dulu"


def _is_native(facts: dict) -> bool:
    """APK Android native. Fakta apk_facts selalu memuat is_flutter; absen = Flutter (fixture lama)."""
    return facts.get("is_flutter") is False


def _no_code_note(facts: dict) -> str:
    """Alasan kontrol berbasis kode tak bisa dicek (kode Dart / Kotlin-Java tak terbaca)."""
    if _is_native(facts):
        return "tak bisa dicek: kode Kotlin/Java (DEX) tak terbaca"
    return ("tak dicek: libapp.so melebihi batas ukuran analisis" if facts.get("libapp_too_large")
            else "tak bisa dicek: tak ada libapp.so (build debug / bukan Flutter)")


def _obfuscation_state(facts: dict, re_facts: dict) -> tuple[str, bool, bool]:
    """(label, ada, tak pasti) dengan ambang yang sama dengan aturan obfuscation Dart / R8."""
    if _is_native(facts):
        n = re_facts.get("app_classes") or 0
        ratio = (re_facts.get("short_class_names") or 0) / n if n else 0
        return ("Obfuscation kode Kotlin/Java (R8, anti-RE)", ratio >= OBF_MIN_RATIO,
                not n or NOT_OBF_MAX_RATIO <= ratio < OBF_MIN_RATIO)
    rp = re_facts.get("readable_dart_pkgs", 0)
    return ("Obfuscation kode Dart (anti-RE)", bool(re_facts) and rp == 0,
            not re_facts or 0 < rp < READABLE_PKGS_NOT_OBF)


def _state(present, unknown: bool = False) -> str:
    return "unknown" if unknown else ("present" if present else "absent")


def _ctl(cid: str, label: str, state: str, relevant: bool, note: str = "") -> dict:
    return {"id": cid, "label": label, "state": state, "relevant": relevant, "note": note}


def _manifest_controls(facts: dict, sens: str) -> list[dict]:
    """Kontrol dari manifest dan sertifikat (selalu terbaca)."""
    backup_note = "atribut absen → default AKTIF" if not facts.get("allow_backup_attr") else ""
    cleartext_unknown = facts.get("cleartext_attr") is None and not facts.get("target_sdk")
    return [
        _ctl("cleartext", "Blokir trafik HTTP polos (cleartext)",
             _state(cleartext_policy(facts)["blocked"], cleartext_unknown), True),
        _ctl("backup", "Backup data app dimatikan", _state(facts.get("allow_backup_attr") == "false"),
             sens in ("high", "medium"), backup_note),
        _ctl("debuggable", "Build rilis non-debuggable", _state(not facts.get("debuggable")), True),
        _ctl("signing", "Signing modern (v2/v3)", _state(facts.get("sig_v2") or facts.get("sig_v3")), True),
    ]


def _code_controls(facts: dict, re_facts: dict, sens: str) -> list[dict]:
    """Kontrol dari kode app (Dart / Kotlin-Java): unknown bila kodenya tak terbaca."""
    has_re = bool(re_facts)   # False = kode app tak terbaca (build debug Flutter / DEX terlalu besar)
    blind_note = "" if has_re else _no_code_note(facts)
    obf_label, obf_present, obf_unknown = _obfuscation_state(facts, re_facts)
    rasp = rasp_view(facts, re_facts)["rasp"]   # termasuk lib native; re_facts tetap utuh
    return [
        _ctl("secure_storage", "Secure storage untuk data sensitif",
             _state(re_facts.get("secure_storage"), not has_re), sens == "high", blind_note),
        _ctl("obfuscation", obf_label, _state(obf_present, obf_unknown), sens == "high", blind_note),
        _ctl("rasp", "Proteksi runtime (RASP/anti-tamper)", _state(rasp, not has_re and not rasp),
             sens == "high", RASP_PRESENT_NOTE if rasp else blind_note),
    ]


def _pinning_control(facts: dict, re_facts: dict, sens: str) -> dict:
    nsc = facts.get("nsc") or {}
    pin_kind = "pinning di kode " if _is_native(facts) else "pinning level-Dart "
    note = "" if (re_facts or nsc.get("found")) else pin_kind + _no_code_note(facts)
    return _ctl("pinning", "Certificate pinning (anti-MITM)",
                _state(nsc.get("pinning") or re_facts.get("tls_pinning")), sens in ("high", "medium"), note)


def apk_controls(facts: dict, re_facts: dict, sens: str) -> list[dict]:
    """Checklist kontrol: ADA / TIDAK ADA / belum dicek — supaya absennya kontrol
    KELIHATAN (bukan hilang karena tak jadi temuan). `relevant` naik untuk app
    sensitif; render menandai WARNING bila kontrol relevan tapi absen."""
    return ([_pinning_control(facts, re_facts, sens)] + _manifest_controls(facts, sens)
            + _code_controls(facts, re_facts, sens))
