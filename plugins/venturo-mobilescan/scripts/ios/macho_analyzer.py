"""Cross-platform Mach-O binary & native iOS plugin analyzer (LIEF + pure-Python fallback)."""

from __future__ import annotations

import plistlib
import struct
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Set, Tuple

from .common import Finding, ScanSummary

try:
    import lief  # type: ignore

    if hasattr(lief, "logging") and hasattr(lief.logging, "disable"):
        lief.logging.disable()
    HAS_LIEF = True
except Exception:
    lief = None  # type: ignore
    HAS_LIEF = False


FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
CPU_TYPE_ARM64 = 0x0100000C
MH_PIE = 0x200000

LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSSLOT_ENTITLEMENTS = 5


@dataclass
class MachOInfo:
    engine: str
    is_pie: Optional[bool] = None
    has_stack_canary: bool = False
    crypt_id: Optional[int] = None
    has_dyld_chained_fixups: bool = False
    entitlements: Optional[dict] = None
    imported_symbols: List[str] = field(default_factory=list)
    all_symbols: List[str] = field(default_factory=list)
    objc_methods: List[str] = field(default_factory=list)
    objc_classes: List[str] = field(default_factory=list)
    cstrings: List[str] = field(default_factory=list)
    has_swift_metadata: bool = False


def _split_null_strings(raw: bytes, min_len: int = 3) -> List[str]:
    out: List[str] = []
    for chunk in raw.split(b"\x00"):
        if len(chunk) < min_len:
            continue
        try:
            text = chunk.decode("utf-8", errors="ignore").strip()
        except Exception:
            continue
        if text:
            out.append(text)
    return out


def parse_entitlements_from_superblob(cs_bytes: bytes) -> Optional[dict]:
    """Extract Apple embedded entitlements plist (0xfade7171) from CodeSignature SuperBlob."""
    if len(cs_bytes) < 12:
        return None
    cs_magic, cs_length, cs_count = struct.unpack(">III", cs_bytes[:12])
    if cs_magic != CSMAGIC_EMBEDDED_SIGNATURE or cs_count > 64:
        return None

    ent_offset: Optional[int] = None
    idx_pos = 12
    for _ in range(cs_count):
        if idx_pos + 8 > len(cs_bytes):
            break
        blob_type, blob_off = struct.unpack(">II", cs_bytes[idx_pos : idx_pos + 8])
        if blob_type == CSSLOT_ENTITLEMENTS:
            ent_offset = blob_off
            break
        idx_pos += 8

    if ent_offset is None:
        idx_pos = 12
        for _ in range(cs_count):
            if idx_pos + 8 > len(cs_bytes):
                break
            _, blob_off = struct.unpack(">II", cs_bytes[idx_pos : idx_pos + 8])
            if blob_off + 8 <= len(cs_bytes):
                cand_magic = struct.unpack(">I", cs_bytes[blob_off : blob_off + 4])[0]
                if cand_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
                    ent_offset = blob_off
                    break
            idx_pos += 8

    if ent_offset is None or ent_offset + 8 > len(cs_bytes):
        return None

    blob_magic, blob_len = struct.unpack(">II", cs_bytes[ent_offset : ent_offset + 8])
    if blob_magic != CSMAGIC_EMBEDDED_ENTITLEMENTS or blob_len <= 8:
        return None
    plist_bytes = cs_bytes[ent_offset + 8 : ent_offset + blob_len]
    try:
        parsed = plistlib.loads(plist_bytes)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


_CANARY_SYMBOLS = {"___stack_chk_fail", "___stack_chk_guard", "__stack_chk_fail", "__stack_chk_guard"}
_MAX_ARCHITECTURES = 16
_MAX_COMMANDS = 4096
_MAX_SECTIONS = 256
_MAX_SYMBOLS = 100_000

# Layouts from mach-o/loader.h, fat.h and nlist.h.
_FAT_HEADER_SIZE = struct.calcsize(">II")
_HEADER = struct.Struct("<8I")
_LOAD = struct.Struct("<II")
_SEGMENT = struct.Struct("<II16s4Q4I")
_SECTION = struct.Struct("<16s16s2Q8I")
_SIGNATURE = struct.Struct("<4I")
_ENCRYPTION = struct.Struct("<5I")
_SYMTAB = struct.Struct("<6I")
_NLIST = struct.Struct("<IBBHQ")
_MIN_COMMAND_SIZE = {
    LC_SEGMENT_64: _SEGMENT.size,
    LC_CODE_SIGNATURE: _SIGNATURE.size,
    LC_ENCRYPTION_INFO: _ENCRYPTION.size,
    LC_ENCRYPTION_INFO_64: struct.calcsize("<6I"),  # includes the trailing pad
    LC_SYMTAB: _SYMTAB.size,
}


def _section_targets(info: MachOInfo) -> dict:
    return {
        "__cstring": (info.cstrings, 4),
        "__objc_methname": (info.objc_methods, 2),
        "__objc_classname": (info.objc_classes, 2),
    }


def _lief_slice(fat):
    """Prefer ARM64, otherwise keep the first slice."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        for idx in range(len(fat)):
            candidate = fat.at(idx)
            if str(getattr(candidate.header, "cpu_type", None)).endswith("ARM64"):
                return candidate
        return fat.at(0) if len(fat) else None


def _read_lief_code(chosen, info: MachOInfo) -> None:
    imports = {fn.name for fn in getattr(chosen, "imported_functions", []) if getattr(fn, "name", "")}
    symbols = {sym.name for sym in getattr(chosen, "symbols", []) if getattr(sym, "name", "")}
    info.imported_symbols = sorted(imports)
    info.all_symbols = sorted(symbols)
    info.has_stack_canary = not (_CANARY_SYMBOLS.isdisjoint(imports) and _CANARY_SYMBOLS.isdisjoint(symbols))
    targets = _section_targets(info)
    for section in getattr(chosen, "sections", []):
        name = getattr(section, "name", "") or ""
        if name.startswith("__swift5_") and getattr(section, "size", 0):
            info.has_swift_metadata = True
        target = targets.get(name)
        if target:
            strings, min_len = target
            strings.extend(_split_null_strings(bytes(section.content), min_len=min_len))


def _analyze_with_lief(binary_path: Path) -> Optional[MachOInfo]:
    if not HAS_LIEF or lief is None:
        return None
    try:
        fat = lief.MachO.parse(str(binary_path))
    except Exception:
        return None
    chosen = _lief_slice(fat) if fat else None
    if chosen is None:
        return None

    info = MachOInfo(
        engine="lief",
        is_pie=bool(getattr(chosen, "is_pie", False)),
        has_dyld_chained_fixups=bool(getattr(chosen, "has_dyld_chained_fixups", False)),
    )
    if getattr(chosen, "has_encryption_info", False) and chosen.encryption_info is not None:
        info.crypt_id = int(chosen.encryption_info.crypt_id)
    if getattr(chosen, "has_code_signature", False) and chosen.code_signature is not None:
        info.entitlements = parse_entitlements_from_superblob(bytes(chosen.code_signature.content))
    if not info.crypt_id:
        _read_lief_code(chosen, info)
    return info


def _valid_slice(raw: bytes, table_end: int, offset: int, size: int) -> bool:
    if offset < table_end or size < _HEADER.size or offset + size > len(raw):
        return False
    _, _, _, _, _, command_bytes, _, _ = _HEADER.unpack_from(raw, offset)
    return _HEADER.size + command_bytes <= size


def _slice_offset(raw: bytes) -> Optional[int]:
    magic = struct.unpack_from(">I", raw)[0]
    if magic not in (FAT_MAGIC, FAT_CIGAM):
        return 0
    endian = ">" if magic == FAT_MAGIC else "<"
    arch = struct.Struct(endian + "5I")
    count = struct.unpack_from(endian + "II", raw)[1]
    table_end = _FAT_HEADER_SIZE + count * arch.size
    if not 0 < count <= _MAX_ARCHITECTURES or table_end > len(raw):
        return None
    first = None
    for idx in range(count):
        cpu, _, offset, size, _ = arch.unpack_from(raw, _FAT_HEADER_SIZE + idx * arch.size)
        if not _valid_slice(raw, table_end, offset, size):
            continue
        if first is None:
            first = offset
        if cpu == CPU_TYPE_ARM64:
            return offset
    return first


def _commands(raw: bytes, pos: int, count: int, total_size: int) -> list[tuple[int, int, int]] | None:
    """Validate the whole load-command table before using any of its metadata."""
    end = pos + total_size
    if end > len(raw) or count > _MAX_COMMANDS:
        return None
    commands = []
    for _ in range(count):
        if pos + _LOAD.size > end:
            return None
        cmd, size = _LOAD.unpack_from(raw, pos)
        if size < _MIN_COMMAND_SIZE.get(cmd, _LOAD.size) or pos + size > end:
            return None
        commands.append((cmd, pos, size))
        pos += size
    return commands if pos == end else None


def _section_ranges(raw: bytes, offset: int, pos: int, size: int, info: MachOInfo):
    targets = _section_targets(info)
    count = _SEGMENT.unpack_from(raw, pos)[-2]
    end = pos + size
    pos += _SEGMENT.size
    for _ in range(min(count, _MAX_SECTIONS)):
        if pos + _SECTION.size > end:
            break
        name, _, _, length, start, *_ = _SECTION.unpack_from(raw, pos)
        pos += _SECTION.size
        if not length or offset + start + length > len(raw):
            continue
        if name.startswith(b"__swift5_"):
            info.has_swift_metadata = True
        target = targets.get(name.split(b"\x00", 1)[0].decode("ascii", errors="ignore"))
        if target:
            yield target, offset + start, length


def _read_symbols(raw: bytes, offset: int, symtab: tuple, info: MachOInfo) -> None:
    symoff, count, stroff, strsize = symtab
    if offset + stroff + strsize > len(raw) or offset + symoff + count * _NLIST.size > len(raw):
        return
    strtab = raw[offset + stroff : offset + stroff + strsize]
    symbols = set()
    for idx in range(min(count, _MAX_SYMBOLS)):
        start = _NLIST.unpack_from(raw, offset + symoff + idx * _NLIST.size)[0]
        if start >= len(strtab):
            continue
        end = strtab.find(b"\x00", start)
        name = strtab[start : end if end != -1 else len(strtab)].decode("utf-8", errors="ignore")
        if name:
            symbols.add(name)
    info.all_symbols = sorted(symbols)
    info.imported_symbols = sorted(s for s in symbols if s.startswith("_"))
    info.has_stack_canary = not _CANARY_SYMBOLS.isdisjoint(symbols)


def _read_commands(raw: bytes, offset: int, commands: list[tuple[int, int, int]], info: MachOInfo) -> tuple:
    sections = []
    symtab = None
    for cmd, pos, size in commands:
        if cmd == LC_SEGMENT_64:
            sections.extend(_section_ranges(raw, offset, pos, size, info))
        elif cmd == LC_CODE_SIGNATURE:
            _, _, start, length = _SIGNATURE.unpack_from(raw, pos)
            if offset + start + length <= len(raw):
                info.entitlements = parse_entitlements_from_superblob(raw[offset + start : offset + start + length])
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            info.crypt_id = _ENCRYPTION.unpack_from(raw, pos)[-1]
        elif cmd == LC_SYMTAB:
            symtab = _SYMTAB.unpack_from(raw, pos)[2:]
    return sections, symtab


def _analyze_with_pure_python(raw_bytes: bytes) -> Optional[MachOInfo]:
    """Dependency-free 64-bit Mach-O parser fallback (Windows/Linux/macOS)."""
    if len(raw_bytes) < _HEADER.size:
        return None
    offset = _slice_offset(raw_bytes)
    if offset is None or offset + _HEADER.size > len(raw_bytes):
        return None
    magic, _, _, _, count, size, flags, _ = _HEADER.unpack_from(raw_bytes, offset)
    if magic != MH_MAGIC_64:
        return None
    commands = _commands(raw_bytes, offset + _HEADER.size, count, size)
    if commands is None:
        return None
    info = MachOInfo(engine="macho-python (built-in)", is_pie=bool(flags & MH_PIE))
    sections, symtab = _read_commands(raw_bytes, offset, commands, info)
    if info.crypt_id:
        return info

    for (strings, min_len), start, length in sections:
        strings.extend(_split_null_strings(raw_bytes[start : start + length], min_len=min_len))
    if symtab is not None:
        _read_symbols(raw_bytes, offset, symtab, info)
    return info


def analyze_macho_binary(binary_path: Path, *, raw_bytes: Optional[bytes] = None) -> Optional[MachOInfo]:
    """Parse a Mach-O executable or framework binary using LIEF when available, else pure Python."""
    if raw_bytes is None and not binary_path.is_file():
        return None
    info = _analyze_with_lief(binary_path)
    if info is not None:
        return info
    return _analyze_with_pure_python(raw_bytes if raw_bytes is not None else binary_path.read_bytes())


def audit_macho_binary(
    binary_path: Path,
    display_name: str,
    is_main_executable: bool,
    summary: ScanSummary,
    seen_keys: Set[Tuple[str, str, str]],
    include_low_signal: bool = True,
) -> Optional[MachOInfo]:
    """Run cross-platform hardening & native iOS plugin security checks on a Mach-O binary."""
    info = analyze_macho_binary(binary_path)
    if info is None:
        return None

    if info.engine not in summary.tools_used:
        summary.tools_used.append(info.engine)

    if is_main_executable and info.crypt_id is not None:
        summary.metadata["macho_encrypted"] = info.crypt_id != 0
    if info.crypt_id:
        summary.metadata.setdefault("encrypted_binaries", []).append(display_name)
        return info

    if is_main_executable:
        if info.is_pie is False:
            summary.findings.append(
                Finding(
                    rule_id="IOS-NO-PIE",
                    title=f"Binary Tidak Dikompilasi dengan PIE ({display_name})",
                    severity="MEDIUM",
                    masvs="MASVS-RESILIENCE",
                    location=display_name,
                    description="Position Independent Executable (PIE) tidak aktif, melemahkan proteksi ASLR.",
                    evidence="MH_PIE flag absent",
                    recommendation="Aktifkan Generate Position-Dependent Code = NO di build settings Xcode.",
                    code_snippet=f"Mach-O ({display_name}): MH_PIE = false (ASLR tidak aktif)",
                )
            )

        if not info.has_stack_canary:
            summary.findings.append(
                Finding(
                    rule_id="IOS-NO-STACK-CANARY",
                    title=f"Stack Canary Tidak Terdeteksi ({display_name})",
                    severity="LOW",
                    masvs="MASVS-CODE",
                    location=display_name,
                    description="Simbol stack canary (___stack_chk_fail/guard) tidak terlihat pada binary.",
                    evidence=f"{display_name} (tanpa ___stack_chk_fail/guard)",
                    recommendation="Pastikan flag proteksi stack compiler (-fstack-protector-all) aktif pada kode native.",
                    code_snippet=f"Mach-O symbols ({display_name}): ___stack_chk_fail / ___stack_chk_guard tidak ditemukan",
                )
            )

    all_syms_and_imports = set(info.imported_symbols) | set(info.all_symbols)
    all_objc_classes = set(info.objc_classes)
    all_objc_methods = set(info.objc_methods)
    all_cstrings = set(info.cstrings)

    def _add_native_finding(
        rule_id: str,
        title: str,
        severity: str,
        masvs: str,
        description: str,
        evidence: str,
        recommendation: str,
        snippet: str,
    ) -> None:
        k = (rule_id, display_name, evidence)
        if k in seen_keys:
            return
        seen_keys.add(k)
        summary.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                masvs=masvs,
                location=display_name,
                description=description,
                evidence=evidence,
                recommendation=recommendation,
                code_snippet=snippet,
            )
        )

    # 1. Native SSL verification bypass selectors
    ssl_bypass_hits = sorted(
        m
        for m in (all_objc_methods | all_syms_and_imports)
        if any(
            pat in m
            for pat in (
                "allowsAnyHTTPSCertificateForHost",
                "setAllowsAnyHTTPSCertificate",
                "setAllowsInvalidSSLCertificates",
            )
        )
    )
    if ssl_bypass_hits:
        _add_native_finding(
            rule_id="IOS-NATIVE-SSL-BYPASS",
            title=f"Deteksi Bypass Validasi Sertifikat SSL di Binary Native ({display_name})",
            severity="HIGH",
            masvs="MASVS-NETWORK",
            description="Ditemukan method/selector native untuk mengabaikan validasi sertifikat HTTPS.",
            evidence=", ".join(ssl_bypass_hits[:5]),
            recommendation="Hapus bypass validasi sertifikat TLS dan gunakan validasi sertifikat standar atau SSL Pinning.",
            snippet="\n".join(f"ObjC/Symbol: {s}" for s in ssl_bypass_hits[:6]),
        )

    # 2. Deprecated UIWebView usage
    if "_OBJC_CLASS_$_UIWebView" in all_syms_and_imports or "UIWebView" in all_objc_classes:
        _add_native_finding(
            rule_id="IOS-NATIVE-UIWEBVIEW",
            title=f"Penggunaan UIWebView Usang Terdeteksi ({display_name})",
            severity="MEDIUM",
            masvs="MASVS-PLATFORM",
            description="UIWebView sudah usang dan memiliki isolasi proses serta kontrol keamanan lebih lemah dibanding WKWebView.",
            evidence="UIWebView",
            recommendation="Migrasikan penggunaan UIWebView pada plugin/kode native ke WKWebView.",
            snippet="Class/Symbol: _OBJC_CLASS_$_UIWebView",
        )

    # 3-6. Skip generic C/hash symbols on known third-party vendor SDK frameworks to prevent noise
    if include_low_signal:
        # 3. Weak cryptography APIs (MD5 / SHA1 / ECB)
        weak_crypto_syms = {"_CC_MD5", "_CC_MD5_Init", "_CC_SHA1", "_CC_SHA1_Init", "CC_MD5", "CC_SHA1"}
        weak_hits = sorted(s for s in all_syms_and_imports if s in weak_crypto_syms)
        if "kCCOptionECBMode" in (all_syms_and_imports | all_cstrings):
            weak_hits.append("kCCOptionECBMode")
        if weak_hits:
            _add_native_finding(
                rule_id="IOS-NATIVE-WEAK-CRYPTO",
                title=f"Algoritma Kriptografi Lemah (MD5/SHA1/ECB) di Plugin Native ({display_name})",
                severity="MEDIUM",
                masvs="MASVS-CRYPTO",
                description="Fungsi hash atau mode enkripsi lemah (MD5/SHA1/ECB) terdeteksi diimpor oleh biner native.",
                evidence=", ".join(weak_hits[:6]),
                recommendation="Ganti MD5/SHA1 dengan SHA-256+ dan hindari mode ECB (gunakan AES-GCM).",
                snippet="\n".join(f"Imported/Ref: {s}" for s in weak_hits[:6]),
            )

    # 4. Insecure Keychain accessibility (kSecAttrAccessibleAlways*)
    kc_hits = sorted(
        s
        for s in (all_syms_and_imports | all_cstrings)
        if s.lstrip("_").startswith("kSecAttrAccessibleAlways")
    )
    if kc_hits:
        _add_native_finding(
            rule_id="IOS-NATIVE-KEYCHAIN-ACCESSIBLE",
            title=f"Atribut Keychain Terlalu Longgar (kSecAttrAccessibleAlways) ({display_name})",
            severity="MEDIUM",
            masvs="MASVS-STORAGE",
            description="Referensi kSecAttrAccessibleAlways terdeteksi. Jika dipakai, item Keychain dapat diakses saat perangkat terkunci.",
            evidence=", ".join(kc_hits[:4]),
            recommendation="Gunakan kSecAttrAccessibleWhenUnlockedThisDeviceOnly atau kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly.",
            snippet="\n".join(f"Keychain Const: {s}" for s in kc_hits[:4]),
        )

    if include_low_signal:
        # 5. Insecure PRNG (_rand / _srand / _random)
        prng_hits = sorted(s for s in all_syms_and_imports if s in ("_rand", "_srand", "_random"))
        if prng_hits:
            _add_native_finding(
                rule_id="IOS-NATIVE-INSECURE-RANDOM",
                title=f"Generator Angka Acak Tidak Kriptografis ({', '.join(prng_hits)}) ({display_name})",
                severity="LOW",
                masvs="MASVS-CRYPTO",
                description="Fungsi PRNG C standar (rand/random) tidak aman bila dipakai untuk token, kunci, atau OTP.",
                evidence=", ".join(prng_hits),
                recommendation="Gunakan SecRandomCopyBytes / CCRandomGenerateBytes untuk nilai acak sensitif.",
                snippet="\n".join(f"Imported: {s}" for s in prng_hits),
            )

        # 6. Banned / unsafe C buffer APIs
        banned_hits = sorted(
            s for s in all_syms_and_imports if s in ("_gets", "_strcpy", "_strcat", "_sprintf", "_vsprintf")
        )
        if banned_hits:
            _add_native_finding(
                rule_id="IOS-NATIVE-BANNED-API",
                title=f"Fungsi C Rawan Buffer Overflow ({', '.join(banned_hits[:4])}) ({display_name})",
                severity="LOW",
                masvs="MASVS-CODE",
                description="Fungsi string C tanpa batas panjang (strcpy/sprintf/gets) berisiko menyebabkan memory corruption.",
                evidence=", ".join(banned_hits[:6]),
                recommendation="Ganti dengan fungsi aman berbatas panjang (strlcpy, snprintf) di kode C/Objective-C.",
                snippet="\n".join(f"Imported: {s}" for s in banned_hits[:6]),
            )

    return info
