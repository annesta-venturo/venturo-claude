"""Deterministic cross-platform static security scanner for iOS IPAs."""

from __future__ import annotations

import json
import plistlib
import re
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import List, Optional, Set, Tuple
from xml.parsers.expat import ExpatError

from . import flutter
from .binary_text import binary_strings, scan_binary_text
from .common import (
    safe_scheme,
    safe_version,
    Finding,
    FLUTTER_ENV_RULE,
    IOS_ENV_RULE,
    ScanSummary,
    ats_global_loads_ignored,
    format_app_version,
    load_patterns,
    redact_env_preview,
    scan_firebase_endpoints,
    scan_text_with_rules,
)
from .macho_analyzer import MachOInfo, audit_macho_binary
from ._tools import (
    StepProgress,
    find_executable,
    run_cmd,
    run_gitleaks,
)

_OTOOL_HEADER_LINES = 6
_MAX_ARCHIVE_ENTRIES = 100_000
_MAX_ARCHIVE_BYTES = 4 * 1024**3
_TEXT_ASSET_EXTENSIONS = frozenset({".json", ".env", ".yaml", ".yml", ".plist", ".txt", ".js", ".config", ".properties"})

_VENDOR_SDK_PREFIXES = (
    "firebase",
    "google",
    "sentry",
    "fblpromises",
    "promises",
    "gtmsessionfetcher",
    "nanopb",
    "talsecruntime",
    "appauth",
    "gtmappauth",
    "boringssl",
    "abseil",
    "grpc",
    "leveldb",
)


def _parse_version_tuple(raw_ver: object) -> Tuple[int, ...]:
    """Parse iOS MinimumOSVersion string like '13.0' or '12.4.1' into an integer tuple."""
    return tuple(int(tok) for tok in re.findall(r"\d+", str(raw_ver or "")))


def _plist_bytes_to_text(raw: bytes) -> str:
    """Convert binary or XML plist bytes into clean line-oriented XML/JSON text."""
    try:
        parsed = plistlib.loads(raw)
    except Exception:
        return raw.decode("utf-8", errors="ignore")
    try:
        return plistlib.dumps(parsed, fmt=plistlib.FMT_XML).decode("utf-8", errors="ignore")
    except Exception:
        return json.dumps(parsed, indent=2, ensure_ascii=False, default=str)


def _check_macho_otool_fallback(binary_path: Path, display_name: str, summary: ScanSummary) -> None:
    """Fallback Mach-O hardening check via macOS otool when built-in/LIEF parsing is unavailable."""
    otool_bin = find_executable("otool")
    if not otool_bin or not binary_path.exists():
        return
    summary.tools_used.append("otool")

    rc_h, out_h, _ = run_cmd([otool_bin, "-hv", str(binary_path)], timeout=30)
    # otool juga dapat keluar dengan status 0 untuk berkas yang bukan Mach-O.
    if rc_h != 0 or "Mach header" not in out_h.splitlines():
        return
    out_h = out_h.replace(str(binary_path), display_name)
    header_lines = out_h.strip().splitlines()
    if "PIE" not in out_h:
        snippet_lines = header_lines[:_OTOOL_HEADER_LINES]
        summary.findings.append(
            Finding(
                rule_id="IOS-NO-PIE",
                title=f"Binary Tidak Dikompilasi dengan PIE ({display_name})",
                severity="MEDIUM",
                masvs="MASVS-RESILIENCE",
                location=display_name,
                description="Position Independent Executable (PIE) tidak aktif, melemahkan proteksi ASLR.",
                evidence=header_lines[-1][:120],
                recommendation="Aktifkan Generate Position-Dependent Code = NO di build settings Xcode.",
                code_snippet="\n".join(snippet_lines),
            )
        )

    rc_i, out_i, _ = run_cmd([otool_bin, "-Iv", str(binary_path)], timeout=30)
    if rc_i == 0 and out_i.strip() and "___stack_chk_fail" not in out_i and "___stack_chk_guard" not in out_i:
        summary.findings.append(
            Finding(
                rule_id="IOS-NO-STACK-CANARY",
                title=f"Stack Canary Tidak Terdeteksi ({display_name})",
                severity="LOW",
                masvs="MASVS-CODE",
                location=display_name,
                description="Simbol stack canary (___stack_chk_fail/guard) tidak terlihat pada binary.",
                evidence=f"otool -Iv {display_name} (tanpa ___stack_chk_fail/guard)",
                recommendation="Pastikan flag proteksi stack compiler (-fstack-protector-all) aktif pada kode native.",
                code_snippet=f"$ otool -Iv {display_name} | grep stack_chk\n(tidak ditemukan simbol ___stack_chk_fail atau ___stack_chk_guard)",
            )
        )


def _extract_entitlements_dict(
    app_dir: Path, main_macho: Optional[MachOInfo], summary: ScanSummary
) -> Optional[dict]:
    """Read entitlements cross-platform via LC_CODE_SIGNATURE or macOS codesign."""
    if main_macho and main_macho.entitlements is not None:
        summary.metadata["entitlements_source"] = main_macho.engine
        return main_macho.entitlements

    codesign_bin = find_executable("codesign")
    if not codesign_bin:
        return None

    for cmd in (
        [codesign_bin, "-d", "--entitlements", "-", "--xml", str(app_dir)],
        [codesign_bin, "-d", "--entitlements", ":-", str(app_dir)],
    ):
        rc, out, err = run_cmd(cmd, timeout=30)
        if rc != 0:
            continue
        combined = out if "<?xml" in out or "<plist" in out else err
        plist_idx = combined.find("<?xml")
        if plist_idx == -1:
            plist_idx = combined.find("<plist")
        if plist_idx == -1:
            continue
        try:
            parsed = plistlib.loads(combined[plist_idx:].encode("utf-8", errors="ignore"))
        except Exception:
            continue
        if isinstance(parsed, dict):
            summary.tools_used.append("codesign")
            summary.metadata["entitlements_source"] = "codesign"
            return parsed
    return None


def _check_entitlements(
    app_dir: Path, main_macho: Optional[MachOInfo], summary: ScanSummary
) -> None:
    entitlements = _extract_entitlements_dict(app_dir, main_macho, summary)
    summary.metadata["entitlements_read"] = entitlements is not None
    if entitlements is None:
        return
    summary.metadata["debuggable"] = entitlements.get("get-task-allow") is True

    if entitlements.get("get-task-allow") is True:
        summary.findings.append(
            Finding(
                rule_id="IOS-GET-TASK-ALLOW",
                title="Entitlement get-task-allow=true (Debuggable IPA)",
                severity="HIGH",
                masvs="MASVS-RESILIENCE",
                location="Entitlements",
                description="Entitlement get-task-allow aktif sehingga proses dapat di-attach debugger.",
                evidence="get-task-allow = true",
                recommendation="Gunakan provisioning profile distribution/release (get-task-allow=false) untuk rilis.",
                code_snippet="<key>get-task-allow</key>\n<true/>",
            )
        )

    assoc_domains = entitlements.get("com.apple.developer.associated-domains")
    if isinstance(assoc_domains, list) and assoc_domains:
        summary.metadata["has_associated_domains"] = True
        summary.metadata["associated_domains"] = [str(d) for d in assoc_domains[:15]]

    if "aps-environment" in entitlements:
        summary.metadata["aps_environment"] = str(entitlements.get("aps-environment"))
    if isinstance(entitlements.get("keychain-access-groups"), list):
        summary.metadata["keychain_access_groups"] = [
            str(g) for g in entitlements["keychain-access-groups"][:10]
        ]


def _read_info_plist(path: Path) -> dict:
    if not path.is_file():
        raise ValueError("Info.plist tidak ditemukan dalam bundle aplikasi.")
    try:
        info = plistlib.loads(path.read_bytes())
    except (ValueError, ExpatError) as exc:
        raise ValueError("Info.plist tidak bisa dibaca sebagai property list.") from exc
    if not isinstance(info, dict):
        raise ValueError("Info.plist harus berisi dictionary.")
    return info


def _analyze_info_plist(info: dict, summary: ScanSummary) -> None:
    ver = safe_version(info.get("CFBundleShortVersionString", ""))
    build = safe_version(info.get("CFBundleVersion", ""))
    summary.package_name = info["CFBundleIdentifier"]
    summary.app_name = str(
        info.get("CFBundleDisplayName") or info.get("CFBundleName") or ""
    ).strip()
    summary.version = format_app_version(ver, build)
    min_os = safe_version(info.get("MinimumOSVersion")) or None
    summary.metadata["MinimumOSVersion"] = min_os
    summary.metadata["CFBundleExecutable"] = info.get("CFBundleExecutable")

    min_os_tuple = _parse_version_tuple(min_os)
    if min_os_tuple and min_os_tuple < (13,):
        summary.findings.append(
            Finding(
                rule_id="IOS-MINOS-OLD",
                title=f"MinimumOSVersion Rendah ({min_os})",
                severity="LOW",
                masvs="MASVS-PLATFORM",
                location="Info.plist",
                description=f"Aplikasi mengizinkan instalasi pada iOS lama ({min_os}) yang tidak lagi menerima pembaruan keamanan Apple.",
                evidence=f"MinimumOSVersion={min_os}",
                recommendation="Pertimbangkan menaikkan MinimumOSVersion minimal ke iOS 13.0+ atau 14.0+ bila basis pengguna memungkinkan.",
                code_snippet=f"<key>MinimumOSVersion</key>\n<string>{min_os}</string>",
            )
        )

    ats = info.get("NSAppTransportSecurity")
    summary.metadata["ats"] = ats if isinstance(ats, dict) else {}
    if isinstance(ats, dict):
        if ats.get("NSAllowsArbitraryLoads") is True:
            ignored = ats_global_loads_ignored(ats)
            summary.findings.append(
                Finding(
                    rule_id="IOS-ATS-ARBITRARY-LOADS",
                    title=("Flag global ATS diabaikan pada iOS 10+"
                           if ignored else "ATS dilonggarkan secara global (NSAllowsArbitraryLoads=true)"),
                    severity="INFO" if ignored else "HIGH",
                    masvs="MASVS-NETWORK",
                    location="Info.plist",
                    description=(
                        "iOS 10 ke atas menggunakan konfigurasi ATS yang lebih spesifik. "
                        "Versi iOS yang lebih lama masih mengikuti flag global."
                        if ignored else "ATS mengizinkan HTTP untuk domain di luar NSExceptionDomains."
                    ),
                    evidence="NSAllowsArbitraryLoads = true",
                    recommendation="Set NSAllowsArbitraryLoads = false dan gunakan HTTPS TLS 1.2+.",
                    code_snippet="<key>NSAppTransportSecurity</key>\n<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <true/>\n</dict>",
                )
            )
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            summary.findings.append(
                Finding(
                    rule_id="IOS-ATS-WEB-ARBITRARY-LOADS",
                    title="WebView Mengizinkan HTTP Tidak Terenkripsi (NSAllowsArbitraryLoadsInWebContent=true)",
                    severity="MEDIUM",
                    masvs="MASVS-NETWORK",
                    location="Info.plist",
                    description="Konten WebView diizinkan memuat URL HTTP biasa tanpa enkripsi TLS.",
                    evidence="NSAllowsArbitraryLoadsInWebContent = true",
                    recommendation="Set NSAllowsArbitraryLoadsInWebContent = false dan wajibkan HTTPS pada seluruh URL WebView.",
                    code_snippet="<key>NSAppTransportSecurity</key>\n<dict>\n  <key>NSAllowsArbitraryLoadsInWebContent</key>\n  <true/>\n</dict>",
                )
            )
        exc_domains = ats.get("NSExceptionDomains")
        if isinstance(exc_domains, dict) and exc_domains:
            summary.metadata["ATSExceptionDomains"] = list(exc_domains.keys())
            insecure_domains = [
                dom
                for dom, cfg in exc_domains.items()
                if isinstance(cfg, dict)
                and (
                    cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True
                    or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True
                )
            ]
            sev = "MEDIUM" if insecure_domains else "LOW"
            domain_lines = "\n".join(
                f"  <key>{d}</key><dict>...</dict>" for d in list(exc_domains.keys())[:6]
            )
            summary.findings.append(
                Finding(
                    rule_id="IOS-ATS-EXCEPTIONS",
                    title=f"Konfigurasi NSExceptionDomains Ditemukan ({len(exc_domains)} domain)",
                    severity=sev,
                    masvs="MASVS-NETWORK",
                    location="Info.plist",
                    description=(
                        f"Domain berikut mengecualikan proteksi HTTP ATS: {', '.join(insecure_domains[:5])}."
                        if insecure_domains
                        else "Ada pengecualian kebijakan ATS untuk domain tertentu."
                    ),
                    evidence=", ".join(list(exc_domains.keys())[:8]),
                    recommendation="Pastikan pengecualian ATS benar-benar diperlukan dan tidak mengizinkan HTTP plaintext.",
                    code_snippet=f"<key>NSExceptionDomains</key>\n<dict>\n{domain_lines}\n</dict>",
                )
            )

    if info.get("UIFileSharingEnabled") is True or info.get("LSSupportsOpeningDocumentsInPlace") is True:
        enabled_keys = [
            k
            for k in ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace")
            if info.get(k) is True
        ]
        xml_lines = "\n".join(f"<key>{k}</key>\n<true/>" for k in enabled_keys)
        summary.findings.append(
            Finding(
                rule_id="IOS-FILE-SHARING-ENABLED",
                title="Berbagi File Aplikasi Diaktifkan (UIFileSharingEnabled)",
                severity="MEDIUM",
                masvs="MASVS-STORAGE",
                location="Info.plist",
                description="Folder Documents aplikasi dapat diakses lewat Finder / iTunes / app Files jika menyimpan data pengguna.",
                evidence=", ".join(f"{k}=true" for k in enabled_keys),
                recommendation="Nonaktifkan UIFileSharingEnabled jika aplikasi tidak memang berfungsi sebagai pengelola file publik.",
                code_snippet=xml_lines,
            )
        )

    url_schemes: List[str] = []
    for url_type in info.get("CFBundleURLTypes", []):
        if isinstance(url_type, dict):
            url_schemes.extend(url_type.get("CFBundleURLSchemes", []))
    url_schemes = [safe_scheme(s) for s in url_schemes]
    summary.metadata["url_schemes"] = sorted(set(url_schemes))
    if url_schemes:
        scheme_lines = "\n".join(f"      <string>{s}</string>" for s in sorted(set(url_schemes))[:8])
        summary.findings.append(
            Finding(
                rule_id="IOS-URL-SCHEMES",
                title=f"Terdeteksi {len(set(url_schemes))} Custom URL Schemes",
                severity="INFO",
                masvs="MASVS-PLATFORM",
                location="Info.plist",
                description="Custom URL scheme rentan dibajak aplikasi lain (URL scheme hijacking) jika tidak divalidasi.",
                evidence=", ".join(sorted(set(url_schemes))[:8]),
                recommendation="Gunakan Universal Links (Associated Domains) untuk alur sensitif seperti OAuth/reset password.",
                code_snippet=f"<key>CFBundleURLSchemes</key>\n<array>\n{scheme_lines}\n</array>",
            )
        )

    usage_keys = [k for k in info.keys() if str(k).startswith("NS") and str(k).endswith("UsageDescription")]
    summary.metadata["privacy_usage_keys"] = sorted(usage_keys)


class _IPAScan:
    """State shared by the ordered stages of a single IPA scan."""

    def __init__(self, summary: ScanSummary, rules: dict, use_gitleaks: bool) -> None:
        self.summary = summary
        self.rules = rules
        self.use_gitleaks = use_gitleaks
        self.seen_keys: Set[Tuple[str, str, str]] = set()

    def extract(self, ipa_path: Path, unpack_dir: Path) -> None:
        with zipfile.ZipFile(ipa_path, "r") as zf:
            entries = zf.infolist()
            # Reject oversized archives before writing any extracted files.
            if len(entries) > _MAX_ARCHIVE_ENTRIES or sum(entry.file_size for entry in entries) > _MAX_ARCHIVE_BYTES:
                raise ValueError("IPA melebihi batas 100.000 entri atau 4 GiB setelah ekstraksi.")
            zf.extractall(unpack_dir, entries)

        app_dirs = [path for path in (unpack_dir / "Payload").glob("*.app") if path.is_dir()]
        if not app_dirs:
            raise ValueError("Struktur Payload/*.app tidak ditemukan.")
        if len(app_dirs) > 1:
            raise ValueError("Target scan ambigu: ditemukan lebih dari satu bundle Payload/*.app.")
        self.app_dir = app_dirs[0]
        self.assets_stage_dir = unpack_dir / "extracted_assets"
        self.inspect_frameworks()

    def inspect_frameworks(self) -> None:
        fw_dir = self.app_dir / "Frameworks"
        flutter.inspect_bundle(self.app_dir, self.summary)
        excluded = flutter.FRAMEWORKS if self.summary.is_flutter else set()
        self.embedded_fw_dirs = (
            sorted(
                p
                for p in fw_dir.iterdir()
                if p.is_dir() and p.suffix == ".framework" and p.name not in excluded
            )
            if fw_dir.exists()
            else []
        )
        embedded_frameworks = [p.name for p in self.embedded_fw_dirs]
        if embedded_frameworks:
            self.summary.metadata["embedded_frameworks"] = embedded_frameworks

    def read_info(self) -> dict:
        info = _read_info_plist(self.app_dir / "Info.plist")
        bundle_id = info.get("CFBundleIdentifier")
        if not isinstance(bundle_id, str) or not bundle_id.strip():
            raise ValueError("CFBundleIdentifier tidak valid di Info.plist.")
        self.exec_name = info.get("CFBundleExecutable")
        if not isinstance(self.exec_name, str) or not self.exec_name or Path(self.exec_name).name != self.exec_name:
            raise ValueError("CFBundleExecutable harus berisi nama file di bundle aplikasi.")
        self.main_exec_bin = self.app_dir / self.exec_name
        if not self.main_exec_bin.is_file():
            raise ValueError("File yang ditunjuk CFBundleExecutable tidak ditemukan dalam bundle aplikasi.")
        return info

    def audit_native(self) -> None:
        info = self.read_info()
        self.summary.tools_used.append("plistlib (built-in)")
        _analyze_info_plist(info, self.summary)
        self.main_macho = audit_macho_binary(
            self.main_exec_bin,
            self.exec_name,
            is_main_executable=True,
            summary=self.summary,
            seen_keys=self.seen_keys,
        )
        if self.main_macho is None:
            _check_macho_otool_fallback(self.main_exec_bin, self.exec_name, self.summary)
        else:
            self.summary.metadata["main_macho_parser"] = self.main_macho.engine
        self.audit_frameworks()
        _check_entitlements(self.app_dir, self.main_macho, self.summary)

    def audit_frameworks(self) -> None:
        for fw_sub in self.embedded_fw_dirs:
            fw_bin = fw_sub / fw_sub.stem
            if fw_bin.exists() and fw_bin.is_file():
                is_vendor_sdk = fw_sub.stem.lower().startswith(_VENDOR_SDK_PREFIXES)
                audit_macho_binary(
                    fw_bin,
                    f"Frameworks/{fw_sub.name}/{fw_sub.stem}",
                    is_main_executable=False,
                    summary=self.summary,
                    seen_keys=self.seen_keys,
                    include_low_signal=not is_vendor_sdk,
                )

    def scan_asset(self, fpath: Path) -> None:
        rel = str(fpath.relative_to(self.app_dir))
        base_lower = fpath.name.lower()
        is_text = fpath.suffix.lower() in _TEXT_ASSET_EXTENSIONS or ".env" in base_lower
        if self.use_gitleaks and not is_text:
            # gitleaks memindai SEMUA file bundle (seperti scan APK), bukan hanya ekstensi teks:
            # secret di .xml/.pem/tanpa ekstensi tak boleh lolos dengan status "ran: true"
            staged_file = self.assets_stage_dir / rel
            staged_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fpath, staged_file)
        if is_text:
            self.scan_text_asset(fpath, rel)
        if base_lower.startswith(".env") or base_lower.endswith(".env"):
            self.record_env(fpath, rel)

    def scan_text_asset(self, fpath: Path, rel: str) -> None:
        raw = fpath.read_bytes()
        if fpath.suffix.lower() == ".plist" and raw.startswith(b"bplist"):
            text = _plist_bytes_to_text(raw)
        else:
            text = raw.decode("utf-8", errors="ignore")

        if text:
            if self.use_gitleaks:
                staged_file = self.assets_stage_dir / rel
                staged_file.parent.mkdir(parents=True, exist_ok=True)
                staged_file.write_text(text, encoding="utf-8", errors="ignore")

            scan_text_with_rules(text, rel, self.rules, self.summary.findings, self.seen_keys)
            scan_firebase_endpoints(text, rel, self.summary.findings, self.seen_keys)

    def record_env(self, fpath: Path, rel: str) -> None:
        rule_id = FLUTTER_ENV_RULE if self.summary.is_flutter else IOS_ENV_RULE
        env_key = (rule_id, rel, rel)
        if env_key not in self.seen_keys:
            self.seen_keys.add(env_key)
            self.summary.findings.append(
                Finding(
                    rule_id=rule_id,
                    title=f"Berkas Environment Terkemas di IPA ({rel})",
                    severity="MEDIUM",
                    masvs="MASVS-STORAGE",
                    location=rel,
                    description="File .env yang ikut dibundel dalam IPA dapat diekstrak dari aplikasi.",
                    evidence=rel,
                    recommendation="Jangan simpan kredensial privat di bundle aplikasi.",
                    code_snippet=redact_env_preview(fpath.read_bytes()),
                )
            )

    def scan_assets(self) -> None:
        for fpath in self.app_dir.rglob("*"):
            if fpath.is_file():
                self.scan_asset(fpath)

    def scan_code(self) -> None:
        dart = []
        if self.summary.is_flutter:
            dart = flutter.scan_dart(self.app_dir, self.summary, self.rules, self.seen_keys)
        native = []
        if not self.summary.metadata.get("macho_encrypted"):
            native = binary_strings(self.main_exec_bin.read_bytes(), self.main_macho)
            scan_binary_text("\n".join(native), self.exec_name, self.rules, self.summary, self.seen_keys)
        if self.summary.is_flutter:
            flutter.record_signals(self.summary, self.rules, dart, native)

    def scan_secrets(self) -> None:
        gl_ok, gl_findings, reason = run_gitleaks(self.assets_stage_dir)
        if gl_ok:
            self.summary.tools_used.append("gitleaks")
            self.summary.findings.extend(gl_findings)
        else:
            self.summary.tools_missing.append("gitleaks")
            self.summary.metadata["gitleaks_reason"] = reason


def scan_ipa(
    ipa_path: Path,
    work_dir: Optional[Path] = None,
    progress: Optional[StepProgress] = None,
    *,
    use_gitleaks: bool = True,
) -> ScanSummary:
    """Run deterministic static scan on an iOS IPA (static only, no MobSF/dynamic)."""
    prog = progress or StepProgress()
    rules = load_patterns()
    summary = ScanSummary(platform="ios", target_path=str(ipa_path))
    scan = _IPAScan(summary, rules, use_gitleaks)
    with tempfile.TemporaryDirectory(prefix="mobilescan_ipa_") as tmp:
        unpack_dir = Path(work_dir) if work_dir else Path(tmp)
        unpack_dir.mkdir(parents=True, exist_ok=True)
        with prog.step("Ekstraksi IPA"):
            scan.extract(ipa_path, unpack_dir)
        with prog.step("Info.plist, Mach-O, dan entitlements"):
            scan.audit_native()
        stage = "Analisis aset dan string Dart" if summary.is_flutter else "Analisis aset dan string iOS"
        with prog.step(stage):
            scan.scan_assets()
            scan.scan_code()
        if use_gitleaks and scan.assets_stage_dir.exists():
            with prog.step("Gitleaks pada aset IPA"):
                scan.scan_secrets()
    summary.tools_missing = sorted(set(summary.tools_missing))
    summary.tools_used = sorted(set(summary.tools_used))
    return summary
