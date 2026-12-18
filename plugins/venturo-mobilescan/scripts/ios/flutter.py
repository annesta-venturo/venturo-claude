"""Flutter-specific bundle markers, Dart strings and signals for iOS packages."""
from __future__ import annotations

import re
from itertools import chain
from pathlib import Path

from .binary_text import binary_strings, scan_binary_text
from .common import ScanSummary, detect_pii_logging_signals
from .macho_analyzer import analyze_macho_binary

APP_BINARY = "Frameworks/App.framework/App"
FRAMEWORKS = frozenset({"Flutter.framework", "App.framework"})
_MAX_SIGNAL_LENGTH = 120
_MAX_FLUTTER_SIGNALS = 40


def inspect_bundle(app_dir: Path, summary: ScanSummary) -> None:
    app = app_dir / APP_BINARY
    has_app = app.is_file()
    has_engine = (app_dir / "Frameworks/Flutter.framework/Flutter").is_file()
    # Nama App.framework sendiri juga bisa dipakai aplikasi non-Flutter.
    summary.is_flutter = has_engine or (has_app and (app.parent / "flutter_assets").is_dir())
    summary.metadata["has_App_framework"] = has_app
    summary.metadata["has_Flutter_framework"] = has_engine


def scan_dart(app_dir: Path, summary: ScanSummary, rules: dict, seen_keys: set) -> list[str]:
    if not summary.metadata["has_App_framework"]:
        return []
    app = app_dir / APP_BINARY
    raw = app.read_bytes()
    macho = analyze_macho_binary(app, raw_bytes=raw)
    summary.metadata["dart_macho_parsed"] = macho is not None
    if macho and macho.crypt_id:
        summary.metadata["dart_encrypted"] = True
        summary.metadata.setdefault("encrypted_binaries", []).append(APP_BINARY)
        return []

    from facts import _facts_from_text

    summary.tools_used.append("macho-dart-string-scanner (built-in)")
    lines = binary_strings(raw, macho)
    del raw
    summary.metadata["dart_strings_read"] = bool(lines)
    text = "\n".join(lines)
    summary.code_facts = _facts_from_text(text)
    scan_binary_text(text, APP_BINARY, rules, summary, seen_keys)
    detect_pii_logging_signals(lines, APP_BINARY, summary.findings, seen_keys)
    return lines


def record_signals(summary: ScanSummary, rules: dict, dart: list[str], native: list[str]) -> None:
    signal_re = re.compile(r"|".join(rules.get("flutter_signal_patterns", [])), re.I)
    for line in chain(dart, native):
        if signal_re.search(line):
            trimmed = line.strip()[:_MAX_SIGNAL_LENGTH]
            if trimmed not in summary.flutter_signals:
                summary.flutter_signals.append(trimmed)
                if len(summary.flutter_signals) >= _MAX_FLUTTER_SIGNALS:
                    break
