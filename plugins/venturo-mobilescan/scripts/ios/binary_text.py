"""Shared string handling for the main executable and embedded app code."""
from __future__ import annotations

from .common import ScanSummary, extract_ascii_strings, scan_firebase_endpoints, scan_text_with_rules
from .macho_analyzer import MachOInfo

_MIN_BINARY_STRING_LENGTH = 7


def binary_strings(raw: bytes, macho: MachOInfo | None) -> list[str]:
    strings = extract_ascii_strings(raw, min_len=_MIN_BINARY_STRING_LENGTH)
    if macho and macho.cstrings:
        seen = set(strings)
        for value in macho.cstrings:
            if len(value) >= _MIN_BINARY_STRING_LENGTH and value not in seen:
                strings.append(value)
                seen.add(value)
    return strings


def scan_binary_text(text: str, location: str, rules: dict, summary: ScanSummary, seen_keys: set) -> None:
    scan_text_with_rules(text, location, rules, summary.findings, seen_keys, is_binary_strings=True)
    scan_firebase_endpoints(text, location, summary.findings, seen_keys, is_binary_strings=True)
