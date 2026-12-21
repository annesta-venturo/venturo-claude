"""Run shared iOS checks and any registered analyzers for this bundle."""
from __future__ import annotations

from pathlib import Path

from ..binary_text import binary_strings, scan_binary_text
from ..common import ScanSummary
from ..macho_analyzer import MachOInfo
from ..technologies import NATIVE_COMPONENTS
from . import flutter, native

# Only analyzers that own a framework binary may exclude it from the general audit.
_SPECIALISTS = {"flutter": flutter}


def handled_frameworks(technologies: dict) -> set[str]:
    return {name for key, module in _SPECIALISTS.items() if key in technologies
            for name in module.FRAMEWORKS}


def analyze(executable: Path, macho: MachOInfo | None,
            summary: ScanSummary, rules: dict, seen_keys: set) -> None:
    summary.metadata["detection_only"] = [
        key for key in summary.technologies if key not in _SPECIALISTS and key not in NATIVE_COMPONENTS
    ]
    encrypted = summary.metadata.get("macho_encrypted")
    strings = [] if encrypted else binary_strings(executable.read_bytes(), macho)
    for key, module in _SPECIALISTS.items():
        if key in summary.technologies:
            module.analyze(executable.parent, summary, rules, seen_keys, strings)

    if encrypted:
        return
    scan_binary_text("\n".join(strings), executable.name, rules, summary, seen_keys)
    if macho:
        summary.native_facts = native.collect(strings, macho, summary.metadata)
