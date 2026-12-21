"""Identify components of an IPA without guessing its primary source language."""
from __future__ import annotations

from itertools import chain
from pathlib import Path

from .macho_analyzer import MachOInfo

NATIVE_COMPONENTS = frozenset({"swift", "objc_runtime"})
APP_BINARY = "Frameworks/App.framework/App"
_FLUTTER_ENGINE = "Frameworks/Flutter.framework/Flutter"
_REACT_CLASSES = {"RCTBridge", "RCTRootView", "RCTAppDelegate", "RCTReactNativeFactory"}
_REACT_SYMBOLS = {"_OBJC_CLASS_$_" + name for name in _REACT_CLASSES}
_WEB_BUNDLES = {
    "capacitor": ("Capacitor", "capacitor.config.json", "public/index.html"),
    "cordova": ("Cordova", "www/cordova.js", "www/index.html"),
}


def _marker(label: str, evidence: str, confidence: str = "high") -> dict:
    return {"label": label, "evidence": evidence, "confidence": confidence}


def _symbols(macho: MachOInfo):
    return chain(macho.all_symbols, macho.imported_symbols)


def _runtime_markers(macho: MachOInfo | None) -> dict:
    markers = {}
    if not macho or macho.crypt_id:
        return markers
    if macho.has_swift_metadata:
        markers["swift"] = _marker("Swift", "Metadata __swift5_*")
    elif any(s.startswith(("_$s", "$s", "_swift_")) for s in _symbols(macho)):
        markers["swift"] = _marker("Swift", "Simbol Swift", "medium")
    # Swift can use the Objective-C runtime too.
    if macho.objc_classes or macho.objc_methods:
        markers["objc_runtime"] = _marker("Runtime Objective-C", "Metadata Objective-C")
    return markers


def _react_native(app_dir: Path, macho: MachOInfo | None) -> bool:
    if not (app_dir / "main.jsbundle").is_file():
        return False
    if (app_dir / "Frameworks/React.framework/React").is_file():
        return True
    if not macho or macho.crypt_id:
        return False
    return (not _REACT_CLASSES.isdisjoint(macho.objc_classes)
            or not _REACT_SYMBOLS.isdisjoint(_symbols(macho)))


def detect(app_dir: Path, macho: MachOInfo | None) -> dict[str, dict]:
    """Collect independent markers. A missing marker never disables the iOS core."""
    markers = _runtime_markers(macho)
    app = app_dir / APP_BINARY
    if (app_dir / _FLUTTER_ENGINE).is_file():
        markers["flutter"] = _marker("Flutter", "Flutter.framework")
    elif app.is_file() and (app.parent / "flutter_assets").is_dir():
        markers["flutter"] = _marker("Flutter", "App.framework dan flutter_assets")
    if _react_native(app_dir, macho):
        markers["react_native"] = _marker("React Native", "main.jsbundle dan komponen React")
    for key, (label, config, index) in _WEB_BUNDLES.items():
        if (app_dir / config).is_file() and (app_dir / index).is_file():
            markers[key] = _marker(label, f"{config} dan {index}")
    return markers
