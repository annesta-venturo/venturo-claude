"""Fakta kode Kotlin/Java dari DEX untuk APK Android native (sumber temuan: dex-strings).

Hanya kelas yang BUKAN library dikenal yang dibaca: string yang dipakai kode (const-string) dan
method yang dipanggil (invoke-*). Nama package app tak bisa dipakai menyaring, karena R8
memindahkan kelas app ke nama pendek (X4, t0) dan applicationId staging beda dengan namespace kode.
Library yang ikut diacak R8 tetap lolos saringan, jadi aturan di sini mencocokkan string PERSIS
(mis. tabel cipher suite OkHttp memuat `SSL_RSA_WITH_DES_CBC_SHA`, bukan transformasi DES).
Data uji 18 Des: DEX 9 MB 3 detik / 390 MB RAM, DEX 42 MB 9 detik / 620 MB RAM.
"""
from __future__ import annotations

import re
import sys
import zipfile
from collections.abc import Iterable, Iterator

import facts as fx

SRC_DEX = "dex-strings"
DEX_LOCATION = "DEX (kode Kotlin/Java)"
# Total classes*.dex; di atas ini analisis kode dilewati. Data 18 Des: DEX 9 MB -> 390 MB RAM / 3 dtk,
# 42 MB -> 620 MB / 9 dtk (sekitar 7 MB RAM per MB DEX), jadi batas ini ~1.2 GB RAM / ~30 dtk.
MAX_DEX_BYTES = 128 * 1024**2
SHORT_NAME_LEN = 2              # nama kelas hasil R8: a, b0, X4

# Awalan kelas library pihak ketiga yang namanya selamat dari R8 (keep rule SDK). Sebagian luas (Lorg/,
# Lcom/google/): kelas di bawah package app sendiri tetap dibaca, lihat app_prefixes.
LIB_PREFIXES = (
    "Landroid/", "Landroidx/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/", "Lcom/google/",
    "Lio/sentry/", "Lcom/aheaditec/", "Lokhttp3/", "Lokio/", "Lretrofit2/", "Lcom/squareup/", "Lorg/",
    "Lcom/facebook/", "Lio/flutter/", "Lcom/bumptech/", "Lio/reactivex/", "Lcom/airbnb/", "Ldagger/",
    "Lcom/fasterxml/", "Lcoil/", "Lio/ktor/", "Lcom/journeyapps/", "Lcom/jakewharton/", "Lcom/github/",
    "Lcom/android/", "Ltimber/", "Lcom/firebase/", "Lcom/crashlytics/", "Lcom/appsflyer/",
    "Lcom/onesignal/", "Lcom/tencent/", "Lnet/zetetic/", "Lcom/scottyab/", "Lapp/talsec/",
)

# Domain SDK iklan/analitik yang ikut di-R8 (namanya acak, lolos LIB_PREFIXES): bukan backend app.
_DEX_HOST_BLOCK = ("app-measurement.com", "googlesyndication.com", "googleadservices.com",
                   "doubleclick.net", "ns.adobe.com", "crashlytics.com")

_OP_CONST_STRING, _OP_CONST_STRING_JUMBO = 0x1A, 0x1B
_INVOKE_OPS = frozenset(range(0x6E, 0x73)) | frozenset(range(0x74, 0x79))   # invoke-* dan /range

# Transformasi Cipher lemah, dicocokkan PERSIS. "AES" saja (default ECB) sengaja tak ikut: sama
# dengan nama algoritma di SecretKeySpec. MD5/SHA-1 tak ikut: library memakainya untuk checksum.
_WEAK_CIPHER_RX = re.compile(r"AES/ECB/[A-Za-z0-9]+|DES(?:/[A-Za-z0-9]+/[A-Za-z0-9]+)?"
                             r"|DESede(?:/[A-Za-z0-9]+/[A-Za-z0-9]+)?|RC4|ARCFOUR")
_RSA_PKCS1_RX = re.compile(r"RSA/(?:ECB|NONE)/PKCS1Padding")
_AES_GCM_RX = re.compile(r"AES/GCM/[A-Za-z0-9]+")
_PIN_RX = re.compile(r"sha256/[A-Za-z0-9+/]{43}=")
_PREF_KEY_RX = re.compile(r"[a-z0-9_]*(token|password|passwd|secret|api_?key|credential|jwt|refresh|session)[a-z0-9_]*")
_IPV4_RX = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")

_WEBVIEW_JS_REFS = ("Landroid/webkit/WebSettings;->setJavaScriptEnabled",
                    "Landroid/webkit/WebView;->addJavascriptInterface")
_PREFS_WRITE_REF = "Landroid/content/SharedPreferences$Editor;->put"
_KEYSTORE_PREFIX = "Landroidx/security/crypto/EncryptedSharedPreferences;"


def _dex_names(apk_path: str) -> list[str]:
    """Nama classes*.dex. Kosong bila APK tak terbaca atau total DEX melewati batas ukuran."""
    try:
        with zipfile.ZipFile(apk_path) as z:
            infos = [i for i in z.infolist() if re.fullmatch(r"classes\d*\.dex", i.filename)]
    except (OSError, zipfile.BadZipFile):
        return []
    total = sum(i.file_size for i in infos)
    if total > MAX_DEX_BYTES:
        print(f"  (DEX {total // 2**20} MB melebihi batas {MAX_DEX_BYTES // 2**20} MB, "
              "analisis kode Kotlin/Java dilewati)", file=sys.stderr)
        return []
    return [i.filename for i in infos]


def _iter_dex(apk_path: str, names: list[str]) -> Iterator[bytes]:
    """Satu DEX per kali: DEX sebelumnya sudah lepas dari memori saat berikutnya dibaca."""
    with zipfile.ZipFile(apk_path) as z:
        for name in names:
            yield z.read(name)


def _simple_name(descriptor: str) -> str:
    """`Lcom/x/MainActivity$1;` -> `MainActivity`. Hanya penanda L dan ; yang dibuang (`Log` tetap `Log`)."""
    return descriptor[1:-1].rsplit("/", 1)[-1].split("$")[0]


MIN_PARENT_SEGMENTS = 3   # id.x.pro (dari id.x.pro.staging) ikut; com.example (dari com.example.app) tidak


def app_prefixes(package: str | None) -> tuple[str, ...]:
    """Awalan descriptor kelas milik app: package itu sendiri, plus induknya bila masih spesifik
    (applicationId staging `id.x.pro.staging` sering memakai namespace kode `id.x.pro`)."""
    parts = (package or "").split(".")
    if len(parts) < 2 or not all(parts):
        return ()
    names = [parts] + ([parts[:-1]] if len(parts) - 1 >= MIN_PARENT_SEGMENTS else [])
    return tuple("L" + "/".join(p) + "/" for p in names)


def _is_library(name: str, own: tuple[str, ...]) -> bool:
    return name.startswith(LIB_PREFIXES) and not (own and name.startswith(own))


def _scan_method(method, strings: set[str], refs: set[str]) -> None:
    for ins in method.get_instructions():
        op = ins.get_op_value()
        if op == _OP_CONST_STRING:
            strings.add(ins.cm.get_string(ins.BBBB))
        elif op == _OP_CONST_STRING_JUMBO:
            strings.add(ins.cm.get_string(ins.BBBBBBBB))
        elif op in _INVOKE_OPS:
            ref = ins.cm.get_method_ref(ins.BBBB)
            refs.add(f"{ref.get_class_name()}->{ref.get_name()}")


def read_app_code(blobs: Iterable[bytes], own: tuple[str, ...] = ()) -> dict:
    """String dan panggilan method dari kelas non-library (kelas di package app `own` selalu dibaca),
    plus hitungan nama kelas pendek (R8)."""
    from androguard.core.dex import DEX
    strings: set[str] = set()
    refs: set[str] = set()
    n_classes = n_short = 0
    for blob in blobs:
        for cls in DEX(blob).get_classes():
            name = cls.get_name()
            if _is_library(name, own):
                continue
            n_classes += 1
            n_short += len(_simple_name(name)) <= SHORT_NAME_LEN
            for method in cls.get_methods():
                _scan_method(method, strings, refs)
    return {"strings": strings, "refs": refs, "classes": n_classes, "short": n_short}


def _is_backend_host(host: str) -> bool:
    """Host URL http yang masuk akal sebagai server. Membuang pecahan string library
    (`http://www.`, `http://.css`, `http://javax.xml.XMLConstants`) tanpa mewajibkan TLD tertentu."""
    name = host.split(":")[0]
    if name in fx.LOOPBACK_HOSTS or _IPV4_RX.fullmatch(name):
        return True
    labels = name.removeprefix("www.").split(".")
    return (name == name.lower() and len(labels) >= 2 and all(labels)
            and labels[-1].isalpha() and not any(b in name for b in _DEX_HOST_BLOCK))


def _network(txt: str) -> dict:
    net = fx._network_facts(txt)
    net.pop("readable_dart_pkgs", None)   # khusus Dart
    net["hosts"] = [h for h in net["hosts"] if not any(b in h for b in _DEX_HOST_BLOCK)]
    net["cleartext_urls"] = [u for u in net["cleartext_urls"] if _is_backend_host(u[len(fx.HTTP_PREFIX):])]
    return net


def _crypto(strings: set[str]) -> dict:
    return {
        "weak_ciphers": sorted(s for s in strings if _WEAK_CIPHER_RX.fullmatch(s)),
        "rsa_pkcs1_java": any(_RSA_PKCS1_RX.fullmatch(s) for s in strings),
        "aes_gcm": any(_AES_GCM_RX.fullmatch(s) for s in strings),
    }


def _behavior(strings: set[str], refs: set[str]) -> dict:
    prefs_write = any(r.startswith(_PREFS_WRITE_REF) for r in refs)
    return {
        "tls_pinning": any(_PIN_RX.fullmatch(s) for s in strings),
        "secure_storage": "AndroidKeyStore" in strings or any(r.startswith(_KEYSTORE_PREFIX) for r in refs),
        "shared_prefs": prefs_write,
        "sensitive_pref_keys": sorted({m.group(1) for s in strings if (m := _PREF_KEY_RX.fullmatch(s))})
        if prefs_write else [],
        "webview": any(r.startswith("Landroid/webkit/WebView;->") for r in refs),
        "webview_js": any(r.startswith(_WEBVIEW_JS_REFS) for r in refs),
    }


def facts_from_code(code: dict) -> dict:
    """Fakta dari hasil read_app_code. Kunci sama dengan fakta Dart bila maknanya sama, supaya
    konteks laporan (sensitivitas, kontrol) bisa dipakai bersama."""
    strings = code["strings"]
    txt = "\n".join(sorted(strings))
    return {
        **_network(txt), **fx._secret_facts(txt), **_crypto(strings), **_behavior(strings, code["refs"]),
        "rasp": bool(re.search(fx._RASP_RX, txt)),
        "rasp_signals": sorted({m.lower() for m in re.findall(fx._RASP_RX, txt)})[:fx.MAX_RASP_SIGNALS],
        "raw_rasp": fx._grep(txt, fx._RASP_RX),
        "app_classes": code["classes"],
        "short_class_names": code["short"],
        "re_source": SRC_DEX,
    }


def mine_dex(apk_path: str, package: str | None = None) -> dict:
    """Fakta kode native dari DEX. {} bila DEX tak ada, terlalu besar, atau rusak: kode tak terbaca
    (laporan memberi tahu), bukan aman. Temuan manifest tetap jalan."""
    names = _dex_names(apk_path)
    if not names:
        return {}
    try:
        return facts_from_code(read_app_code(_iter_dex(apk_path, names), app_prefixes(package)))
    except Exception as e:   # androguard: ValueError/AttributeError/MemoryError pada DEX tak lazim
        print(f"  (DEX tak bisa dibaca ({type(e).__name__}), analisis kode Kotlin/Java dilewati)", file=sys.stderr)
        return {}
