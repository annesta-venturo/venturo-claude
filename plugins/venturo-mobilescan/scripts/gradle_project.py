"""Repo Android native (Gradle): cari modul app dan tentukan file yang ikut ke APK. Hanya baca file teks build.

Modul app = modul yang memasang plugin `com.android.application` (langsung, `apply plugin:`, atau alias version
catalog), bukan modul bernama `app`. Kode Kotlin/Java tidak dibaca (cakupan FEI-143).
"""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

APP_PLUGIN = "com.android.application"
LIB_PLUGIN = "com.android.library"
DYNAMIC_FEATURE = "com.android.dynamic-feature"   # modul fitur, ikut dibundel ke app
CONVENTION_APP, CONVENTION_ANDROID = ".android.application", ".android."   # convention plugin build-logic
FIREBASE_CONFIG = "google-services.json"
BUILD_FILES = ("build.gradle.kts", "build.gradle")
SETTINGS_FILES = ("settings.gradle.kts", "settings.gradle")
CATALOG = "gradle/libs.versions.toml"
SKIP_DIRS = frozenset({"build", ".gradle", ".git", ".idea", "node_modules", "buildSrc", "build-logic"})
MAX_DEPTH = 3   # modul Gradle biasanya 1-2 tingkat (app/, feature/login/); lebih dalam = bukan modul
# source set yang tidak ikut APK rilis
TEST_SOURCE_SETS = re.compile(r"^(test|androidTest|testFixtures)([A-Z]\w*)?$")   # flavor `testing` tetap ikut APK
# plugin Secrets Gradle: isi file ini masuk BuildConfig/manifest, jadi ikut APK
SECRETS_PLUGIN_FILES = ("secrets.properties", "local.defaults.properties")
_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def _catalog_table(root: Path, name: str) -> dict:
    """Tabel [name] version catalog; rusak / bukan tabel = {} (file repo tak tepercaya, jangan crash)."""
    p = root / CATALOG
    try:
        table = tomllib.loads(p.read_text(errors="replace")).get(name, {}) if p.is_file() else {}
    except (tomllib.TOMLDecodeError, OSError):
        return {}
    return table if isinstance(table, dict) else {}


def _plugin_aliases(root: Path) -> dict[str, str]:
    """alias version catalog -> id plugin, mis. `android.application` -> com.android.application."""
    out = {}
    for alias, spec in _catalog_table(root, "plugins").items():
        pid = spec.get("id") if isinstance(spec, dict) else spec.split(":")[0] if isinstance(spec, str) else None
        if isinstance(pid, str) and pid:
            out[re.sub(r"[-_]", ".", alias)] = pid
    return out


def catalog_versions(root: Path) -> dict[str, str]:
    """[versions] version catalog, kunci dinormalisasi seperti accessor Gradle (minSdk, min-sdk -> min.sdk)."""
    return {re.sub(r"[-_]", ".", k): str(v) for k, v in _catalog_table(root, "versions").items()
            if isinstance(v, (str, int)) and not isinstance(v, bool)}


def module_kind(build_text: str, aliases: dict[str, str]) -> str | None:
    """"app", "library", atau None dari isi build.gradle(.kts) (komentar dibuang dulu)."""
    text = _COMMENT.sub("", build_text)
    ids = set(re.findall(r"""(?:\bid\s*\(?\s*|\bapply\s*\(?\s*plugin\s*[:=]\s*)["']([\w.\-]+)["']""", text))
    ids |= {aliases.get(a, "") for a in re.findall(r"\balias\s*\(\s*libs\.plugins\.([\w.]+)", text)}
    # convention plugin build-logic (mis. `nowinandroid.android.application`) membungkus plugin AGP yang sama
    if any(i == APP_PLUGIN or i.endswith(CONVENTION_APP) for i in ids):
        return "app"
    return "library" if any(i in (LIB_PLUGIN, DYNAMIC_FEATURE) or CONVENTION_ANDROID in i for i in ids) else None


def _build_file(d: Path) -> Path | None:
    return next((d / b for b in BUILD_FILES if (d / b).is_file()), None)


def gradle_root(start: Path, stop: Path | None = None) -> Path | None:
    """Folder settings.gradle(.kts) terdekat dari `start` ke atas (berhenti di `stop`, mis. root git)."""
    for d in (start, *start.parents):
        if any((d / s).is_file() for s in SETTINGS_FILES):
            return d
        if stop is not None and d == stop:
            return None
    return None


def modules(root: Path) -> dict[str, str]:
    """Modul Android di bawah root: path relatif -> "app" / "library". Modul non-Android dilewati."""
    aliases = _plugin_aliases(root)
    out = {}
    for dp, dirs, _ in os.walk(root):
        d = Path(dp)
        depth = len(d.relative_to(root).parts)
        # nama folder berkarakter kontrol (mis. escape ANSI) tak boleh sampai ke terminal / laporan
        dirs[:] = [] if depth >= MAX_DEPTH else sorted(x for x in dirs if x not in SKIP_DIRS
                                                       and not x.startswith(".") and x.isprintable())
        bf = _build_file(d) if depth else None
        if bf and (kind := module_kind(bf.read_text(errors="replace"), aliases)):
            out[d.relative_to(root).as_posix()] = kind
    return out


@dataclass(frozen=True)
class Project:
    root: Path              # folder settings.gradle(.kts)
    app_module: str | None  # relatif ke root; None = repo library murni
    modules: dict           # semua modul Android (app + library)

    def ships(self, rel: str) -> bool:
        """File (relatif ke root) ikut APK: source set non-tes semua modul Android (library di repo yang sama
        dianggap dipakai app, arah aman), build file semua modul Android (buildConfigField/resValue library juga
        terkompilasi ke APK), google-services.json modul app, dan file properties plugin Secrets Gradle."""
        if rel in SECRETS_PLUGIN_FILES:
            return True
        for m in self.modules:
            if not rel.startswith(m + "/"):
                continue
            sub = rel[len(m) + 1:]
            if sub.startswith("src/"):
                parts = sub.split("/")
                return len(parts) > 2 and not TEST_SOURCE_SETS.match(parts[1])
            if sub in BUILD_FILES or (m == self.app_module and sub == FIREBASE_CONFIG):
                return True
        return False

    def ignored_roots(self) -> list[str]:
        """Folder / file yang boleh dibuka saat mencari file di-gitignore yang tetap ikut APK. Bukan folder modul
        utuh: build/ modul bisa berukuran GB."""
        return ([f"{m}/src/" for m in self.modules] + [f"{m}/{b}" for m in self.modules for b in BUILD_FILES]
                + [f"{self.app_module}/{FIREBASE_CONFIG}"] * bool(self.app_module) + list(SECRETS_PLUGIN_FILES))


class ChooseModule(ValueError):
    """Lebih dari satu modul app: user harus memilih (pesan berisi daftarnya)."""


def detect(repo: Path, stop: Path | None = None) -> Project | None:
    """Project Gradle untuk `--source repo`. None = bukan repo Gradle Android.
    `repo` boleh root project atau folder modul app. Lebih dari satu modul app di root -> ChooseModule."""
    root = gradle_root(repo.resolve(), stop.resolve() if stop else None)
    if root is None:
        return None
    mods = modules(root)
    if not mods:
        return None
    here = repo.resolve().relative_to(root).as_posix()
    if here != "." and mods.get(here) == "app":
        return Project(root, here, mods)
    apps = sorted(m for m, k in mods.items() if k == "app")
    if len(apps) > 1:
        raise ChooseModule("repo ini punya lebih dari satu modul app (plugin com.android.application): "
                           + ", ".join(apps) + ". Jalankan ulang dengan --source <repo>/<modul> untuk modul "
                           "yang APK-nya diperiksa.")
    return Project(root, apps[0] if apps else None, mods)


def _check_plugin_forms() -> None:
    """Bentuk pemasangan plugin lain, source set mirip tes, dan version catalog rusak (review independen)."""
    import tempfile
    assert module_kind('apply(plugin = "com.android.application")', {}) == "app", "Kotlin DSL apply()"
    assert module_kind('plugins { id("com.android.dynamic-feature") }', {}) == "library", "dynamic feature"
    assert module_kind('plugins { id("nowinandroid.android.feature") }', {}) == "library", "convention feature"
    assert module_kind('fooId("com.android.application")', {}) is None, "bukan pemanggilan id()"
    assert not TEST_SOURCE_SETS.match("testing") and not TEST_SOURCE_SETS.match("testnet"), "flavor test*"
    assert TEST_SOURCE_SETS.match("testDebug") and TEST_SOURCE_SETS.match("androidTestStagingDebug")
    with tempfile.TemporaryDirectory() as t:
        (Path(t) / "gradle").mkdir()
        for bad in ('plugins = 3\nversions = "x"\n', '[plugins]\na = { id = 5 }\nb = 7\n[versions]\nok = true\n'):
            (Path(t) / CATALOG).write_text(bad)
            assert _plugin_aliases(Path(t)) == {} and catalog_versions(Path(t)) == {}, bad
    p = Project(Path("/x"), "app", {"app": "app"})
    assert "app/" not in p.ignored_roots() and not any(r.startswith("app/build/") for r in p.ignored_roots()), \
        "folder build/ modul jangan dijelajahi"


def _selfcheck() -> None:
    import tempfile
    al = {"android.application": APP_PLUGIN}
    assert module_kind('plugins {\n  id("com.android.application")\n}', {}) == "app"
    assert module_kind("apply plugin: 'com.android.application'", {}) == "app"
    assert module_kind("plugins { alias(libs.plugins.android.application) }", al) == "app", "alias catalog"
    assert module_kind("plugins { id 'com.android.library' }", {}) == "library"
    assert module_kind('plugins { alias(libs.plugins.nia.android.application) }',
                       {"nia.android.application": "nowinandroid.android.application"}) == "app", "convention plugin"
    assert module_kind('plugins { id("nowinandroid.android.library") }', {}) == "library"
    assert module_kind('// id("com.android.application")\nplugins { id("kotlin") }', {}) is None, "komentar"
    _check_plugin_forms()
    with tempfile.TemporaryDirectory() as t:
        r = Path(t)
        (r / "settings.gradle.kts").write_text('include(":mobile", ":core", ":wear")\n')
        (r / "gradle").mkdir()
        (r / CATALOG).write_text('[versions]\nmin-sdk = "24"\n[plugins]\n'
                                 'android-application = { id = "com.android.application", version = "8.5" }\n')
        for m, body in (("mobile", "plugins { alias(libs.plugins.android.application) }"),
                        ("core", "plugins { id(\"com.android.library\") }"), ("server", "plugins { java }")):
            (r / m).mkdir()
            (r / m / "build.gradle.kts").write_text(body)
        p = detect(r)
        assert p.app_module == "mobile" and p.modules == {"core": "library", "mobile": "app"}, p
        assert catalog_versions(r) == {"min.sdk": "24"}
        assert detect(r / "mobile").app_module == "mobile", "--source ke folder modul"
        shipped = ("mobile/src/main/res/values/strings.xml", "mobile/src/prod/java/A.kt", "core/src/main/kotlin/K.kt",
                   "mobile/build.gradle.kts", "core/build.gradle.kts", "mobile/google-services.json",
                   *SECRETS_PLUGIN_FILES)
        not_shipped = ("mobile/src/test/java/T.kt", "mobile/src/androidTest/java/T.kt", "core/google-services.json",
                       "server/src/main/A.java", "server/build.gradle.kts", "build.gradle.kts", "mobile/src/main")
        assert all(p.ships(x) for x in shipped) and not any(p.ships(x) for x in not_shipped), \
            {x: p.ships(x) for x in shipped + not_shipped}
        (r / "wear").mkdir()
        (r / "wear" / "build.gradle").write_text("apply plugin: 'com.android.application'\n")
        try:
            detect(r)
            raise AssertionError("dua modul app harus diminta pilih")
        except ChooseModule as e:
            assert "mobile, wear" in str(e)
        assert detect(r / "wear").app_module == "wear"
        (r / "mobile" / "build.gradle.kts").write_text("plugins { id(\"com.android.library\") }")
        (r / "wear" / "build.gradle").unlink()
        lib = detect(r)
        assert lib.app_module is None and lib.ships("mobile/build.gradle.kts"), "repo library: build file ikut APK pemakai"
        assert not lib.ships("mobile/google-services.json"), "repo library: tanpa modul app"
    with tempfile.TemporaryDirectory() as t:
        assert detect(Path(t)) is None, "bukan repo Gradle"
    print("gradle_project selfcheck OK")


def _selfcheck_scan(gitleaks: Path | None) -> None:
    """Ujung ke ujung source_scan.scan repo native: secret di source set app = ikut APK, di README / tes = tidak."""
    import tempfile
    import source_scan
    fake = "AKIA" + "Q4MZ7TRW2KXN7PLD"   # dirakit runtime supaya file ini tak memicu scanner
    with tempfile.TemporaryDirectory() as t:
        r = Path(t)
        (r / "settings.gradle").write_text("include ':mobile'\n")
        (r / "mobile/src/main/java/x").mkdir(parents=True)
        (r / "mobile/src/test/java/x").mkdir(parents=True)
        (r / "mobile/build.gradle").write_text("apply plugin: 'com.android.application'\n")
        (r / "mobile/src/main/java/x/K.kt").write_text(f'val k = "{fake}"\n')
        (r / "mobile/src/test/java/x/T.kt").write_text(f'val k = "{fake}"\n')
        (r / "README.md").write_text(f"contoh {fake}\n")
        (r / "secrets.properties").write_text("MAPS_API_KEY=palsu\n")   # file palsu plugin Secrets Gradle
        source_scan._git_commit_all(r)
        rep = source_scan.scan(r / "mobile", gitleaks, True, detect(r / "mobile"))
        assert rep["gradle"]["app_module"] == "mobile" and rep["app_dir"] == ".", rep.get("gradle")
        cred = [(c["path"], c["ships_in_apk"]) for c in rep["credential_files"]]
        assert cred == [("secrets.properties", True)], f"file plugin Secrets Gradle = file kredensial ikut APK: {cred}"
        if not rep["gitleaks"]["ran"]:
            print("gradle_project scan OK (gitleaks tidak jalan: secret tidak dicek)")
            return
        ships = {f["File"]: f["ships_in_apk"] for f in rep["working_tree"] if f["RuleID"].startswith("aws")}
        assert ships == {"mobile/src/main/java/x/K.kt": True, "mobile/src/test/java/x/T.kt": False,
                         "README.md": False}, ships
        assert fake not in str(rep), "nilai secret tak boleh keluar"
        assert not any("src/<flavor>" in x for x in rep["gitleaks"]["not_scanned"]), \
            "repo native: varian di-gitignore tetap dipindai, jangan disebut tak terbaca"
    print("gradle_project scan OK")


if __name__ == "__main__":
    _selfcheck()
