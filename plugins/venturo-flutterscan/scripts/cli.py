#!/usr/bin/env python3
"""flutterscan — satu CLI: interaktif (tanpa argumen) / parametrik (untuk CI/CD).

  flutterscan                      # wizard tanya-jawab
  flutterscan app.apk              # non-interaktif
  flutterscan app.apk --fail-under 70   # CI: exit 1 bila skor < 70
  flutterscan --source ~/proj/app  # scan kebocoran secret dari repo (riwayat git + file)
  flutterscan --selfcheck

Bagian dari plugin venturo-flutterscan: STATIK saja (tanpa uji dinamis/AI).
Pesan status ke stderr; stdout hanya berisi hasil (ringkasan, atau JSON/HTML dgn --stdout).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import flutterscan as fscan  # noqa: E402  (classifier)
import gitleaks_run  # noqa: E402
import render as rnd         # noqa: E402  (renderer)

VERSION = "0.3"
# gitleaks: env eksplisit menang, selain itu cari di PATH (instalasi normal brew/distro)
GITLEAKS = Path(os.environ.get("FLUTTERSCAN_GITLEAKS") or shutil.which("gitleaks") or "gitleaks")


def status(msg: str) -> None:
    """Pesan progres/degrade → stderr, supaya stdout (--stdout) tetap JSON/HTML murni."""
    print(msg, file=sys.stderr)

EPILOG = """\
contoh:
  flutterscan                              wizard interaktif (pilih APK dari daftar/menu)
  flutterscan app.apk                      scan APK Android (file di folder ini)
  flutterscan app.ipa                      scan IPA iOS (statis) — laporan & skor satu format
  flutterscan ~/proj/build/app.apk         APK di folder lain — kasih path saja
  flutterscan "/path/with spaces/app.apk"  path berspasi → pakai tanda kutip
  flutterscan ./folder/                    folder berisi APK (dipilih bila cuma satu)
  flutterscan app.apk --format json --stdout | jq .summary.score   # untuk CI/integrasi
  flutterscan app.apk --fail-under 70 --quiet                      # gate CI (exit 1 bila kurang)

output: findings-<App>.json + report-<App>.html (default di folder APK; ubah dgn -o).
path APK boleh relatif atau absolut, dari folder mana pun.
"""


def find_apks(root: Path, depth: int = 2) -> list[Path]:
    """Cari *.apk di dalam `root` sampai kedalaman `depth` (root bisa file apk itu sendiri)."""
    root = root.expanduser()
    if root.is_file():
        return [root] if root.suffix.lower() == ".apk" else []
    if not root.is_dir():
        return []
    out = []
    for p in sorted(root.rglob("*.apk")):
        try:
            if len(p.relative_to(root).parts) <= depth:
                out.append(p)
        except ValueError:
            pass
    return out


def detect_apk(apk: Path) -> dict:
    """flutter = ada libflutter.so; re_able = ada libapp.so (AOT rilis, kode Dart terbaca).
    Build Flutter DEBUG punya libflutter.so tanpa libapp.so → flutter tapi kode Dart tak terbaca."""
    names = set()
    try:
        with zipfile.ZipFile(apk) as z:
            names = {n.rsplit("/", 1)[-1] for n in z.namelist()}
    except (OSError, zipfile.BadZipFile):
        pass
    return {"flutter": "libflutter.so" in names, "re_able": "libapp.so" in names}


def gitleaks_status(requested: bool, binary_exists: bool) -> dict:
    """Status JUJUR scan secret → data di report, biar '0 secret' tak disalahartikan 'aman'.
    ran=False artinya scanner TAK jalan (bukan bersih)."""
    if not requested:
        return {"requested": False, "ran": False, "reason": "dinonaktifkan (--no-gitleaks)"}
    if not binary_exists:
        return {"requested": True, "ran": False, "reason": f"biner gitleaks tak ditemukan ({GITLEAKS}); pasang gitleaks atau set FLUTTERSCAN_GITLEAKS"}
    return {"requested": True, "ran": True, "reason": None}


def run_scan(apk: Path, use_gitleaks: bool, quiet: bool) -> dict:
    facts = fscan.apk_facts(str(apk))
    re_facts = fscan.mine_strings(str(apk))   # {} bila tak ada libapp.so (build debug / native)
    secrets = []
    gl_status = gitleaks_status(bool(use_gitleaks), GITLEAKS.is_file())
    if gl_status["ran"]:
        try:
            secrets = fscan.run_gitleaks(str(apk), str(GITLEAKS))
        except fscan.GitleaksSkipped as e:   # jujur: tak selesai != 0 secret
            gl_status = {"requested": True, "ran": False, "reason": str(e)}
            if not quiet:
                status(f"  (gitleaks dilewati — {e}; temuan lain tetap jalan)")
    elif use_gitleaks and not quiet:
        status(f"  (gitleaks dilewati — {gl_status['reason']})")
    F = fscan.Findings()
    fscan.apply_rules(facts, re_facts, secrets, F)
    report = fscan.build(str(apk), facts, re_facts, F)
    if gl_status.get("ran"):
        gl_status = {**gl_status, "not_scanned": list(gitleaks_run.NOT_SCANNED)}
    report.setdefault("scan_meta", {})["gitleaks"] = gl_status
    return report


def _base(apk: Path) -> str:
    return apk.stem.replace(" ", "_")


def report_path(apk: Path, out_dir: Path, fmt: str) -> Path:
    """File laporan yang dicatat di riwayat: HTML bila ditulis, selain itu JSON."""
    return out_dir / (f"findings-{_base(apk)}.json" if fmt == "json" else f"report-{_base(apk)}.html")


def remember(kind: str, report: dict, items: list[dict], app: str | None, name: str | None,
             where: Path | str) -> dict:
    """Catat scan di riwayat lokal (~/.venturo, bukan repo) + pasang perbandingannya di report["previous_scan"].
    Bukan report["history"]: key itu milik secret riwayat git di laporan source."""
    import history
    e = history.entry(kind, app or name or "app", name, (report.get("summary") or {}).get("score"), items, str(where))
    report["previous_scan"] = history.record({**e, "gitleaks_skipped": gitleaks_skipped(report),
                                              "gitleaks_ids": [x["id"] for x in items if history.is_gitleaks(x)]})
    return report["previous_scan"]


def gitleaks_skipped(report: dict) -> bool:
    """Gitleaks tak jalan di scan ini (APK/IPA: scan_meta, source: gitleaks, gabungan: salah satunya):
    secret lama jadi "belum dicek ulang", BUKAN beres."""
    src, apk = report.get("source") or {}, report.get("apk") or {}
    states = (report.get("gitleaks"), (report.get("scan_meta") or {}).get("gitleaks"),
              src.get("gitleaks"), (apk.get("scan_meta") or {}).get("gitleaks"))
    return any(st is not None and not st.get("ran") for st in states)


def remember_app(kind: str, report: dict, artifact: Path, where: Path | str) -> dict:
    """APK/IPA: temuan non-positif; app = paket/bundle ID, cadangan nama app lalu nama file."""
    t = report.get("target") or {}
    return remember(kind, report, [x for x in report["findings"] if not x.get("positive")],
                    t.get("package") or t.get("app_name") or artifact.stem, t.get("app_name"), where)


def history_line(diff: dict | None) -> str | None:
    if not diff or not diff.get("previous"):
        return None
    unchecked = (f" ({len(diff['unchecked'])} di antaranya belum dicek ulang, gitleaks tak jalan)"
                 if diff.get("unchecked") else "")
    return (f"dibanding scan {diff['previous'][:16].replace('T', ' ')}: {len(diff['new'])} baru, "
            f"{len(diff['fixed'])} beres, {len(diff['still'])} masih ada{unchecked}")


def write_outputs(report: dict, apk: Path, out_dir: Path, fmt: str) -> dict:
    base = _base(apk)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    if fmt in ("json", "both"):
        p = out_dir / f"findings-{base}.json"
        p.write_text(to_json(report), encoding="utf-8")
        paths["json"] = p
    if fmt in ("html", "both"):
        p = out_dir / f"report-{base}.html"
        p.write_text(rnd.render(report), encoding="utf-8")
        paths["html"] = p
    return paths


def print_summary(report: dict, paths: dict) -> None:
    s = report["summary"]
    c = s["counts"]
    score_str = f"skor {s['score']}/100" if s.get("score") is not None else "skor — (di luar cakupan: native)"
    print(f"\n  {report['target'].get('package', '?')}  |  {score_str}")
    print(f"  critical {c.get('critical', 0)}  high {c['high']}  medium {c['medium']}  low {c['low']}  info {c['info']}"
          f"  |  baik {s.get('good', 0)}")
    for m in report.get("must_check") or []:
        print(f"  WAJIB CEK {m['id']}: {m['title']}")
    if history_line(report.get("previous_scan")):
        print(f"  {history_line(report['previous_scan'])}")
    for k, p in paths.items():
        print(f"  {k:8}: {p}")
    if "html" in paths:
        print("  -> buka di browser; Ctrl-P → Save as PDF")


# ---------- doctor: tool apa yang ada → kemampuan apa yang terbuka ----------

SOURCE_DEFAULT_FORMAT = "json"   # keputusan 14 Des: laporan HTML/PDF source hanya bila user memintanya
REQUIRED_PY = ("androguard", "lxml", "loguru", "cvss")
MIN_PY = (3, 9)


def _tool_version(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
        return out.splitlines()[0] if out else "?"
    except (OSError, subprocess.SubprocessError):
        return "?"


def _check_python() -> tuple[bool, str, str]:
    import importlib.metadata as md
    import importlib.util as iu
    missing = [m for m in REQUIRED_PY if iu.find_spec(m) is None]
    py = ".".join(map(str, sys.version_info[:3]))
    if sys.version_info[:2] < MIN_PY or missing:
        why = f"Python {py}" + (f", kurang: {', '.join(missing)}" if missing else " (butuh >= 3.9)")
        return False, why, ('python3 -m venv ~/.venturo/flutterscan-venv && ~/.venturo/flutterscan-venv/bin/pip '
                            'install "androguard==4.1.4" lxml loguru "cvss==3.6"  (path ini dipakai otomatis; lokasi lain: set FLUTTERSCAN_PY)')
    return True, f"Python {py}, androguard {md.version('androguard')}, lxml, loguru, cvss {md.version('cvss')}", ""


IOS_REQUIRED_PY = ("cvss",)   # severity secret iOS dihitung CVSS; lief opsional
IOS_INSTALL_HINT = ('pasang venv yang sama dengan scan APK: python3 -m venv ~/.venturo/flutterscan-venv && '
                    '~/.venturo/flutterscan-venv/bin/pip install "cvss==3.6"  (lief opsional: pip install "lief>=0.15.0")')


def _ios_ready() -> tuple[bool, str, str]:
    """Kemampuan scan IPA: (ok, detail, cara). Tanpa lib cvss, scan error begitu ketemu secret."""
    import importlib.util as iu
    missing = [m for m in IOS_REQUIRED_PY if iu.find_spec(m) is None]
    if missing:
        return False, f"kurang: {', '.join(missing)}", IOS_INSTALL_HINT
    lief_ok = iu.find_spec("lief") is not None
    return (True, "cvss, parser Mach-O bawaan (pure-Python)" + (" + LIEF (lebih teliti)" if lief_ok else ""),
            "" if lief_ok else 'LIEF opsional untuk parsing Mach-O lebih teliti: pip install "lief>=0.15.0"')


def doctor() -> int:
    """Seperti `flutter doctor`: cek tool, tampilkan kemampuan yang terbuka. Exit 1 hanya
    kalau yang WAJIB kurang; tool opsional yang absen cuma menutup kemampuan terkait."""
    gl_ok = GITLEAKS.is_file()
    gl_old = gitleaks_run.too_old(str(GITLEAKS)) if gl_ok else None
    need = ".".join(map(str, gitleaks_run.MIN_VERSION))
    checks = [
        ("wajib", "scan APK statik", _check_python()),
        ("opsional", "secret di APK + scan kebocoran source/riwayat git",
         (gl_ok and not gl_old and bool(shutil.which("git")),
          gl_old or (f"gitleaks {_tool_version([str(GITLEAKS), 'version'])}, git" if gl_ok
                     else "gitleaks tidak ditemukan"), "" if gl_ok and not gl_old else
          f"pasang gitleaks {need} atau lebih baru (brew/paket distro/rilis GitHub); dicari di PATH atau "
          "FLUTTERSCAN_GITLEAKS")),
        ("opsional", "scan IPA iOS statik (Info.plist, entitlements, Mach-O, string Dart)", _ios_ready()),
    ]
    print("\nflutterscan doctor")
    for level, unlocks, (ok, detail, hint) in checks:
        print(f"[{'✓' if ok else '✗' if level == 'wajib' else '!'}] {unlocks}  ({level})")
        print(f"    {detail}")
        if hint:
            print(f"    cara: {hint}")
    active = sum(1 for _, _, (ok, _, _) in checks if ok)
    print(f"{active} dari {len(checks)} kemampuan aktif.")
    return 0 if checks[0][2][0] else 1


# ---------- mode interaktif ----------

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return val or default


def resolve_apk_interactive() -> Path | None:
    """Pilih APK: nomor dari daftar, path file, atau direktori (menelusuri isinya). None=batal."""
    search = Path.cwd()
    while True:
        apks = find_apks(search, depth=2)
        if apks:
            print(f"\nAPK di {search}:")
            for i, p in enumerate(apks, 1):
                try:
                    show = p.relative_to(search)
                except ValueError:
                    show = p
                print(f"  {i}) {show}")
            hint = "nomor / path APK / folder (kosong=batal)"
        else:
            print(f"\n(tak ada .apk di {search})")
            hint = "path APK / folder (kosong=batal)"
        raw = ask(hint).strip().strip('"').strip("'")
        if not raw:
            return None
        if raw.isdigit() and apks:
            n = int(raw)
            if 1 <= n <= len(apks):
                return apks[n - 1]
            print("  ! nomor di luar daftar")
            continue
        p = Path(raw).expanduser()
        if p.is_file() and p.suffix.lower() == ".apk":
            return p
        if p.is_dir():
            search = p  # telusuri folder ini
            continue
        print(f"  ! bukan APK/folder: {p}")


def wizard() -> int:
    print("flutterscan — mode interaktif (Enter = default)")
    apk = resolve_apk_interactive()
    if apk is None:
        print("  (batal)")
        return 1
    d = detect_apk(apk)
    kind = ("app Flutter rilis (libapp.so, kode Dart terbaca)" if d["re_able"]
            else "app Flutter DEBUG (tanpa libapp.so, kode Dart tak terbaca)" if d["flutter"]
            else "BUKAN Flutter (native)")
    print(f"  Terdeteksi: {kind}")
    use_gl = ask("Scan secret dgn gitleaks?", "y").lower().startswith("y")
    out_dir = Path(ask("Folder output", str(apk.parent))).expanduser()
    print("\nMemindai…")
    report = run_scan(apk, use_gl, quiet=False)
    remember_app("apk", report, apk, report_path(apk, out_dir, "both"))
    paths = write_outputs(report, apk, out_dir, "both")
    print_summary(report, paths)
    if ask("Buka laporan di browser?", "n").lower().startswith("y"):
        open_in_browser(paths.get("html"))
    return 0


def open_in_browser(html: Path | None) -> None:
    if not html:
        return
    # webbrowser (stdlib) lintas-OS: Linux(xdg-open)/mac(open)/Windows(start).
    import webbrowser
    try:
        webbrowser.open(html.resolve().as_uri())
    except Exception:
        pass


def scan_source(repo: Path) -> dict | None:
    """Secret (gitleaks riwayat + file), konfigurasi Android, library. None = gagal (pesan ke stderr).
    Nilai secret tak pernah ada di output (lihat source_scan)."""
    import osv
    import source_config
    import source_scan
    if not (repo / "pubspec.yaml").is_file():
        print(f"pubspec.yaml tak ada di {repo}; tunjuk folder app Flutter (yang berisi pubspec.yaml)",
              file=sys.stderr)
        return None
    try:
        rep = source_scan.scan(repo, GITLEAKS)
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        print(f"scan source gagal: {e}", file=sys.stderr)
        return None
    rep["config"] = source_config.scan(repo)   # manifest/NSC/gradle: aturan + CVSS sama dengan scan APK
    rep["libraries"] = osv.scan(repo)          # pubspec.lock vs DB OSV lokal; tanpa jaringan
    return rep


def _public(x):
    """Tanpa SecretHash: hash bergaram nilai secret cukup untuk ID di dalam program, tak perlu ada di
    laporan (pemegang laporan + file garam di laptop yang sama bisa menebak secret lemah)."""
    if isinstance(x, dict):
        return {k: _public(v) for k, v in x.items() if k != "SecretHash"}
    return [_public(v) for v in x] if isinstance(x, list) else x


def to_json(data) -> str:
    """Satu-satunya jalan laporan/riwayat jadi teks JSON."""
    return json.dumps(_public(data), indent=1, ensure_ascii=False)


def write_report(data: dict, html: str | None, stem: Path, fmt: str, stdout: bool) -> None:
    """Tulis JSON dan/atau HTML. HTML hanya bila fmt meminta (laporan atas permintaan user)."""
    if stdout:
        sys.stdout.write(html if fmt == "html" and html else to_json(data) + "\n")
        return
    stem.parent.mkdir(parents=True, exist_ok=True)
    # bukan with_suffix: nama berversi (`combined-app-1.2.0`) akan terpotong jadi `combined-app-1.2`
    json_path, html_path = (stem.parent / (stem.name + ext) for ext in (".json", ".html"))
    if fmt in ("json", "both"):
        json_path.write_text(to_json(data), encoding="utf-8")
        print(f"json : {json_path}")
    if fmt in ("html", "both") and html:
        html_path.write_text(html, encoding="utf-8")
        print(f"html : {html_path}  (buka di browser; Ctrl-P -> Save as PDF)")


REPORT_AUDIENCE = {"gabungan": "untuk tim: APK + repo, satu daftar perbaikan",
                   "apk": "aman dibagikan ke luar: hanya app yang dirilis",
                   "source": "untuk tim: secret repo/riwayat git, konfigurasi, library"}


def _slug(comb: dict) -> str:
    """Nama file laporan dari nama app; nama non-Latin jatuh ke nama paket supaya file app lain tak tertimpa."""
    for name in ((comb["apk"].get("target") or {}).get("app_name"), comb.get("package")):
        slug = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")
        if slug:
            return slug
    return "app"


def report_set(comb: dict) -> dict[str, str]:
    """Tiga laporan HTML dari satu scan gabungan: gabungan, APK saja, source saja."""
    import render_source
    return {"gabungan": render_source.render_combined(comb), "apk": rnd.render(comb["apk"]),
            # judul seragam: nama app dari APK (label di source bisa @string yang tak terbaca)
            "source": render_source.render_source({**comb["source"], "config": {
                **(comb["source"].get("config") or {}),
                "app_label": (comb["apk"].get("target") or {}).get("app_name")}})}


def run_combined(apk_report: dict, apk: Path, repo: Path, a: argparse.Namespace) -> int:
    """APK + source jadi satu laporan (merge deterministik). Skor dari APK."""
    import merge
    import render_source
    status("  scan source (secret riwayat git + konfigurasi + library), bisa beberapa menit di repo besar ...")
    src = scan_source(repo)
    if src is None:
        return 2
    comb = merge.merge(apk_report, src)
    import source_scan
    comb["version"] = source_scan.version_check(repo, (apk_report.get("target") or {}).get("version_name"))
    fmt = a.format or SOURCE_DEFAULT_FORMAT
    out_dir = Path(a.out_dir).expanduser() if a.out_dir else apk.parent
    remember("gabungan", comb, comb["merged"],
             comb["package"] or comb["application_id"], (apk_report.get("target") or {}).get("app_name"),
             "(stdout)" if a.stdout else out_dir / (f"laporan-{_slug(comb)}-gabungan.html" if fmt in ("html", "both")
                                                    else f"combined-{apk.stem}.json"))
    if a.stdout:
        sys.stdout.write(render_source.render_combined(comb) if fmt == "html"
                         else to_json(comb) + "\n")
        return fail_under_gate(comb["summary"]["score"], a.fail_under, apk.name)
    write_report(comb, None, out_dir / f"combined-{apk.stem}", "json", False)   # selalu: bahan olahan Claude
    if fmt in ("html", "both"):
        # laporan atas permintaan: 3 sekaligus supaya bisa dibagikan sesuai pembaca
        for kind, html in report_set(comb).items():
            dest = out_dir / f"laporan-{_slug(comb)}-{kind}.html"
            dest.write_text(html, encoding="utf-8")
            print(f"html : {dest}  ({REPORT_AUDIENCE[kind]})")
    if not a.quiet:
        s = comb["summary"]
        status(f"  skor APK {s['score']}  |  " + "  ".join(f"{k} {v}" for k, v in s["counts"].items())
               + f"  |  keduanya {s['by_origin']['keduanya']}, APK saja {s['by_origin']['apk']}, "
               f"source saja {s['by_origin']['source']}")
        if history_line(comb.get("previous_scan")):
            status(f"  {history_line(comb['previous_scan'])}")
        if comb["package_match"] is False:
            status(f"  PERINGATAN: paket APK {comb['package']} beda dengan repo {comb['application_id']}")
    return fail_under_gate(comb["summary"]["score"], a.fail_under, apk.name)


def fail_under_gate(score: int | None, threshold: int | None, name: str) -> int:
    """Gate CI --fail-under: 1 bila skor < ambang. App native (tanpa skor) dilewati, bukan crash."""
    if threshold is None:
        return 0
    if score is None:
        print(f"[flutterscan] --fail-under dilewati: {name} di luar cakupan (native, tak diberi skor)", file=sys.stderr)
        return 0
    if score < threshold:
        print(f"GAGAL: skor {score} < ambang {threshold}", file=sys.stderr)
        return 1
    return 0


def scan_mode(apk_arg: str | None, source_arg: str | None) -> str:
    """APK + repo -> satu laporan gabungan; selain itu sesuai yang tersedia."""
    if apk_arg and source_arg:
        return "combined"
    return "source" if source_arg else "apk"


def run_source(repo: Path, a: argparse.Namespace) -> int:
    rep = scan_source(repo)
    if rep is None:
        return 2
    fmt = a.format or SOURCE_DEFAULT_FORMAT
    import merge
    import render_source
    out_dir = Path(a.out_dir).expanduser() if a.out_dir else Path.cwd()
    stem = out_dir / f"source-{Path(rep['repo']).name}"
    cfg = rep.get("config") or {}
    remember("source", rep, merge.secret_items(rep) + (cfg.get("findings") or []) + merge.library_items(rep.get("libraries") or {}),
             cfg.get("application_id") or Path(rep["repo"]).name, cfg.get("app_label"),
             "(stdout)" if a.stdout else stem.parent / (stem.name + (".html" if fmt in ("html", "both") else ".json")))
    html = render_source.render_source(rep) if fmt in ("html", "both") else None
    write_report(rep, html, stem, fmt, a.stdout)
    if not a.quiet:
        gl = rep["gitleaks"]
        if gl["ran"]:
            status(f"  riwayat git: {len(rep['history'])} temuan, file sekarang (tanpa yang di-ignore git): "
                   f"{len(rep['working_tree'])} temuan")
        else:
            status(f"  gitleaks dilewati: {gl['reason']}")
        status("  file kredensial ter-commit: " + ("tidak dicek (bukan repo git)" if rep.get("git") is False
                                                     else str(len(rep["credential_files"]))))
        cfg = rep["config"]
        status(f"  konfigurasi Android: {len(cfg['findings'])} temuan, {len(cfg['uncertain'])} tak pasti"
               if cfg["found"] else f"  konfigurasi Android dilewati: {cfg['reason']}")
        lib = rep["libraries"]
        status(f"  library: {len(lib['findings'])} celah dikenal dari {lib['checked']} paket"
               + (f"  PERINGATAN: {lib['warning']}" if lib.get("warning") else "")
               if lib["ran"] else f"  library TIDAK dicek: {lib['reason']}")
        if history_line(rep.get("previous_scan")):
            status(f"  {history_line(rep['previous_scan'])}")
    return 0


def run_ios(ipa: Path, a: argparse.Namespace) -> int:
    """Scan IPA iOS statis → laporan satu format (render + skor yang sama dengan APK)."""
    if a.source is not None:
        status("Scan IPA tidak mendukung --source. Jalankan scan IPA dan scan --source secara terpisah.")
        return 2
    ok, detail, hint = _ios_ready()
    if not ok:   # cek di depan: tanpa cvss scan baru error di tengah, begitu ketemu secret
        print(f"Scan IPA iOS butuh lib Python yang belum terpasang ({detail}).\ncara: {hint}", file=sys.stderr)
        return 2
    import ios_bridge
    from ios._tools import StepProgress

    if not a.quiet:
        status(f"  scan IPA iOS (statis: Info.plist, entitlements, Mach-O, string Dart) — {ipa.name} ...")
    try:
        report = ios_bridge.scan(ipa, use_gitleaks=not a.no_gitleaks,
                                 progress=StepProgress(None if a.quiet else status))
    except (zipfile.BadZipFile, ValueError, OSError) as e:
        print(f"IPA tak bisa dipindai: {ipa} ({e}). Pastikan file .ipa utuh dan hasil export Xcode.",
              file=sys.stderr)
        return 2
    out_dir = Path(a.out_dir).expanduser() if a.out_dir else ipa.parent
    remember_app("ipa", report, ipa, "(stdout)" if a.stdout else report_path(ipa, out_dir, a.format or "both"))
    if a.stdout:
        fmt = a.format if a.format in ("json", "html") else "json"
        out = rnd.render(report) if fmt == "html" else to_json(report)
        sys.stdout.write(out + ("\n" if not out.endswith("\n") else ""))
    else:
        paths = write_outputs(report, ipa, out_dir, a.format or "both")
        if not a.quiet:
            print_summary(report, paths)
        if a.open:
            open_in_browser(paths.get("html"))
    return fail_under_gate(report["summary"]["score"], a.fail_under, ipa.name)


def _selfcheck_ios_cli() -> None:
    import io
    import plistlib
    import struct
    import tempfile
    from contextlib import redirect_stderr, redirect_stdout
    from unittest.mock import patch

    import history

    def invoke(ipa: Path, *args: str, quiet: bool = True) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = ["flutterscan", str(ipa), "--stdout", *args]
        if quiet:
            argv.append("--quiet")
        # riwayat ke folder sementara: tanpa ini app palsu fixture masuk /flutterscan-status user
        with patch.object(sys, "argv", argv), history.temp_history_dir(), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            code = main()
        return code, stdout.getvalue(), stderr.getvalue()

    with tempfile.TemporaryDirectory() as tmp:
        ipa = Path(tmp) / "fixture.ipa"
        info = {"CFBundleIdentifier": "com.example.fixture", "CFBundleExecutable": "Fixture"}

        def write_fixture(plist: bytes | None, *, has_executable: bool = True,
                          dart_bytes: bytes | None = None, main_bytes: bytes = b"fixture") -> None:
            with zipfile.ZipFile(ipa, "w") as archive:
                bundle = "Payload/Fixture.app"
                archive.writestr(f"{bundle}/Frameworks/Flutter.framework/Flutter", "fixture")
                if has_executable:
                    archive.writestr(f"{bundle}/Fixture", main_bytes)
                if plist is not None:
                    archive.writestr(f"{bundle}/Info.plist", plist)
                if dart_bytes is not None:
                    archive.writestr(f"{bundle}/Frameworks/App.framework/App", dart_bytes)

        ats = {"NSAllowsArbitraryLoads": True}
        write_fixture(plistlib.dumps({**info, "NSAppTransportSecurity": ats}))

        with patch("ios.ios_scanner.run_gitleaks", return_value=(True, [], "")) as gitleaks:
            code, out, err = invoke(ipa, "--no-gitleaks")
            assert code == 0 and not err, err
            report = json.loads(out)
            assert report["scan_meta"]["gitleaks"] == gitleaks_status(False, True)
            assert report["scan_meta"]["dart"]["ran"] is False
            assert report["scan_meta"]["entitlements"]["ran"] is False
            assert "dinonaktifkan (--no-gitleaks)" in rnd.render(report)
            global_ats, = [f for f in report["findings"] if f["rule_id"] == "IOS-ATS-ARBITRARY-LOADS"]
            assert global_ats["severity"] == "high" and report["controls"][0]["state"] == "absent"
            gitleaks.assert_not_called()

            code, out, err = invoke(ipa, quiet=False)
            assert code == 0, err
            gl_meta = json.loads(out)["scan_meta"]["gitleaks"]
            assert gl_meta == {**gitleaks_status(True, True), "not_scanned": list(gitleaks_run.NOT_SCANNED)}, gl_meta
            for stage in ("Ekstraksi IPA", "Info.plist, Mach-O, dan entitlements",
                          "Analisis aset dan string Dart", "Gitleaks pada aset IPA"):
                assert re.search(rf"{re.escape(stage)} \([\d.]+ dtk\)", err), err
            gitleaks.assert_called_once()

        write_fixture(plistlib.dumps(info), dart_bytes=b"https://api.fixture.dev")
        with patch("ios.ios_scanner.run_gitleaks", return_value=(False, [], "gitleaks timeout")):
            code, out, err = invoke(ipa)
            assert code == 0, err
            report = json.loads(out)
            coverage = report["scan_meta"]
            assert coverage["dart"]["ran"] and coverage["macho"]["ran"] is False
            assert report["endpoints"]["hosts"] == ["api.fixture.dev"]
            assert coverage["gitleaks"] == {"requested": True, "ran": False, "reason": "gitleaks timeout"}
            assert "gitleaks timeout" in rnd.render(report)

        entitlements = plistlib.dumps({"get-task-allow": True})
        signature = struct.pack(">7I", 0xFADE0CC0, 28 + len(entitlements), 1, 5, 20,
                                0xFADE7171, 8 + len(entitlements)) + entitlements
        payload = b"http://encrypted.fixture.dev"
        encrypted = (struct.pack("<18I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, 40, 0, 0,
                                 0x2C, 24, 72, len(payload), 1, 0, 0x1D, 16, 72 + len(payload), len(signature))
                     + payload + signature)
        clear_main = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0x200000, 0)
        clear_dart = b"https://api.fixture.dev"
        for executable, dart, paths in (
            (encrypted, encrypted, ["Fixture", "Frameworks/App.framework/App"]),
            (clear_main, encrypted, ["Frameworks/App.framework/App"]),
            (encrypted, clear_dart, ["Fixture"]),
        ):
            write_fixture(plistlib.dumps({**info, "NSAppTransportSecurity": ats}),
                          main_bytes=executable, dart_bytes=dart)
            with patch("ios.macho_analyzer._analyze_with_lief", return_value=None):
                code, out, err = invoke(ipa, "--no-gitleaks")
            assert code == 0, err
            report = json.loads(out)
            coverage = report["scan_meta"]
            assert coverage["encrypted_binaries"] == paths
            assert coverage["macho"]["ran"] == (executable == clear_main)
            if executable == encrypted:
                assert "FairPlay" in coverage["macho"]["reason"]
            assert coverage["entitlements"]["ran"] == (executable == encrypted)
            assert coverage["dart"]["ran"] == (dart == clear_dart)
            expected = ["IOS-ATS-ARBITRARY-LOADS"]
            if executable == encrypted:
                expected.append("IOS-GET-TASK-ALLOW")
            else:
                expected.append("IOS-NO-STACK-CANARY")
            rules = [f["rule_id"] for f in report["findings"]]
            assert rules == expected, (paths, rules)
            html = rnd.render(report)
            assert "Analisis kode terbatas karena enkripsi FairPlay" in html and "Skor cakupan terbatas" in html

        code, out, err = invoke(ipa, "--source", tmp)
        assert code == 2 and not out and "--source" in err, (code, err)

        for plist, message in (
            (None, "Info.plist tidak ditemukan"),
            (plistlib.dumps(["fixture"]), "Info.plist harus berisi dictionary"),
            (b'<?xml version="1.0"?><plist>', "Info.plist tidak bisa dibaca"),
        ):
            write_fixture(plist)
            code, out, err = invoke(ipa, "--fail-under", "90")
            assert code == 2 and not out and message in err, (code, err)

        write_fixture(plistlib.dumps(info), has_executable=False)
        code, out, err = invoke(ipa)
        assert code == 2 and not out and "CFBundleExecutable" in err, (code, err)

        for enabled, expected in ((False, "present"), (True, "absent")):
            mixed_ats = {**ats, "NSAllowsArbitraryLoadsInWebContent": enabled}
            write_fixture(plistlib.dumps({**info, "NSAppTransportSecurity": mixed_ats}))
            code, out, err = invoke(ipa, "--no-gitleaks")
            assert code == 0, err
            report = json.loads(out)
            findings = {f["rule_id"]: f for f in report["findings"]}
            global_ats = findings["IOS-ATS-ARBITRARY-LOADS"]
            assert global_ats["severity"] == "info" and "iOS 10" in global_ats["impact"]
            assert ("IOS-ATS-WEB-ARBITRARY-LOADS" in findings) == enabled
            assert report["controls"][0]["state"] == expected

        invalid = Path(tmp) / "invalid.ipa"
        with zipfile.ZipFile(invalid, "w") as archive:
            archive.writestr("Payload/Fixture.app", "file, bukan direktori")
        code, out, err = invoke(invalid)
        assert code == 2 and not out and "Payload/*.app" in err, (code, err)


def _check_stable_ids() -> None:
    """ID temuan tak bergantung urutan: temuan baru di depan tak menggeser ID temuan lain."""
    def ids(rows: list[tuple]) -> dict:
        F = fscan.Findings()
        for cat, loc, title in rows:
            F.add("t", "low", "confirmed", cat, title, loc, "e", "r")
        return {x["title"]: x["id"] for x in F.items}
    a, b = ("MSTG-A", "AndroidManifest", "minSdk 24"), ("MSTG-B", "libapp.so", "B")
    before, after = ids([a, b]), ids([("MSTG-C", "x", "baru"), b, a])
    assert before["B"] == after["B"] and before["minSdk 24"] == after["minSdk 24"], (before, after)
    F = fscan.Findings()
    for _ in range(2):
        F.add("t", "low", "confirmed", "MSTG-B", "B", "libapp.so", "e", "r")
    assert len({x["id"] for x in F.items}) == 2, "temuan kembar tetap dapat ID unik"


def _check_skipped_gitleaks_history() -> None:
    """Scan penuh lalu gitleaks tak bisa jalan (versi lama): secret "belum dicek ulang", bukan "beres"."""
    import io
    import subprocess
    import tempfile
    from contextlib import redirect_stderr, redirect_stdout
    from unittest.mock import patch

    import history
    if not GITLEAKS.is_file() or gitleaks_run.too_old(str(GITLEAKS)):
        print("cli: tes riwayat gitleaks-tak-jalan DILEWATI (gitleaks tak ada / terlalu lama)")
        return
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        repo = Path(td) / "app"
        (repo / "lib").mkdir(parents=True)
        (repo / "pubspec.yaml").write_text("name: x\n")
        (repo / "lib" / "k.dart").write_text('const awsKey = "' + "AKIA" + 'Z7Q3LPKW4RHN2XVD";\n')
        g = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        for cmd in (["init", "-q"], ["add", "-A"], [*g, "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(repo), *cmd], check=True)
        for old in (False, True):
            out = io.StringIO()
            with patch.object(sys, "argv", ["flutterscan", "--source", str(repo), "--stdout", "--quiet"]), \
                    patch.object(gitleaks_run, "too_old", (lambda g: "terlalu lama") if old else gitleaks_run.too_old), \
                    redirect_stdout(out), redirect_stderr(io.StringIO()):
                assert main() == 0, old
        diff = json.loads(out.getvalue())["previous_scan"]
        assert not diff["fixed"] and len(diff["unchecked"]) == 1, diff
        assert "belum dicek ulang" in history_line(diff), history_line(diff)


def _check_remember() -> None:
    """Riwayat tak boleh menimpa data laporan: laporan source memakai key `history` untuk secret riwayat git."""
    import history
    with history.temp_history_dir():
        rep = {"history": [{"RuleID": "x"}], "summary": {"score": None}}
        item = {"id": "S-1", "severity": "high", "title": "t"}
        remember("source", rep, [item], "com.x", "X", "/r.json")
        diff = remember("source", rep, [], "com.x", "X", "/r.json")
        assert rep["history"] == [{"RuleID": "x"}], "secret riwayat git tertimpa"
        assert [f["id"] for f in diff["fixed"]] == ["S-1"] and history_line(diff).endswith("0 baru, 1 beres, 0 masih ada")


# ---------- entrypoint ----------

def main() -> int:
    import history
    history.utf8_console()   # Windows: ringkasan berisi karakter non-ASCII (→, nama app) tak boleh crash
    ap = argparse.ArgumentParser(
        prog="flutterscan", description="Scan statis APK Flutter (non-AI) → findings.json + report.html.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk", nargs="?", metavar="APK|IPA|FOLDER",
                    help="path APK Android, IPA iOS (.ipa → scan statis iOS), atau folder berisi APK; "
                         "kosong = mode interaktif")
    ap.add_argument("--no-gitleaks", action="store_true", help="lewati scan secret gitleaks")
    ap.add_argument("-o", "--out-dir", metavar="DIR", help="folder output (default: folder APK)")
    ap.add_argument("--format", choices=["both", "json", "html"], default=None,
                    help="output yang ditulis (default: both untuk APK, json untuk --source; HTML source hanya bila diminta)")
    ap.add_argument("--stdout", action="store_true",
                    help="cetak hasil ke stdout (bukan file) untuk pipeline; --format json|html (default json)")
    ap.add_argument("--fail-under", type=int, metavar="N", help="exit 1 bila skor < N (gate CI/CD)")
    ap.add_argument("-q", "--quiet", action="store_true", help="output minimal (ringkasan ke stderr)")
    ap.add_argument("--open", action="store_true", help="buka laporan HTML di browser setelah selesai")
    ap.add_argument("--source", metavar="REPO",
                    help="scan kebocoran dari repo Flutter (gitleaks riwayat+file tanpa membaca nilai secret, file kredensial ter-commit)")
    ap.add_argument("--update-osv", action="store_true",
                    help="unduh database celah library Dart (OSV, ~25 KB) ke ~/.venturo; hanya bila user setuju")
    ap.add_argument("--selfcheck", action="store_true", help="tes aturan classifier + renderer, tanpa APK")
    ap.add_argument("-V", "--version", action="version", version=f"flutterscan {VERSION}")
    a = ap.parse_args()

    if a.selfcheck:
        if not _check_python()[0]:   # tes aturan butuh lib wajib (cvss); tanpa itu tampilkan `cara:` saja
            return doctor()
        fscan._selfcheck()
        rnd._selfcheck()
        # gitleaks_status JUJUR: diminta tapi biner absen → ran=False (bukan "0 secret = aman")
        assert gitleaks_status(True, False)["ran"] is False, "gitleaks absen harus ran=False"
        assert gitleaks_status(True, False)["reason"], "alasan skip harus ada"
        assert gitleaks_status(True, True) == {"requested": True, "ran": True, "reason": None}, "ada biner harus ran"
        assert gitleaks_status(False, True)["ran"] is False, "--no-gitleaks harus ran=False"
        import source_scan
        source_scan._selfcheck(GITLEAKS)
        gitleaks_run._selfcheck(str(GITLEAKS) if GITLEAKS.is_file() else None)
        import source_config
        source_config._selfcheck()
        import osv
        osv._selfcheck()
        import render_source
        render_source._selfcheck()
        import ios_bridge
        ios_bridge._selfcheck()
        assert _ios_ready()[0], "lib wajib scan iOS (cvss) ada -> kemampuan iOS aktif"
        _selfcheck_ios_cli()
        import merge
        merge._selfcheck()
        _check_stable_ids()
        import history
        history._selfcheck()
        history._selfcheck_unchecked()
        _check_remember()
        _check_skipped_gitleaks_history()
        import leak_selfcheck
        leak_selfcheck.run(sys.modules[__name__])
        assert "SecretHash" not in to_json({"a": [{"SecretHash": "abc", "File": "x"}]}), "hash tak boleh ke laporan"
        import merge as _mg
        rs = report_set(_mg.merge(*_mg._fixture()))
        assert sorted(rs) == ["apk", "gabungan", "source"] and all("<html" in h for h in rs.values()), "3 laporan"
        assert "lib/k.dart" not in rs["apk"] and "lib/k.dart" in rs["gabungan"], "laporan APK tak boleh memuat isi repo"
        assert _slug({"apk": {"target": {"app_name": "Todo App!"}}}) == "todo-app"
        import io
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as td:   # review: nama berversi tak boleh terpotong
            with redirect_stdout(io.StringIO()):
                write_report({}, "<p>", Path(td) / "combined-app-1.2.0", "both", False)
            assert sorted(p.name for p in Path(td).iterdir()) == ["combined-app-1.2.0.html", "combined-app-1.2.0.json"]
        assert _slug({"apk": {"target": {"app_name": "待办"}}, "package": "com.x.todo"}) == "com-x-todo", "non-Latin -> paket"
        assert [fail_under_gate(60, 70, "a"), fail_under_gate(80, 70, "a"), fail_under_gate(None, 70, "a"),
                fail_under_gate(10, None, "a")] == [1, 0, 0, 0], "gate --fail-under"
        assert [scan_mode("a.apk", "repo"), scan_mode(None, "repo"), scan_mode("a.apk", None)] == [
            "combined", "source", "apk"], "APK + repo wajib jadi satu laporan"
        assert SOURCE_DEFAULT_FORMAT == "json", "laporan HTML source tidak boleh dibuat tanpa diminta"
        assert ap.get_default("format") is None, "--format tanpa default supaya --source jatuh ke json"
        print("cli selfcheck OK")
        return doctor()

    if a.update_osv:
        import osv
        res = osv.update_db()
        print(f"database OSV: {res['advisories']} advisory -> {res['path']}" if res["ok"]
              else f"database OSV gagal diunduh: {res['reason']}", file=sys.stderr if not res["ok"] else sys.stdout)
        return 0 if res["ok"] else 2

    mode = scan_mode(a.apk, a.source)
    if mode == "source":
        return run_source(Path(a.source).expanduser(), a)

    if not a.apk:
        if sys.stdin.isatty():
            return wizard()
        ap.error("APK wajib di mode non-interaktif. Contoh: flutterscan app.apk  (lihat --help)")

    # arg bisa file APK, IPA (iOS), atau folder berisi APK
    target = Path(a.apk).expanduser()
    if target.is_file() and target.suffix.lower() == ".ipa":
        return run_ios(target, a)   # iOS = jalur tersendiri (bukan combined dengan --source)
    if target.is_dir():
        found = find_apks(target, depth=2)
        if not found:
            print(f"Tak ada .apk di folder: {target}", file=sys.stderr)
            return 2
        if len(found) > 1:
            print(f"Ada {len(found)} APK di {target} — sebutkan salah satu:", file=sys.stderr)
            for p in found:
                print(f"  {p}", file=sys.stderr)
            return 2
        apk = found[0]
    else:
        apk = target
    if not apk.is_file():
        print(f"APK tak ditemukan: {apk}  (cek path; folder lain pun boleh asal path benar)", file=sys.stderr)
        return 2

    report = run_scan(apk, not a.no_gitleaks, a.quiet)
    if mode == "combined":   # APK + repo tersedia -> satu laporan gabungan
        return run_combined(report, apk, Path(a.source).expanduser(), a)

    out_dir = Path(a.out_dir).expanduser() if a.out_dir else apk.parent
    remember_app("apk", report, apk, "(stdout)" if a.stdout else report_path(apk, out_dir, a.format or "both"))
    if a.stdout:  # pipeline: hasil ke stdout, ringkasan ke stderr
        fmt = a.format if a.format in ("json", "html") else "json"
        out = (to_json(report) if fmt == "json"
               else rnd.render(report))
        sys.stdout.write(out + ("\n" if not out.endswith("\n") else ""))
        if not a.quiet:
            s = report["summary"]
            sc = f"skor {s['score']}/100" if s.get("score") is not None else "di luar cakupan (native)"
            print(f"[flutterscan] {report['target'].get('package','?')} {sc}", file=sys.stderr)
    else:
        paths = write_outputs(report, apk, out_dir, a.format or "both")
        if not a.quiet:
            print_summary(report, paths)
        if a.open:
            open_in_browser(paths.get("html"))

    return fail_under_gate(report["summary"]["score"], a.fail_under, apk.name)


if __name__ == "__main__":
    raise SystemExit(main())
