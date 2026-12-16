"""Cek mandiri flutterscan (`cli.py --selfcheck`): aturan, renderer, modul lain, dan perilaku CLI tanpa APK."""
from __future__ import annotations

import argparse
import io
import json
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cli

GATE_THRESHOLD = 70   # contoh ambang --fail-under di tes


def _check_stable_ids() -> None:
    """ID temuan tak bergantung urutan: temuan baru di depan tak menggeser ID temuan lain."""
    def ids(rows: list[tuple]) -> dict:
        F = cli.fscan.Findings()
        for cat, loc, title in rows:
            F.add("t", "low", "confirmed", cat, title, loc, "e", "r")
        return {x["title"]: x["id"] for x in F.items}
    a, b = ("MSTG-A", "AndroidManifest", "minSdk 24"), ("MSTG-B", "libapp.so", "B")
    before, after = ids([a, b]), ids([("MSTG-C", "x", "baru"), b, a])
    assert before["B"] == after["B"] and before["minSdk 24"] == after["minSdk 24"], (before, after)
    F = cli.fscan.Findings()
    for _ in range(2):
        F.add("t", "low", "confirmed", "MSTG-B", "B", "libapp.so", "e", "r")
    assert len({x["id"] for x in F.items}) == 2, "temuan kembar tetap dapat ID unik"


def _check_skipped_gitleaks_history() -> None:
    """Scan penuh lalu gitleaks tak bisa jalan (versi lama): secret "belum dicek ulang", bukan "beres"."""
    import subprocess
    from contextlib import redirect_stderr

    import history
    if not cli.GITLEAKS.is_file() or cli.gitleaks_run.too_old(str(cli.GITLEAKS)):
        print("cli: tes riwayat gitleaks-versi-lama DILEWATI (gitleaks tak ada / terlalu lama)")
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
                    patch.object(cli.gitleaks_run, "too_old", (lambda g: "terlalu lama") if old else cli.gitleaks_run.too_old), \
                    redirect_stdout(out), redirect_stderr(io.StringIO()):
                assert cli.main() == 0, old
        diff = json.loads(out.getvalue())["previous_scan"]
        assert not diff["fixed"] and len(diff["unchecked"]) == 1, diff
        assert "belum dicek ulang" in cli.history_line(diff), cli.history_line(diff)


def _check_remember() -> None:
    """Riwayat tak boleh menimpa data laporan: laporan source memakai key `history` untuk secret riwayat git."""
    import history
    with history.temp_history_dir():
        rep = {"history": [{"RuleID": "x"}], "summary": {"score": None}}
        item = {"id": "S-1", "severity": "high", "title": "t"}
        cli.remember("source", rep, [item], ("com.x", "X"), "/r.json")
        diff = cli.remember("source", rep, [], ("com.x", "X"), "/r.json")
        assert rep["history"] == [{"RuleID": "x"}], "secret riwayat git tertimpa"
        assert [f["id"] for f in diff["fixed"]] == ["S-1"] and cli.history_line(diff).endswith("0 baru, 1 beres, 0 masih ada")


def run_selfcheck(ap: argparse.ArgumentParser) -> int:
    """--selfcheck: tes aturan, renderer, dan modul lain tanpa APK, lalu tampilkan doctor."""
    if not cli.check_python()[0]:   # tes aturan butuh lib wajib (cvss); tanpa itu tampilkan `cara:` saja
        return cli.doctor(cli.GITLEAKS)
    cli.fscan._selfcheck()
    cli.rnd._selfcheck()
    # gitleaks_status JUJUR: diminta tapi biner absen → ran=False (bukan "0 secret = aman")
    assert cli.gitleaks_status(True, False)["ran"] is False, "gitleaks absen harus ran=False"
    assert cli.gitleaks_status(True, False)["reason"], "alasan skip harus ada"
    assert cli.gitleaks_status(True, True) == {"requested": True, "ran": True, "reason": None}, "ada biner harus ran"
    assert cli.gitleaks_status(False, True)["ran"] is False, "--no-gitleaks harus ran=False"
    import source_scan
    source_scan._selfcheck(cli.GITLEAKS)
    source_scan._selfcheck_app_scope(cli.GITLEAKS)
    cli.gitleaks_run._selfcheck(str(cli.GITLEAKS) if cli.GITLEAKS.is_file() else None)
    import source_config
    source_config._selfcheck()
    import osv
    osv._selfcheck()
    import render_source
    render_source._selfcheck()
    render_source._selfcheck_outside_app()
    import ios_bridge
    ios_bridge._selfcheck()
    assert cli.ios_ready()[0], "lib wajib scan iOS (cvss) ada -> kemampuan iOS aktif"
    cli._selfcheck_ios_cli()
    import merge
    merge._selfcheck()
    _check_stable_ids()
    import history
    history._selfcheck()
    history._selfcheck_unchecked()
    history._selfcheck_moved()
    _check_remember()
    _check_cli_helpers(ap)
    _check_source_no_gitleaks()
    _check_outside_app_output()
    _check_no_gitleaks_history()
    _check_skipped_gitleaks_history()
    import leak_selfcheck
    leak_selfcheck.run(cli)
    assert "SecretHash" not in cli.to_json({"a": [{"SecretHash": "abc", "File": "x"}]}), "hash tak boleh ke laporan"
    print("cli selfcheck OK")
    return cli.doctor(cli.GITLEAKS)


def _check_cli_helpers(ap: argparse.ArgumentParser) -> None:
    """Laporan gabungan, nama file, gate --fail-under, mode scan, dan default --format."""
    import merge as _mg
    rs = cli.report_set(_mg.merge(*_mg._fixture()))
    assert sorted(rs) == ["apk", "gabungan", "source"] and all("<html" in h for h in rs.values()), "3 laporan"
    assert "lib/k.dart" not in rs["apk"] and "lib/k.dart" in rs["gabungan"], "laporan APK tak boleh memuat isi repo"
    assert cli._slug({"apk": {"target": {"app_name": "Todo App!"}}}) == "todo-app"
    with tempfile.TemporaryDirectory() as td:   # review: nama berversi tak boleh terpotong
        with redirect_stdout(io.StringIO()):
            cli.write_report({}, "<p>", Path(td) / "combined-app-1.2.0", "both", False)
        assert sorted(p.name for p in Path(td).iterdir()) == ["combined-app-1.2.0.html", "combined-app-1.2.0.json"]
    assert cli._slug({"apk": {"target": {"app_name": "待办"}}, "package": "com.x.todo"}) == "com-x-todo", "non-Latin -> paket"
    gate = GATE_THRESHOLD   # di bawah ambang gagal, di atas lolos, native (tanpa skor) & tanpa ambang dilewati
    assert [cli.fail_under_gate(gate - 1, gate, "a"), cli.fail_under_gate(gate + 1, gate, "a"),
            cli.fail_under_gate(None, gate, "a"), cli.fail_under_gate(gate, None, "a")] == [1, 0, 0, 0], "gate --fail-under"
    assert [cli.scan_mode("a.apk", "repo"), cli.scan_mode(None, "repo"), cli.scan_mode("a.apk", None)] == [
        "combined", "source", "apk"], "APK + repo wajib jadi satu laporan"
    assert cli.SOURCE_DEFAULT_FORMAT == "json", "laporan HTML source tidak boleh dibuat tanpa diminta"
    assert ap.get_default("format") is None, "--format tanpa default supaya --source jatuh ke json"


def _source_repo(td: str) -> Path:
    """Repo git kecil berisi pubspec.yaml (app Flutter minimal) untuk uji --source."""
    import source_scan
    repo = Path(td) / "app"
    repo.mkdir()
    (repo / "pubspec.yaml").write_text("name: x\n")
    source_scan._git_commit_all(repo)
    return repo


def _run_main(argv: list[str]) -> dict:
    """Jalankan cli.main dengan --stdout; biner gitleaks dibuat tak ada supaya lupa melewatinya kelihatan."""
    import history
    out = io.StringIO()
    with patch.object(sys, "argv", ["flutterscan", *argv, "--stdout", "--quiet"]), \
            patch.object(cli, "GITLEAKS", Path("/tidak-ada/gitleaks")), history.temp_history_dir(), redirect_stdout(out):
        assert cli.main() == 0, argv
    return json.loads(out.getvalue())


def _check_source_no_gitleaks() -> None:
    """--no-gitleaks juga berlaku untuk scan source dan gabungan (dulu gitleaks source tetap jalan)."""
    import merge
    import source_scan
    with tempfile.TemporaryDirectory() as td:
        repo = _source_repo(td)
        rep = _run_main(["--source", str(repo), "--no-gitleaks"])
        assert rep["gitleaks"]["reason"] == source_scan.GITLEAKS_DISABLED, rep["gitleaks"]
        apk = Path(td) / "a.apk"
        apk.write_bytes(b"x")
        with patch.object(cli, "run_scan", return_value=merge._fixture()[0]):
            comb = _run_main([str(apk), "--source", str(repo), "--no-gitleaks"])
        assert comb["source"]["gitleaks"]["reason"] == source_scan.GITLEAKS_DISABLED, comb["source"]["gitleaks"]


def _check_outside_app_output() -> None:
    """Monorepo: nama folder app lewat penyaring, dan "0 secret" tak tertulis bila gitleaks tak jalan."""
    import render_source
    raw = "AKIA" + "QWERTYUIOPASDFGH/"   # terpecah: file ini tak terbaca sebagai kredensial
    out = {"outside_app": {"app_dir": raw, "credential_files": []}}
    line = cli.outside_app_line(out)
    assert raw not in line and "secret tidak dicek" in line, line
    html = render_source.outside_app_section(out)
    assert raw not in html and "Secret tidak dicek" in html and "Tidak ada secret" not in html
    checked = {"outside_app": {**out["outside_app"], "history": [], "working_tree": []}}
    assert "0 secret" in cli.outside_app_line(checked)


def _check_no_gitleaks_history() -> None:
    """Scan penuh lalu --no-gitleaks: secret tercatat "belum dicek ulang" di riwayat, bukan "beres"."""
    import history
    import source_scan
    if not cli.GITLEAKS.is_file() or cli.gitleaks_run.too_old(str(cli.GITLEAKS)):
        print("cli: tes riwayat --no-gitleaks DILEWATI (gitleaks tak ada / terlalu lama)")
        return
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        repo = Path(td) / "app"
        (repo / "lib").mkdir(parents=True)
        (repo / "pubspec.yaml").write_text("name: x\n")
        (repo / "lib" / "k.dart").write_text('const awsKey = "' + "AKIA" + 'Z7Q3LPKW4RHN2XVD";\n')
        source_scan._git_commit_all(repo)
        for extra in ([], ["--no-gitleaks"]):
            out = io.StringIO()
            with patch.object(sys, "argv", ["flutterscan", "--source", str(repo), *extra, "--stdout", "--quiet"]), \
                    redirect_stdout(out):
                assert cli.main() == 0, extra
        diff = json.loads(out.getvalue())["previous_scan"]
        assert not diff["fixed"] and len(diff["unchecked"]) == 1, diff
        assert "belum dicek ulang" in cli.history_line(diff), cli.history_line(diff)

