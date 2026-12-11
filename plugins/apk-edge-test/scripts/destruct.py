"""Aksi destruktif untuk negative test (port emulator/destructive.go + agent/edge_tools.go).

  destruct.py network off|on           mode pesawat nyala (off) / mati (on)
  destruct.py background [detik]       Home, tunggu (default 5, maks 60), buka lagi
  destruct.py kill                     force-stop lalu buka lagi
  destruct.py monkey [N]               N event acak (50-500, default 200) hanya ke app
  destruct.py rotate landscape|portrait
  destruct.py deny-permissions         cabut semua izin runtime lalu buka lagi
"""
import argparse
import re
import shlex
import time

from common import Gagal, Sesi, main, to_int

MONKEY_THROTTLE_MS = 150
NETWORK_SETTLE = 3  # detik tunggu radio mati sebelum cek koneksi
NETWORK_ON = "cmd connectivity airplane-mode disable; svc wifi enable; svc data enable"
RE_GRANTED = re.compile(r"^\s*([a-zA-Z0-9_.]+\.permission\.[A-Z0-9_]+): granted=true", re.M)


BACKGROUND_DETIK = (5, 1, 60)  # (default, min, maks)
MONKEY_EVENT = (200, 50, 500)


def clamp(value, bounds):
    default, lo, hi = bounds
    return max(lo, min(hi, value if value else default))


def monkey_problems(out):
    """Baris crash/ANR dari output monkey (kosong bila bersih)."""
    keys = ("// CRASH", "// NOT RESPONDING", "// Long Msg")
    return [l.strip() for l in out.splitlines() if any(k in l for k in keys)]


def granted_permissions(dump):
    return list(dict.fromkeys(RE_GRANTED.findall(dump)))


def relaunch(sesi, dev):
    dev.launch(sesi.pkg, sesi.data.get("activity", ""))
    time.sleep(2)


def network(sesi, dev, a):
    if a.arg not in ("off", "on"):
        raise Gagal("pakai: network off|on")
    if a.arg == "on":
        dev.shell(NETWORK_ON, check=False)
        return "jaringan disambungkan lagi"
    if dev.wireless:
        raise Gagal("HP tersambung lewat adb WiFi: mode pesawat akan memutus adb dan HP tertinggal offline. "
                    "Pakai kabel USB, atau catat case jaringan sebagai blocked.")
    # Android < 11 tidak punya `cmd connectivity airplane-mode`: WiFi + data dimatikan langsung
    dev.shell("cmd connectivity airplane-mode enable || { svc wifi disable; svc data disable; }", check=False)
    time.sleep(NETWORK_SETTLE)
    # ponytail: cek lewat ping 8.8.8.8; jaringan yang memblok ICMP terbaca offline
    if dev.online():
        dev.shell(NETWORK_ON, check=False)
        raise Gagal("jaringan tidak berhasil diputus di HP ini (masih bisa ping 8.8.8.8). Catat case jaringan sebagai blocked.")
    return "jaringan diputus dan sudah dicek offline"


def background(sesi, dev, a):
    secs = clamp(to_int(a.arg or 0, "detik"), BACKGROUND_DETIK)
    dev.shell("input keyevent 3")
    time.sleep(secs)
    relaunch(sesi, dev)
    return f"app di background {secs} detik lalu dibuka lagi"


def kill(sesi, dev, _):
    sesi.cek_destruktif("kill")
    dev.shell(f"am force-stop {shlex.quote(sesi.pkg)}")
    relaunch(sesi, dev)
    return "app dimatikan paksa lalu dibuka lagi (app mati di sini bukan crash)"


def monkey(sesi, dev, a):
    sesi.cek_destruktif("monkey")
    n = clamp(to_int(a.arg or 0, "jumlah event"), MONKEY_EVENT)
    out = dev.shell(f"monkey -p {shlex.quote(sesi.pkg)} --throttle {MONKEY_THROTTLE_MS} --pct-syskeys 0 "
                    f"--pct-appswitch 0 -v {n}", timeout=600, check=False)
    problems = monkey_problems(out)
    if problems:
        return f"{n} input acak: MONKEY MENDETEKSI MASALAH (catat temuan high):\n" + "\n".join(problems)
    return f"{n} input acak dikirim, tanpa crash/ANR dari monkey"


def rotate(sesi, dev, a):
    if a.arg not in ("landscape", "portrait"):
        raise Gagal("pakai: rotate landscape|portrait")
    rot = "1" if a.arg == "landscape" else "0"
    dev.shell(f"settings put system accelerometer_rotation 0; settings put system user_rotation {rot}")
    return f"layar diputar ke {a.arg}"


def deny_permissions(sesi, dev, _):
    pkg = shlex.quote(sesi.pkg)
    perms = granted_permissions(dev.shell(f"dumpsys package {pkg}"))
    revoked = []
    if perms:
        script = f"for p in {' '.join(perms)}; do pm revoke {pkg} $p 2>/dev/null && echo $p; done"
        revoked = dev.shell(script, check=False).split()
        # diberikan lagi oleh `device.py reset` di akhir sesi
        sesi.data["izin_dicabut"] = sorted(set(sesi.data.get("izin_dicabut", [])) | set(revoked))
        sesi.save()
    relaunch(sesi, dev)
    names = ", ".join(p.rsplit(".", 1)[-1] for p in revoked) or "tidak ada izin runtime"
    return f"izin dicabut: {names}; app dibuka lagi (app mati di sini bukan crash)"


ACTIONS = {"network": network, "background": background, "kill": kill, "monkey": monkey,
           "rotate": rotate, "deny-permissions": deny_permissions}


def cli(argv):
    p = argparse.ArgumentParser(prog="destruct.py")
    p.add_argument("aksi", choices=ACTIONS)
    p.add_argument("arg", nargs="?")
    a = p.parse_args(argv)
    sesi = Sesi.aktif()
    dev = sesi.device()
    result = ACTIONS[a.aksi](sesi, dev, a)
    sesi.log(f"{a.aksi} {a.arg or ''}: {result.splitlines()[0]}")
    print(f"OK {result} | {sesi.alive_note(dev)}")


if __name__ == "__main__":
    main(cli)
