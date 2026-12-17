"""Aksi destruktif untuk negative test (port emulator/destructive.go + agent/edge_tools.go).

  destruct.py network off|on           mode pesawat nyala (off) / mati (on), keduanya diverifikasi
  destruct.py background [detik]       Home, tunggu (default 5, 1-60), buka lagi
  destruct.py kill                     force-stop lalu buka lagi
  destruct.py monkey [N]               N event acak (50-500, default 200) hanya ke app
  destruct.py rotate landscape|portrait
  destruct.py deny-permissions         cabut semua izin runtime lalu buka lagi
"""
import argparse
import re
import shlex
import struct

from common import (NETWORK_SETTINGS, PLATFORM_ANDROID, PNG_MAGIC, PNG_SIZE, Gagal, Terputus, jadi_platform, main,
                    radios_off, sesi_android, to_int)

MONKEY_THROTTLE_MS = 150
MONKEY_TIMEOUT = 600  # detik
OUTPUT_TAIL = 300  # karakter terakhir output yang ditampilkan saat gagal
NETWORK_SETTLE = 3  # detik tunggu radio berubah sebelum dicek
ONLINE_TUNGGU = 20  # detik maks menunggu internet tersambung lagi setelah `network on` (dicek tiap detik)
# jaringan yang memblok ICMP: Android sendiri menandai jaringan aktif VALIDATED setelah probe HTTP-nya berhasil
VALIDATED_CEK = 'dumpsys connectivity | grep NetworkAgentInfo | grep -q "&VALIDATED"'
ONLINE_CMD = (f"i=0; while [ $i -lt {ONLINE_TUNGGU} ]; do {{ ping -c 1 -W 1 8.8.8.8 >/dev/null 2>&1 || {VALIDATED_CEK}; }} "
              "&& echo ONLINE && break; sleep 1; i=$((i+1)); done")
ONLINE_TIMEOUT = ONLINE_TUNGGU * 4 + 10  # ping -W 1 + dumpsys connectivity + sleep 1 per putaran, ditambah overhead adb
ROTATE_SETTLE = 2  # detik tunggu app menggambar ulang sesudah rotasi sebelum orientasi dicek
NETWORK_ON = "cmd connectivity airplane-mode disable; svc wifi enable; svc data enable"
# Android < 11 tidak punya `cmd connectivity airplane-mode`: WiFi + data selalu ikut dimatikan
NETWORK_OFF = "cmd connectivity airplane-mode enable; svc wifi disable; svc data disable"
KEY_HOME = 3
ROTATION = {"portrait": 0, "landscape": 1}  # settings system user_rotation di HP yang bawaannya portrait (user_rotation())
RE_GRANTED = re.compile(r"^\s*([a-zA-Z0-9_.]+\.permission\.[A-Z0-9_]+): granted=true", re.M)
BACKGROUND_DETIK = (5, 1, 60)  # (default, min, maks)
MONKEY_EVENT = (200, 50, 500)
MONKEY_ONLINE = ("\nCatatan: monkey berjalan saat HP online; input acak bisa mengirim chat atau membuat transaksi. App "
                 "dengan transaksi/chat: `destruct.py network off` dulu, lalu `network on` sesudahnya.")


def clamp(value, bounds):
    """value None = pakai default; selain itu dibatasi ke [min, maks]."""
    default, lo, hi = bounds
    return default if value is None else max(lo, min(hi, value))


def opt_int(raw, what):
    return None if raw is None else to_int(raw, what)


def monkey_problems(out):
    """Baris crash/ANR dari output monkey (kosong bila bersih)."""
    keys = ("// CRASH", "// NOT RESPONDING", "// Long Msg")
    return [l.strip() for l in out.splitlines() if any(k in l for k in keys)]


def granted_permissions(dump):
    return list(dict.fromkeys(RE_GRANTED.findall(dump)))


def relaunch(sesi, dev):
    dev.launch(sesi.pkg, sesi.data.get("activity", ""))
    dev.wait()


def network_on(dev):
    dev.shell(NETWORK_ON, check=False)
    dev.wait(NETWORK_SETTLE)
    values = dev.network_values()
    if len(values) != len(NETWORK_SETTINGS) or radios_off(values):  # output tak terbaca = belum terbukti nyala
        raise Gagal("jaringan belum menyala lagi; jalankan `device.py reset` atau nyalakan manual di HP")
    if "ONLINE" not in dev.shell(ONLINE_CMD, timeout=ONLINE_TIMEOUT, check=False).split():
        return (f"radio sudah nyala, tapi internet BELUM tersambung setelah {ONLINE_TUNGGU} detik "
                "(ping 8.8.8.8 gagal dan Android belum memvalidasi jaringan): hasil Coba Lagi sekarang belum bisa dinilai, cek WiFi/data HP")
    return "jaringan disambungkan lagi (radio nyala dan internet sudah tersambung)"


def network(sesi, dev, a):
    if a.arg not in ("off", "on"):
        raise Gagal("pakai: network off|on")
    if a.arg == "on":
        return network_on(dev)
    if dev.wireless:
        raise Gagal("HP tersambung lewat adb WiFi: mode pesawat akan memutus adb dan HP tertinggal offline. "
                    "Pakai kabel USB, atau catat case jaringan sebagai blocked.")
    dev.shell(NETWORK_OFF, check=False)
    dev.wait(NETWORK_SETTLE)
    if not dev.offline():
        dev.shell(NETWORK_ON, check=False)
        raise Gagal("jaringan tidak berhasil diputus di HP ini (radio masih nyala atau ping 8.8.8.8 masih berhasil). "
                    "Catat case jaringan sebagai blocked.")
    return "jaringan diputus dan sudah dicek offline"


def background(sesi, dev, a):
    secs = clamp(opt_int(a.arg, "detik"), BACKGROUND_DETIK)
    dev.shell(f"input keyevent {KEY_HOME}")
    dev.wait(secs)
    relaunch(sesi, dev)
    return f"app di background {secs} detik lalu dibuka lagi"


def kill(sesi, dev, _):
    sesi.cek_destruktif("kill")
    dev.shell(f"am force-stop {shlex.quote(sesi.pkg)}")
    relaunch(sesi, dev)
    return "app dimatikan paksa lalu dibuka lagi (app mati di sini bukan crash)"


def monkey(sesi, dev, a):
    sesi.cek_destruktif("monkey")
    n = clamp(opt_int(a.arg, "jumlah event"), MONKEY_EVENT)
    online = "" if dev.offline() else MONKEY_ONLINE
    try:
        out = dev.shell(f"monkey -p {shlex.quote(sesi.pkg)} --throttle {MONKEY_THROTTLE_MS} --pct-syskeys 0 "
                        f"--pct-appswitch 0 -v {n}", timeout=MONKEY_TIMEOUT, check=False)
    except Gagal:
        dev.shell("pkill -f com.android.commands.monkey", check=False)  # timeout: hentikan monkey di HP
        raise
    problems = monkey_problems(out)
    if problems:
        return f"{n} input acak: MONKEY MENDETEKSI MASALAH (catat temuan high):\n" + "\n".join(problems) + online
    if "Events injected" not in out:
        raise Gagal(f"monkey tidak berjalan (bukan bukti app aman): {out.strip()[-OUTPUT_TAIL:]}")
    return f"{n} input acak dikirim, tanpa crash/ANR dari monkey{online}"


def user_rotation(dev, arah):
    """user_rotation 0 = orientasi bawaan HP (`wm size`): di tablet yang bawaannya landscape, portrait = 1.
    `wm size` tidak terbaca: dianggap bawaan portrait (seperti HP pada umumnya)."""
    try:
        w, h = dev.screen_size()
    except Terputus:
        raise
    except Gagal:
        w = h = 0
    return ROTATION[arah] ^ (w > h)


def rotate(sesi, dev, a):
    if a.arg not in ROTATION:
        raise Gagal("pakai: rotate landscape|portrait")
    dev.shell(f"settings put system accelerometer_rotation 0; settings put system user_rotation {user_rotation(dev, a.arg)}")
    sesi.data.pop("layar_wh", None)  # swipe menunggu `device.py layar` membaca ukuran layar baru
    sesi.save()
    dev.wait(ROTATE_SETTLE)
    png = dev.run("exec-out", "screencap", "-p", check=False)
    if not png.startswith(PNG_MAGIC) or len(png) < PNG_SIZE.stop:  # screencap gagal: orientasi tidak bisa dicek
        return f"layar diminta {a.arg} (orientasi app tidak bisa dicek: screenshot gagal); jalankan `device.py layar`"
    w, h = struct.unpack(">II", png[PNG_SIZE])
    if (w > h) != (a.arg == "landscape"):  # app mengunci orientasi: layar tidak ikut berputar
        return (f"HP diminta {a.arg}, tapi app tetap {'landscape' if w > h else 'portrait'} (orientasi dikunci app, "
                "bukan bug); jalankan `device.py layar` sebelum swipe")
    return f"layar diputar ke {a.arg}; jalankan `device.py layar` sebelum swipe"


def deny_permissions(sesi, dev, _):
    pkg = shlex.quote(sesi.pkg)
    perms = granted_permissions(dev.shell(f"dumpsys package {pkg}"))
    revoked = []
    if perms:
        # dicatat SEBELUM revoke: interupsi di tengah loop tidak menghilangkan daftar yang harus dikembalikan.
        # Diberikan lagi saat kategori berikutnya mulai/selesai dan saat `device.py reset` (grant izin yang
        # ternyata tidak sempat dicabut tidak mengubah apa pun).
        sesi.data["izin_dicabut"] = sorted(set(sesi.data.get("izin_dicabut", [])) | set(perms))
        sesi.save()
        script = f"for p in {' '.join(perms)}; do pm revoke {pkg} $p 2>/dev/null && echo $p; done"
        revoked = dev.shell(script, check=False).split()
    relaunch(sesi, dev)
    names = ", ".join(p.rsplit(".", 1)[-1] for p in revoked) or "tidak ada izin runtime"
    return (f"izin dicabut: {names}; app dibuka ulang dari layar awal (app mati di sini bukan crash). Jalankan "
            "`device.py layar` dulu sebelum tap: posisi layar sebelumnya hilang")


ACTIONS = {"network": network, "background": background, "kill": kill, "monkey": monkey,
           "rotate": rotate, "deny-permissions": deny_permissions}


def cli(argv):
    p = argparse.ArgumentParser(prog="destruct.py")
    p.add_argument("aksi", choices=ACTIONS)
    p.add_argument("arg", nargs="?")
    a = p.parse_args(argv)
    jadi_platform(PLATFORM_ANDROID)
    sesi = sesi_android()
    dev = sesi.device()
    result = ACTIONS[a.aksi](sesi, dev, a)
    sesi.log(f"{a.aksi} {a.arg or ''}: {result.splitlines()[0]}")
    print(f"OK {result} | {sesi.alive_note(dev)}")


if __name__ == "__main__":
    main(cli)
