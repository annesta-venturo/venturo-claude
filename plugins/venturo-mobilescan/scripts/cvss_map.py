"""Vektor CVSS v4.0 per aturan high/medium: severity ikut standar FIRST, bukan perasaan.

Aturan pakai (supaya vektor konsisten antar aturan):
- Vektor menilai serangan yang dibuka temuan ini BILA kondisinya benar. Keraguan statik
  ("token masih aktif?", "komponen memproses intent?") masuk ke `confidence`, BUKAN ke vektor.
- AT:P (Attack Requirements) hanya untuk kondisi lingkungan nyata di luar kendali penyerang:
  posisi on-path di jaringan, versi Android tertentu, CA sudah terpasang, server punya oracle.
  Spec FIRST: AT jangan dipakai untuk konfigurasi yang tak lazim.
- Dampak ke sistem lanjutan (SC/SI/SA) tidak dinilai terpisah: backend dihitung sebagai
  bagian sistem app.
Skor dihitung lib `cvss` (PyPI, LGPLv3+, dipasang lewat pip, tidak disalin ke repo).
"""
from __future__ import annotations

from functools import lru_cache

SPEC_URL = "https://www.first.org/cvss/v4.0/specification-document"
_PREFIX = "CVSS:4.0/"
_NO_SUBSEQUENT = "/SC:N/SI:N/SA:N"
CRITICAL_MIN = 9.0  # pita resmi FIRST: 9.0-10 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low

_ON_PATH_CLEARTEXT = ("AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N",
                      "Penyerang harus satu jaringan dan berada di jalur trafik (AT:P, mis. WiFi publik); "
                      "tanpa perlu login atau bantuan korban; data login/token terbaca dan bisa diubah (VC:H/VI:H).")

# id aturan -> (vektor dasar tanpa SC/SI/SA, dasar penilaian dalam bahasa awam)
RULES: dict[str, tuple[str, str]] = {
    "ADMIN_KEY": ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",
                  "Siapa pun yang mengunduh APK bisa mengambil key lewat internet tanpa syarat; key admin "
                  "melewati RLS sehingga seluruh data bisa dibaca, diubah, dan dihapus."),
    "EMBEDDED_SECRET": ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",
                        "Secret diambil dari APK tanpa syarat apa pun; memberi akses langsung ke akun cloud, repo, "
                        "atau pembayaran (baca, ubah, hapus)."),
    "JWT_TOKEN": ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N",
                  "Token diambil dari APK dan dipakai lewat internet; aksesnya terbatas pada peran token itu."),
    "ACCESS_RULES": ("AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N",
                     "Skor ini berlaku HANYA bila aturan akses di server ternyata terbuka (AT:P): siapa pun bisa "
                     "membaca dan mengubah seluruh data lewat internet tanpa login."),
    "CLEARTEXT": _ON_PATH_CLEARTEXT,
    "IOS_TLS_BYPASS": (_ON_PATH_CLEARTEXT[0],
                       "Jika jalur ini menonaktifkan validasi TLS, pihak di jalur jaringan yang sama (AV:A, AT:P) "
                       "dapat membaca atau mengubah data sesi (VC:H/VI:H). "
                       "Bukan critical karena perlu posisi di jalur trafik. Bukan medium karena data sesi dapat "
                       "terpapar dan respons dapat diubah. Bukti simbol dinilai terpisah lewat confidence."),
    "IOS_PACKAGED_ENV": ("AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N",
                         "File dapat dibaca dari IPA yang didistribusikan. Dampak pada layanan berlaku jika file "
                         "memuat kredensial aktif (AT:P). Bukan high karena hak akses luas belum terbukti. "
                         "Bukan low karena kredensial yang aktif dapat dipakai untuk membaca atau mengubah "
                         "data dalam cakupan izinnya."),
    "IOS_DEBUGGABLE": ("AV:P/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N",
                       "Akses fisik dan perangkat yang mengizinkan debugging diperlukan. "
                       "Debugger dapat membaca dan mengubah memori proses."),
    "IOS_FILE_SHARING": ("AV:P/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N",
                         "Perangkat harus memberikan akses ke dokumen yang dibagikan. "
                         "Dampak terbatas pada direktori Documents."),
    "DEBUGGABLE": ("AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N",
                   "Butuh HP korban secara fisik (sambung adb lewat USB, AV:P); malware di HP tidak bisa "
                   "menyambungkan debugger. Setelah tersambung, memori dan perilaku app terbuka penuh."),
    "ALLOW_BACKUP": ("AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N",
                     "Butuh HP korban secara fisik (adb backup, AV:P); data privat app bisa disalin utuh (VC:H), "
                     "tidak bisa diubah."),
    "ALLOW_BACKUP_OLD_ANDROID": ("AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N",
                                 "Sama dengan ALLOW_BACKUP, tapi hanya berhasil di HP Android 11 ke bawah (AT:P): "
                                 "app targetSdk 31+ di Android 12+ tidak menyertakan data app di adb backup."),
    "JANUS": ("AV:N/AC:L/AT:P/PR:N/UI:A/VC:H/VI:H/VA:H",
              "APK palsu disebar lewat internet; hanya berhasil di Android 5-8 yang belum ditambal (AT:P) dan "
              "korban harus memasangnya sendiri (UI:A). Kode sisipan berjalan sebagai app asli."),
    "DEBUG_SIGNED": ("AV:N/AC:H/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H",
                     "Kunci debug tersimpan tanpa perlindungan di laptop developer (password bawaan `android`); "
                     "siapa pun yang mendapat file itu (AC:H) bisa membuat update palsu yang diterima HP sebagai app "
                     "yang sama, lalu korban memasangnya (UI:A). Kode itu memegang seluruh data dan izin app."),
    "USER_CA": ("AV:A/AC:L/AT:P/PR:N/UI:A/VC:H/VI:H/VA:N",
                "Penyerang di jalur jaringan yang sama (AV:A, AT:P) dan korban harus memasang sertifikatnya "
                "(UI:A); setelah itu seluruh trafik HTTPS app terbaca dan bisa diubah."),
    "EXPORTED_COMPONENT": ("AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N",
                           "App lain di HP yang sama (AV:L) bisa memanggil komponen tanpa izin; dampaknya terbatas "
                           "pada apa yang dikerjakan komponen itu (VC:L/VI:L)."),
    "LIB_PROVIDER": ("AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N",
                     "App lain di HP yang sama bisa membaca isi copy/drag yang sedang aktif (VC:L); tidak bisa "
                     "menulis atau menghapus."),
    "PROVIDER_GRANT": ("AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N",
                       "App lain di HP yang sama bisa membaca dan menulis data app lewat provider tanpa penjaga, "
                       "plus akses file lewat grantUriPermissions (VC:H/VI:H)."),
    "PROVIDER_OPEN": ("AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N",
                      "App lain di HP yang sama bisa query provider tanpa izin; isi yang terjangkau tergantung "
                      "implementasi, tanpa akses file (VC:L/VI:L)."),
    "WRITE_EXTERNAL": ("AV:L/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N",
                       "Hanya berlaku di HP Android 9 ke bawah (AT:P); app lain bisa membaca atau mengganti file "
                       "yang ditulis app di penyimpanan bersama."),
    "SOURCE_SECRET_STRONG": ("AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H",
                             "Secret berprefiks khas (AWS/GitHub/Stripe/private key) ada di repo tapi tidak ikut APK: "
                             "terbaca oleh siapa pun yang punya akses baca repo atau riwayat git (PR:L), lalu dipakai "
                             "lewat internet dengan akses penuh."),
    "SOURCE_SECRET_GENERIC": ("AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N",
                              "Kemungkinan secret di repo yang tidak ikut APK: terbaca pemegang akses repo (PR:L); "
                              "cakupan aksesnya tidak diketahui, jadi dinilai terbatas."),
    "SOURCE_GOOGLE_KEY": ("AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:L",
                          "Key Google di repo yang tidak ikut APK: terbaca pemegang akses repo (PR:L); dampaknya "
                          "kuota/biaya bila key tidak dibatasi."),
    "GOOGLE_KEY": ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L",
                   "Key dipakai orang lain lewat internet bila tidak dibatasi; tidak membuka data (dijaga Rules), "
                   "dampaknya kuota/biaya (VA:L)."),
    "GENERIC_SECRET": ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N",
                       "Bila nilai ini rahasia sungguhan, siapa pun yang punya APK bisa memakainya lewat internet; "
                       "cakupan aksesnya tidak diketahui, jadi dinilai terbatas (VC:L/VI:L)."),
    "RSA_PKCS1": ("AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N",
                  "Serangan padding-oracle lewat jaringan butuh server yang membocorkan beda respons (AT:P) dan "
                  "ribuan percobaan (AC:H); bila berhasil, plaintext seperti kunci sesi terbuka (VC:H)."),
    "WEAK_CIPHER": ("AV:L/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N",
                    "Penyerang perlu memegang ciphertext lebih dulu, mis. dari file app atau backup (AV:L, AT:P); "
                    "DES bisa dibongkar dengan brute force dan ECB membocorkan pola isi, jadi isinya terbuka (VC:H)."),
    "LOCATION_STREAM": ("AV:L/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N",
                        "Ini perilaku privasi, bukan celah: lokasi hanya terkumpul bila user memberi izin lokasi "
                        "(AT:P), dan tidak otomatis terbaca pihak lain (VC:L)."),
    "WEBVIEW_JS": ("AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N",
                   "Konten jahat dari internet berjalan saat user membuka halaman di WebView (UI:P); dampaknya "
                   "terbatas pada data yang tampil dan JavaScript channel (VC:L/VI:L)."),
}

# Aturan yang skornya bersyarat: severity tetap medium (keputusan 11 Des), skor CVSS jadi peringatan.
CONDITIONAL = {"ACCESS_RULES"}


def band(score: float) -> str:
    """Pita severity resmi CVSS v4.0 -> label plugin."""
    if score >= CRITICAL_MIN:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "info"


@lru_cache(maxsize=None)
def rate(rule_id: str) -> dict:
    """Vektor lengkap + skor + pita severity untuk satu aturan. KeyError bila id tak dikenal."""
    from cvss import CVSS4  # impor lambat: doctor harus tetap jalan & memberi `cara:` bila lib belum ada
    base, basis = RULES[rule_id]
    vector = _PREFIX + base + _NO_SUBSEQUENT
    score = float(CVSS4(vector).base_score)
    return {"id": rule_id, "vector": vector, "score": score, "band": band(score), "basis": basis,
            "conditional": rule_id in CONDITIONAL}


def _selfcheck() -> None:
    assert band(9.3) == "critical" and band(7.0) == "high" and band(6.9) == "medium", "pita CVSS"
    assert band(3.9) == "low" and band(0.0) == "info", "pita CVSS bawah"
    # titik acuan kalkulator FIRST: semua faktor terburuk tanpa sistem lanjutan = 9.3
    assert rate("ADMIN_KEY")["score"] == 9.3, rate("ADMIN_KEY")
    for rid in RULES:
        r = rate(rid)
        assert r["vector"].count("/") == 11, f"vektor {rid} tidak lengkap: {r['vector']}"
    assert rate("ACCESS_RULES")["conditional"] and rate("ACCESS_RULES")["band"] == "critical", "akses rules bersyarat"
    print(f"cvss_map selfcheck OK: {len(RULES)} aturan")


if __name__ == "__main__":
    _selfcheck()
