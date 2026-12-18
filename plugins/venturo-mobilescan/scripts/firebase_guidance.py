"""Panduan verifikasi akses Firebase untuk laporan APK dan IPA."""

MUST_CHECK_FIREBASE_STORAGE = (
    "Firebase console > Storage > Rules. Bahaya bila ada `allow read, write: if true;` atau `if request.auth != null` "
    "tanpa cek pemilik file. Aturan aman membatasi path per user (mis. `request.auth.uid == userId`).")
MUST_CHECK_FIREBASE_DB = (
    "Firebase console > Realtime Database (dan Firestore bila dipakai) > Rules. Bahaya bila `\".read\": true` / "
    "`\".write\": true` atau `allow read, write: if true;`. Aturan aman membatasi data per user.")
