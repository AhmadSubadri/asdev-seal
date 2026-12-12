# Security Policy

## Supported Versions

| Version | Protocol | Supported |
| ------- | -------- | --------- |
| 1.x     | `asdev.v1` / `asdev.h1` | Yes |

## Reporting a Vulnerability

Keamanan kriptografi adalah prioritas utama **ASDEV Seal**.

Jika Anda menemukan celah keamanan, bug kriptografi, atau potensi kelemahan pada `@asdev/seal` (JS/TS) maupun `asdev/seal` (PHP):

1. **Jangan** mempublikasikannya di GitHub Issues publik terlebih dahulu.
2. Kirim laporan secara privat ke: **`ahmadsubadri953@gmail.com`** dengan subjek `[SECURITY] asdev-seal: <ringkasan singkat>`.
3. Sertakan langkah reproduksi, versi runtime (Node.js / PHP), dan dampak yang ditemukan.

Kami akan menanggapi laporan dalam **1–3 hari kerja** dan merilis perbaikan secepat mungkin.

## Security Best Practices for Users

- Selalu buat Master Key dengan `generateKey()` atau `npx asdev-seal keygen` (wajib 256-bit acak penuh).
- Simpan `ASDEV_SEAL_KEY` hanya di environment variable server (`.env` / Secret Manager) — **jangan pernah commit ke Git** atau ekspos ke frontend browser.
- Gunakan `context` yang spesifik (misal `residents.nik:<userId>`) untuk mencegah serangan tukar ciphertext antar baris database.
- Lakukan rotasi kunci secara berkala menggunakan `previousKeys` dan `rotate()`.
