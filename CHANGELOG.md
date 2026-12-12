# Changelog

All notable changes to **ASDEV Seal** (`@asdev/seal` & `asdev/seal`) will be documented in this file.

## [1.0.0] - 2026-12-12
### Added
- Canonical cross-language specification (`SPEC.md`) for `asdev.v1` (HKDF-SHA256 + AES-256-GCM + AAD), `blindIndex` (HMAC-SHA256), and `asdev.h1` (PBKDF2-HMAC-SHA512 600,000 iterations).
- **JavaScript / TypeScript SDK (`@asdev/seal`)** with zero runtime dependencies and `asdev-seal keygen` CLI.
- **PHP 8.1+ SDK (`asdev/seal`)** with zero external dependencies (Laravel, CodeIgniter, WordPress, and vanilla PHP ready).
- Automated cross-language verification test suite (`Node.js <-> PHP 8.2`) covering encryption, decryption, JSON payloads, blind indexing, key rotation (`k1 -> k2`), tamper detection, and one-way secret hashing.
