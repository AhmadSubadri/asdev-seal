# Changelog

All notable changes to **ASDEV Seal** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.1.3] - 2026-12-13

### Improved
- Updated package metadata descriptions across `composer.json`, `package.json`, `Cargo.toml`, and `pyproject.toml` to highlight 5-language support (PHP, JS/TS, Rust, Go & Python) directly on Packagist, npmjs, crates.io, and PyPI.

## [1.1.2] - 2026-12-12

### Changed
- **npm Package Name:** Renamed the JavaScript/TypeScript package from `@asdev/seal` to unscoped `asdev-seal` (`npm install asdev-seal`) for a shorter, consistent name across npmjs, crates.io, PyPI, and GitHub.

### Fixed
- **PHP Quick Start Example:** Updated `AsdevSeal::create()` in `README.md` to use named parameters (`key:`, `keyId:`, `previousKeys:`) matching the PHP 8.1+ signature.

### Improved
- Hardened `.gitignore` to block local `.npmrc`, passkey, and recovery code files.
- Added `SPEC.md` and `CHANGELOG.md` reference links in `packages/go/README.md`.

## [1.1.1] - 2026-12-12

### Fixed
- **Rust SDK (`packages/rust`):** Disambiguated `KeyInit::new_from_slice` vs `Mac::new_from_slice`, used explicit byte slices for `ConstantTimeEq` and `Zeroizing`, and enabled default features on `pbkdf2` so all 5-language CI and cross-compatibility tests pass cleanly.

### Improved
- Added direct links to `CHANGELOG.md` and GitHub Releases in `README.md`.

## [1.1.0] - 2026-12-12

### Highlights
Expanded **ASDEV Seal** into a 5-language cross-compatible cryptography suite by adding official **Rust**, **Go**, and **Python** SDKs alongside JavaScript/TypeScript and PHP, all verified byte-for-byte compatible under `asdev.v1` and `asdev.h1`.

### Added
- **Rust SDK (`packages/rust`, `asdev-seal`):** Memory-safe Rust implementation with automatic RAM key zeroization (`zeroize`), `HKDF-SHA256`, `AES-256-GCM`, AAD context binding, blind indexing, key rotation, and `PBKDF2-HMAC-SHA512`.
- **Go SDK (`packages/go`):** 100% zero-dependency Go 1.21+ implementation built purely on the Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`, `crypto/sha512`).
- **Python SDK (`packages/python`, `asdev-seal`):** Python 3.9+ implementation ready for FastAPI, Django, Flask, and AI/ML backends using PyCA `cryptography` (`AESGCM`) and stdlib `hashlib`.
- **5-Language Cross-Compatibility CI:** Automated GitHub Actions workflow verifying encryption, decryption, blind indexing, and secret hashing across Node.js, PHP, Python, Go, and Rust on every push and release.

### Improved
- Automated npmjs publishing with `--provenance` support in `.github/workflows/release.yml` (runs automatically when `NPM_TOKEN` is configured).
- Standardized all documentation and code comments to plain ASCII hyphens.

## [1.0.0] - 2026-12-12

### Highlights
Initial public release of **ASDEV Seal** - a zero-dependency, zero-knowledge application-level encryption and searchable blind-indexing SDK with 100% wire compatibility between JavaScript/TypeScript and PHP.

### Added
- **Protocol Specification (`asdev.v1` & `asdev.h1`):**
  - Per-record 256-bit key derivation via **HKDF-SHA256** (RFC 5869) with strict domain separation (`enc` vs `idx`).
  - Authenticated encryption via **AES-256-GCM** with 96-bit random IV and **AAD Context Binding** (`asdev.v1|<keyId>|<salt>|<context>`) to prevent header tampering and cross-row replay.
  - Deterministic searchable **Blind Index** (`HMAC-SHA256`) for UU PDP / GDPR compliant encrypted database queries.
  - Built-in **Key Rotation** (`previousKeys`, `needsRotation()`, `rotate()`) and optional **Token Expiration (`ttlSeconds`)**.
  - Cross-language one-way secret hashing (`hashSecret()` / `verifySecret()`) using **PBKDF2-HMAC-SHA512** (600,000 iterations, OWASP standard).
- **JavaScript / TypeScript SDK (`asdev-seal`):** Zero runtime dependencies using native `node:crypto`, full TypeScript definitions, and `asdev-seal keygen` CLI.
- **PHP 8.1+ SDK (`asdev/seal`):** Zero external dependencies using native `ext-openssl` and `ext-hash` (Laravel, CodeIgniter, WordPress, and vanilla PHP ready).
- **Automated Cross-Language Verification:** End-to-end test suite verifying byte-for-byte interoperability between Node.js and PHP 8.2, plus GitHub Actions CI & automated release pipeline.
