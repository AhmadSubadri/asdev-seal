# Changelog

All notable changes to **ASDEV Seal** (`@asdev/seal` & `asdev/seal`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-12

### Highlights
Initial public release of **ASDEV Seal** — a zero-dependency, zero-knowledge application-level encryption and searchable blind-indexing SDK with 100% wire compatibility between JavaScript/TypeScript and PHP.

### Added
- **Protocol Specification (`asdev.v1` & `asdev.h1`):**
  - Per-record 256-bit key derivation via **HKDF-SHA256** (RFC 5869) with strict domain separation (`enc` vs `idx`).
  - Authenticated encryption via **AES-256-GCM** with 96-bit random IV and **AAD Context Binding** (`asdev.v1|<keyId>|<salt>|<context>`) to prevent header tampering and cross-row replay.
  - Deterministic searchable **Blind Index** (`HMAC-SHA256`) for UU PDP / GDPR compliant encrypted database queries.
  - Built-in **Key Rotation** (`previousKeys`, `needsRotation()`, `rotate()`) and optional **Token Expiration (`ttlSeconds`)**.
  - Cross-language one-way secret hashing (`hashSecret()` / `verifySecret()`) using **PBKDF2-HMAC-SHA512** (600,000 iterations, OWASP standard).
- **JavaScript / TypeScript SDK (`@asdev/seal`):** Zero runtime dependencies using native `node:crypto`, full TypeScript definitions, and `asdev-seal keygen` CLI.
- **PHP 8.1+ SDK (`asdev/seal`):** Zero external dependencies using native `ext-openssl` and `ext-hash` (Laravel, CodeIgniter, WordPress, and vanilla PHP ready).
- **Automated Cross-Language Verification:** End-to-end test suite verifying byte-for-byte interoperability between Node.js and PHP 8.2, plus GitHub Actions CI & automated release pipeline.
