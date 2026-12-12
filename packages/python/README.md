# `asdev-seal` (Python)

Zero-knowledge authenticated encryption (`HKDF-SHA256` + `AES-256-GCM` + AAD), UU PDP / GDPR searchable blind indexing, and one-way secret hashing for Python 3.9+ (FastAPI, Django, Flask, AI/ML backends).

100% wire-compatible (`asdev.v1` & `asdev.h1`) with `@asdev/seal` (JS/TS), `asdev/seal` (PHP), Rust, and Go.

## Installation

```bash
pip install asdev-seal
```

## Quick Start

```python
from asdev_seal import AsdevSeal, generate_key, hash_secret, verify_secret

key = generate_key()
seal = AsdevSeal(key=key, key_id="k1")

# 1. Seal PII with AAD context binding
token = seal.seal("3201012345670001", context="residents.nik:user_42")

# 2. Searchable blind index
idx = seal.blind_index("3201012345670001", context="residents.nik")

# 3. Unseal
nik = seal.unseal(token, context="residents.nik:user_42")

# 4. One-way secret hashing (PBKDF2-HMAC-SHA512)
hashed = hash_secret("super-secret-password")
assert verify_secret("super-secret-password", hashed)
```

## License

MIT © 2026 [ASDEV (Ahmad Subadri)](https://as-dev.my.id) - `ahmadsubadri953@gmail.com`
