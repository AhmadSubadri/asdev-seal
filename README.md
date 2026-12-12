# ASDEV Seal

Zero-knowledge, cross-language application-level encryption, UU PDP / GDPR searchable blind indexing, and one-way secret hashing by [ASDEV](https://as-dev.my.id).

- **5 Languages, 1 Wire Protocol (`asdev.v1` & `asdev.h1`)** - seal in **Rust**, **Go**, **Python**, **PHP/Laravel**, or **Node.js/TypeScript**, and unseal in any other language with identical blind indexes and secret hashes.
- **Ultra-Lightweight** - 0 runtime dependencies in JS/TS (`node:crypto`), PHP (`openssl` + `hash`), and Go (stdlib); automatic RAM zeroization (`zeroize`) in Rust.
- **Enterprise Cryptography** - `HKDF-SHA256` per-record key derivation, `AES-256-GCM` with `AAD` Context Binding, `HMAC-SHA256` Blind Index, and `PBKDF2-HMAC-SHA512` (600,000 iterations) one-way secret hashing.
- **True Zero-Knowledge** - runs 100% locally in your own application. Even ASDEV cannot decrypt your data.

See [SPEC.md](./SPEC.md) for the cryptographic protocol specification, [CHANGELOG.md](./CHANGELOG.md) (or [GitHub Releases](https://github.com/AhmadSubadri/asdev-seal/releases)) for detailed version release notes, and [SECURITY.md](./SECURITY.md) for our security policy.

---

## Supported SDKs

| Language | Directory | Package / Install | Dependencies |
| :--- | :--- | :--- | :--- |
| **PHP 8.1+** | `packages/php` | `composer require asdev/seal` | 0 (native `openssl`, `hash`) |
| **JavaScript / TypeScript** | `packages/js` | `npm install @asdev/seal` | 0 (native `node:crypto`) |
| **Rust** | `packages/rust` | `cargo add asdev-seal` | RustCrypto + `zeroize` |
| **Go 1.21+** | `packages/go` | `go get github.com/AhmadSubadri/asdev-seal/packages/go` | 0 (Go stdlib only) |
| **Python 3.9+** | `packages/python` | `pip install asdev-seal` | `cryptography` (PyCA) |

---

## Quick Start - PHP / Laravel (`asdev/seal`)

```bash
composer require asdev/seal
```

```php
use Asdev\Seal\AsdevSeal;

$seal = AsdevSeal::create([
    'key' => env('ASDEV_SEAL_KEY'),
    'keyId' => 'k2',
    'previousKeys' => ['k1' => env('ASDEV_SEAL_KEY_OLD')],
]);

$token = $seal->seal('3201012345670001', context: 'residents.nik:user_42');
$nikIndex = $seal->blindIndex('3201012345670001', context: 'residents.nik');
$nik = $seal->unseal($token, context: 'residents.nik:user_42');

// One-way secret hashing (100% compatible across all 5 languages)
$hashed = AsdevSeal::hashSecret('super-secret-password');
$ok = AsdevSeal::verifySecret('super-secret-password', $hashed);
```

## Quick Start - JavaScript / TypeScript (`@asdev/seal`)

```bash
# Generate a 256-bit Master Key (store safely in .env)
npx asdev-seal keygen
```

```ts
import { createAsdevSeal, hashSecret, verifySecret } from '@asdev/seal';

const seal = createAsdevSeal({
  key: process.env.ASDEV_SEAL_KEY!,
  keyId: 'k2',
  previousKeys: { k1: process.env.ASDEV_SEAL_KEY_OLD! },
});

const token = seal.seal('3201012345670001', { context: 'residents.nik:user_42' });
const nikIndex = seal.blindIndex('3201012345670001', { context: 'residents.nik' });
const nik = seal.unseal(token, { context: 'residents.nik:user_42' });

const hashed = hashSecret('super-secret-password');
const ok = verifySecret('super-secret-password', hashed);
```

## Quick Start - Rust (`packages/rust`)

```rust
use asdev_seal::{AsdevSeal, BlindIndexOptions, SealOptions, UnsealOptions};

let seal = AsdevSeal::new(&key, Some("k1"), None)?;
let token = seal.seal("3201012345670001", SealOptions { context: Some("residents.nik:user_42"), ttl_seconds: None })?;
let idx = seal.blind_index("3201012345670001", BlindIndexOptions { context: "residents.nik", ..Default::default() });
let nik = seal.unseal(&token, UnsealOptions { context: Some("residents.nik:user_42") })?;
```

## Quick Start - Go (`packages/go`)

```go
s, _ := seal.New(seal.Config{Key: key, KeyID: "k1"})
token, _ := s.Seal("3201012345670001", seal.SealOptions{Context: "residents.nik:user_42"})
idx := s.BlindIndex("3201012345670001", seal.BlindIndexOptions{Context: "residents.nik"})
nik, _ := s.Unseal(token, seal.UnsealOptions{Context: "residents.nik:user_42"})
```

## Quick Start - Python (`packages/python`)

```python
from asdev_seal import AsdevSeal, hash_secret, verify_secret

seal = AsdevSeal(key=key, key_id="k1")
token = seal.seal("3201012345670001", context="residents.nik:user_42")
idx = seal.blind_index("3201012345670001", context="residents.nik")
nik = seal.unseal(token, context="residents.nik:user_42")
```

## License

MIT © 2026 [ASDEV (Ahmad Subadri)](https://as-dev.my.id) - `ahmadsubadri953@gmail.com`
