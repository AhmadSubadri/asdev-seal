# `@asdev/seal` & `asdev/seal`

**Zero-Knowledge, Zero-Dependency Application-Level Encryption, UU PDP Searchable Blind Indexing, & One-Way Secret Hashing by [ASDEV](https://as-dev.my.id).**

- **0 Dependencies (~6 KB)** - uses native `node:crypto` (JS/TS) and native `openssl` + `hash_hkdf` (PHP 8.1+).
- **100% Cross-Language Wire-Compatible (`asdev.v1`)** - seal in **Laravel/PHP**, unseal in **Next.js/Node.js** (and vice versa) with identical blind indexes.
- **Enterprise Cryptography:** `HKDF-SHA256` per-record key derivation + `AES-256-GCM` with `AAD` Context Binding + `HMAC-SHA256` Blind Index + `PBKDF2-HMAC-SHA512` (`600,000` iter) one-way secret hashing.
- **True Zero-Knowledge:** Runs 100% locally in your own app. Even ASDEV cannot decrypt your data.

---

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
  previousKeys: { k1: process.env.ASDEV_SEAL_KEY_OLD! }, // optional rotation
});

// 1. Encrypt PII (unique every time, bound to context)
const token = seal.seal('3201012345678901', { context: 'residents.nik' });
// => "asdev.v1.k2.<salt>.<iv>.<tag>.<ciphertext>"

// 2. Searchable Blind Index (for SQL WHERE without storing plaintext)
const nikIndex = seal.blindIndex('3201012345678901', { context: 'residents.nik' });

// 3. Decrypt (only succeeds with matching Master Key + context)
const nik = seal.unseal(token, { context: 'residents.nik' });

// 4. One-way Secret Hashing (cannot be decrypted by anyone)
const hashed = hashSecret('super-secret-password');
const ok = verifySecret('super-secret-password', hashed); // true
```

---

## Quick Start - PHP / Laravel (`asdev/seal`)

```php
use Asdev\Seal\AsdevSeal;

$seal = AsdevSeal::create(
    key: env('ASDEV_SEAL_KEY'),
    keyId: 'k2',
    previousKeys: ['k1' => env('ASDEV_SEAL_KEY_OLD')]
);

$token    = $seal->seal('3201012345678901', context: 'residents.nik');
$nikIndex = $seal->blindIndex('3201012345678901', context: 'residents.nik');
$nik      = $seal->unseal($token, context: 'residents.nik');

// One-way secret hashing (100% compatible with JS)
$hashed = AsdevSeal::hashSecret('super-secret-password');
$ok     = AsdevSeal::verifySecret('super-secret-password', $hashed);
```

---

## License
MIT © 2026 [ASDEV (Ahmad Subadri)](https://as-dev.my.id) - `ahmadsubadri953@gmail.com`
