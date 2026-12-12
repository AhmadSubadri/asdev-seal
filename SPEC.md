# ASDEV Seal Protocol Specification (`asdev.v1`)

`asdev.v1` is a lightweight, zero-dependency, cross-language specification for authenticated application-level encryption, searchable blind indexing (UU PDP / GDPR ready), and one-way secret hashing.

---

## 1. Master Key Format

- **Required entropy:** 32 bytes (256 bits) of cryptographically secure random bytes.
- **Canonical string encoding:** `asdev_key_<base64url(32 bytes)>` (also accepts raw 43-char Base64URL or 64-char hex representing 32 bytes).
- Keys shorter than 32 bytes MUST be rejected to prevent weak passphrases.

---

## 2. Sealed Token Format (`asdev.v1`)

```text
asdev.v1.<keyId>.<salt>.<iv>.<tag>.<ciphertext>
```

- **`asdev.v1`**: Protocol identifier & version.
- **`keyId`**: Alphanumeric key version identifier (e.g. `k1`, `k2`, `[a-zA-Z0-9_-]{1,24}`).
- **`salt`**: 16 random bytes, Base64URL (no padding).
- **`iv`**: 12 random bytes (96-bit NIST SP 800-38D nonce), Base64URL (no padding).
- **`tag`**: 16-byte AES-256-GCM authentication tag, Base64URL (no padding).
- **`ciphertext`**: AES-256-GCM encrypted payload, Base64URL (no padding).

### Key Derivation (`HKDF-SHA256`, RFC 5869)
```text
encKey = HKDF-SHA256(
  ikm    = masterKey (32 bytes),
  salt   = salt (16 raw bytes),
  info   = UTF8("asdev.v1:enc:" + keyId),
  length = 32 bytes
)
```

### Additional Authenticated Data (`AAD`)
```text
AAD = UTF8("asdev.v1|" + keyId + "|" + base64url(salt) + "|" + context)
```
Where `context` is an optional string (default `""`), e.g. `"residents.nik:user_42"`.
Binding `keyId`, `salt`, and `context` into `AAD` prevents header tampering and cross-row ciphertext swapping.

### Plaintext Envelope
Before encryption, plaintext is wrapped in compact JSON UTF-8:
```json
{"p":"<plaintext>","e":null}
```
If `ttlSeconds` is specified, `"e"` is the Unix timestamp in seconds (`floor(now/1000) + ttlSeconds`). During `unseal()`, if `e !== null && now > e`, decryption MUST throw an expiration error.

---

## 3. Searchable Blind Index (`blindIndex`)

Used for exact-match database lookups (`WHERE nik_index = ?`) without storing plaintext PII.

```text
idxKey = HKDF-SHA256(
  ikm    = masterKey (32 bytes),
  salt   = "" (empty),
  info   = UTF8("asdev.v1:idx:" + context),
  length = 32 bytes
)

blindIndex = HEX(HMAC-SHA256(idxKey, UTF8(normalizedValue)))
```

- Output is a 64-character lowercase hex string (or truncated to `length` hex chars, min 16, max 64).
- Normalization (enabled by default): trims whitespace and lowercases input so `" 3201... "` and `"3201..."` produce the same index.
- Uses a separate HKDF-derived sub-key isolated from `encKey`.

---

## 4. One-Way Secret Hashing (`asdev.h1`)

For passwords, PINs, and API keys that MUST NEVER be decrypted by anyone (including the key owner):

```text
asdev.h1.<iterations>.<salt>.<hash>
```

- Uses **PBKDF2-HMAC-SHA512** (600,000 iterations by default, OWASP 2024/2025 standard — natively supported in both Node.js `crypto.pbkdf2Sync` and PHP `hash_pbkdf2` with zero extensions/dependencies!).
- `salt`: 16 random bytes (Base64URL).
- `hash`: 32 derived bytes (Base64URL).
- Verification MUST use constant-time comparison (`timingSafeEqual` / `hash_equals`).
