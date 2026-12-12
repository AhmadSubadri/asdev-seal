# `asdev-seal` (Rust)

Zero-knowledge authenticated encryption (`HKDF-SHA256` + `AES-256-GCM` + AAD), UU PDP / GDPR searchable blind indexing, and one-way secret hashing with automatic RAM zeroization (`zeroize`).

100% wire-compatible (`asdev.v1` & `asdev.h1`) with `@asdev/seal` (JS/TS), `asdev/seal` (PHP), Go, and Python.

## Installation

```bash
cargo add asdev-seal
```

## Quick Start

```rust
use asdev_seal::{
    generate_key, hash_secret, verify_secret, AsdevSeal, BlindIndexOptions, SealOptions,
    UnsealOptions,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = generate_key()?;
    let seal = AsdevSeal::new(&key, Some("k1"), None)?;

    // 1. Seal PII with AAD context binding
    let token = seal.seal(
        "3201012345670001",
        SealOptions {
            context: Some("residents.nik:user_42"),
            ttl_seconds: None,
        },
    )?;

    // 2. Searchable blind index
    let idx = seal.blind_index(
        "3201012345670001",
        BlindIndexOptions {
            context: "residents.nik",
            ..Default::default()
        },
    );

    // 3. Unseal
    let nik = seal.unseal(
        &token,
        UnsealOptions {
            context: Some("residents.nik:user_42"),
        },
    )?;

    // 4. One-way secret hashing (PBKDF2-HMAC-SHA512)
    let hashed = hash_secret("super-secret-password", None)?;
    assert!(verify_secret("super-secret-password", &hashed));

    println!("nik={nik}, idx={idx}");
    Ok(())
}
```

## License

MIT © 2026 [ASDEV (Ahmad Subadri)](https://as-dev.my.id) - `ahmadsubadri953@gmail.com`
