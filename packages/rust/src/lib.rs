//! ASDEV Seal (`asdev.v1` & `asdev.h1`)
//!
//! Zero-knowledge, cross-language authenticated encryption (HKDF-SHA256 + AES-256-GCM + AAD),
//! searchable blind indexing (UU PDP / GDPR ready), and one-way secret hashing.
//! 100% wire-compatible with `@asdev/seal` (JS/TS), `asdev/seal` (PHP), Go, and Python.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const SEAL_PROTOCOL: &str = "asdev.v1";
pub const HASH_PROTOCOL: &str = "asdev.h1";
const KEY_PREFIX: &str = "asdev_key_";
const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    InvalidKey(String),
    InvalidKeyId(String),
    InvalidToken(String),
    KeyNotFound(String),
    DecryptionFailed,
    TokenExpired,
    InvalidPayload(String),
    RandomFailed(String),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::InvalidKey(msg) => write!(f, "ASDEV Seal: {}", msg),
            SealError::InvalidKeyId(msg) => write!(f, "ASDEV Seal: {}", msg),
            SealError::InvalidToken(msg) => write!(f, "ASDEV Seal: {}", msg),
            SealError::KeyNotFound(id) => {
                write!(f, "ASDEV Seal: Master key for keyId \"{}\" not found in keyRing.", id)
            }
            SealError::DecryptionFailed => write!(
                f,
                "ASDEV Seal: Decryption failed (invalid key, mismatched context, or tampered token)."
            ),
            SealError::TokenExpired => write!(f, "ASDEV Seal: Token has expired."),
            SealError::InvalidPayload(msg) => write!(f, "ASDEV Seal: {}", msg),
            SealError::RandomFailed(msg) => write!(f, "ASDEV Seal: {}", msg),
        }
    }
}

impl std::error::Error for SealError {}

#[derive(Debug, Clone, Default)]
pub struct SealOptions<'a> {
    pub context: Option<&'a str>,
    pub ttl_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct UnsealOptions<'a> {
    pub context: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct BlindIndexOptions<'a> {
    pub context: &'a str,
    pub normalize: bool,
    pub length: usize,
}

impl<'a> Default for BlindIndexOptions<'a> {
    fn default() -> Self {
        Self {
            context: "default",
            normalize: true,
            length: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInspection {
    pub valid: bool,
    pub protocol: Option<String>,
    pub key_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    p: String,
    e: Option<i64>,
}

fn is_valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 24
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn fill_random(buf: &mut [u8]) -> Result<(), SealError> {
    getrandom::getrandom(buf).map_err(|e| SealError::RandomFailed(e.to_string()))
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Generates a cryptographically secure 256-bit (32-byte) master key
/// formatted with the canonical `asdev_key_` prefix.
pub fn generate_key() -> Result<String, SealError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    fill_random(&mut raw[..])?;
    Ok(format!("{}{}", KEY_PREFIX, URL_SAFE_NO_PAD.encode(&raw[..])))
}

/// Validates and decodes a 32-byte master key from `asdev_key_...`,
/// 64-char hex, or 43-char Base64URL.
pub fn parse_master_key(input: &str) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let trimmed = input.trim();
    let decoded = if let Some(rest) = trimmed.strip_prefix(KEY_PREFIX) {
        URL_SAFE_NO_PAD
            .decode(rest)
            .map_err(|_| SealError::InvalidKey("Invalid Base64URL master key.".into()))?
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed)
            .map_err(|_| SealError::InvalidKey("Invalid hex master key.".into()))?
    } else {
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .map_err(|_| SealError::InvalidKey("Invalid Base64URL master key.".into()))?
    };

    if decoded.len() != 32 {
        return Err(SealError::InvalidKey(format!(
            "Master key must be exactly 32 bytes (256-bit), received {} bytes. Use generate_key() to create a secure key.",
            decoded.len()
        )));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Checks whether a string matches the `asdev.v1` sealed token format.
pub fn is_sealed(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 7 && parts[0] == "asdev" && parts[1] == "v1" && is_valid_key_id(parts[2])
}

/// Inspects a sealed token header without decrypting its payload.
pub fn inspect_token(token: &str) -> TokenInspection {
    if !is_sealed(token) {
        return TokenInspection {
            valid: false,
            protocol: None,
            key_id: None,
        };
    }
    let parts: Vec<&str> = token.split('.').collect();
    TokenInspection {
        valid: true,
        protocol: Some(format!("{}.{}", parts[0], parts[1])),
        key_id: Some(parts[2].to_string()),
    }
}

/// One-way secret hashing (PBKDF2-HMAC-SHA512, 600,000 iterations - OWASP standard).
/// Cannot be decrypted by anyone, including the key owner.
pub fn hash_secret(secret: &str, iterations: Option<u32>) -> Result<String, SealError> {
    if secret.is_empty() {
        return Err(SealError::InvalidPayload("Secret must not be empty.".into()));
    }
    let safe_iter = iterations.unwrap_or(DEFAULT_PBKDF2_ITERATIONS).max(100_000);
    let mut salt = [0u8; 16];
    fill_random(&mut salt)?;

    let mut derived = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha512>(secret.as_bytes(), &salt, safe_iter, &mut derived[..]);

    Ok(format!(
        "{}.{}.{}.{}",
        HASH_PROTOCOL,
        safe_iter,
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(&derived[..])
    ))
}

/// Constant-time verification against an `asdev.h1` secret hash.
pub fn verify_secret(secret: &str, hashed: &str) -> bool {
    let parts: Vec<&str> = hashed.split('.').collect();
    if parts.len() != 5 || parts[0] != "asdev" || parts[1] != "h1" {
        return false;
    }

    let iterations: u32 = match parts[2].parse() {
        Ok(v) if (10_000..=5_000_000).contains(&v) => v,
        _ => return false,
    };

    let salt = match URL_SAFE_NO_PAD.decode(parts[3]) {
        Ok(v) if v.len() == 16 => v,
        _ => return false,
    };
    let expected = match URL_SAFE_NO_PAD.decode(parts[4]) {
        Ok(v) if v.len() == 32 => v,
        _ => return false,
    };

    let mut actual = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha512>(secret.as_bytes(), &salt, iterations, &mut actual[..]);
    (&actual[..]).ct_eq(&expected[..]).into()
}

pub struct AsdevSeal {
    key_id: String,
    key_ring: HashMap<String, Zeroizing<[u8; 32]>>,
}

impl AsdevSeal {
    /// Creates a new ASDEV Seal instance with an active key and optional previous keys for rotation.
    pub fn new(
        key: &str,
        key_id: Option<&str>,
        previous_keys: Option<HashMap<String, String>>,
    ) -> Result<Self, SealError> {
        let active_id = key_id.unwrap_or("k1").trim().to_string();
        if !is_valid_key_id(&active_id) {
            return Err(SealError::InvalidKeyId(
                "keyId must contain only letters, digits, \"-\" or \"_\" (max 24 chars).".into(),
            ));
        }

        let mut key_ring = HashMap::new();
        key_ring.insert(active_id.clone(), parse_master_key(key)?);

        if let Some(prev) = previous_keys {
            for (k_id, k_val) in prev {
                if !is_valid_key_id(&k_id) {
                    return Err(SealError::InvalidKeyId(format!(
                        "Invalid previousKeys keyId: \"{}\".",
                        k_id
                    )));
                }
                if !key_ring.contains_key(&k_id) {
                    key_ring.insert(k_id, parse_master_key(&k_val)?);
                }
            }
        }

        Ok(Self {
            key_id: active_id,
            key_ring,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn derive_enc_key(master_key: &[u8; 32], salt: &[u8], key_id: &str) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(salt), master_key);
        let info = format!("{}:enc:{}", SEAL_PROTOCOL, key_id);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info.as_bytes(), &mut okm[..])
            .expect("HKDF expand 32 bytes cannot fail");
        okm
    }

    fn derive_index_key(master_key: &[u8; 32], context: &str) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, master_key);
        let info = format!("{}:idx:{}", SEAL_PROTOCOL, context);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info.as_bytes(), &mut okm[..])
            .expect("HKDF expand 32 bytes cannot fail");
        okm
    }

    fn build_aad(key_id: &str, salt_b64: &str, context: &str) -> Vec<u8> {
        format!("{}|{}|{}|{}", SEAL_PROTOCOL, key_id, salt_b64, context).into_bytes()
    }

    /// Encrypts plaintext into an `asdev.v1` authenticated token.
    pub fn seal(&self, plaintext: &str, options: SealOptions<'_>) -> Result<String, SealError> {
        let context = options.context.unwrap_or("");
        let exp = options
            .ttl_seconds
            .filter(|&ttl| ttl > 0)
            .map(|ttl| now_unix_seconds() + ttl as i64);

        let mut salt = [0u8; 16];
        let mut iv = [0u8; 12];
        fill_random(&mut salt)?;
        fill_random(&mut iv)?;

        let salt_b64 = URL_SAFE_NO_PAD.encode(salt);
        let active_key = self
            .key_ring
            .get(&self.key_id)
            .expect("active key must exist");
        let enc_key = Self::derive_enc_key(active_key, &salt, &self.key_id);
        let aad = Self::build_aad(&self.key_id, &salt_b64, context);

        let envelope = serde_json::to_string(&Envelope {
            p: plaintext.to_string(),
            e: exp,
        })
        .map_err(|e| SealError::InvalidPayload(e.to_string()))?;

        let cipher = <Aes256Gcm as KeyInit>::new_from_slice(&enc_key[..])
            .map_err(|_| SealError::InvalidKey("Failed to initialize AES-256-GCM.".into()))?;
        let nonce = Nonce::from_slice(&iv);

        let combined = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: envelope.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| SealError::DecryptionFailed)?;

        // aes-gcm appends the 16-byte authentication tag at the end of ciphertext
        let ct_len = combined.len() - 16;
        let ciphertext = &combined[..ct_len];
        let tag = &combined[ct_len..];

        Ok(format!(
            "{}.{}.{}.{}.{}.{}",
            SEAL_PROTOCOL,
            self.key_id,
            salt_b64,
            URL_SAFE_NO_PAD.encode(iv),
            URL_SAFE_NO_PAD.encode(tag),
            URL_SAFE_NO_PAD.encode(ciphertext)
        ))
    }

    /// Decrypts and verifies an `asdev.v1` sealed token.
    pub fn unseal(&self, token: &str, options: UnsealOptions<'_>) -> Result<String, SealError> {
        if !is_sealed(token) {
            return Err(SealError::InvalidToken("Invalid sealed token format.".into()));
        }

        let parts: Vec<&str> = token.split('.').collect();
        let key_id = parts[2];
        let salt_b64 = parts[3];
        let iv_b64 = parts[4];
        let tag_b64 = parts[5];
        let ct_b64 = parts[6];

        let master_key = self
            .key_ring
            .get(key_id)
            .ok_or_else(|| SealError::KeyNotFound(key_id.to_string()))?;

        let salt = URL_SAFE_NO_PAD
            .decode(salt_b64)
            .map_err(|_| SealError::InvalidToken("Malformed cryptographic token structure.".into()))?;
        let iv = URL_SAFE_NO_PAD
            .decode(iv_b64)
            .map_err(|_| SealError::InvalidToken("Malformed cryptographic token structure.".into()))?;
        let tag = URL_SAFE_NO_PAD
            .decode(tag_b64)
            .map_err(|_| SealError::InvalidToken("Malformed cryptographic token structure.".into()))?;
        let ciphertext = URL_SAFE_NO_PAD
            .decode(ct_b64)
            .map_err(|_| SealError::InvalidToken("Malformed cryptographic token structure.".into()))?;

        if salt.len() != 16 || iv.len() != 12 || tag.len() != 16 {
            return Err(SealError::InvalidToken(
                "Malformed cryptographic token structure.".into(),
            ));
        }

        let context = options.context.unwrap_or("");
        let enc_key = Self::derive_enc_key(master_key, &salt, key_id);
        let aad = Self::build_aad(key_id, salt_b64, context);

        let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
        combined.extend_from_slice(&ciphertext);
        combined.extend_from_slice(&tag);

        let cipher = <Aes256Gcm as KeyInit>::new_from_slice(&enc_key[..])
            .map_err(|_| SealError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(&iv);

        let decrypted = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &combined,
                    aad: &aad,
                },
            )
            .map_err(|_| SealError::DecryptionFailed)?;

        let envelope: Envelope = serde_json::from_slice(&decrypted)
            .map_err(|_| SealError::InvalidPayload("Invalid envelope payload.".into()))?;

        if let Some(exp) = envelope.e {
            if now_unix_seconds() > exp {
                return Err(SealError::TokenExpired);
            }
        }

        Ok(envelope.p)
    }

    /// Computes a deterministic searchable blind index (HMAC-SHA256) using an isolated HKDF sub-key.
    pub fn blind_index(&self, value: &str, options: BlindIndexOptions<'_>) -> String {
        let prepared = if options.normalize {
            value.trim().to_lowercase()
        } else {
            value.to_string()
        };
        let length = options.length.clamp(16, 64);

        let active_key = self
            .key_ring
            .get(&self.key_id)
            .expect("active key must exist");
        let idx_key = Self::derive_index_key(active_key, options.context);

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&idx_key[..])
            .expect("HMAC accepts any key length");
        mac.update(prepared.as_bytes());
        let hex_digest = hex::encode(mac.finalize().into_bytes());
        hex_digest[..length].to_string()
    }

    /// Re-encrypts an existing token using the active key.
    pub fn rotate(&self, token: &str, options: SealOptions<'_>) -> Result<String, SealError> {
        let plaintext = self.unseal(
            token,
            UnsealOptions {
                context: options.context,
            },
        )?;
        self.seal(&plaintext, options)
    }

    /// Returns true if the token is valid but was sealed with an older keyId.
    pub fn needs_rotation(&self, token: &str) -> bool {
        let info = inspect_token(token);
        info.valid && info.key_id.as_deref() != Some(self.key_id.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_context_binding() {
        let key = generate_key().unwrap();
        let seal = AsdevSeal::new(&key, Some("k1"), None).unwrap();

        let token = seal
            .seal(
                "3201012345670001",
                SealOptions {
                    context: Some("residents.nik:42"),
                    ttl_seconds: None,
                },
            )
            .unwrap();

        assert!(is_sealed(&token));
        let plain = seal
            .unseal(
                &token,
                UnsealOptions {
                    context: Some("residents.nik:42"),
                },
            )
            .unwrap();
        assert_eq!(plain, "3201012345670001");

        let wrong_ctx = seal.unseal(
            &token,
            UnsealOptions {
                context: Some("residents.nik:99"),
            },
        );
        assert_eq!(wrong_ctx.unwrap_err(), SealError::DecryptionFailed);
    }

    #[test]
    fn blind_index_and_key_rotation() {
        let k1 = generate_key().unwrap();
        let k2 = generate_key().unwrap();

        let old_seal = AsdevSeal::new(&k1, Some("k1"), None).unwrap();
        let token = old_seal
            .seal(
                "secret-data",
                SealOptions {
                    context: Some("row:1"),
                    ttl_seconds: None,
                },
            )
            .unwrap();

        let mut prev = HashMap::new();
        prev.insert("k1".to_string(), k1);
        let new_seal = AsdevSeal::new(&k2, Some("k2"), Some(prev)).unwrap();

        assert!(new_seal.needs_rotation(&token));
        let rotated = new_seal
            .rotate(
                &token,
                SealOptions {
                    context: Some("row:1"),
                    ttl_seconds: None,
                },
            )
            .unwrap();
        assert!(!new_seal.needs_rotation(&rotated));
        assert_eq!(
            new_seal
                .unseal(
                    &rotated,
                    UnsealOptions {
                        context: Some("row:1"),
                    },
                )
                .unwrap(),
            "secret-data"
        );

        let idx1 = new_seal.blind_index("  3201012345670001  ", BlindIndexOptions::default());
        let idx2 = new_seal.blind_index("3201012345670001", BlindIndexOptions::default());
        assert_eq!(idx1, idx2);
        assert_eq!(idx1.len(), 64);
    }

    #[test]
    fn secret_hashing() {
        let hashed = hash_secret("SuperSecret#2026", Some(100_000)).unwrap();
        assert!(hashed.starts_with("asdev.h1.100000."));
        assert!(verify_secret("SuperSecret#2026", &hashed));
        assert!(!verify_secret("WrongPassword", &hashed));
    }
}
