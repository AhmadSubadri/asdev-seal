"""
ASDEV Seal (asdev.v1 & asdev.h1) - Python SDK

Zero-knowledge authenticated encryption (HKDF-SHA256 + AES-256-GCM + AAD),
UU PDP / GDPR searchable blind indexing, and one-way secret hashing.
100% wire-compatible with @asdev/seal (JS/TS), asdev/seal (PHP), Rust, and Go.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, Dict, Optional, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SEAL_PROTOCOL = "asdev.v1"
HASH_PROTOCOL = "asdev.h1"
_KEY_PREFIX = "asdev_key_"
_KEY_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,24}$")
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DEFAULT_PBKDF2_ITERATIONS = 600_000


class SealError(ValueError):
    """Raised when ASDEV Seal encounters an invalid key, token, or decryption failure."""


def _to_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _from_b64url(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except Exception as exc:
        raise SealError("ASDEV Seal: Invalid Base64URL encoding.") from exc


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    return okm[:length]


def generate_key() -> str:
    """Generates a cryptographically secure 256-bit (32-byte) master key with the `asdev_key_` prefix."""
    return f"{_KEY_PREFIX}{_to_b64url(secrets.token_bytes(32))}"


def parse_master_key(key: Union[str, bytes]) -> bytes:
    """Validates and decodes a 32-byte master key from bytes, `asdev_key_...`, 64-char hex, or Base64URL."""
    if isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    elif isinstance(key, str):
        trimmed = key.strip()
        if trimmed.startswith(_KEY_PREFIX):
            raw = _from_b64url(trimmed[len(_KEY_PREFIX) :])
        elif _HEX_64_RE.match(trimmed):
            raw = bytes.fromhex(trimmed)
        else:
            raw = _from_b64url(trimmed)
    else:
        raise SealError("ASDEV Seal: Master key must be a string or bytes.")

    if len(raw) != 32:
        raise SealError(
            f"ASDEV Seal: Master key must be exactly 32 bytes (256-bit), received {len(raw)} bytes. "
            "Use generate_key() to create a secure key."
        )
    return raw


def is_sealed(value: Any) -> bool:
    """Checks whether a value matches the `asdev.v1` sealed token format."""
    if not isinstance(value, str):
        return False
    parts = value.split(".")
    return len(parts) == 7 and parts[0] == "asdev" and parts[1] == "v1" and bool(_KEY_ID_RE.match(parts[2]))


def inspect_token(token: str) -> Dict[str, Any]:
    """Reads protocol and keyId from a sealed token without decrypting its payload."""
    if not is_sealed(token):
        return {"valid": False}
    parts = token.split(".")
    return {
        "valid": True,
        "protocol": f"{parts[0]}.{parts[1]}",
        "key_id": parts[2],
    }


def hash_secret(secret: str, iterations: int = _DEFAULT_PBKDF2_ITERATIONS) -> str:
    """One-way secret hashing (PBKDF2-HMAC-SHA512, 600,000 iterations - OWASP standard)."""
    if not isinstance(secret, str) or len(secret) == 0:
        raise SealError("ASDEV Seal: Secret must not be empty.")
    safe_iter = max(100_000, int(iterations))
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha512", secret.encode("utf-8"), salt, safe_iter, dklen=32)
    return f"{HASH_PROTOCOL}.{safe_iter}.{_to_b64url(salt)}.{_to_b64url(derived)}"


def verify_secret(secret: str, hashed: str) -> bool:
    """Constant-time verification against an `asdev.h1` secret hash."""
    if not isinstance(secret, str) or not isinstance(hashed, str):
        return False
    parts = hashed.split(".")
    if len(parts) != 5 or parts[0] != "asdev" or parts[1] != "h1":
        return False
    try:
        iterations = int(parts[2])
    except ValueError:
        return False
    if iterations < 10_000 or iterations > 5_000_000:
        return False
    try:
        salt = _from_b64url(parts[3])
        expected = _from_b64url(parts[4])
    except SealError:
        return False
    if len(salt) != 16 or len(expected) != 32:
        return False
    actual = hashlib.pbkdf2_hmac("sha512", secret.encode("utf-8"), salt, iterations, dklen=32)
    return hmac.compare_digest(actual, expected)


class AsdevSeal:
    """Zero-knowledge ASDEV Seal instance using HKDF-SHA256 + AES-256-GCM + HMAC-SHA256."""

    def __init__(
        self,
        key: Union[str, bytes],
        key_id: str = "k1",
        previous_keys: Optional[Dict[str, Union[str, bytes]]] = None,
    ) -> None:
        active_id = key_id.strip() if isinstance(key_id, str) else ""
        if not _KEY_ID_RE.match(active_id):
            raise SealError('ASDEV Seal: keyId must contain only letters, digits, "-" or "_" (max 24 chars).')

        self.key_id: str = active_id
        self._key_ring: Dict[str, bytes] = {active_id: parse_master_key(key)}

        if previous_keys:
            for k_id, k_val in previous_keys.items():
                if not _KEY_ID_RE.match(k_id):
                    raise SealError(f'ASDEV Seal: Invalid previousKeys keyId: "{k_id}".')
                if k_id not in self._key_ring:
                    self._key_ring[k_id] = parse_master_key(k_val)

    @staticmethod
    def _derive_enc_key(master_key: bytes, salt: bytes, key_id: str) -> bytes:
        return _hkdf_sha256(master_key, salt, f"{SEAL_PROTOCOL}:enc:{key_id}".encode("utf-8"), 32)

    @staticmethod
    def _derive_index_key(master_key: bytes, context: str) -> bytes:
        return _hkdf_sha256(master_key, b"", f"{SEAL_PROTOCOL}:idx:{context}".encode("utf-8"), 32)

    @staticmethod
    def _build_aad(key_id: str, salt_b64: str, context: str) -> bytes:
        return f"{SEAL_PROTOCOL}|{key_id}|{salt_b64}|{context}".encode("utf-8")

    def seal(self, plaintext: str, *, context: str = "", ttl_seconds: Optional[int] = None) -> str:
        """Encrypts plaintext into an `asdev.v1` authenticated token."""
        if not isinstance(plaintext, str):
            raise SealError("ASDEV Seal: Plaintext must be a string.")
        exp = int(time.time()) + int(ttl_seconds) if ttl_seconds and ttl_seconds > 0 else None

        salt = secrets.token_bytes(16)
        iv = secrets.token_bytes(12)
        salt_b64 = _to_b64url(salt)
        enc_key = self._derive_enc_key(self._key_ring[self.key_id], salt, self.key_id)
        aad = self._build_aad(self.key_id, salt_b64, context)

        envelope = json.dumps({"p": plaintext, "e": exp}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        combined = AESGCM(enc_key).encrypt(iv, envelope, aad)
        ciphertext = combined[:-16]
        tag = combined[-16:]

        return ".".join(
            [
                SEAL_PROTOCOL,
                self.key_id,
                salt_b64,
                _to_b64url(iv),
                _to_b64url(tag),
                _to_b64url(ciphertext),
            ]
        )

    def unseal(self, token: str, *, context: str = "") -> str:
        """Decrypts and verifies an `asdev.v1` sealed token."""
        if not is_sealed(token):
            raise SealError("ASDEV Seal: Invalid sealed token format.")

        parts = token.split(".")
        key_id, salt_b64, iv_b64, tag_b64, ct_b64 = parts[2], parts[3], parts[4], parts[5], parts[6]

        master_key = self._key_ring.get(key_id)
        if master_key is None:
            raise SealError(f'ASDEV Seal: Master key for keyId "{key_id}" not found in keyRing.')

        salt = _from_b64url(salt_b64)
        iv = _from_b64url(iv_b64)
        tag = _from_b64url(tag_b64)
        ciphertext = _from_b64url(ct_b64)

        if len(salt) != 16 or len(iv) != 12 or len(tag) != 16:
            raise SealError("ASDEV Seal: Malformed cryptographic token structure.")

        enc_key = self._derive_enc_key(master_key, salt, key_id)
        aad = self._build_aad(key_id, salt_b64, context)

        try:
            decrypted = AESGCM(enc_key).decrypt(iv, ciphertext + tag, aad)
        except Exception as exc:
            raise SealError(
                "ASDEV Seal: Decryption failed (invalid key, mismatched context, or tampered token)."
            ) from exc

        try:
            parsed = json.loads(decrypted.decode("utf-8"))
        except Exception as exc:
            raise SealError("ASDEV Seal: Invalid envelope payload.") from exc

        if not isinstance(parsed, dict) or not isinstance(parsed.get("p"), str):
            raise SealError("ASDEV Seal: Invalid envelope payload.")

        exp = parsed.get("e")
        if isinstance(exp, (int, float)) and int(time.time()) > exp:
            raise SealError("ASDEV Seal: Token has expired.")

        return parsed["p"]

    def seal_json(self, data: Any, *, context: str = "", ttl_seconds: Optional[int] = None) -> str:
        return self.seal(json.dumps(data, separators=(",", ":"), ensure_ascii=False), context=context, ttl_seconds=ttl_seconds)

    def unseal_json(self, token: str, *, context: str = "") -> Any:
        return json.loads(self.unseal(token, context=context))

    def blind_index(self, value: str, *, context: str = "default", normalize: bool = True, length: int = 64) -> str:
        """Computes a deterministic searchable blind index (HMAC-SHA256) using an isolated HKDF sub-key."""
        if not isinstance(value, str):
            raise SealError("ASDEV Seal: blind_index value must be a string.")
        safe_len = max(16, min(64, int(length)))
        prepared = value.strip().lower() if normalize else value
        idx_key = self._derive_index_key(self._key_ring[self.key_id], context)
        digest = hmac.new(idx_key, prepared.encode("utf-8"), hashlib.sha256).hexdigest()
        return digest[:safe_len]

    def rotate(self, token: str, *, context: str = "", ttl_seconds: Optional[int] = None) -> str:
        plaintext = self.unseal(token, context=context)
        return self.seal(plaintext, context=context, ttl_seconds=ttl_seconds)

    def needs_rotation(self, token: str) -> bool:
        info = inspect_token(token)
        return bool(info.get("valid")) and info.get("key_id") != self.key_id


__all__ = [
    "SEAL_PROTOCOL",
    "HASH_PROTOCOL",
    "SealError",
    "AsdevSeal",
    "generate_key",
    "parse_master_key",
    "is_sealed",
    "inspect_token",
    "hash_secret",
    "verify_secret",
]
