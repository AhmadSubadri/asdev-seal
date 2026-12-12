<?php

declare(strict_types=1);

namespace Asdev\Seal;

use InvalidArgumentException;
use RuntimeException;

/**
 * ASDEV Seal (asdev.v1) — Zero-Knowledge, Zero-Dependency Encryption & UU PDP Blind Index SDK.
 *
 * 100% wire-compatible with `@asdev/seal` (JavaScript / TypeScript / Node.js).
 */
final class AsdevSeal
{
    public const SEAL_PROTOCOL = 'asdev.v1';
    public const HASH_PROTOCOL = 'asdev.h1';
    private const KEY_PREFIX = 'asdev_key_';
    private const KEY_ID_REGEX = '/^[a-zA-Z0-9_-]{1,24}$/';
    private const DEFAULT_PBKDF2_ITERATIONS = 600000;

    private string $activeKeyId;
    private string $activeKey;

    /** @var array<string, string> */
    private array $keyRing = [];

    /**
     * @param string $key Primary 32-byte (256-bit) master key (asdev_key_..., base64url, hex, or raw 32-byte binary).
     * @param string $keyId Version label for the active master key (default: "k1").
     * @param array<string, string> $previousKeys Optional map of previous keys for seamless rotation.
     */
    public function __construct(string $key, string $keyId = 'k1', array $previousKeys = [])
    {
        $keyId = trim($keyId);
        if (!preg_match(self::KEY_ID_REGEX, $keyId)) {
            throw new InvalidArgumentException('ASDEV Seal: keyId hanya boleh huruf, angka, "-" atau "_" (maks. 24 karakter).');
        }

        $this->activeKeyId = $keyId;
        $this->activeKey = self::parseMasterKey($key);
        $this->keyRing[$keyId] = $this->activeKey;

        foreach ($previousKeys as $kId => $kVal) {
            if (!is_string($kId) || !preg_match(self::KEY_ID_REGEX, $kId)) {
                throw new InvalidArgumentException("ASDEV Seal: previousKeys keyId tidak valid: \"{$kId}\".");
            }
            if (!isset($this->keyRing[$kId])) {
                $this->keyRing[$kId] = self::parseMasterKey($kVal);
            }
        }
    }

    /**
     * Convenience factory matching JS `createAsdevSeal()`.
     *
     * @param array<string, string> $previousKeys
     */
    public static function create(string $key, string $keyId = 'k1', array $previousKeys = []): self
    {
        return new self($key, $keyId, $previousKeys);
    }

    /**
     * Generates a cryptographically secure 256-bit (32-byte) master key.
     */
    public static function generateKey(): string
    {
        return self::KEY_PREFIX . self::toBase64Url(random_bytes(32));
    }

    /**
     * Validates and decodes a 32-byte master key. Rejects weak/short keys.
     */
    public static function parseMasterKey(string $input): string
    {
        if (strlen($input) === 32 && !ctype_print($input)) {
            return $input;
        }

        $trimmed = trim($input);
        if (str_starts_with($trimmed, self::KEY_PREFIX)) {
            $raw = self::fromBase64Url(substr($trimmed, strlen(self::KEY_PREFIX)));
        } elseif (preg_match('/^[0-9a-fA-F]{64}$/', $trimmed)) {
            $raw = hex2bin($trimmed);
        } else {
            $raw = self::fromBase64Url($trimmed);
        }

        if ($raw === false || strlen($raw) !== 32) {
            $len = $raw === false ? 0 : strlen($raw);
            throw new InvalidArgumentException(
                "ASDEV Seal: Master key wajib tepat 32 byte (256-bit), ditemukan {$len} byte. Gunakan AsdevSeal::generateKey()."
            );
        }

        return $raw;
    }

    public static function isSealed(mixed $value): bool
    {
        if (!is_string($value)) {
            return false;
        }
        $parts = explode('.', $value);
        return count($parts) === 7
            && $parts[0] === 'asdev'
            && $parts[1] === 'v1'
            && preg_match(self::KEY_ID_REGEX, $parts[2]) === 1;
    }

    /**
     * @return array{valid: bool, protocol?: string, keyId?: string}
     */
    public static function inspectToken(string $token): array
    {
        if (!self::isSealed($token)) {
            return ['valid' => false];
        }
        $parts = explode('.', $token);
        return [
            'valid' => true,
            'protocol' => $parts[0] . '.' . $parts[1],
            'keyId' => $parts[2],
        ];
    }

    /**
     * One-way secret hashing (PBKDF2-HMAC-SHA512, 600,000 iterations — OWASP standard).
     * 100% compatible with `@asdev/seal` hashSecret() / verifySecret().
     */
    public static function hashSecret(string $secret, int $iterations = self::DEFAULT_PBKDF2_ITERATIONS): string
    {
        if ($secret === '') {
            throw new InvalidArgumentException('ASDEV Seal: Secret tidak boleh kosong.');
        }
        $safeIter = max(100000, $iterations);
        $salt = random_bytes(16);
        $derived = hash_pbkdf2('sha512', $secret, $salt, $safeIter, 32, true);

        return implode('.', [
            self::HASH_PROTOCOL,
            (string) $safeIter,
            self::toBase64Url($salt),
            self::toBase64Url($derived),
        ]);
    }

    /**
     * Constant-time verification against an `asdev.h1` secret hash.
     */
    public static function verifySecret(string $secret, string $hashed): bool
    {
        $parts = explode('.', $hashed);
        if (count($parts) !== 5 || $parts[0] !== 'asdev' || $parts[1] !== 'h1') {
            return false;
        }
        if (!ctype_digit($parts[2])) {
            return false;
        }
        $iterations = (int) $parts[2];
        if ($iterations < 10000 || $iterations > 5000000) {
            return false;
        }

        $salt = self::fromBase64Url($parts[3]);
        $expected = self::fromBase64Url($parts[4]);
        if ($salt === false || $expected === false || strlen($salt) !== 16 || strlen($expected) !== 32) {
            return false;
        }

        $actual = hash_pbkdf2('sha512', $secret, $salt, $iterations, 32, true);
        return hash_equals($expected, $actual);
    }

    public function getKeyId(): string
    {
        return $this->activeKeyId;
    }

    /**
     * Encrypts plaintext into an authenticated `asdev.v1` sealed token.
     */
    public function seal(string $plaintext, string $context = '', ?int $ttlSeconds = null): string
    {
        $exp = ($ttlSeconds !== null && $ttlSeconds > 0) ? (time() + $ttlSeconds) : null;

        $salt = random_bytes(16);
        $iv = random_bytes(12);
        $saltB64 = self::toBase64Url($salt);
        $encKey = $this->deriveEncKey($this->activeKey, $salt, $this->activeKeyId);
        $aad = $this->buildAad($this->activeKeyId, $saltB64, $context);

        $envelope = json_encode(['p' => $plaintext, 'e' => $exp], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($envelope === false) {
            throw new RuntimeException('ASDEV Seal: Gagal menyusun envelope JSON.');
        }

        $tag = '';
        $ciphertext = openssl_encrypt(
            $envelope,
            'aes-256-gcm',
            $encKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aad,
            16
        );

        if ($ciphertext === false || strlen($tag) !== 16) {
            throw new RuntimeException('ASDEV Seal: Enkripsi AES-256-GCM gagal.');
        }

        return implode('.', [
            self::SEAL_PROTOCOL,
            $this->activeKeyId,
            $saltB64,
            self::toBase64Url($iv),
            self::toBase64Url($tag),
            self::toBase64Url($ciphertext),
        ]);
    }

    /**
     * Verifies and decrypts an `asdev.v1` sealed token.
     */
    public function unseal(string $token, string $context = ''): string
    {
        if (!self::isSealed($token)) {
            throw new InvalidArgumentException('ASDEV Seal: Format token tidak valid.');
        }

        $parts = explode('.', $token);
        $keyId = $parts[2];
        $saltB64 = $parts[3];
        $ivB64 = $parts[4];
        $tagB64 = $parts[5];
        $ctB64 = $parts[6];

        if (!isset($this->keyRing[$keyId])) {
            throw new RuntimeException("ASDEV Seal: Master key untuk keyId \"{$keyId}\" tidak ditemukan di keyRing.");
        }

        $salt = self::fromBase64Url($saltB64);
        $iv = self::fromBase64Url($ivB64);
        $tag = self::fromBase64Url($tagB64);
        $ciphertext = self::fromBase64Url($ctB64);

        if ($salt === false || $iv === false || $tag === false || $ciphertext === false || strlen($salt) !== 16 || strlen($iv) !== 12 || strlen($tag) !== 16) {
            throw new InvalidArgumentException('ASDEV Seal: Struktur kriptografi token rusak atau tidak lengkap.');
        }

        $encKey = $this->deriveEncKey($this->keyRing[$keyId], $salt, $keyId);
        $aad = $this->buildAad($keyId, $saltB64, $context);

        $decrypted = openssl_decrypt(
            $ciphertext,
            'aes-256-gcm',
            $encKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aad
        );

        if ($decrypted === false) {
            throw new RuntimeException('ASDEV Seal: Dekripsi gagal (kunci salah, context tidak cocok, atau token telah dimodifikasi).');
        }

        $parsed = json_decode($decrypted, true);
        if (!is_array($parsed) || !isset($parsed['p']) || !is_string($parsed['p'])) {
            throw new RuntimeException('ASDEV Seal: Envelope payload tidak valid.');
        }

        if (isset($parsed['e']) && is_int($parsed['e']) && time() > $parsed['e']) {
            throw new RuntimeException('ASDEV Seal: Token telah kedaluwarsa (expired).');
        }

        return $parsed['p'];
    }

    public function sealJson(mixed $data, string $context = '', ?int $ttlSeconds = null): string
    {
        $encoded = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($encoded === false) {
            throw new InvalidArgumentException('ASDEV Seal: Gagal encode data ke JSON.');
        }
        return $this->seal($encoded, $context, $ttlSeconds);
    }

    public function unsealJson(string $token, string $context = ''): mixed
    {
        return json_decode($this->unseal($token, $context), true);
    }

    /**
     * Generates a deterministic, one-way searchable blind index (HMAC-SHA256)
     * for encrypted database column lookups (UU PDP / GDPR ready).
     */
    public function blindIndex(
        string $value,
        string $context = 'default',
        bool $normalize = true,
        int $length = 64
    ): string {
        $length = max(16, min(64, $length));
        $prepared = $normalize ? mb_strtolower(trim($value), 'UTF-8') : $value;
        $idxKey = $this->deriveIndexKey($this->activeKey, $context);
        $hex = hash_hmac('sha256', $prepared, $idxKey);

        return substr($hex, 0, $length);
    }

    public function rotate(string $token, string $context = '', ?int $ttlSeconds = null): string
    {
        $plaintext = $this->unseal($token, $context);
        return $this->seal($plaintext, $context, $ttlSeconds);
    }

    public function needsRotation(string $token): bool
    {
        $info = self::inspectToken($token);
        return $info['valid'] && ($info['keyId'] ?? '') !== $this->activeKeyId;
    }

    private function deriveEncKey(string $masterKey, string $salt, string $keyId): string
    {
        return hash_hkdf('sha256', $masterKey, 32, self::SEAL_PROTOCOL . ':enc:' . $keyId, $salt);
    }

    private function deriveIndexKey(string $masterKey, string $context): string
    {
        return hash_hkdf('sha256', $masterKey, 32, self::SEAL_PROTOCOL . ':idx:' . $context, '');
    }

    private function buildAad(string $keyId, string $saltB64, string $context): string
    {
        return self::SEAL_PROTOCOL . '|' . $keyId . '|' . $saltB64 . '|' . $context;
    }

    private static function toBase64Url(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    private static function fromBase64Url(string $str): string|false
    {
        $padded = strtr($str, '-_', '+/') . str_repeat('=', (4 - strlen($str) % 4) % 4);
        return base64_decode($padded, true);
    }
}
