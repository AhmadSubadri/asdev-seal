import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  hkdfSync,
  pbkdf2Sync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';

export const SEAL_PROTOCOL = 'asdev.v1';
export const HASH_PROTOCOL = 'asdev.h1';
const KEY_PREFIX = 'asdev_key_';
const KEY_ID_REGEX = /^[a-zA-Z0-9_-]{1,24}$/;
const DEFAULT_PBKDF2_ITERATIONS = 600_000;

export interface AsdevSealConfig {
  /** Primary 32-byte (256-bit) master key (asdev_key_..., base64url, hex, or Buffer). */
  key: string | Buffer;
  /** Version label for the active master key (default: "k1"). */
  keyId?: string;
  /** Optional map of older keys for seamless key rotation, e.g. { k1: oldKey }. */
  previousKeys?: Record<string, string | Buffer>;
}

export interface SealOptions {
  /** Optional domain/row context bound via AAD (e.g. "residents.nik:user_42"). */
  context?: string;
  /** Optional expiration in seconds from now. */
  ttlSeconds?: number;
}

export interface UnsealOptions {
  /** Must match the context used during seal(). */
  context?: string;
}

export interface BlindIndexOptions {
  /** Domain/column context (e.g. "residents.nik"). Strongly recommended. */
  context?: string;
  /** Trim & lowercase before hashing (default: true). */
  normalize?: boolean;
  /** Output hex length between 16 and 64 (default: 64). */
  length?: number;
}

export interface TokenInspection {
  valid: boolean;
  protocol?: string;
  keyId?: string;
}

export interface AsdevSealInstance {
  readonly keyId: string;
  seal(plaintext: string, options?: SealOptions): string;
  unseal(token: string, options?: UnsealOptions): string;
  sealJson(data: unknown, options?: SealOptions): string;
  unsealJson<T = unknown>(token: string, options?: UnsealOptions): T;
  blindIndex(value: string, options?: BlindIndexOptions): string;
  rotate(token: string, options?: SealOptions): string;
  needsRotation(token: string): boolean;
  isSealed(value: unknown): boolean;
  inspectToken(token: string): TokenInspection;
}

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str: string): Buffer {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return Buffer.from(padded, 'base64');
}

/**
 * Generates a cryptographically secure 256-bit (32-byte) master key
 * formatted with the canonical `asdev_key_` prefix.
 */
export function generateKey(): string {
  return `${KEY_PREFIX}${toBase64Url(randomBytes(32))}`;
}

/**
 * Validates and decodes a 32-byte master key from Buffer, `asdev_key_` string,
 * 64-char hex, or 43-char Base64URL. Rejects weak/short keys.
 */
export function parseMasterKey(input: string | Buffer): Buffer {
  let raw: Buffer;
  if (Buffer.isBuffer(input)) {
    raw = input;
  } else if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.startsWith(KEY_PREFIX)) {
      raw = fromBase64Url(trimmed.slice(KEY_PREFIX.length));
    } else if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      raw = Buffer.from(trimmed, 'hex');
    } else {
      raw = fromBase64Url(trimmed);
    }
  } else {
    throw new Error('ASDEV Seal: Master key harus berupa string atau Buffer.');
  }

  if (raw.length !== 32) {
    throw new Error(
      `ASDEV Seal: Master key wajib tepat 32 byte (256-bit), ditemukan ${raw.length} byte. Gunakan generateKey() untuk membuat key yang aman.`
    );
  }
  return raw;
}

export function isSealed(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const parts = value.split('.');
  return parts.length === 7 && parts[0] === 'asdev' && parts[1] === 'v1' && KEY_ID_REGEX.test(parts[2]);
}

export function inspectToken(token: string): TokenInspection {
  if (!isSealed(token)) return { valid: false };
  const parts = token.split('.');
  return {
    valid: true,
    protocol: `${parts[0]}.${parts[1]}`,
    keyId: parts[2],
  };
}

/**
 * One-way secret hashing (PBKDF2-HMAC-SHA512, 600,000 iterations — OWASP standard).
 * Cannot be decrypted by anyone, including the key owner.
 */
export function hashSecret(secret: string, iterations = DEFAULT_PBKDF2_ITERATIONS): string {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new Error('ASDEV Seal: Secret tidak boleh kosong.');
  }
  const safeIter = Math.max(100_000, Math.floor(iterations));
  const salt = randomBytes(16);
  const derived = pbkdf2Sync(secret, salt, safeIter, 32, 'sha512');
  return `${HASH_PROTOCOL}.${safeIter}.${toBase64Url(salt)}.${toBase64Url(derived)}`;
}

/**
 * Constant-time verification against an `asdev.h1` secret hash.
 */
export function verifySecret(secret: string, hashed: string): boolean {
  if (typeof secret !== 'string' || typeof hashed !== 'string') return false;
  const parts = hashed.split('.');
  if (parts.length !== 5 || parts[0] !== 'asdev' || parts[1] !== 'h1') return false;

  const iterations = parseInt(parts[2], 10);
  if (!Number.isFinite(iterations) || iterations < 10_000 || iterations > 5_000_000) return false;

  try {
    const salt = fromBase64Url(parts[3]);
    const expected = fromBase64Url(parts[4]);
    if (salt.length !== 16 || expected.length !== 32) return false;
    const actual = pbkdf2Sync(secret, salt, iterations, 32, 'sha512');
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

/**
 * Creates a zero-knowledge ASDEV Seal instance using HKDF-SHA256 + AES-256-GCM + HMAC-SHA256.
 */
export function createAsdevSeal(config: AsdevSealConfig): AsdevSealInstance {
  const activeKeyId = (config.keyId || 'k1').trim();
  if (!KEY_ID_REGEX.test(activeKeyId)) {
    throw new Error('ASDEV Seal: keyId hanya boleh huruf, angka, "-" atau "_" (maks. 24 karakter).');
  }

  const keyRing = new Map<string, Buffer>();
  keyRing.set(activeKeyId, parseMasterKey(config.key));

  if (config.previousKeys) {
    for (const [kId, kVal] of Object.entries(config.previousKeys)) {
      if (!KEY_ID_REGEX.test(kId)) {
        throw new Error(`ASDEV Seal: previousKeys keyId tidak valid: "${kId}".`);
      }
      if (!keyRing.has(kId)) {
        keyRing.set(kId, parseMasterKey(kVal));
      }
    }
  }

  const activeKey = keyRing.get(activeKeyId)!;

  function deriveEncKey(masterKey: Buffer, salt: Buffer, keyId: string): Buffer {
    return Buffer.from(
      hkdfSync('sha256', masterKey, salt, Buffer.from(`${SEAL_PROTOCOL}:enc:${keyId}`, 'utf8'), 32)
    );
  }

  function deriveIndexKey(masterKey: Buffer, context: string): Buffer {
    return Buffer.from(
      hkdfSync('sha256', masterKey, Buffer.alloc(0), Buffer.from(`${SEAL_PROTOCOL}:idx:${context}`, 'utf8'), 32)
    );
  }

  function buildAad(keyId: string, saltB64: string, context: string): Buffer {
    return Buffer.from(`${SEAL_PROTOCOL}|${keyId}|${saltB64}|${context}`, 'utf8');
  }

  function seal(plaintext: string, options: SealOptions = {}): string {
    if (typeof plaintext !== 'string') {
      throw new Error('ASDEV Seal: Plaintext harus berupa string.');
    }
    const context = options.context ?? '';
    const exp =
      typeof options.ttlSeconds === 'number' && options.ttlSeconds > 0
        ? Math.floor(Date.now() / 1000) + Math.floor(options.ttlSeconds)
        : null;

    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const saltB64 = toBase64Url(salt);
    const encKey = deriveEncKey(activeKey, salt, activeKeyId);
    const aad = buildAad(activeKeyId, saltB64, context);

    const envelope = JSON.stringify({ p: plaintext, e: exp });
    const cipher = createCipheriv('aes-256-gcm', encKey, iv);
    cipher.setAAD(aad);

    const encrypted = Buffer.concat([cipher.update(envelope, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    return [
      SEAL_PROTOCOL,
      activeKeyId,
      saltB64,
      toBase64Url(iv),
      toBase64Url(tag),
      toBase64Url(encrypted),
    ].join('.');
  }

  function unseal(token: string, options: UnsealOptions = {}): string {
    if (!isSealed(token)) {
      throw new Error('ASDEV Seal: Format token tidak valid.');
    }
    const parts = token.split('.');
    const keyId = parts[2];
    const saltB64 = parts[3];
    const ivB64 = parts[4];
    const tagB64 = parts[5];
    const ctB64 = parts[6];

    const masterKey = keyRing.get(keyId);
    if (!masterKey) {
      throw new Error(`ASDEV Seal: Master key untuk keyId "${keyId}" tidak ditemukan di keyRing.`);
    }

    const salt = fromBase64Url(saltB64);
    const iv = fromBase64Url(ivB64);
    const tag = fromBase64Url(tagB64);
    const ciphertext = fromBase64Url(ctB64);

    if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16) {
      throw new Error('ASDEV Seal: Struktur kriptografi token rusak atau tidak lengkap.');
    }

    const context = options.context ?? '';
    const encKey = deriveEncKey(masterKey, salt, keyId);
    const aad = buildAad(keyId, saltB64, context);

    const decipher = createDecipheriv('aes-256-gcm', encKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);

    let decrypted: string;
    try {
      decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    } catch {
      throw new Error('ASDEV Seal: Dekripsi gagal (kunci salah, context tidak cocok, atau token telah dimodifikasi).');
    }

    const parsed = JSON.parse(decrypted) as { p?: unknown; e?: number | null };
    if (typeof parsed.p !== 'string') {
      throw new Error('ASDEV Seal: Envelope payload tidak valid.');
    }
    if (typeof parsed.e === 'number' && Math.floor(Date.now() / 1000) > parsed.e) {
      throw new Error('ASDEV Seal: Token telah kedaluwarsa (expired).');
    }

    return parsed.p;
  }

  function sealJson(data: unknown, options: SealOptions = {}): string {
    return seal(JSON.stringify(data), options);
  }

  function unsealJson<T = unknown>(token: string, options: UnsealOptions = {}): T {
    return JSON.parse(unseal(token, options)) as T;
  }

  function blindIndex(value: string, options: BlindIndexOptions = {}): string {
    if (typeof value !== 'string') {
      throw new Error('ASDEV Seal: Nilai blindIndex harus berupa string.');
    }
    const context = options.context ?? 'default';
    const normalize = options.normalize ?? true;
    const length = Math.min(64, Math.max(16, options.length ?? 64));
    const prepared = normalize ? value.trim().toLowerCase() : value;

    const idxKey = deriveIndexKey(activeKey, context);
    const hex = createHmac('sha256', idxKey).update(prepared, 'utf8').digest('hex');
    return hex.slice(0, length);
  }

  function rotate(token: string, options: SealOptions = {}): string {
    const plaintext = unseal(token, { context: options.context });
    return seal(plaintext, options);
  }

  function needsRotation(token: string): boolean {
    const info = inspectToken(token);
    return info.valid && info.keyId !== activeKeyId;
  }

  return {
    keyId: activeKeyId,
    seal,
    unseal,
    sealJson,
    unsealJson,
    blindIndex,
    rotate,
    needsRotation,
    isSealed,
    inspectToken,
  };
}
