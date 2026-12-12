import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createAsdevSeal,
  generateKey,
  hashSecret,
  inspectToken,
  isSealed,
  verifySecret,
} from '../packages/js/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const key1 = generateKey();
const key2 = generateKey();
const plaintext = '3201012345678901';
const context = 'residents.nik:desa_01';
const secret = 'AsdevSuperSecret!2026';

const sealV1 = createAsdevSeal({ key: key1, keyId: 'k1' });

// 1. Unique output for identical plaintext
const tokenA = sealV1.seal(plaintext, { context });
const tokenB = sealV1.seal(plaintext, { context });
assert.notEqual(tokenA, tokenB, 'Two seals of identical plaintext MUST produce different tokens');
assert.equal(isSealed(tokenA), true);
assert.deepEqual(inspectToken(tokenA), { valid: true, protocol: 'asdev.v1', keyId: 'k1' });
assert.equal(sealV1.unseal(tokenA, { context }), plaintext);

// 2. Context binding (AAD) prevents cross-context replay
assert.throws(
  () => sealV1.unseal(tokenA, { context: 'residents.nik:desa_02' }),
  /Decryption failed/,
  'Wrong context MUST fail decryption'
);

// 3. Tamper detection (flipping 1 char in ciphertext or header fails)
const tampered = tokenA.slice(0, -2) + (tokenA.endsWith('A') ? 'B' : 'A');
assert.throws(() => sealV1.unseal(tampered, { context }), /Decryption failed/);

// 4. Reject weak/short master key
assert.throws(() => createAsdevSeal({ key: 'rahasia123' }), /must be exactly 32 bytes/);

// 5. JSON & Blind Index & One-way secret hash
const jsonToken = sealV1.sealJson({ nik: plaintext, role: 'warga' }, { context: 'user.meta' });
const nodeBlindIndex = sealV1.blindIndex(plaintext, { context });
const nodeHash = hashSecret(secret, 100_000);
assert.equal(verifySecret(secret, nodeHash), true);
assert.equal(verifySecret('wrong-password', nodeHash), false);

// 6. Cross-Language Verification: Node.js <-> PHP 8.2
const phpScript = path.join(__dirname, 'cross-language.php');
const phpOut = execFileSync('php', [phpScript], {
  input: JSON.stringify({
    key1,
    key2,
    nodeToken: tokenA,
    nodeJsonToken: jsonToken,
    nodeHash,
    context,
    plaintext,
    secret,
  }),
  encoding: 'utf8',
});

const phpRes = JSON.parse(phpOut);
assert.equal(phpRes.ok, true);

// Node.js unseals token sealed by PHP
assert.equal(sealV1.unseal(phpRes.phpToken, { context }), plaintext, 'Node MUST unseal PHP token');

// Blind index in Node.js === Blind index in PHP (byte-for-byte identical)
assert.equal(phpRes.phpBlindIndex, nodeBlindIndex, 'Blind index MUST match identically between Node & PHP');

// Node.js verifies one-way hash created by PHP
assert.equal(verifySecret(secret, phpRes.phpHash), true, 'Node MUST verify PHP hashSecret');

// Node.js unseals token rotated by PHP from k1 -> k2
const sealV2 = createAsdevSeal({ key: key2, keyId: 'k2', previousKeys: { k1: key1 } });
assert.equal(sealV2.needsRotation(tokenA), true);
assert.equal(sealV2.needsRotation(phpRes.phpRotated), false);
assert.equal(sealV2.unseal(phpRes.phpRotated, { context }), plaintext);

// 7. Speed benchmark (1,000 seal + unseal ops)
const t0 = performance.now();
for (let i = 0; i < 1000; i++) {
  const t = sealV1.seal(plaintext, { context });
  sealV1.unseal(t, { context });
}
const elapsedMs = (performance.now() - t0).toFixed(2);

console.log('✅ ALL TESTS PASSED! (Node.js <-> PHP 100% wire-compatible)');
console.log(`   Sample Token : ${tokenA}`);
console.log(`   Blind Index  : ${nodeBlindIndex}`);
console.log(`   One-way Hash : ${nodeHash}`);
console.log(`   Benchmark    : 1,000 seal+unseal cycles in ${elapsedMs} ms (${(Number(elapsedMs) / 1000).toFixed(3)} ms/op)`);
