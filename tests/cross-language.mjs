// Cross-language wire-compatibility test suite for ASDEV Seal (Node.js <-> PHP <-> Python <-> Go <-> Rust).
// Set REQUIRE_ALL_LANGS=1 in CI to enforce all 5 runtimes.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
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
const repoRoot = path.resolve(__dirname, '..');
const requireAll = process.env.REQUIRE_ALL_LANGS === '1';

function hasBinary(cmd, args = ['--version']) {
  const res = spawnSync(cmd, args, { stdio: 'ignore' });
  return res.status === 0;
}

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

const verifiedLanguages = ['Node.js'];

// 6. Cross-Language Verification: Node.js <-> PHP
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
assert.equal(sealV1.unseal(phpRes.phpToken, { context }), plaintext, 'Node MUST unseal PHP token');
assert.equal(phpRes.phpBlindIndex, nodeBlindIndex, 'Blind index MUST match between Node & PHP');
assert.equal(verifySecret(secret, phpRes.phpHash), true, 'Node MUST verify PHP hashSecret');

const sealV2 = createAsdevSeal({ key: key2, keyId: 'k2', previousKeys: { k1: key1 } });
assert.equal(sealV2.needsRotation(tokenA), true);
assert.equal(sealV2.needsRotation(phpRes.phpRotated), false);
assert.equal(sealV2.unseal(phpRes.phpRotated, { context }), plaintext);
verifiedLanguages.push('PHP');

const sharedPayload = JSON.stringify({
  key: key1,
  keyId: 'k1',
  plaintext,
  context,
  nodeToken: tokenA,
  nodeBlindIndex,
  nodeSecretHash: nodeHash,
  secret,
});

// 7. Cross-Language Verification: Node.js <-> Python
const pyCmd = hasBinary('python3') ? 'python3' : hasBinary('python') ? 'python' : null;
if (pyCmd) {
  const pyOut = execFileSync(pyCmd, [path.join(__dirname, 'cross-language.py')], {
    input: sharedPayload,
    encoding: 'utf8',
  });
  const pyRes = JSON.parse(pyOut);
  assert.equal(pyRes.pyUnsealedNode, plaintext, 'Python MUST unseal Node token');
  assert.equal(sealV1.unseal(pyRes.pyToken, { context }), plaintext, 'Node MUST unseal Python token');
  assert.equal(pyRes.blindIndexMatch, true, 'Blind index MUST match between Node & Python');
  assert.equal(pyRes.pyVerifiedNodeHash, true, 'Python MUST verify Node hashSecret');
  assert.equal(verifySecret(secret, pyRes.pySecretHash), true, 'Node MUST verify Python hashSecret');
  verifiedLanguages.push('Python');
} else if (requireAll) {
  throw new Error('Python runtime is required in CI (REQUIRE_ALL_LANGS=1).');
}

// 8. Cross-Language Verification: Node.js <-> Go
if (hasBinary('go', ['version'])) {
  const goOut = execFileSync('go', ['run', './cmd/cross_test'], {
    cwd: path.join(repoRoot, 'packages', 'go'),
    input: sharedPayload,
    encoding: 'utf8',
  });
  const goRes = JSON.parse(goOut);
  assert.equal(goRes.goUnsealedNode, plaintext, 'Go MUST unseal Node token');
  assert.equal(sealV1.unseal(goRes.goToken, { context }), plaintext, 'Node MUST unseal Go token');
  assert.equal(goRes.blindIndexMatch, true, 'Blind index MUST match between Node & Go');
  assert.equal(goRes.goVerifiedNodeHash, true, 'Go MUST verify Node hashSecret');
  assert.equal(verifySecret(secret, goRes.goSecretHash), true, 'Node MUST verify Go hashSecret');
  verifiedLanguages.push('Go');
} else if (requireAll) {
  throw new Error('Go runtime is required in CI (REQUIRE_ALL_LANGS=1).');
}

// 9. Cross-Language Verification: Node.js <-> Rust
if (hasBinary('cargo')) {
  const rustOut = execFileSync('cargo', ['run', '--quiet', '--example', 'cross_test'], {
    cwd: path.join(repoRoot, 'packages', 'rust'),
    input: sharedPayload,
    encoding: 'utf8',
  });
  const rustRes = JSON.parse(rustOut);
  assert.equal(rustRes.rustUnsealedNode, plaintext, 'Rust MUST unseal Node token');
  assert.equal(sealV1.unseal(rustRes.rustToken, { context }), plaintext, 'Node MUST unseal Rust token');
  assert.equal(rustRes.blindIndexMatch, true, 'Blind index MUST match between Node & Rust');
  assert.equal(rustRes.rustVerifiedNodeHash, true, 'Rust MUST verify Node hashSecret');
  assert.equal(verifySecret(secret, rustRes.rustSecretHash), true, 'Node MUST verify Rust hashSecret');
  verifiedLanguages.push('Rust');
} else if (requireAll) {
  throw new Error('Rust/Cargo runtime is required in CI (REQUIRE_ALL_LANGS=1).');
}

// 10. Speed benchmark (1,000 seal + unseal ops)
const t0 = performance.now();
for (let i = 0; i < 1000; i++) {
  const t = sealV1.seal(plaintext, { context });
  sealV1.unseal(t, { context });
}
const elapsedMs = (performance.now() - t0).toFixed(2);

console.log(`ALL TESTS PASSED! (${verifiedLanguages.join(' <-> ')} 100% wire-compatible)`);
console.log(`   Sample Token : ${tokenA}`);
console.log(`   Blind Index  : ${nodeBlindIndex}`);
console.log(`   One-way Hash : ${nodeHash}`);
console.log(`   Benchmark    : 1,000 seal+unseal cycles in ${elapsedMs} ms (${(Number(elapsedMs) / 1000).toFixed(3)} ms/op)`);
