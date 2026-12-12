<?php

declare(strict_types=1);

require_once __DIR__ . '/../packages/php/src/AsdevSeal.php';

use Asdev\Seal\AsdevSeal;

$payload = json_decode(file_get_contents('php://stdin'), true);
if (!is_array($payload)) {
    fwrite(STDERR, "Invalid JSON input\n");
    exit(1);
}

$key1 = $payload['key1'];
$key2 = $payload['key2'];
$nodeToken = $payload['nodeToken'];
$nodeJsonToken = $payload['nodeJsonToken'];
$nodeHash = $payload['nodeHash'];
$context = $payload['context'];
$plaintext = $payload['plaintext'];
$secret = $payload['secret'];

$sealV1 = AsdevSeal::create($key1, 'k1');

// 1. PHP unseals token sealed by Node.js
$unsealedFromNode = $sealV1->unseal($nodeToken, $context);
if ($unsealedFromNode !== $plaintext) {
    fwrite(STDERR, "FAIL: PHP unseal(nodeToken) mismatch\n");
    exit(1);
}

// 2. PHP unseals JSON sealed by Node.js
$unsealedJson = $sealV1->unsealJson($nodeJsonToken, 'user.meta');
if (($unsealedJson['nik'] ?? '') !== $plaintext || ($unsealedJson['role'] ?? '') !== 'warga') {
    fwrite(STDERR, "FAIL: PHP unsealJson(nodeJsonToken) mismatch\n");
    exit(1);
}

// 3. PHP verifies one-way hash created by Node.js
if (!AsdevSeal::verifySecret($secret, $nodeHash)) {
    fwrite(STDERR, "FAIL: PHP verifySecret(nodeHash) failed\n");
    exit(1);
}

// 4. PHP generates its own sealed token, blind index, rotated token, and one-way hash for Node.js to verify
$phpToken = $sealV1->seal($plaintext, $context);
$phpBlindIndex = $sealV1->blindIndex('  ' . strtoupper($plaintext) . '  ', $context);
$phpHash = AsdevSeal::hashSecret($secret, 100000);

$sealV2 = AsdevSeal::create($key2, 'k2', ['k1' => $key1]);
$phpRotated = $sealV2->rotate($nodeToken, $context);

echo json_encode([
    'ok' => true,
    'phpToken' => $phpToken,
    'phpBlindIndex' => $phpBlindIndex,
    'phpHash' => $phpHash,
    'phpRotated' => $phpRotated,
]);
