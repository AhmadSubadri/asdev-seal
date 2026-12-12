#!/usr/bin/env node
import { randomBytes } from 'node:crypto';

const cmd = process.argv[2] || 'help';

if (cmd === 'keygen') {
  const key = `asdev_key_${randomBytes(32)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '')}`;
  console.log('\nASDEV Seal 256-bit Master Key (store securely in your server .env):');
  console.log(`ASDEV_SEAL_KEY=${key}\n`);
  process.exit(0);
}

console.log(`
@asdev/seal CLI
Usage:
  asdev-seal keygen   Generate a cryptographically secure 256-bit Master Key
`);
