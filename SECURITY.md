# Security Policy

## Supported Versions

| Version | Protocol | Supported |
| ------- | -------- | --------- |
| `1.x`   | `asdev.v1` / `asdev.h1` | Yes |

## Reporting a Vulnerability

Cryptographic integrity is the top priority of **ASDEV Seal**.

If you discover a security vulnerability, cryptographic flaw, or potential weakness in `@asdev/seal` (JavaScript/TypeScript) or `asdev/seal` (PHP):

1. **Please do not** disclose it publicly in GitHub Issues before it has been addressed.
2. Send a private report to **`ahmadsubadri953@gmail.com`** with the subject line: `[SECURITY] asdev-seal: <short summary>`.
3. Include reproduction steps, runtime versions (Node.js / PHP), and potential impact.

We will acknowledge and respond within **1-3 business days** and coordinate a timely patch and advisory.

## Security Best Practices

- Always generate a full 256-bit (32-byte) random Master Key using `generateKey()` or `npx asdev-seal keygen`. Never use short or human-guessed passphrases.
- Store `ASDEV_SEAL_KEY` strictly in server-side environment variables (`.env` / Secret Manager). **Never commit keys to Git** or expose them in browser/client bundles.
- Use specific `context` strings (e.g., `residents.nik:<recordId>`) to prevent cross-row or cross-column ciphertext swapping.
- Rotate keys periodically using `previousKeys`, `needsRotation()`, and `rotate()`.
