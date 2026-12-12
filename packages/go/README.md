# `asdev-seal` (Go)

Zero-dependency, zero-knowledge authenticated encryption (`HKDF-SHA256` + `AES-256-GCM` + AAD), UU PDP / GDPR searchable blind indexing, and one-way secret hashing using only the Go standard library.

100% wire-compatible (`asdev.v1` & `asdev.h1`) with `@asdev/seal` (JS/TS), `asdev/seal` (PHP), Rust, and Python.

See [SPEC.md](../../SPEC.md) for the protocol specification and [CHANGELOG.md](../../CHANGELOG.md) for version history.

## Installation

```bash
go get github.com/AhmadSubadri/asdev-seal/packages/go
```

## Quick Start

```go
package main

import (
	"fmt"
	seal "github.com/AhmadSubadri/asdev-seal/packages/go"
)

func main() {
	key, _ := seal.GenerateKey()
	s, _ := seal.New(seal.Config{Key: key, KeyID: "k1"})

	// 1. Seal PII with AAD context binding
	token, _ := s.Seal("3201012345670001", seal.SealOptions{Context: "residents.nik:user_42"})

	// 2. Searchable blind index
	idx := s.BlindIndex("3201012345670001", seal.BlindIndexOptions{Context: "residents.nik"})

	// 3. Unseal
	nik, _ := s.Unseal(token, seal.UnsealOptions{Context: "residents.nik:user_42"})

	// 4. One-way secret hashing (PBKDF2-HMAC-SHA512)
	hashed, _ := seal.HashSecret("super-secret-password")
	ok := seal.VerifySecret("super-secret-password", hashed)

	fmt.Println(nik, idx, ok)
}
```

## License

MIT © 2026 [ASDEV (Ahmad Subadri)](https://as-dev.my.id) - `ahmadsubadri953@gmail.com`
