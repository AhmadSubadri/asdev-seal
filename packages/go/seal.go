// Package seal implements ASDEV Seal (asdev.v1 & asdev.h1):
// zero-knowledge, zero-dependency authenticated encryption (HKDF-SHA256 + AES-256-GCM + AAD),
// searchable blind indexing (UU PDP / GDPR ready), and one-way secret hashing.
//
// 100% wire-compatible with @asdev/seal (JS/TS), asdev/seal (PHP), Rust, and Python.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	SealProtocol            = "asdev.v1"
	HashProtocol            = "asdev.h1"
	keyPrefix               = "asdev_key_"
	defaultPBKDF2Iterations = 600_000
)

var (
	keyIDRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,24}$`)
	hex64Regex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

type Config struct {
	Key          string
	KeyID        string
	PreviousKeys map[string]string
}

type SealOptions struct {
	Context    string
	TTLSeconds int64
}

type UnsealOptions struct {
	Context string
}

type BlindIndexOptions struct {
	Context   string
	Normalize *bool
	Length    int
}

type TokenInspection struct {
	Valid    bool
	Protocol string
	KeyID    string
}

type envelope struct {
	P string `json:"p"`
	E *int64 `json:"e"`
}

type Seal struct {
	keyID   string
	keyRing map[string][]byte
}

func toBase64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func fromBase64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// hkdfSHA256 implements RFC 5869 HKDF-SHA256 with zero external dependencies (output <= 32 bytes).
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)

	exp := hmac.New(sha256.New, prk)
	exp.Write(info)
	exp.Write([]byte{0x01})
	okm := exp.Sum(nil)
	return okm[:length]
}

// pbkdf2HMACSHA512 implements RFC 2898 PBKDF2-HMAC-SHA512 (keyLen <= 64 bytes) with zero external dependencies.
func pbkdf2HMACSHA512(password, salt []byte, iterations, keyLen int) []byte {
	mac := hmac.New(sha512.New, password)
	mac.Write(salt)
	mac.Write([]byte{0x00, 0x00, 0x00, 0x01})
	u := mac.Sum(nil)

	dk := make([]byte, len(u))
	copy(dk, u)

	for i := 2; i <= iterations; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(u[:0])
		for j := range dk {
			dk[j] ^= u[j]
		}
	}
	return dk[:keyLen]
}

// GenerateKey generates a cryptographically secure 256-bit (32-byte) master key
// formatted with the canonical asdev_key_ prefix.
func GenerateKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("ASDEV Seal: failed to generate random key: %w", err)
	}
	return keyPrefix + toBase64URL(raw), nil
}

// ParseMasterKey validates and decodes a 32-byte master key from asdev_key_...,
// 64-char hex, or 43-char Base64URL.
func ParseMasterKey(input string) ([]byte, error) {
	trimmed := strings.TrimSpace(input)
	var raw []byte
	var err error

	if strings.HasPrefix(trimmed, keyPrefix) {
		raw, err = fromBase64URL(trimmed[len(keyPrefix):])
	} else if hex64Regex.MatchString(trimmed) {
		raw, err = hex.DecodeString(trimmed)
	} else {
		raw, err = fromBase64URL(trimmed)
	}
	if err != nil {
		return nil, fmt.Errorf("ASDEV Seal: invalid master key encoding: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf(
			"ASDEV Seal: Master key must be exactly 32 bytes (256-bit), received %d bytes. Use GenerateKey() to create a secure key.",
			len(raw),
		)
	}
	return raw, nil
}

// IsSealed checks whether a string matches the asdev.v1 sealed token format.
func IsSealed(value string) bool {
	parts := strings.Split(value, ".")
	return len(parts) == 7 && parts[0] == "asdev" && parts[1] == "v1" && keyIDRegex.MatchString(parts[2])
}

// InspectToken reads protocol and keyId from a sealed token without decrypting.
func InspectToken(token string) TokenInspection {
	if !IsSealed(token) {
		return TokenInspection{Valid: false}
	}
	parts := strings.Split(token, ".")
	return TokenInspection{
		Valid:    true,
		Protocol: parts[0] + "." + parts[1],
		KeyID:    parts[2],
	}
}

// HashSecret computes an irreversible one-way secret hash using PBKDF2-HMAC-SHA512
// (600,000 iterations by default, OWASP standard).
func HashSecret(secret string, iterations ...int) (string, error) {
	if secret == "" {
		return "", errors.New("ASDEV Seal: Secret must not be empty.")
	}
	iter := defaultPBKDF2Iterations
	if len(iterations) > 0 && iterations[0] > 0 {
		iter = iterations[0]
	}
	if iter < 100_000 {
		iter = 100_000
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("ASDEV Seal: failed to generate salt: %w", err)
	}

	derived := pbkdf2HMACSHA512([]byte(secret), salt, iter, 32)
	return fmt.Sprintf("%s.%d.%s.%s", HashProtocol, iter, toBase64URL(salt), toBase64URL(derived)), nil
}

// VerifySecret performs constant-time verification against an asdev.h1 hash.
func VerifySecret(secret, hashed string) bool {
	parts := strings.Split(hashed, ".")
	if len(parts) != 5 || parts[0] != "asdev" || parts[1] != "h1" {
		return false
	}
	iter, err := strconv.Atoi(parts[2])
	if err != nil || iter < 10_000 || iter > 5_000_000 {
		return false
	}
	salt, err := fromBase64URL(parts[3])
	if err != nil || len(salt) != 16 {
		return false
	}
	expected, err := fromBase64URL(parts[4])
	if err != nil || len(expected) != 32 {
		return false
	}

	actual := pbkdf2HMACSHA512([]byte(secret), salt, iter, 32)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// New creates a new ASDEV Seal instance.
func New(cfg Config) (*Seal, error) {
	activeID := strings.TrimSpace(cfg.KeyID)
	if activeID == "" {
		activeID = "k1"
	}
	if !keyIDRegex.MatchString(activeID) {
		return nil, errors.New(`ASDEV Seal: keyId must contain only letters, digits, "-" or "_" (max 24 chars).`)
	}

	master, err := ParseMasterKey(cfg.Key)
	if err != nil {
		return nil, err
	}

	ring := map[string][]byte{activeID: master}
	for kID, kVal := range cfg.PreviousKeys {
		if !keyIDRegex.MatchString(kID) {
			return nil, fmt.Errorf(`ASDEV Seal: Invalid previousKeys keyId: "%s".`, kID)
		}
		if _, exists := ring[kID]; !exists {
			parsed, err := ParseMasterKey(kVal)
			if err != nil {
				return nil, err
			}
			ring[kID] = parsed
		}
	}

	return &Seal{
		keyID:   activeID,
		keyRing: ring,
	}, nil
}

func (s *Seal) KeyID() string {
	return s.keyID
}

func deriveEncKey(masterKey, salt []byte, keyID string) []byte {
	return hkdfSHA256(masterKey, salt, []byte(SealProtocol+":enc:"+keyID), 32)
}

func deriveIndexKey(masterKey []byte, context string) []byte {
	return hkdfSHA256(masterKey, nil, []byte(SealProtocol+":idx:"+context), 32)
}

func buildAAD(keyID, saltB64, context string) []byte {
	return []byte(SealProtocol + "|" + keyID + "|" + saltB64 + "|" + context)
}

// Seal encrypts plaintext into an asdev.v1 authenticated token.
func (s *Seal) Seal(plaintext string, opts ...SealOptions) (string, error) {
	var opt SealOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	var exp *int64
	if opt.TTLSeconds > 0 {
		v := time.Now().Unix() + opt.TTLSeconds
		exp = &v
	}

	salt := make([]byte, 16)
	iv := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}

	saltB64 := toBase64URL(salt)
	encKey := deriveEncKey(s.keyRing[s.keyID], salt, s.keyID)
	aad := buildAAD(s.keyID, saltB64, opt.Context)

	envBytes, err := json.Marshal(envelope{P: plaintext, E: exp})
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	sealed := gcm.Seal(nil, iv, envBytes, aad)
	ctLen := len(sealed) - gcm.Overhead()
	ciphertext := sealed[:ctLen]
	tag := sealed[ctLen:]

	return strings.Join([]string{
		SealProtocol,
		s.keyID,
		saltB64,
		toBase64URL(iv),
		toBase64URL(tag),
		toBase64URL(ciphertext),
	}, "."), nil
}

// Unseal decrypts and verifies an asdev.v1 sealed token.
func (s *Seal) Unseal(token string, opts ...UnsealOptions) (string, error) {
	if !IsSealed(token) {
		return "", errors.New("ASDEV Seal: Invalid sealed token format.")
	}
	var opt UnsealOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	parts := strings.Split(token, ".")
	keyID := parts[2]
	saltB64 := parts[3]
	ivB64 := parts[4]
	tagB64 := parts[5]
	ctB64 := parts[6]

	masterKey, ok := s.keyRing[keyID]
	if !ok {
		return "", fmt.Errorf(`ASDEV Seal: Master key for keyId "%s" not found in keyRing.`, keyID)
	}

	salt, err1 := fromBase64URL(saltB64)
	iv, err2 := fromBase64URL(ivB64)
	tag, err3 := fromBase64URL(tagB64)
	ciphertext, err4 := fromBase64URL(ctB64)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || len(salt) != 16 || len(iv) != 12 || len(tag) != 16 {
		return "", errors.New("ASDEV Seal: Malformed cryptographic token structure.")
	}

	encKey := deriveEncKey(masterKey, salt, keyID)
	aad := buildAAD(keyID, saltB64, opt.Context)

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	combined := make([]byte, 0, len(ciphertext)+len(tag))
	combined = append(combined, ciphertext...)
	combined = append(combined, tag...)

	decrypted, err := gcm.Open(nil, iv, combined, aad)
	if err != nil {
		return "", errors.New("ASDEV Seal: Decryption failed (invalid key, mismatched context, or tampered token).")
	}

	var env envelope
	if err := json.Unmarshal(decrypted, &env); err != nil {
		return "", errors.New("ASDEV Seal: Invalid envelope payload.")
	}
	if env.E != nil && time.Now().Unix() > *env.E {
		return "", errors.New("ASDEV Seal: Token has expired.")
	}
	return env.P, nil
}

// BlindIndex computes a deterministic searchable blind index (HMAC-SHA256) using an isolated HKDF sub-key.
func (s *Seal) BlindIndex(value string, opts ...BlindIndexOptions) string {
	context := "default"
	normalize := true
	length := 64

	if len(opts) > 0 {
		opt := opts[0]
		if opt.Context != "" {
			context = opt.Context
		}
		if opt.Normalize != nil {
			normalize = *opt.Normalize
		}
		if opt.Length > 0 {
			length = opt.Length
		}
	}
	if length < 16 {
		length = 16
	}
	if length > 64 {
		length = 64
	}

	prepared := value
	if normalize {
		prepared = strings.ToLower(strings.TrimSpace(value))
	}

	idxKey := deriveIndexKey(s.keyRing[s.keyID], context)
	mac := hmac.New(sha256.New, idxKey)
	mac.Write([]byte(prepared))
	return hex.EncodeToString(mac.Sum(nil))[:length]
}

// Rotate re-encrypts an existing token using the active key.
func (s *Seal) Rotate(token string, opts ...SealOptions) (string, error) {
	var opt SealOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	plain, err := s.Unseal(token, UnsealOptions{Context: opt.Context})
	if err != nil {
		return "", err
	}
	return s.Seal(plain, opt)
}

// NeedsRotation returns true if the token is valid but sealed with an older keyId.
func (s *Seal) NeedsRotation(token string) bool {
	info := InspectToken(token)
	return info.Valid && info.KeyID != s.keyID
}
