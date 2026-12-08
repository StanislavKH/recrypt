package recrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

const (
	keySize  = 32
	keyIDLen = 8
	v1Prefix = "v1:"
)

type keyEntry struct {
	id   string
	aead cipher.AEAD
}

func decodeKey(key string) ([]byte, error) {
	if key == "" {
		return nil, ErrEmptyEncryptionKey
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != keySize {
		return nil, ErrInvalidKey
	}
	return raw, nil
}

func keyID(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:keyIDLen]
}

func newKeyEntry(key string) (*keyEntry, error) {
	raw, err := decodeKey(key)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &keyEntry{id: keyID(raw), aead: aead}, nil
}

// aad binds the header and scope to the ciphertext. The header has a fixed
// length, so header||scope is unambiguous.
func aad(header, scope string) []byte {
	return []byte(header + scope)
}

func (k *keyEntry) encrypt(plainText, scope string) (string, error) {
	if plainText == "" {
		return "", nil
	}
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	header := v1Prefix + k.id
	sealed := k.aead.Seal(nonce, nonce, []byte(plainText), aad(header, scope))
	return header + ":" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Cipher encrypts with a primary key and decrypts with any configured key.
// Create it with New; the zero value is not usable. It is safe for
// concurrent use. Use Scope to bind values to a column.
type Cipher struct {
	primary        *keyEntry
	keys           map[string]*keyEntry
	legacyKey      string
	allowPlaintext bool
	indexKey       []byte
}

// Option configures a Cipher.
type Option func(*Cipher) error

// WithOldKeys adds keys accepted for decryption only, for key rotation.
func WithOldKeys(keys ...string) Option {
	return func(c *Cipher) error {
		for _, key := range keys {
			k, err := newKeyEntry(key)
			if err != nil {
				return err
			}
			if _, ok := c.keys[k.id]; !ok {
				c.keys[k.id] = k
			}
		}
		return nil
	}
}

// New returns a Cipher that encrypts with key, a base64-encoded 32-byte
// random key (e.g. from `openssl rand -base64 32`).
func New(key string, opts ...Option) (*Cipher, error) {
	k, err := newKeyEntry(key)
	if err != nil {
		return nil, err
	}
	c := &Cipher{primary: k, keys: map[string]*keyEntry{k.id: k}}
	for _, opt := range opts {
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	if c.indexKey != nil {
		if _, ok := c.keys[keyID(c.indexKey)]; ok {
			return nil, ErrBlindIndexKeyReused
		}
	}
	return c, nil
}

// Encrypt encrypts plainText with the primary key. Empty input returns ""
// (an encrypted empty string would still be recognisable by its length).
func (c *Cipher) Encrypt(plainText string) (string, error) {
	return c.primary.encrypt(plainText, "")
}

// Decrypt decrypts unscoped v1 ciphertext, or v0 ciphertext when
// WithLegacyKey is set. Empty input returns "".
func (c *Cipher) Decrypt(s string) (string, error) {
	return c.decrypt(s, "")
}

func (c *Cipher) decrypt(s, scope string) (string, error) {
	if s == "" {
		return "", nil
	}
	if strings.HasPrefix(s, v1Prefix) {
		return c.decryptV1(s, scope)
	}
	salt, body, err := parseV0(s)
	switch {
	case err == nil && c.legacyKey == "":
		return "", ErrLegacyKeyRequired
	case err == nil:
		return decryptV0(salt, body, c.legacyKey)
	case c.allowPlaintext:
		return s, nil
	default:
		return "", err
	}
}

func (c *Cipher) decryptV1(s, scope string) (string, error) {
	kid, b64, ok := strings.Cut(s[len(v1Prefix):], ":")
	if !ok || len(kid) != keyIDLen {
		return "", ErrInvalidCiphertext
	}
	k, ok := c.keys[kid]
	if !ok {
		return "", ErrUnknownKeyID
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	ns := k.aead.NonceSize()
	if len(raw) < ns+k.aead.Overhead() {
		return "", ErrCiphertextTooShort
	}
	pt, err := k.aead.Open(nil, raw[:ns], raw[ns:], aad(v1Prefix+kid, scope))
	if err != nil {
		return "", ErrDecryptionFailed
	}
	return string(pt), nil
}

// NeedsReencrypt reports whether s is non-empty and not v1 ciphertext under
// the primary key.
func (c *Cipher) NeedsReencrypt(s string) bool {
	if s == "" {
		return false
	}
	if !strings.HasPrefix(s, v1Prefix) {
		return true
	}
	kid, _, _ := strings.Cut(s[len(v1Prefix):], ":")
	return kid != c.primary.id
}

// Reencrypt returns s re-encrypted under the primary key and true if
// NeedsReencrypt(s); otherwise s unchanged and false.
func (c *Cipher) Reencrypt(s string) (string, bool, error) {
	return c.reencrypt(s, "")
}

func (c *Cipher) reencrypt(s, scope string) (string, bool, error) {
	if !c.NeedsReencrypt(s) {
		return s, false, nil
	}
	plain, err := c.decrypt(s, scope)
	if err != nil {
		return "", false, err
	}
	out, err := c.primary.encrypt(plain, scope)
	if err != nil {
		return "", false, err
	}
	return out, true, nil
}
