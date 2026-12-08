package recrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
)

// v0 is the pre-1.0 format: base64(16-byte salt) || base64(iv || AES-CFB ciphertext),
// keyed by SHA-256(secret || salt). It has no integrity check.
const (
	v0SaltLen     = 24
	v0SaltRawSize = 16
)

// Strict decoding lowers the chance of plaintext being taken for v0 data.
var v0Encoding = base64.StdEncoding.Strict()

// WithLegacyKey enables reading v0 data with the secret used by pre-1.0 Init.
// A wrong secret yields garbage, not an error.
func WithLegacyKey(secret string) Option {
	return func(c *Cipher) error {
		if secret == "" {
			return ErrEmptyEncryptionKey
		}
		c.legacyKey = secret
		return nil
	}
}

// WithLegacyPlaintext returns unrecognised input unchanged instead of an
// error. Use it only while migrating columns that hold unencrypted values.
func WithLegacyPlaintext() Option {
	return func(c *Cipher) error {
		c.allowPlaintext = true
		return nil
	}
}

// DecryptLegacy decrypts v0 data with secret. A wrong secret yields garbage,
// not an error.
func DecryptLegacy(encryptedText, secret string) (string, error) {
	if secret == "" {
		return "", ErrEmptyEncryptionKey
	}
	if encryptedText == "" {
		return "", nil
	}
	salt, body, err := parseV0(encryptedText)
	if err != nil {
		return "", err
	}
	return decryptV0(salt, body, secret)
}

func parseV0(s string) (salt string, body []byte, err error) {
	if len(s) <= v0SaltLen {
		return "", nil, ErrInvalidCiphertext
	}
	salt = s[:v0SaltLen]
	if raw, err := v0Encoding.DecodeString(salt); err != nil || len(raw) != v0SaltRawSize {
		return "", nil, ErrInvalidCiphertext
	}
	body, err = v0Encoding.DecodeString(s[v0SaltLen:])
	if err != nil {
		return "", nil, ErrInvalidCiphertext
	}
	if len(body) <= aes.BlockSize {
		return "", nil, ErrCiphertextTooShort
	}
	return salt, body, nil
}

func decryptV0(salt string, body []byte, secret string) (string, error) {
	h := sha256.New()
	h.Write([]byte(secret))
	h.Write([]byte(salt))
	block, err := aes.NewCipher(h.Sum(nil))
	if err != nil {
		return "", err
	}
	out := make([]byte, len(body)-aes.BlockSize)
	cipher.NewCFBDecrypter(block, body[:aes.BlockSize]).XORKeyStream(out, body[aes.BlockSize:])
	return string(out), nil
}
