package recrypt

import (
	"errors"
	"sync/atomic"
)

var (
	// ErrEncryptionKeyNotInitialized is returned when Init has not been called.
	ErrEncryptionKeyNotInitialized = errors.New("encryption key is not initialized")
	// ErrEmptyEncryptionKey is returned when an empty key or secret is passed.
	ErrEmptyEncryptionKey = errors.New("encryption key cannot be empty")
	// ErrInvalidKey is returned when a key is not base64-encoded 32 bytes.
	ErrInvalidKey = errors.New("encryption key must be base64-encoded 32 bytes")
	// ErrCiphertextTooShort is returned when the ciphertext is truncated.
	ErrCiphertextTooShort = errors.New("ciphertext too short")
	// ErrInvalidCiphertext is returned when the input is not a known ciphertext format.
	ErrInvalidCiphertext = errors.New("invalid ciphertext format")
	// ErrUnknownKeyID is returned when the ciphertext key is not configured.
	ErrUnknownKeyID = errors.New("ciphertext key ID does not match any configured key")
	// ErrDecryptionFailed is returned for a wrong key or tampered data.
	ErrDecryptionFailed = errors.New("decryption failed: wrong key or tampered data")
	// ErrLegacyKeyRequired is returned when v0 data is read without WithLegacyKey.
	ErrLegacyKeyRequired = errors.New("legacy (v0) ciphertext requires WithLegacyKey")
	// ErrEmptyScope is returned when a scope name is empty.
	ErrEmptyScope = errors.New("scope cannot be empty")
	// ErrBlindIndexKeyNotSet is returned by BlindIndex without WithBlindIndexKey.
	ErrBlindIndexKeyNotSet = errors.New("blind index key is not set")
	// ErrBlindIndexKeyReused is returned when the blind index key is also an encryption key.
	ErrBlindIndexKeyReused = errors.New("blind index key must differ from encryption keys")
	// ErrFailedToConvertToString is returned by Scan for unsupported value types.
	ErrFailedToConvertToString = errors.New("failed to convert database value to string")
)

var current atomic.Pointer[Cipher]

// Init sets the global Cipher. See New for the key format.
func Init(key string, opts ...Option) error {
	c, err := New(key, opts...)
	if err != nil {
		return err
	}
	current.Store(c)
	return nil
}

func global() (*Cipher, error) {
	c := current.Load()
	if c == nil {
		return nil, ErrEncryptionKeyNotInitialized
	}
	return c, nil
}

// Encrypt encrypts plainText with the global Cipher.
func Encrypt(plainText string) (string, error) {
	c, err := global()
	if err != nil {
		return "", err
	}
	return c.Encrypt(plainText)
}

// Decrypt decrypts encryptedText with the global Cipher.
func Decrypt(encryptedText string) (string, error) {
	c, err := global()
	if err != nil {
		return "", err
	}
	return c.Decrypt(encryptedText)
}

// EncryptWithKey encrypts plainText with key. It never uses the global Cipher.
func EncryptWithKey(plainText, key string) (string, error) {
	k, err := newKeyEntry(key)
	if err != nil {
		return "", err
	}
	return k.encrypt(plainText, "")
}

// DecryptWithKey decrypts v1 ciphertext with key. It never uses the global
// Cipher. For v0 data use DecryptLegacy.
func DecryptWithKey(encryptedText, key string) (string, error) {
	k, err := newKeyEntry(key)
	if err != nil {
		return "", err
	}
	c := &Cipher{primary: k, keys: map[string]*keyEntry{k.id: k}}
	return c.Decrypt(encryptedText)
}

// NeedsReencrypt reports whether s needs re-encryption under the global
// Cipher. Without Init, any non-empty s does.
func NeedsReencrypt(s string) bool {
	c := current.Load()
	if c == nil {
		return s != ""
	}
	return c.NeedsReencrypt(s)
}

// Reencrypt re-encrypts s with the global Cipher. See Cipher.Reencrypt.
func Reencrypt(s string) (string, bool, error) {
	c, err := global()
	if err != nil {
		return "", false, err
	}
	return c.Reencrypt(s)
}

// BlindIndex returns the blind index of value with the global Cipher.
// See Cipher.BlindIndex.
func BlindIndex(scope, value string, transforms ...Transform) (string, error) {
	c, err := global()
	if err != nil {
		return "", err
	}
	return c.BlindIndex(scope, value, transforms...)
}
