package recrypt

import (
	"database/sql/driver"
	"fmt"
	"io"
	"log/slog"
)

// Scoped encrypts, decrypts and indexes values of one column. The scope is
// bound to the ciphertext, so a value copied to another column, or read
// without its scope, fails with ErrDecryptionFailed. v0 data decrypts in any
// scope; Reencrypt then binds it. An empty scope name returns ErrEmptyScope.
type Scoped struct {
	c    *Cipher // nil: the global Cipher at call time
	name string
}

// Scope returns a Scoped for name (e.g. "users.phone") on this Cipher.
func (c *Cipher) Scope(name string) Scoped {
	return Scoped{c: c, name: name}
}

// Scope returns a Scoped for name that uses the global Cipher.
func Scope(name string) Scoped {
	return Scoped{name: name}
}

func (s Scoped) cipher() (*Cipher, error) {
	if s.name == "" {
		return nil, ErrEmptyScope
	}
	if s.c != nil {
		return s.c, nil
	}
	return global()
}

// Encrypt encrypts plainText bound to the scope.
func (s Scoped) Encrypt(plainText string) (string, error) {
	c, err := s.cipher()
	if err != nil {
		return "", err
	}
	return c.primary.encrypt(plainText, s.name)
}

// Decrypt decrypts ciphertext written by Encrypt in the same scope.
func (s Scoped) Decrypt(encryptedText string) (string, error) {
	c, err := s.cipher()
	if err != nil {
		return "", err
	}
	return c.decrypt(encryptedText, s.name)
}

// Reencrypt is Cipher.Reencrypt bound to the scope.
func (s Scoped) Reencrypt(encryptedText string) (string, bool, error) {
	c, err := s.cipher()
	if err != nil {
		return "", false, err
	}
	return c.reencrypt(encryptedText, s.name)
}

// BlindIndex returns the blind index of value in the scope.
// See Cipher.BlindIndex.
func (s Scoped) BlindIndex(value string, transforms ...Transform) (string, error) {
	c, err := s.cipher()
	if err != nil {
		return "", err
	}
	return c.BlindIndex(s.name, value, transforms...)
}

// Scoper names the scope of a ScopedText type.
type Scoper interface {
	Scope() string
}

// ScopedText is EncryptedText bound to the scope named by S, using the
// global Cipher:
//
//	type UserPhone struct{}
//
//	func (UserPhone) Scope() string { return "users.phone" }
//
//	type User struct {
//		Phone recrypt.ScopedText[UserPhone]
//	}
type ScopedText[S Scoper] string

func (e ScopedText[S]) scope() Scoped {
	var s S
	return Scope(s.Scope())
}

// String returns the plaintext.
func (e ScopedText[S]) String() string {
	return string(e)
}

// Format implements fmt.Formatter and prints Redacted for every verb.
func (e ScopedText[S]) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, Redacted)
}

// LogValue implements slog.LogValuer and returns Redacted.
func (e ScopedText[S]) LogValue() slog.Value {
	return slog.StringValue(Redacted)
}

// BlindIndex returns the blind index of the plaintext in its scope.
func (e ScopedText[S]) BlindIndex(transforms ...Transform) (string, error) {
	return e.scope().BlindIndex(string(e), transforms...)
}

// Value implements driver.Valuer.
func (e ScopedText[S]) Value() (driver.Value, error) {
	return e.scope().Encrypt(string(e))
}

// Scan implements sql.Scanner. NULL scans to "".
func (e *ScopedText[S]) Scan(value any) error {
	plain, err := scanDecrypt(value, e.scope().Decrypt)
	if err != nil {
		return err
	}
	*e = ScopedText[S](plain)
	return nil
}
