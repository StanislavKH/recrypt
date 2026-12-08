package recrypt

import (
	"database/sql/driver"
	"fmt"
	"io"
	"log/slog"
)

// Redacted is printed by fmt and log/slog in place of an EncryptedText.
const Redacted = "[REDACTED]"

// EncryptedText is a string encrypted on write and decrypted on read by
// database/sql (and libraries built on it, such as GORM and sqlx), using the
// global Cipher.
//
// fmt and log/slog print Redacted; String and encoding/json return the
// plaintext.
type EncryptedText string

// NewEncryptedText returns value as an EncryptedText.
func NewEncryptedText(value string) EncryptedText {
	return EncryptedText(value)
}

// String returns the plaintext.
func (e EncryptedText) String() string {
	return string(e)
}

// Format implements fmt.Formatter and prints Redacted for every verb.
// Unexported struct fields are printed by fmt without calling Format.
func (e EncryptedText) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, Redacted)
}

// LogValue implements slog.LogValuer and returns Redacted.
func (e EncryptedText) LogValue() slog.Value {
	return slog.StringValue(Redacted)
}

// BlindIndex returns the blind index of the plaintext with the global
// Cipher. See Cipher.BlindIndex.
func (e EncryptedText) BlindIndex(scope string, transforms ...Transform) (string, error) {
	return BlindIndex(scope, string(e), transforms...)
}

// Value implements driver.Valuer.
func (e EncryptedText) Value() (driver.Value, error) {
	c, err := global()
	if err != nil {
		return nil, err
	}
	return c.Encrypt(string(e))
}

// Scan implements sql.Scanner. NULL scans to "".
func (e *EncryptedText) Scan(value any) error {
	plain, err := scanDecrypt(value, Decrypt)
	if err != nil {
		return err
	}
	*e = EncryptedText(plain)
	return nil
}

// scanDecrypt converts a database value to a string and decrypts it.
// NULL becomes "".
func scanDecrypt(value any, decrypt func(string) (string, error)) (string, error) {
	switch v := value.(type) {
	case nil:
		return "", nil
	case string:
		return decrypt(v)
	case []byte:
		return decrypt(string(v))
	default:
		return "", ErrFailedToConvertToString
	}
}
