package recrypt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// WithBlindIndexKey sets the key for BlindIndex: base64-encoded 32 bytes,
// different from every encryption key. Changing it changes every index.
func WithBlindIndexKey(key string) Option {
	return func(c *Cipher) error {
		raw, err := decodeKey(key)
		if err != nil {
			return err
		}
		c.indexKey = raw
		return nil
	}
}

// BlindIndex returns a deterministic HMAC-SHA256 of value as 64 hex chars,
// for exact-match search on encrypted fields.
//
// scope separates columns (e.g. "users.phone"). transforms normalize value
// in order before hashing (e.g. TrimSpace, Lowercase); their names are part
// of the index, so each combination is a separate index of the column.
// An empty value, before or after transforms, returns "".
func (c *Cipher) BlindIndex(scope, value string, transforms ...Transform) (string, error) {
	if c.indexKey == nil {
		return "", ErrBlindIndexKeyNotSet
	}
	if scope == "" {
		return "", ErrEmptyScope
	}
	for _, t := range transforms {
		value = t.fn(value)
		scope += "\x00" + t.name
	}
	if value == "" {
		return "", nil
	}
	m := hmac.New(sha256.New, c.indexKey)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(scope)))
	m.Write(n[:])
	m.Write([]byte(scope))
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil)), nil
}
