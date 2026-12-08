package recrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func newKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// isolate restores the global Cipher when the test ends.

func isolate(tb testing.TB) {
	tb.Helper()
	prev := current.Load()
	tb.Cleanup(func() { current.Store(prev) })
}

func initKey(t *testing.T, key string, opts ...Option) {
	t.Helper()
	isolate(t)
	if err := Init(key, opts...); err != nil {
		t.Fatalf("Init: %v", err)
	}
}

// encryptV0 reproduces pre-1.0 Encrypt.

func encryptV0(t *testing.T, plain, secret string) string {
	t.Helper()
	rawSalt := make([]byte, 16)
	rand.Read(rawSalt)
	salt := base64.StdEncoding.EncodeToString(rawSalt)
	h := sha256.New()
	h.Write([]byte(secret))
	h.Write([]byte(salt))
	block, err := aes.NewCipher(h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, aes.BlockSize+len(plain))
	rand.Read(ct[:aes.BlockSize])
	cipher.NewCFBEncrypter(block, ct[:aes.BlockSize]).XORKeyStream(ct[aes.BlockSize:], []byte(plain))
	return salt + base64.StdEncoding.EncodeToString(ct)
}
