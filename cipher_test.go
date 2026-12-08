package recrypt

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestRoundTripAndFormat(t *testing.T) {
	initKey(t, newKey(t))
	const plain = "Sensitive Data"
	a, err := Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Encrypt(plain)
	if a == b {
		t.Fatal("expected random nonce to give different ciphertexts")
	}
	parts := strings.SplitN(a, ":", 3)
	if len(parts) != 3 || parts[0] != "v1" || len(parts[1]) != keyIDLen {
		t.Fatalf("unexpected format %q", a)
	}
	got, err := Decrypt(a)
	if err != nil || got != plain {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
}

func TestEmpty(t *testing.T) {
	initKey(t, newKey(t))
	if ct, err := Encrypt(""); err != nil || ct != "" {
		t.Fatalf("Encrypt empty = %q, %v", ct, err)
	}
	if pt, err := Decrypt(""); err != nil || pt != "" {
		t.Fatalf("Decrypt empty = %q, %v", pt, err)
	}
	if NeedsReencrypt("") {
		t.Fatal("empty should not need re-encrypt")
	}
	val, err := NewEncryptedText("").Value()
	if err != nil || val != "" {
		t.Fatalf("Value empty = %v, %v", val, err)
	}
	var et EncryptedText = "x"
	if err := et.Scan(""); err != nil || et != "" {
		t.Fatalf("Scan empty = %q, %v", et, err)
	}
}

func TestWrongKey(t *testing.T) {
	ct, _ := EncryptWithKey("secret", newKey(t))
	initKey(t, newKey(t))
	if _, err := Decrypt(ct); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("got %v, want ErrUnknownKeyID", err)
	}
}

func TestTamperDetected(t *testing.T) {
	initKey(t, newKey(t))
	ct, _ := Encrypt("amount=100")
	i := strings.LastIndex(ct, ":")
	raw, _ := base64.StdEncoding.DecodeString(ct[i+1:])
	raw[len(raw)-1] ^= 1
	bad := ct[:i+1] + base64.StdEncoding.EncodeToString(raw)
	if _, err := Decrypt(bad); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("got %v, want ErrDecryptionFailed", err)
	}
}

func TestHeaderSwapDetected(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	ct2, _ := EncryptWithKey("x", k2)
	id2 := strings.SplitN(ct2, ":", 3)[1]

	initKey(t, k1, WithOldKeys(k2))
	ct1, _ := Encrypt("x")
	parts := strings.SplitN(ct1, ":", 3)
	swapped := parts[0] + ":" + id2 + ":" + parts[2]
	if _, err := Decrypt(swapped); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("got %v, want ErrDecryptionFailed", err)
	}
}

func TestTruncatedCiphertext(t *testing.T) {
	initKey(t, newKey(t))
	ct, _ := Encrypt("x")
	i := strings.LastIndex(ct, ":")
	short := ct[:i+1] + base64.StdEncoding.EncodeToString(make([]byte, 8))
	if _, err := Decrypt(short); !errors.Is(err, ErrCiphertextTooShort) {
		t.Fatalf("got %v, want ErrCiphertextTooShort", err)
	}
}

func TestMalformedInput(t *testing.T) {
	initKey(t, newKey(t))
	cases := map[string]error{
		"short":           ErrInvalidCiphertext, // no silent passthrough
		"v1:abc:AAAA":     ErrInvalidCiphertext,
		"v1:abcdefgh":     ErrInvalidCiphertext,
		"v1:abcdefgh:!!!": ErrUnknownKeyID,
	}
	for in, want := range cases {
		if _, err := Decrypt(in); !errors.Is(err, want) {
			t.Errorf("Decrypt(%q) = %v, want %v", in, err, want)
		}
	}
}

func TestKeyRotation(t *testing.T) {
	oldK, newK := newKey(t), newKey(t)
	initKey(t, oldK)
	oldCT, _ := Encrypt("data")
	if NeedsReencrypt(oldCT) {
		t.Fatal("current-key ciphertext should not need re-encrypt")
	}

	initKey(t, newK, WithOldKeys(oldK))
	if got, err := Decrypt(oldCT); err != nil || got != "data" {
		t.Fatalf("Decrypt old = %q, %v", got, err)
	}
	if !NeedsReencrypt(oldCT) {
		t.Fatal("old-key ciphertext should need re-encrypt")
	}
	newCT, _ := Encrypt("data")
	if NeedsReencrypt(newCT) {
		t.Fatal("new-key ciphertext should not need re-encrypt")
	}
}

func TestReencrypt(t *testing.T) {
	const secret = "old-secret"
	oldK, newK := newKey(t), newKey(t)
	v0 := encryptV0(t, "a", secret)
	oldCT, _ := EncryptWithKey("b", oldK)

	initKey(t, newK, WithOldKeys(oldK), WithLegacyKey(secret), WithLegacyPlaintext())
	cur, _ := Encrypt("c")

	for in, want := range map[string]string{v0: "a", oldCT: "b", "plain": "plain"} {
		out, changed, err := Reencrypt(in)
		if err != nil || !changed {
			t.Fatalf("Reencrypt(%q) = %v, %v", in, changed, err)
		}
		if NeedsReencrypt(out) {
			t.Fatalf("Reencrypt(%q) output still needs re-encrypt", in)
		}
		if got, _ := Decrypt(out); got != want {
			t.Fatalf("Reencrypt(%q) decrypts to %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{cur, ""} {
		out, changed, err := Reencrypt(in)
		if err != nil || changed || out != in {
			t.Fatalf("Reencrypt(%q) = %q, %v, %v; want unchanged", in, out, changed, err)
		}
	}

	isolate(t)
	current.Store(nil)
	if _, _, err := Reencrypt("plain"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("Reencrypt uninitialised = %v", err)
	}
}

func TestReencryptPropagatesErrors(t *testing.T) {
	initKey(t, newKey(t))
	if _, _, err := Reencrypt("plain"); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("got %v, want ErrInvalidCiphertext", err)
	}
}

func TestCipherInstance(t *testing.T) {
	isolate(t)
	current.Store(nil) // instance must not need Init

	const secret = "old"
	k1, k2 := newKey(t), newKey(t)
	c1, err := New(k1)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := New(k2, WithOldKeys(k1), WithLegacyKey(secret))
	if err != nil {
		t.Fatal(err)
	}

	ct, err := c1.Encrypt("tenant data")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c1.Decrypt(ct); err != nil || got != "tenant data" {
		t.Fatalf("c1.Decrypt = %q, %v", got, err)
	}
	if got, err := c2.Decrypt(ct); err != nil || got != "tenant data" {
		t.Fatalf("c2.Decrypt old-key = %q, %v", got, err)
	}
	ct2, _ := c2.Encrypt("x")
	if _, err := c1.Decrypt(ct2); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("c1 must not read c2 data: %v", err)
	}

	if c1.NeedsReencrypt(ct) || !c2.NeedsReencrypt(ct) {
		t.Fatal("NeedsReencrypt must depend on the instance's primary key")
	}
	v0 := encryptV0(t, "legacy", secret)
	out, changed, err := c2.Reencrypt(v0)
	if err != nil || !changed || c2.NeedsReencrypt(out) {
		t.Fatalf("c2.Reencrypt = %q, %v, %v", out, changed, err)
	}

	if _, err := New(""); !errors.Is(err, ErrEmptyEncryptionKey) {
		t.Fatalf("New empty = %v", err)
	}
	if _, err := New(k1, WithLegacyKey("")); !errors.Is(err, ErrEmptyEncryptionKey) {
		t.Fatalf("New bad option = %v", err)
	}
	if current.Load() != nil {
		t.Fatal("New must not change the global Cipher")
	}
}
