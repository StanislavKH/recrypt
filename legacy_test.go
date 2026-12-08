package recrypt

import (
	"encoding/base64"
	"errors"
	"testing"
)

func TestV0Migration(t *testing.T) {
	const secret = "test-secret-key"
	v0 := encryptV0(t, "Sensitive Data", secret)

	initKey(t, newKey(t))
	if _, err := Decrypt(v0); !errors.Is(err, ErrLegacyKeyRequired) {
		t.Fatalf("without legacy key: %v", err)
	}

	initKey(t, newKey(t), WithLegacyKey(secret))
	got, err := Decrypt(v0)
	if err != nil || got != "Sensitive Data" {
		t.Fatalf("Decrypt v0 = %q, %v", got, err)
	}
	if !NeedsReencrypt(v0) {
		t.Fatal("v0 should need re-encrypt")
	}

	// Explicit legacy secret goes through DecryptLegacy only.
	if got, err := DecryptLegacy(v0, secret); err != nil || got != "Sensitive Data" {
		t.Fatalf("DecryptLegacy = %q, %v", got, err)
	}
	if _, err := DecryptWithKey(v0, newKey(t)); !errors.Is(err, ErrLegacyKeyRequired) {
		t.Fatalf("Decrypt v0 with explicit v1 key = %v, want ErrLegacyKeyRequired", err)
	}
	if _, err := DecryptWithKey(v0, secret); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Decrypt with passphrase as key = %v, want ErrInvalidKey", err)
	}
	if _, err := DecryptLegacy(v0, ""); !errors.Is(err, ErrEmptyEncryptionKey) {
		t.Fatalf("DecryptLegacy empty secret = %v", err)
	}
	if _, err := DecryptLegacy("short", secret); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("DecryptLegacy bad input = %v", err)
	}
	if got, err := DecryptLegacy("", secret); err != nil || got != "" {
		t.Fatalf("DecryptLegacy empty = %q, %v", got, err)
	}

	// Scan migrates transparently.
	var et EncryptedText
	if err := et.Scan([]byte(v0)); err != nil || et != "Sensitive Data" {
		t.Fatalf("Scan v0 = %q, %v", et, err)
	}
}

func TestV0StrictDetection(t *testing.T) {
	initKey(t, newKey(t), WithLegacyKey("s"), WithLegacyPlaintext())
	// "AAAAAAAAAAAAAAAAAAAAAB==" decodes leniently but has non-zero padding bits.
	in := "AAAAAAAAAAAAAAAAAAAAAB==" + base64.StdEncoding.EncodeToString(make([]byte, 20))
	if got, err := Decrypt(in); err != nil || got != in {
		t.Fatalf("got %q, %v; want input unchanged", got, err)
	}
}

func TestLegacyPlaintextOptIn(t *testing.T) {
	initKey(t, newKey(t), WithLegacyPlaintext())
	if got, err := Decrypt("plain value"); err != nil || got != "plain value" {
		t.Fatalf("got %q, %v", got, err)
	}
}
