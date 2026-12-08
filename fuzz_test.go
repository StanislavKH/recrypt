package recrypt

import (
	"encoding/base64"
	"testing"
)

func FuzzDecrypt(f *testing.F) {
	isolate(f)
	if err := Init(base64.StdEncoding.EncodeToString(make([]byte, 32)), WithLegacyKey("legacy")); err != nil {
		f.Fatal(err)
	}
	valid, _ := Encrypt("seed")
	f.Add(valid)
	f.Add("v1:abcdefgh:AAAA")
	f.Add("AAAAAAAAAAAAAAAAAAAAAA==AAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("short")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = Decrypt(s) // must not panic
		var et EncryptedText
		_ = et.Scan(s)
		_ = et.Scan([]byte(s))
	})
}

func FuzzRoundTrip(f *testing.F) {
	isolate(f)
	if err := Init(base64.StdEncoding.EncodeToString(make([]byte, 32))); err != nil {
		f.Fatal(err)
	}
	f.Add("Sensitive Data")
	f.Add("v1:abcdefgh:AAAA")
	f.Add("\x00\xff unicode ✓")
	f.Fuzz(func(t *testing.T, plain string) {
		ct, err := Encrypt(plain)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decrypt(ct)
		if err != nil || got != plain {
			t.Fatalf("round trip %q: got %q, %v", plain, got, err)
		}
	})
}
