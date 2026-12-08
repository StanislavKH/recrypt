package recrypt

import (
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestInitRejectsBadKeys(t *testing.T) {
	isolate(t)
	cases := map[string]error{
		"":                ErrEmptyEncryptionKey,
		"test-secret-key": ErrInvalidKey,
		base64.StdEncoding.EncodeToString(make([]byte, 16)): ErrInvalidKey,
		strings.Repeat("a", 32):                             ErrInvalidKey,
	}
	for k, want := range cases {
		if err := Init(k); !errors.Is(err, want) {
			t.Errorf("Init(%q) = %v, want %v", k, err, want)
		}
	}
	if err := Init(newKey(t), WithLegacyKey("")); !errors.Is(err, ErrEmptyEncryptionKey) {
		t.Errorf("WithLegacyKey(\"\") = %v", err)
	}
	if err := Init(newKey(t), WithOldKeys("bad")); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("WithOldKeys(bad) = %v", err)
	}
}

func TestNotInitialized(t *testing.T) {
	isolate(t)
	current.Store(nil)
	if _, err := Encrypt("x"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("Encrypt = %v", err)
	}
	if _, err := Decrypt("x"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("Decrypt = %v", err)
	}
	if _, err := EncryptedText("x").Value(); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("Value = %v", err)
	}
	var et EncryptedText
	if err := et.Scan("x"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("Scan = %v", err)
	}
}

func TestExplicitKey(t *testing.T) {
	k := newKey(t)
	ct, err := EncryptWithKey("x", k)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptWithKey(ct, k); err != nil || got != "x" {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
	if _, err := EncryptWithKey("x", "not-a-key"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Encrypt bad key = %v", err)
	}
	if _, err := DecryptWithKey(ct, "not-a-key"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Decrypt bad key = %v", err)
	}
}

func TestExplicitEmptyKeyNoFallback(t *testing.T) {
	initKey(t, newKey(t))
	ct, _ := Encrypt("x")
	if _, err := EncryptWithKey("x", ""); !errors.Is(err, ErrEmptyEncryptionKey) {
		t.Fatalf("EncryptWithKey empty = %v", err)
	}
	if _, err := DecryptWithKey(ct, ""); !errors.Is(err, ErrEmptyEncryptionKey) {
		t.Fatalf("DecryptWithKey empty = %v", err)
	}
}

func TestNeedsReencryptUninitialised(t *testing.T) {
	isolate(t)
	current.Store(nil)
	if NeedsReencrypt("") || !NeedsReencrypt("v1:abcdefgh:AAAA") {
		t.Fatal("unexpected NeedsReencrypt without Init")
	}
}

func TestConcurrentInit(t *testing.T) {
	k := newKey(t)
	initKey(t, k)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				ct, err := Encrypt("x")
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := Decrypt(ct); err != nil {
					t.Error(err)
					return
				}
				var local EncryptedText
				if err := local.Scan(ct); err != nil || local != "x" {
					t.Errorf("Scan = %q, %v", local, err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = Init(k)
			}
		}()
	}
	wg.Wait()
}
