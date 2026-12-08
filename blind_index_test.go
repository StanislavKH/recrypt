package recrypt

import (
	"errors"
	"testing"
)

func TestBlindIndex(t *testing.T) {
	encKey, idxKey := newKey(t), newKey(t)
	c, err := New(encKey, WithBlindIndexKey(idxKey))
	if err != nil {
		t.Fatal(err)
	}

	a, err := c.BlindIndex("users.phone", "+380501234567")
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 64 {
		t.Fatalf("len = %d, want 64", len(a))
	}
	if b, _ := c.BlindIndex("users.phone", "+380501234567"); a != b {
		t.Fatal("index must be deterministic")
	}
	if b, _ := c.BlindIndex("users.phone", "+380501234568"); a == b {
		t.Fatal("different values must differ")
	}
	if b, _ := c.BlindIndex("cards.phone", "+380501234567"); a == b {
		t.Fatal("different scopes must differ")
	}
	// Length prefix: scope "ab" + "c" must differ from "a" + "bc".
	x, _ := c.BlindIndex("ab", "c")
	y, _ := c.BlindIndex("a", "bc")
	if x == y {
		t.Fatal("scope/value boundary is ambiguous")
	}

	other, _ := New(encKey, WithBlindIndexKey(newKey(t)))
	if b, _ := other.BlindIndex("users.phone", "+380501234567"); a == b {
		t.Fatal("different index keys must differ")
	}
	if got, err := c.BlindIndex("users.phone", ""); err != nil || got != "" {
		t.Fatalf("empty = %q, %v", got, err)
	}
}

func TestBlindIndexErrors(t *testing.T) {
	k := newKey(t)
	c, _ := New(k)
	if _, err := c.BlindIndex("ctx", "v"); !errors.Is(err, ErrBlindIndexKeyNotSet) {
		t.Fatalf("no key = %v", err)
	}
	if _, err := New(k, WithBlindIndexKey(k)); !errors.Is(err, ErrBlindIndexKeyReused) {
		t.Fatalf("primary reused = %v", err)
	}
	old := newKey(t)
	if _, err := New(k, WithBlindIndexKey(old), WithOldKeys(old)); !errors.Is(err, ErrBlindIndexKeyReused) {
		t.Fatalf("old key reused = %v", err)
	}
	if _, err := New(k, WithBlindIndexKey("bad")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("bad key = %v", err)
	}
}

func TestBlindIndexGlobal(t *testing.T) {
	isolate(t)
	current.Store(nil)
	if _, err := BlindIndex("ctx", "v"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("uninitialised = %v", err)
	}

	idxKey := newKey(t)
	initKey(t, newKey(t), WithBlindIndexKey(idxKey))
	want, err := BlindIndex("users.phone", "+380501234567")
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewEncryptedText("+380501234567").BlindIndex("users.phone")
	if err != nil || got != want {
		t.Fatalf("EncryptedText.BlindIndex = %q, %v; want %q", got, err, want)
	}

	// Rotating the encryption key keeps indexes stable.
	initKey(t, newKey(t), WithBlindIndexKey(idxKey))
	if got, _ := BlindIndex("users.phone", "+380501234567"); got != want {
		t.Fatal("index changed after encryption key rotation")
	}
}
