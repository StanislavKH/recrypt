package recrypt

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

type userPhone struct{}

func (userPhone) Scope() string { return "users.phone" }

type cardPhone struct{}

func (cardPhone) Scope() string { return "cards.phone" }

func TestScopedRoundTrip(t *testing.T) {
	c, _ := New(newKey(t))
	phone := c.Scope("users.phone")

	ct, err := phone.Encrypt("+380501234567")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := phone.Decrypt(ct); err != nil || got != "+380501234567" {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
	if ct, err := phone.Encrypt(""); err != nil || ct != "" {
		t.Fatalf("Encrypt empty = %q, %v", ct, err)
	}
}

func TestScopeBinding(t *testing.T) {
	c, _ := New(newKey(t))
	ct, _ := c.Scope("users.phone").Encrypt("x")

	if _, err := c.Scope("cards.phone").Decrypt(ct); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("other scope = %v, want ErrDecryptionFailed", err)
	}
	if _, err := c.Decrypt(ct); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("unscoped read of scoped = %v, want ErrDecryptionFailed", err)
	}
	plain, _ := c.Encrypt("x")
	if _, err := c.Scope("users.phone").Decrypt(plain); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("scoped read of unscoped = %v, want ErrDecryptionFailed", err)
	}
	// Scope with a key-ID-like prefix must not collide with the header.
	a, _ := c.Scope("ab").Encrypt("x")
	if _, err := c.Scope("abc").Decrypt(a); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("prefix scope = %v", err)
	}
}

func TestScopedRotationAndLegacy(t *testing.T) {
	const secret = "old"
	oldK, newK := newKey(t), newKey(t)
	oldC, _ := New(oldK)
	old, _ := oldC.Scope("users.phone").Encrypt("a")
	v0 := encryptV0(t, "b", secret)

	c, _ := New(newK, WithOldKeys(oldK), WithLegacyKey(secret))
	phone := c.Scope("users.phone")
	for in, want := range map[string]string{old: "a", v0: "b"} {
		out, changed, err := phone.Reencrypt(in)
		if err != nil || !changed {
			t.Fatalf("Reencrypt = %v, %v", changed, err)
		}
		if got, err := phone.Decrypt(out); err != nil || got != want {
			t.Fatalf("Decrypt(Reencrypt) = %q, %v", got, err)
		}
		if _, err := c.Decrypt(out); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatal("Reencrypt output must be scoped")
		}
	}
}

func TestScopeGlobal(t *testing.T) {
	isolate(t)
	current.Store(nil)
	phone := Scope("users.phone")
	if _, err := phone.Encrypt("x"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("Encrypt = %v", err)
	}
	if _, err := phone.Decrypt("x"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("Decrypt = %v", err)
	}
	if _, _, err := phone.Reencrypt("x"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("Reencrypt = %v", err)
	}
	if _, err := phone.BlindIndex("x"); !errors.Is(err, ErrEncryptionKeyNotInitialized) {
		t.Fatalf("BlindIndex = %v", err)
	}

	// Resolved at call time, so a Scoped created before Init works.
	initKey(t, newKey(t), WithBlindIndexKey(newKey(t)))
	ct, err := phone.Encrypt("x")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := phone.Decrypt(ct); err != nil || got != "x" {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
	want, _ := BlindIndex("users.phone", "x")
	if got, err := phone.BlindIndex("x"); err != nil || got != want {
		t.Fatalf("BlindIndex = %q, %v; want %q", got, err, want)
	}
}

func TestScopedText(t *testing.T) {
	initKey(t, newKey(t), WithBlindIndexKey(newKey(t)))
	const phone = "+380501234567"
	v := ScopedText[userPhone](phone)

	stored, err := v.Value()
	if err != nil {
		t.Fatal(err)
	}
	s := stored.(string)
	if got, _ := Scope("users.phone").Decrypt(s); got != phone {
		t.Fatal("Value must use the type's scope")
	}

	for _, in := range []any{s, []byte(s)} {
		var back ScopedText[userPhone]
		if err := back.Scan(in); err != nil || back != v {
			t.Fatalf("Scan(%T) = %q, %v", in, back.String(), err)
		}
	}
	var null ScopedText[userPhone] = "x"
	if err := null.Scan(nil); err != nil || null != "" {
		t.Fatalf("Scan(nil) = %q, %v", null.String(), err)
	}
	if err := null.Scan(1); !errors.Is(err, ErrFailedToConvertToString) {
		t.Fatalf("Scan(int) = %v", err)
	}

	var other ScopedText[cardPhone]
	if err := other.Scan(s); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("cross-type Scan = %v, want ErrDecryptionFailed", err)
	}

	want, _ := BlindIndex("users.phone", phone)
	if got, err := v.BlindIndex(); err != nil || got != want {
		t.Fatalf("BlindIndex = %q, %v", got, err)
	}

	type User struct{ Phone ScopedText[userPhone] }
	for _, out := range []string{fmt.Sprintf("%v %+v %s", v, User{v}, v), fmt.Sprint(v)} {
		if strings.Contains(out, phone) {
			t.Fatalf("fmt leaked plaintext: %s", out)
		}
	}
	if v.LogValue().String() != Redacted {
		t.Fatal("LogValue must be redacted")
	}
}
