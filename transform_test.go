package recrypt

import (
	"errors"
	"testing"
)

func TestTransforms(t *testing.T) {
	cases := []struct {
		t        Transform
		in, want string
	}{
		{TrimSpace, "  a b \n", "a b"},
		{Lowercase, "John@Example.COM", "john@example.com"},
		{DigitsOnly, "+38 (050) 123-45-67", "380501234567"},
		{DigitsOnly, "abc", ""},
		{LastFour, "4111 1111 1111 1234", "1234"},
		{LastFour, "12-3", ""},
		{LastFour, "", ""},
	}
	for _, c := range cases {
		if got := c.t.fn(c.in); got != c.want {
			t.Errorf("%s(%q) = %q, want %q", c.t.name, c.in, got, c.want)
		}
	}
}

func TestBlindIndexTransforms(t *testing.T) {
	c, _ := New(newKey(t), WithBlindIndexKey(newKey(t)))
	email := c.Scope("users.email")

	a, _ := email.BlindIndex(" John@Example.COM ", TrimSpace, Lowercase)
	b, _ := email.BlindIndex("john@example.com", TrimSpace, Lowercase)
	if a == "" || a != b {
		t.Fatal("normalized values must match")
	}
	raw, _ := email.BlindIndex("john@example.com")
	if raw == a {
		t.Fatal("index with transforms must differ from raw index")
	}
	swapped, _ := email.BlindIndex("john@example.com", Lowercase, TrimSpace)
	if swapped == a {
		t.Fatal("transform order must be part of the index")
	}

	card := c.Scope("cards.number")
	full, _ := card.BlindIndex("1234")
	last4, _ := card.BlindIndex("4111 1111 1111 1234", LastFour)
	if last4 == "" || last4 == full {
		t.Fatal("last-four index must not match the full index of the same digits")
	}
	other, _ := card.BlindIndex("5500-0000-0000-1234", LastFour)
	if other != last4 {
		t.Fatal("same last four digits must match")
	}
	if got, err := card.BlindIndex("12", LastFour); err != nil || got != "" {
		t.Fatalf("too short = %q, %v", got, err)
	}

	custom := NewTransform("upper-a", func(s string) string { return s + "A" })
	if x, _ := card.BlindIndex("1", custom); x == "" {
		t.Fatal("custom transform not applied")
	}
}

func TestEmptyScope(t *testing.T) {
	initKey(t, newKey(t), WithBlindIndexKey(newKey(t)))
	c := current.Load()

	for name, err := range map[string]error{
		"Scope.Encrypt":     func() error { _, err := Scope("").Encrypt("x"); return err }(),
		"Scope.Decrypt":     func() error { _, err := Scope("").Decrypt("x"); return err }(),
		"Scope.Reencrypt":   func() error { _, _, err := c.Scope("").Reencrypt("x"); return err }(),
		"Scope.BlindIndex":  func() error { _, err := c.Scope("").BlindIndex("x"); return err }(),
		"Cipher.BlindIndex": func() error { _, err := c.BlindIndex("", "x"); return err }(),
		"BlindIndex":        func() error { _, err := BlindIndex("", "x"); return err }(),
		"ScopedText.Value":  func() error { _, err := ScopedText[emptyScope]("x").Value(); return err }(),
		"ScopedText.Scan":   func() error { var v ScopedText[emptyScope]; return v.Scan("x") }(),
	} {
		if !errors.Is(err, ErrEmptyScope) {
			t.Errorf("%s = %v, want ErrEmptyScope", name, err)
		}
	}
}

type emptyScope struct{}

func (emptyScope) Scope() string { return "" }
