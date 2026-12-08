package recrypt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"
)

func TestValuerScanner(t *testing.T) {
	initKey(t, newKey(t))
	val, err := NewEncryptedText("Sensitive Data").Value()
	if err != nil {
		t.Fatal(err)
	}
	s := val.(string)

	for _, in := range []any{s, []byte(s)} {
		var et EncryptedText
		if err := et.Scan(in); err != nil || et.String() != "Sensitive Data" {
			t.Fatalf("Scan(%T) = %q, %v", in, et, err)
		}
	}

	et := EncryptedText("keep")
	if err := et.Scan(nil); err != nil || et != "" {
		t.Fatalf("Scan(nil) = %q, %v", et, err)
	}
	if err := et.Scan(12345); !errors.Is(err, ErrFailedToConvertToString) {
		t.Fatalf("Scan(int) = %v", err)
	}
}

func TestRedaction(t *testing.T) {
	const phone = "+380501234567"
	et := NewEncryptedText(phone)

	if et.String() != phone {
		t.Fatalf("String() = %q, want plaintext", et.String())
	}

	type User struct {
		Name  string
		Phone EncryptedText
	}
	u := User{Name: "a", Phone: et}
	for _, f := range []string{"%v", "%s", "%q", "%+v", "%#v", "%x", "%d"} {
		for _, arg := range []any{et, u, &u} {
			if out := fmt.Sprintf(f, arg); strings.Contains(out, phone) {
				t.Errorf("Sprintf(%q, %T) leaked plaintext: %s", f, arg, out)
			}
		}
	}
	if out := fmt.Sprint(et, u); strings.Contains(out, phone) {
		t.Errorf("Sprint leaked plaintext: %s", out)
	}

	var buf bytes.Buffer
	log.New(&buf, "", 0).Printf("user %+v", u)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("user", "phone", et)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("user", "user", u)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("user", "phone", et)
	if strings.Contains(buf.String(), phone) {
		t.Errorf("log output leaked plaintext: %s", buf.String())
	}
	if !strings.Contains(buf.String(), Redacted) {
		t.Errorf("log output missing %s: %s", Redacted, buf.String())
	}

	// JSON keeps the plaintext for API responses.
	b, _ := json.Marshal(u)
	if !strings.Contains(string(b), phone) {
		t.Errorf("json = %s, want plaintext", b)
	}
	var back User
	if err := json.Unmarshal(b, &back); err != nil || back.Phone != et {
		t.Errorf("json round trip = %+v, %v", back.Phone.String(), err)
	}
}
