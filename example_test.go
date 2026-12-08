package recrypt_test

import (
	"errors"
	"fmt"
	"log"

	"github.com/StanislavKH/recrypt"
)

// Example keys. Generate real keys with `openssl rand -base64 32` and load
// them from a secret store.
const (
	exampleKey      = "q7ZVd1yZ0m8hN2Jp1oQ4c9kXbT3wE6rY5uI8oP0aS2g="
	exampleOldKey   = "Zm9vYmFyYmF6cXV4cXV1eGNvcmdlZ3JhdWx0Z2FycGw="
	exampleIndexKey = "c2VhcmNoLWluZGV4LWtleS0zMi1ieXRlcy1sb25nISE="
)

func Example() {
	if err := recrypt.Init(exampleKey); err != nil {
		log.Fatal(err)
	}

	ct, err := recrypt.Encrypt("4111 1111 1111 1111")
	if err != nil {
		log.Fatal(err)
	}
	pt, err := recrypt.Decrypt(ct)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ct[:3], pt)
	// Output: v1: 4111 1111 1111 1111
}

func ExampleNew() {
	c, err := recrypt.New(exampleKey)
	if err != nil {
		log.Fatal(err)
	}
	ct, _ := c.Encrypt("tenant secret")
	pt, _ := c.Decrypt(ct)
	fmt.Println(pt)
	// Output: tenant secret
}

func ExampleEncryptedText() {
	if err := recrypt.Init(exampleKey); err != nil {
		log.Fatal(err)
	}

	// In a model: CardNumber recrypt.EncryptedText
	card := recrypt.NewEncryptedText("4111 1111 1111 1111")

	stored, _ := card.Value() // what the driver writes
	var read recrypt.EncryptedText
	if err := read.Scan(stored); err != nil { // what the driver reads
		log.Fatal(err)
	}
	fmt.Println(read == card)
	// Output: true
}

func ExampleCipher_Reencrypt() {
	old, _ := recrypt.New(exampleOldKey)
	ct, _ := old.Encrypt("data")

	// Rotate: new primary key, old key still readable.
	c, _ := recrypt.New(exampleKey, recrypt.WithOldKeys(exampleOldKey))
	out, changed, err := c.Reencrypt(ct)
	if err != nil {
		log.Fatal(err)
	}
	pt, _ := c.Decrypt(out)
	fmt.Println(changed, c.NeedsReencrypt(out), pt)
	// Output: true false data
}

func ExampleCipher_BlindIndex() {
	c, err := recrypt.New(exampleKey, recrypt.WithBlindIndexKey(exampleIndexKey))
	if err != nil {
		log.Fatal(err)
	}

	// On write: store the ciphertext and its index.
	phoneEnc, _ := c.Encrypt("+380501234567")
	phoneIdx, _ := c.BlindIndex("users.phone", "+380501234567")

	// On search: compute the index of the input and query by it,
	// e.g. db.Where("phone_idx = ?", idx).
	idx, _ := c.BlindIndex("users.phone", "+380501234567")

	fmt.Println(phoneEnc != "", idx == phoneIdx)
	// Output: true true
}

type UserPhone struct{}

func (UserPhone) Scope() string { return "users.phone" }

func ExampleScopedText() {
	if err := recrypt.Init(exampleKey, recrypt.WithBlindIndexKey(exampleIndexKey)); err != nil {
		log.Fatal(err)
	}

	// In a model: Phone recrypt.ScopedText[UserPhone]
	phone := recrypt.ScopedText[UserPhone]("+380501234567")
	stored, _ := phone.Value()

	var read recrypt.ScopedText[UserPhone]
	_ = read.Scan(stored)

	// Copying the value to another column fails.
	_, err := recrypt.Scope("cards.phone").Decrypt(stored.(string))

	fmt.Println(read == phone, errors.Is(err, recrypt.ErrDecryptionFailed))
	// Output: true true
}

func ExampleScoped_BlindIndex() {
	c, err := recrypt.New(exampleKey, recrypt.WithBlindIndexKey(exampleIndexKey))
	if err != nil {
		log.Fatal(err)
	}
	card := c.Scope("cards.number")

	// On write: store the last-four index next to the ciphertext.
	stored, _ := card.BlindIndex("4111 1111 1111 1234", recrypt.LastFour)

	// On search by the last four digits typed by a user:
	idx, _ := card.BlindIndex("1234", recrypt.LastFour)

	fmt.Println(idx == stored)
	// Output: true
}
