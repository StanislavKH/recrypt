# recrypt

Authenticated field-level encryption for Go strings stored in SQL databases.

- AES-256-GCM: a wrong key or tampered data returns an error.
- Scopes bind ciphertext to its column, so a value copied to another column fails to decrypt.
- Blind indexes with normalization (lowercase, digits, last four) for exact-match search.
- Works with `database/sql`, GORM, sqlx and similar libraries.
- Key rotation, redaction in `fmt` and `log/slog`, migration from pre-1.0 versions.
- No dependencies outside the standard library.

Use it for data you need to read back, such as phone numbers, card or account numbers and API tokens. Do not use it for passwords; hash them with bcrypt or Argon2id.

## Installation

Requires Go 1.23 or later.

```bash
go get github.com/StanislavKH/recrypt
```

## Keys

Keys are 32 random bytes, base64-encoded. Generate them with `openssl rand -base64 32` and load them from your secret store. Use a separate key for blind indexes.

```go
err := recrypt.Init(
    os.Getenv("RECRYPT_KEY"),
    recrypt.WithBlindIndexKey(os.Getenv("RECRYPT_INDEX_KEY")),
)
```

## Database fields (recommended)

Give each encrypted column a scope. `ScopedText` carries it in the type:

```go
type UserPhone struct{}

func (UserPhone) Scope() string { return "users.phone" }

type User struct {
    Phone    recrypt.ScopedText[UserPhone]
    PhoneIdx string `gorm:"index"`
}

u.Phone = recrypt.ScopedText[UserPhone]("+380501234567")
u.PhoneIdx, err = u.Phone.BlindIndex(recrypt.DigitsOnly)
db.Create(&u)

resp.Phone = u.Phone.String() // plaintext
```

The value is encrypted on write and decrypted on read. Copied to another column, it fails with `ErrDecryptionFailed`. An empty scope returns `ErrEmptyScope`.

To also bind a value to its row, include a stable row ID in the scope (for example `"users.phone:42"`) using `Scope` below.

### Without a database type

`Scope` returns a handle for one column:

```go
phone := recrypt.Scope("users.phone") // or c.Scope(...) on a Cipher

ct, err := phone.Encrypt("+380501234567")
pt, err := phone.Decrypt(ct)
idx, err := phone.BlindIndex("+380501234567", recrypt.DigitsOnly)
```

## Searching

Ciphertext is random, so it can't be queried. Store a blind index (keyed HMAC-SHA256) next to it and search by exact match:

```go
idx, err := recrypt.Scope("users.phone").BlindIndex(input, recrypt.DigitsOnly)
db.Where("phone_idx = ?", idx).First(&user)
```

Transforms normalize the value before hashing, in order:

| Transform | Example |
|-----------|---------|
| `TrimSpace` | `" a "` → `"a"` |
| `Lowercase` | `"John@Example.com"` → `"john@example.com"` |
| `DigitsOnly` | `"+38 (050) 123-45-67"` → `"380501234567"` |
| `LastFour` | `"4111 1111 1111 1234"` → `"1234"` |

`NewTransform(name, fn)` adds your own. Transform names are part of the index, so each combination is a separate index; use the same transforms on write and on search. For several searches on one column (e.g. full card number and last four), store one index column per combination.

- Changing the index key or the transforms means recomputing every index.
- Only exact match. Equal values have equal indexes, which reveals duplicates; a last-four index reveals more than a full one.

## Logging

`String()` and `encoding/json` return the plaintext. `fmt` verbs and `log/slog` print `[REDACTED]`:

```go
log.Printf("%+v", user)                 // {Phone:[REDACTED] ...}
slog.Info("saved", "phone", user.Phone) // phone=[REDACTED]
```

Not redacted: structs logged through a JSON logger (`slog.JSONHandler`, zerolog, zap's `Any`), which use `encoding/json`; and unexported fields, which `fmt` prints without calling their methods.

## Key rotation

```go
// New key encrypts; old key still decrypts.
err := recrypt.Init(newKey, recrypt.WithOldKeys(oldKey), recrypt.WithBlindIndexKey(indexKey))

out, changed, err := recrypt.Scope("users.phone").Reencrypt(stored)
if changed {
    // save out
}
```

Each encryption uses a random nonce. Rotate keys well before 2³² encryptions per key.

## Unscoped API

For values that aren't tied to a column, the unscoped API is simpler. Scoped and unscoped ciphertext can't read each other, so choose one per column before storing data.

```go
ct, err := recrypt.Encrypt("Sensitive Data")
pt, err := recrypt.Decrypt(ct)

type Config struct {
    Token recrypt.EncryptedText // unscoped database type
}

// Explicit key, without the global one:
ct, err = recrypt.EncryptWithKey("Sensitive Data", key)
pt, err = recrypt.DecryptWithKey(ct, key)
```

`Init` sets a global `Cipher`. For per-tenant keys or tests, create your own with `recrypt.New(key, opts...)`; it has the same methods and is safe for concurrent use.

Empty strings are stored as `""`, and NULL scans to `""`. Ciphertext length reveals plaintext length.

## Migrating from pre-1.0

| Pre-1.0 | v1.0.0 |
|---------|--------|
| `Init("passphrase")` | `Init(key, recrypt.WithLegacyKey("passphrase"))` |
| `Encrypt(s, "")` / `Decrypt(s, "")` | `Encrypt(s)` / `Decrypt(s)` |
| `Encrypt(s, key)` / `Decrypt(s, key)` | `EncryptWithKey(s, key)` / `DecryptWithKey(s, key)` |
| `SetValue(s)` | `NewEncryptedText(s)` |

Pre-1.0 data (the "v0" format, AES-CFB without integrity check) can be read but not written. With `WithLegacyKey`, scoped and unscoped reads accept it; `DecryptLegacy(s, passphrase)` reads a single value. Run `Reencrypt` (scoped or unscoped) over stored values, save the changed ones, then remove `WithLegacyKey`.

- A wrong passphrase returns garbage, not an error. Check a few known rows first.
- For columns that still hold unencrypted values, add `WithLegacyPlaintext()`; otherwise unrecognised input returns `ErrInvalidCiphertext`.
- v0 has no version marker. A plaintext value shaped exactly like v0 data (24-character base64 salt ending in `==`, followed by base64) is read as v0.

## Errors

| Error | Cause |
|-------|-------|
| `ErrEncryptionKeyNotInitialized` | `Init` not called |
| `ErrEmptyEncryptionKey` | empty key or passphrase |
| `ErrInvalidKey` | key is not base64-encoded 32 bytes |
| `ErrEmptyScope` | empty scope name |
| `ErrInvalidCiphertext` | input is not a known ciphertext format |
| `ErrCiphertextTooShort` | truncated ciphertext |
| `ErrUnknownKeyID` | ciphertext key is not configured |
| `ErrDecryptionFailed` | wrong key, wrong scope or tampered data |
| `ErrLegacyKeyRequired` | v0 data read without `WithLegacyKey` |
| `ErrBlindIndexKeyNotSet` | `BlindIndex` called without `WithBlindIndexKey` |
| `ErrBlindIndexKeyReused` | blind index key is also an encryption key |
| `ErrFailedToConvertToString` | `Scan` got a type other than `string`, `[]byte` or `nil` |

## License

MIT. See [LICENSE](LICENSE).
