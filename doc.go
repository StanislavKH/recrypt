// Package recrypt provides authenticated field-level encryption for strings
// stored in SQL databases.
//
// Values are encrypted with AES-256-GCM and encoded as
//
//	v1:<keyID>:<base64(nonce || ciphertext)>
//
// where keyID identifies the key, so old keys stay readable after rotation.
//
// Init configures the global Cipher used by the package-level functions and
// EncryptedText; New creates an independent Cipher.
//
// Scope binds ciphertext to a column, so values copied between columns fail
// to decrypt; ScopedText does the same for database fields. BlindIndex
// derives a keyed hash for exact-match search on encrypted columns, with
// optional normalization (TrimSpace, Lowercase, DigitsOnly, LastFour).
//
// Data written by pre-1.0 versions (the unauthenticated "v0" format) can be
// read with WithLegacyKey or DecryptLegacy and migrated with Reencrypt.
package recrypt
