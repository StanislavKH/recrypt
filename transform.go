package recrypt

import "strings"

// Transform normalizes a value before BlindIndex. Its name becomes part of
// the index, so indexes built with different transforms never match.
type Transform struct {
	name string
	fn   func(string) string
}

// NewTransform returns a custom Transform. name must be unique among the
// transforms used on a column and must not change once indexes are stored.
func NewTransform(name string, fn func(string) string) Transform {
	return Transform{name: name, fn: fn}
}

var (
	// TrimSpace removes leading and trailing white space.
	TrimSpace = NewTransform("trim", strings.TrimSpace)

	// Lowercase converts to lower case, e.g. for case-insensitive email search.
	Lowercase = NewTransform("lower", strings.ToLower)

	// DigitsOnly keeps ASCII digits, e.g. "+38 (050) 123-45-67" -> "380501234567".
	DigitsOnly = NewTransform("digits", digitsOnly)

	// LastFour keeps the last four digits, e.g. for card or account number
	// search. Values with fewer than four digits become "", which BlindIndex
	// returns as "".
	LastFour = NewTransform("last4", lastFour)
)

func digitsOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

func lastFour(s string) string {
	d := digitsOnly(s)
	if len(d) < 4 {
		return ""
	}
	return d[len(d)-4:]
}
