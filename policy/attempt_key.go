package policy

import (
	"strings"

	"github.com/kartaladev/scrty/identity"
)

// The prefixes of an attempt key's text. They are a stored-data contract: an
// attempt store keeps a key's String byte for byte, so a consumer reading their
// own attempt or streak tables tells an account's record from an identifier's
// by these prefixes.
const (
	// AccountKeyPrefix begins the text of a key that names an account: the
	// prefix followed by the user identifier.
	AccountKeyPrefix = "user:"

	// IdentifierKeyPrefix begins the text of a key that names an identifier
	// which resolved to no account: the prefix followed by the identifier
	// exactly as given.
	IdentifierKeyPrefix = "name:"
)

// attemptKeyKind is what an attempt key names.
type attemptKeyKind uint8

const (
	noKey attemptKeyKind = iota
	accountKey
	identifierKey
)

// AttemptKey is the key the lockout counts, locks, holds and clears failed
// attempts under. It names either an account, by its user identifier, or an
// identifier that names no account, exactly as it was given.
//
// The two kinds never collide: an identifier is consumer-controlled text and
// may look like anything, including an account key's text, but its key is
// always IdentifierKeyPrefix followed by it, so IdentifierKey("user:x") is
// "name:user:x" and never reaches the state of the account "x".
//
// A key is built only by AccountKey, IdentifierKey or ParseAttemptKey. It is
// a comparable value: two keys are equal exactly when they name the same
// account or the same identifier, so a key works with == and as a map key.
//
// The zero value is no key. It names nothing, its String is empty, and the
// lockout refuses it rather than record or clear failures under it.
type AttemptKey struct {
	kind  attemptKeyKind
	value string
}

// AccountKey is the key of the account id. An empty id names no account, so
// AccountKey("") is the zero key: a missing user identifier never becomes a
// key every such account would share.
func AccountKey(id identity.UserID) AttemptKey {
	if id == "" {
		return AttemptKey{}
	}

	return AttemptKey{kind: accountKey, value: string(id)}
}

// IdentifierKey is the key of an identifier that names no account, kept
// exactly as given: never case-folded, trimmed or normalised. The empty
// identifier is a key like any other ("name:"), not the zero key, so a login
// that submitted nothing is still counted.
func IdentifierKey(identifier string) AttemptKey {
	return AttemptKey{kind: identifierKey, value: identifier}
}

// ParseAttemptKey reverses AttemptKey.String. It reports false, with the zero
// key, for text that is neither kind: a bare identifier with no prefix, the
// empty string, an unknown or differently cased prefix, and AccountKeyPrefix
// with no user identifier after it, which would otherwise be one key shared by
// every account whose identifier was lost.
func ParseAttemptKey(text string) (AttemptKey, bool) {
	if id, ok := strings.CutPrefix(text, AccountKeyPrefix); ok {
		if id == "" {
			return AttemptKey{}, false
		}

		return AttemptKey{kind: accountKey, value: id}, true
	}
	if identifier, ok := strings.CutPrefix(text, IdentifierKeyPrefix); ok {
		return AttemptKey{kind: identifierKey, value: identifier}, true
	}

	return AttemptKey{}, false
}

// Account reports the user identifier k names, and whether k names an account.
func (k AttemptKey) Account() (identity.UserID, bool) {
	if k.kind != accountKey {
		return "", false
	}

	return identity.UserID(k.value), true
}

// Identifier reports the identifier k names, exactly as it was given, and
// whether k names an identifier. The empty identifier is reported with true.
func (k AttemptKey) Identifier() (string, bool) {
	if k.kind != identifierKey {
		return "", false
	}

	return k.value, true
}

// IsZero reports whether k is no key.
func (k AttemptKey) IsZero() bool { return k.kind == noKey }

// String is the key's text, as attempt stores keep it: AccountKeyPrefix
// followed by the user identifier, or IdentifierKeyPrefix followed by the
// identifier as given. The zero key's text is empty, which ParseAttemptKey
// does not accept.
func (k AttemptKey) String() string {
	switch k.kind {
	case accountKey:
		return AccountKeyPrefix + k.value
	case identifierKey:
		return IdentifierKeyPrefix + k.value
	default:
		return ""
	}
}

// AttemptKey is the key the lockout judges this attempt under: the account's
// key when Account is set, else the identifier key of Username, the empty
// username included. The component that records the attempt's failure calls
// it too, so a failure is recorded under the key it is judged under.
func (in Input) AttemptKey() AttemptKey {
	if in.Account != "" {
		return AccountKey(in.Account)
	}

	return IdentifierKey(in.Username)
}
