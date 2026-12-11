package oidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

// BindingKind names what a handoff code is bound to, and so which proof its
// redemption must present. The zero value binds nothing, and Issue refuses it.
type BindingKind uint8

const (
	// BindingCookie binds a code to a random binder the callback sets in a
	// cookie of the browser that started the login. The redemption presents
	// that cookie's value as BindingProof.Cookie.
	BindingCookie BindingKind = iota + 1

	// BindingVerifier binds a code to a verifier the client chose before the
	// login started and sent only as its S256 challenge, for a client that
	// holds no first-party cookie. The redemption presents the verifier as
	// BindingProof.Verifier.
	BindingVerifier
)

// The bounds RFC 7636 §4.1 puts on a code verifier, which a handoff verifier
// follows.
const (
	minHandoffVerifierLen = 43
	maxHandoffVerifierLen = 128
)

// handoffChallengeLen is the length of an S256 challenge: a SHA-256 digest,
// base64url-encoded without padding.
var handoffChallengeLen = base64.RawURLEncoding.EncodedLen(sha256.Size)

// HandoffBinding is what a handoff code is bound to, as its record holds it.
//
// Digest is SHA-256 of the cookie binder for BindingCookie, and the decoded
// S256 challenge, itself SHA-256 of the verifier, for BindingVerifier. The
// record never holds the binder or the verifier. Build one with CookieBinding
// or VerifierBinding; Issue refuses a binding of any other kind or a digest
// that is not 32 bytes.
type HandoffBinding struct {
	Kind   BindingKind
	Digest []byte
}

// Valid reports whether b binds a code: BindingCookie or BindingVerifier, and
// a digest of exactly 32 bytes (SHA-256). It is the one rule Issue, Redeem and
// every HandoffStore apply: a store refuses to insert a record whose binding
// is not Valid with ErrHandoffUnbound and stores nothing, and a record read
// back with a binding that is not Valid is refused at redemption.
func (b HandoffBinding) Valid() bool {
	return (b.Kind == BindingCookie || b.Kind == BindingVerifier) && len(b.Digest) == sha256.Size
}

// CookieBinding returns the binding of a code to binder, the value the
// callback sets in the binding cookie. Only its SHA-256 digest is kept.
//
// An empty binder binds nothing: it returns the zero binding, which Issue
// refuses, because the digest of an empty value would match every request
// that carries no cookie at all.
func CookieBinding(binder string) HandoffBinding {
	if binder == "" {
		return HandoffBinding{}
	}
	sum := sha256.Sum256([]byte(binder))

	return HandoffBinding{Kind: BindingCookie, Digest: sum[:]}
}

// VerifierBinding returns the binding of a code to challenge, the
// handoff_challenge a client sent at the login start:
// BASE64URL(SHA-256(verifier)) without padding, as RFC 7636 §4.2 defines S256.
//
// A challenge that is not exactly 43 characters of the base64url alphabet,
// with no padding and its unused trailing bits zero, is refused with
// ErrInvalidHandoffChallenge, and the binding returned is the zero one.
func VerifierBinding(challenge string) (HandoffBinding, error) {
	if len(challenge) != handoffChallengeLen {
		return HandoffBinding{}, ErrInvalidHandoffChallenge
	}
	digest, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(digest) != sha256.Size {
		return HandoffBinding{}, ErrInvalidHandoffChallenge
	}

	return HandoffBinding{Kind: BindingVerifier, Digest: digest}, nil
}

// BindingProof is what a redemption presents to prove a code's binding: the
// binding cookie's value, or the handoff verifier. Only the one the record's
// kind names is read; presenting a cookie binder as a verifier, or the other
// way round, proves nothing. Neither value is ever logged or stored.
type BindingProof struct {
	Cookie, Verifier string
}

// proves reports whether p proves b, comparing digests in constant time. An
// empty proof never proves anything, and a verifier outside RFC 7636's
// length and alphabet is refused before it is hashed.
func (p BindingProof) proves(b HandoffBinding) bool {
	var presented string
	switch b.Kind {
	case BindingCookie:
		presented = p.Cookie
	case BindingVerifier:
		if !wellFormedVerifier(p.Verifier) {
			return false
		}
		presented = p.Verifier
	default:
		return false
	}
	if presented == "" {
		return false
	}
	sum := sha256.Sum256([]byte(presented))

	return subtle.ConstantTimeCompare(sum[:], b.Digest) == 1
}

// wellFormedVerifier reports whether v is 43 to 128 unreserved characters,
// as RFC 7636 §4.1 requires of a code verifier.
func wellFormedVerifier(v string) bool {
	if len(v) < minHandoffVerifierLen || len(v) > maxHandoffVerifierLen {
		return false
	}
	for i := range len(v) {
		c := v[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		case c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}

	return true
}
