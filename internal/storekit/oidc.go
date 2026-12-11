package storekit

import (
	"slices"

	"github.com/kartaladev/scrty/authenticate/oidc"
)

// The binding_kind values of scrty_oidc_handoffs. NULL is a row stored before
// bindings existed, which reads back unbound.
const (
	handoffBindingCookie   = "cookie"
	handoffBindingVerifier = "verifier"
)

// HandoffBindingColumns returns the binding_kind and binding_digest a handoff
// record bound to b is stored with. A binding that is not Valid is refused
// with oidc.ErrHandoffUnbound, so every durable store refuses by the same rule
// the in-memory store applies. The digest returned is a copy of b's.
func HandoffBindingColumns(b oidc.HandoffBinding) (kind string, digest []byte, err error) {
	if !b.Valid() {
		return "", nil, oidc.ErrHandoffUnbound
	}
	switch b.Kind {
	case oidc.BindingCookie:
		kind = handoffBindingCookie
	case oidc.BindingVerifier:
		kind = handoffBindingVerifier
	default:
		// Valid admits only the two kinds above.
		return "", nil, oidc.ErrHandoffUnbound
	}

	return kind, slices.Clone(b.Digest), nil
}

// HandoffBindingFromColumns returns the binding a row's binding_kind and
// binding_digest hold, with its own copy of the digest. A NULL kind (a row
// stored before bindings existed) or a kind this library never writes reads
// back as the zero binding. A digest of the wrong length is returned as it was
// stored. Neither is Valid, so redemption refuses the code rather than the
// read failing.
func HandoffBindingFromColumns(kind *string, digest []byte) oidc.HandoffBinding {
	if kind == nil {
		return oidc.HandoffBinding{}
	}
	var k oidc.BindingKind
	switch *kind {
	case handoffBindingCookie:
		k = oidc.BindingCookie
	case handoffBindingVerifier:
		k = oidc.BindingVerifier
	default:
		return oidc.HandoffBinding{}
	}

	return oidc.HandoffBinding{Kind: k, Digest: slices.Clone(digest)}
}

// NullableText returns s as a nullable text column value: nil (NULL) for the
// empty string, so an absent value is stored as NULL and reads back empty.
func NullableText(s string) *string {
	if s == "" {
		return nil
	}

	return &s
}

// TextOrEmpty returns the value of a nullable text column, empty for NULL.
func TextOrEmpty(s *string) string {
	if s == nil {
		return ""
	}

	return *s
}
