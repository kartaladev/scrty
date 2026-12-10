package password

import (
	"crypto/sha256"
	"sync"

	"golang.org/x/text/unicode/norm"
)

// maxRawOnlyRemembered bounds how many raw-form-only matches the wrapper keeps
// for NeedsUpgrade. An entry is dropped when NeedsUpgrade reads it, so the
// bound is reached only if callers match and never ask.
const maxRawOnlyRemembered = 1024

// WithNFC wraps enc so passwords are hashed in Unicode Normalization Form C.
//
// The default, without this wrapper, is to hash the bytes exactly as given, so
// "café" typed as one code point and as "e" plus a combining accent are two
// different passwords. Wrapping opts in to treating them as one, as NIST
// SP 800-63B-4 recommends.
//
//   - Encode hashes the NFC form of the input.
//   - Match derives both the NFC form and the input as given, and reports a
//     match if either matches, so a hash stored before the opt-in still
//     verifies. A match and a mismatch both run two derivations, which keeps
//     the equal-cost property of a login.
//   - NeedsUpgrade reports true for a hash that only the as-given form
//     matched, so the next rehash stores the NFC form. The wrapper remembers
//     such hashes, a bounded number of them, from the Match that found them.
//     Everything else is the wrapped encoder's answer.
//
// The cost is the price of the opt-in: every Match costs twice what enc's
// does, so size the verification slots and memory for double. Input that is
// not valid UTF-8 is left as it is by normalization and does not panic. A nil
// enc is a wiring mistake and panics at construction.
func WithNFC(enc Encoder) Encoder {
	if enc == nil {
		panic("password: WithNFC: encoder is nil")
	}

	return &nfcEncoder{Encoder: enc, rawOnly: make(map[[32]byte]struct{})}
}

type nfcEncoder struct {
	Encoder

	mu      sync.Mutex
	rawOnly map[[32]byte]struct{}
}

// Encode hashes the NFC form of input.
func (n *nfcEncoder) Encode(input string) ([]byte, error) {
	return n.Encoder.Encode(norm.NFC.String(input))
}

// Match derives both forms, always, and reports whether either matched.
func (n *nfcEncoder) Match(input string, encoded []byte) bool {
	composed := n.Encoder.Match(norm.NFC.String(input), encoded)
	asGiven := n.Encoder.Match(input, encoded)

	if asGiven && !composed {
		n.remember(encoded)
	}

	return composed || asGiven
}

// NeedsUpgrade reports true for a hash a prior Match found only in its as-given
// form, and otherwise the wrapped encoder's answer.
func (n *nfcEncoder) NeedsUpgrade(encoded []byte) bool {
	if n.recall(encoded) {
		return true
	}

	return n.Encoder.NeedsUpgrade(encoded)
}

func (n *nfcEncoder) remember(encoded []byte) {
	key := sha256.Sum256(encoded)

	n.mu.Lock()
	defer n.mu.Unlock()

	if len(n.rawOnly) >= maxRawOnlyRemembered {
		for k := range n.rawOnly {
			delete(n.rawOnly, k)

			break
		}
	}

	n.rawOnly[key] = struct{}{}
}

// recall reports whether encoded was remembered, and forgets it.
func (n *nfcEncoder) recall(encoded []byte) bool {
	key := sha256.Sum256(encoded)

	n.mu.Lock()
	defer n.mu.Unlock()

	_, ok := n.rawOnly[key]
	delete(n.rawOnly, key)

	return ok
}
