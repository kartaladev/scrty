// Package jose holds the encoding checks shared by every reader of compact
// JOSE serialisations in this module.
//
// RFC 7515 encodes each segment of a compact serialisation as base64url with
// the padding removed. A lenient decoder also reads padding, the standard
// alphabet, surrounding space and a last character whose unused low bits are
// set, so one signed message has many spellings that decode to the same
// bytes. A reader that keys anything on the presented string — revocation,
// replay, rate limits — needs exactly one, which is what the checks here hold
// a segment to.
package jose

// CanonicalSegment reports whether seg is the one encoding RFC 4648 §5 and
// RFC 7515 §2 give its bytes: the URL alphabet only, no padding, no
// whitespace, a length that is not 1 mod 4, and every unused bit of the last
// character zero (the low 4 bits at length 2 mod 4, the low 2 bits at
// length 3 mod 4; RFC 4648 §3.5).
//
// The empty string is canonical: it is the encoding of zero bytes. A caller
// that requires a non-empty segment checks that itself.
//
// It reads bytes and allocates nothing, so it can run on unauthenticated
// input before anything is decoded; every byte of a multi-byte rune fails it.
func CanonicalSegment(seg string) bool {
	last := byte(0)
	for i := range len(seg) {
		v, ok := sextet(seg[i])
		if !ok {
			return false
		}
		last = v
	}

	switch len(seg) % 4 {
	case 1:
		// Six bits cannot end a byte: no byte string encodes to this length.
		return false
	case 2:
		// Twelve bits carry one byte; the last character's low 4 are unused.
		return last&0x0f == 0
	case 3:
		// Eighteen bits carry two bytes; the last character's low 2 are unused.
		return last&0x03 == 0
	default:
		return true
	}
}

// sextet returns the 6-bit value of a base64url alphabet character.
func sextet(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return c - 'a' + 26, true
	case c >= '0' && c <= '9':
		return c - '0' + 52, true
	case c == '-':
		return 62, true
	case c == '_':
		return 63, true
	default:
		return 0, false
	}
}
