// Package ascii holds the string helpers that treat only the ASCII letters
// and whitespace specially.
//
// Security names (schemes, hosts, methods, paths, scopes) must compare the way
// their specifications say, which is ASCII case only. The standard library's
// strings.ToLower, strings.EqualFold and strings.TrimSpace apply Unicode
// rules: they fold U+212A (the Kelvin sign) to "k", U+017F (long s) to "s" and
// U+0130 to "i", and they trim U+00A0, so a look-alike spelling would equal a
// name that was never declared. Every helper here works on bytes and changes
// only 'A' to 'Z' and 'a' to 'z', or the six ASCII whitespace bytes.
//
// Working on bytes is safe on UTF-8 input: the bytes rewritten are all below
// 0x80, and those never occur inside a multi-byte sequence, so every
// non-ASCII character passes through intact.
package ascii

import "strings"

// space is the whitespace TrimSpace strips.
const space = " \t\n\v\f\r"

// ToLower returns s with the letters A-Z folded to a-z and every other byte
// unchanged. It returns s itself when there is nothing to fold.
func ToLower(s string) string {
	return flipCase(s, 'A', 'Z')
}

// ToUpper returns s with the letters a-z folded to A-Z and every other byte
// unchanged. It returns s itself when there is nothing to fold.
func ToUpper(s string) string {
	return flipCase(s, 'a', 'z')
}

// flipCase flips the case bit (0x20) of every byte in [lo, hi], an ASCII
// letter range, allocating only once a byte in range is found.
func flipCase(s string, lo, hi byte) string {
	for i := range len(s) {
		if s[i] < lo || s[i] > hi {
			continue
		}

		b := []byte(s)
		for j := i; j < len(b); j++ {
			if b[j] >= lo && b[j] <= hi {
				b[j] ^= 0x20
			}
		}

		return string(b)
	}

	return s
}

// EqualFold reports whether a and b are equal when only the letters A-Z are
// folded to a-z. Every other byte, including every byte of a multi-byte UTF-8
// sequence, must match exactly, so the Kelvin sign never equals "k" and the
// long s never equals "s", as they do under strings.EqualFold.
func EqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range len(a) {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}

	return true
}

// EqualFoldBytes is EqualFold for a byte slice against a string, for a
// header name read from a framework's buffer: it compares without converting
// a to a string, so it allocates nothing.
func EqualFoldBytes(a []byte, b string) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range len(a) {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}

	return true
}

// TrimSpace strips leading and trailing ASCII whitespace (space, tab,
// newline, vertical tab, form feed, carriage return) from s. Unlike
// strings.TrimSpace it leaves U+00A0 and every other Unicode space in place.
func TrimSpace(s string) string {
	return strings.Trim(s, space)
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}

	return c
}

// HasPrefixFold reports whether s begins with prefix when only the letters
// A-Z are folded to a-z, under the same rule as EqualFold. It allocates
// nothing.
func HasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && EqualFold(s[:len(prefix)], prefix)
}

// NormaliseHost returns a request host (a Host header or :authority value) in
// the form a router compares: the letters A-Z folded to a-z and every trailing
// dot removed from the name, before any port. The port is kept as it is, and
// a bracketed IPv6 literal, its zone included, is folded like a name. This is
// the case folding RFC 3986 section 6.2.2.1 recommends for the host. The
// trailing dots are removed so the rules and a host router that ignores them,
// such as fiber's Domain, agree on the host; RFC 3986 does not ask for that.
//
// host is returned unchanged when it is empty and when it holds any non-ASCII
// byte (such a host matches no ASCII rule and must reach the router as sent).
// A name made only of dots names no host and keeps its dots, so it is never
// emptied; a bracket left unclosed is folded and nothing is removed. The
// result is a fixed point: NormaliseHost(NormaliseHost(h)) equals
// NormaliseHost(h) for every h, so chains nested in one another agree on the
// host. It returns host itself, without allocating, when there is nothing to
// change.
func NormaliseHost(host string) string {
	for i := range len(host) {
		if host[i] >= 0x80 {
			return host
		}
	}

	name, port, ok := splitHostPort(host)
	if !ok {
		return ToLower(host)
	}

	trimmed := strings.TrimRight(name, ".")
	if trimmed == "" || len(trimmed) == len(name) {
		return ToLower(host)
	}

	return ToLower(trimmed + port)
}

// splitHostPort splits host into its name and its port, the port with its
// leading colon. A bracketed IPv6 literal is the name up to its closing
// bracket, and ok is false when that bracket is missing; an unbracketed value
// with two or more colons is a bare IPv6 address and has no port.
func splitHostPort(host string) (name, port string, ok bool) {
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return "", "", false
		}

		return host[:end+1], host[end+1:], true
	}

	i := strings.LastIndexByte(host, ':')
	if i < 0 || strings.IndexByte(host[:i], ':') >= 0 {
		return host, "", true
	}

	return host[:i], host[i:], true
}
