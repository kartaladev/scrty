package httpsec

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/kartaladev/scrty/internal/ascii"
)

// templateMatch reports whether escapedPath, a request path as the client
// sent it (Request.EscapedPath), is answered by tmpl, a resolved template path
// of literal segments and {name} parameters (MatchTemplate), and returns the
// parameter values in path order.
//
// Both paths are walked segment by segment. They match when they hold the
// same number of segments, each literal equals the request's escaped segment
// byte for byte, and each parameter's segment is non-empty and percent-decodes
// on its own. A trailing slash is an extra, empty segment and never matches.
// Matching the escaped segments keeps the operation fixed by the request's own
// segment structure: an encoded slash cannot move a parameter into a literal,
// and an encoded letter in a literal ("%61rchive") does not match it.
//
// A value is decoded once only, so "%25" gives "%" and "%252F" gives "%2F".
// One that decodes to a string holding "/" ("%2F" or "%2f") is refused with
// an error wrapping ErrMalformedRequest, since a parameter is one segment and
// may not carry another. An empty or undecodable value does not match.
//
// It allocates at most the values slice and the decoded values.
func templateMatch(tmpl, escapedPath string) (values []string, ok bool, err error) {
	ok, slash := walkTemplate(tmpl, escapedPath, true, func(raw string) bool {
		v, decodeErr := url.PathUnescape(raw)
		if decodeErr != nil {
			// walkTemplate let through only segments whose escapes are well
			// formed, which PathUnescape accepts; one it refuses stops the
			// walk as a mismatch rather than yield a value read wrongly.
			return false
		}

		values = append(values, v)

		return true
	})

	switch {
	case slash:
		return nil, false, fmt.Errorf("%w: a path parameter decodes to a value holding a slash", ErrMalformedRequest)
	case !ok:
		return nil, false, nil
	}

	return values, true, nil
}

// templateMatches reports whether templateMatch would report a match with no
// error: false for a path of another shape, an empty or undecodable value, and
// a value holding an encoded slash. It runs the same walk, collects no values
// and allocates nothing, so it suits checks run on every request.
func templateMatches(tmpl, escapedPath string) bool {
	ok, _ := walkTemplate(tmpl, escapedPath, true, nil)

	return ok
}

// refuseTemplateLookalike refuses an encoded request path that could be taken
// for one of templates, the chain's resolved template paths, in either of two
// ways. The error wraps ErrMalformedRequest.
//
// First, the path as sent has the template's shape and one of its parameters
// decodes to a value holding "/" ("/things/a%2Fb/archive" against
// "/things/{id}/archive"). That is refused whatever the method, so a template
// that passes other methods through never hands such a path to the consumer.
//
// Second, the path once decoded has the template's shape while the path as
// sent does not match it: "/things/x%2Farchive" or "/things/42/%61rchive".
// Anything judging the decoded path, a consumer's handler or router among
// them, would take such a request for the built-in's operation, which never
// answers it.
//
// Both forms are compared with one trailing slash dropped, so a router that
// ignores a trailing slash cannot read "/things/x%2Farchive/" as the
// template's shape either.
//
// When foldCase is set, as the chain sets it for a request that declares
// RouteFolding with Case, both forms compare the template's literals ignoring
// the case of the ASCII letters A to Z only, so "/THINGS/x%2Farchive" is
// refused like "/things/x%2Farchive"; dispatch and confinement still compare
// literals byte for byte.
//
// A path with no "%" is the same decoded, so it is accepted at once, without
// allocating; so is any path when templates is empty. An encoded path
// allocates its decoded copy only. The decoded path is compared by shape only
// (walkTemplate with escaped false): its parameter segments are never decoded
// a second time, so "%25%2F" decodes to "%/" once and the "%" is plain text.
// A path that does not decode is refused too, though refuseDotSegments
// refuses it first in the chain. Segment endpoints are not among templates:
// no literal follows their segment for an encoded slash to reach.
func refuseTemplateLookalike(templates []string, escapedPath string, foldCase bool) error {
	if len(templates) == 0 || strings.IndexByte(escapedPath, '%') < 0 {
		return nil
	}

	decoded, err := url.PathUnescape(escapedPath)
	if err != nil {
		// refuseDotSegments refuses such a path before this runs in the
		// chain; refusing it here too keeps the check safe on its own.
		return fmt.Errorf("%w: the path does not decode", ErrMalformedRequest)
	}

	escapedPath = strings.TrimSuffix(escapedPath, "/")
	decoded = strings.TrimSuffix(decoded, "/")

	for _, tmpl := range templates {
		matches, slash := walkTemplateFold(tmpl, escapedPath, true, foldCase, nil)
		if slash {
			return fmt.Errorf("%w: a path parameter decodes to a value holding a slash", ErrMalformedRequest)
		}

		if shape, _ := walkTemplateFold(tmpl, decoded, false, foldCase, nil); shape && !matches {
			return fmt.Errorf("%w: the decoded path has the shape of a built-in endpoint the path as sent does not match",
				ErrMalformedRequest)
		}
	}

	return nil
}

// walkTemplate walks tmpl and path together, segment by segment, in place:
// it never splits either path into a slice. It reports whether every segment
// matches (ok) and, for an escaped path whose segments otherwise all match,
// whether a parameter's segment holds an encoded slash (slash). When slash is
// true ok is false, so no caller can take such a path for a match. A path of
// another shape reports neither, whatever its segments hold.
//
// Literal segments must be equal byte for byte. A parameter segment must be
// non-empty. When escaped is true it must also hold only well-formed escapes
// ("%" and two hex digits), and one holding an encoded slash sets slash.
// When escaped is false the path is already decoded: a parameter segment is
// taken as it is and never decoded again, so a decoded "%" or "%2F" is plain
// text there.
//
// visit, when non-nil, is called with each parameter's raw segment in path
// order, once the segment has passed those checks and while no encoded slash
// has been seen; returning false stops the walk as a mismatch. With visit nil
// the walk allocates nothing.
func walkTemplate(tmpl, path string, escaped bool, visit func(raw string) bool) (ok, slash bool) {
	return walkTemplateFold(tmpl, path, escaped, false, visit)
}

// walkTemplateFold is walkTemplate with literal segments compared ignoring
// the case of the ASCII letters A to Z, and only those, when foldCase is set
// (ascii.EqualFold). Parameter segments are judged the same either way. Only
// the backstop (refuseTemplateLookalike) folds; it allocates no more than
// walkTemplate.
func walkTemplateFold(tmpl, path string, escaped, foldCase bool, visit func(raw string) bool) (ok, slash bool) {
	t, tok := strings.CutPrefix(tmpl, "/")
	p, pok := strings.CutPrefix(path, "/")

	if !tok || !pok {
		return false, false
	}

	for {
		tseg, trest, tmore := strings.Cut(t, "/")
		pseg, prest, pmore := strings.Cut(p, "/")

		if isTemplateParam(tseg) {
			if pseg == "" {
				return false, false
			}

			if escaped {
				wellFormed, encodedSlash := scanEscapes(pseg)
				if !wellFormed {
					return false, false
				}

				// Judged only once the whole path is known to have the
				// template's shape: an encoded slash in a request with another
				// shape is that shape's mismatch, not this template's value.
				slash = slash || encodedSlash
			}

			if !slash && visit != nil && !visit(pseg) {
				return false, false
			}
		} else if !literalEqual(tseg, pseg, foldCase) {
			return false, false
		}

		// One path ends where the other goes on: their segment counts differ.
		if tmore != pmore {
			return false, false
		}

		if !tmore {
			return !slash, slash
		}

		t, p = trest, prest
	}
}

// literalEqual reports whether a template literal and a path segment are
// equal: byte for byte, or, when foldCase is set, with only the ASCII letters
// A to Z folded.
func literalEqual(literal, seg string, foldCase bool) bool {
	if foldCase {
		return ascii.EqualFold(literal, seg)
	}

	return literal == seg
}

// isTemplateParam reports whether seg is a {name} parameter segment. The
// declaration check (wellFormedTemplate) already holds every template to
// segments that are either a literal or exactly one parameter.
func isTemplateParam(seg string) bool {
	return len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}'
}

// scanEscapes reports whether every "%" in seg starts a well-formed escape of
// two hex digits, as url.PathUnescape requires, and whether one of them
// encodes a slash ("%2F" or "%2f"). Escapes are read in order, so the "2F" in
// "%252F" is part of "%25" and not an encoded slash. It allocates nothing.
func scanEscapes(seg string) (wellFormed, encodedSlash bool) {
	for i := 0; i < len(seg); i++ {
		if seg[i] != '%' {
			continue
		}

		if i+2 >= len(seg) || !isHexDigit(seg[i+1]) || !isHexDigit(seg[i+2]) {
			return false, false
		}

		if seg[i+1] == '2' && (seg[i+2] == 'F' || seg[i+2] == 'f') {
			encodedSlash = true
		}

		i += 2
	}

	return true, encodedSlash
}

// isHexDigit reports whether c is an ASCII hex digit, in either case.
func isHexDigit(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// templatePaths returns the path of every template endpoint among eps, in
// their order, and nil when there is none. Segment endpoints are left out
// (refuseTemplateLookalike).
func templatePaths(eps []Endpoint) []string {
	var out []string

	for _, e := range eps {
		if e.Match == MatchTemplate {
			out = append(out, e.Path)
		}
	}

	return out
}
