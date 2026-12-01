package httpsec

import (
	"net/http"
	"slices"
	"strings"
)

// RequestMatcher reports whether a Request is one a rule, or another matcher,
// applies to. It is a plain function, so a consumer writes its own predicate
// as a function literal and converts it, and it is assignable to the Match
// field of authorize.Rule[Request] without a wrapper.
//
// The constructors and combinators in this package panic with an error
// wrapping ErrConfig when they are given a wiring mistake, such as a nil
// matcher or an invalid argument. They do so when the matcher is built, at
// startup, and never later when a request is matched. A matcher that was
// built is safe to call concurrently provided the predicates it was built
// from are.
//
// The matchers in this package read only the request's method, path, host,
// scheme and headers. A consumer predicate that reads the body makes the
// request buffer it, and a predicate that panics propagates that panic: the
// combinators add no recovery.
type RequestMatcher func(r Request) bool

// AnyRequest returns a matcher that accepts every request. It is the match of
// a trailing catch-all rule, such as one that permits whatever no earlier rule
// covered.
func AnyRequest() RequestMatcher { return func(Request) bool { return true } }

// And returns a matcher that accepts a request when both m and other do.
// It evaluates m first and does not call other when m refuses, so the order
// is observable to a predicate with side effects.
//
// And panics with an error wrapping ErrConfig when m or other is nil. The
// operands are captured: reassigning a variable that held one afterwards does
// not change the returned matcher.
func (m RequestMatcher) And(other RequestMatcher) RequestMatcher {
	if m == nil || other == nil {
		panic(newConfigError("RequestMatcher.And was given a nil matcher, as receiver or operand; supply both"))
	}

	return func(r Request) bool { return m(r) && other(r) }
}

// Or returns a matcher that accepts a request when m or other does.
// It evaluates m first and does not call other when m accepts, so the order
// is observable to a predicate with side effects.
//
// Or panics with an error wrapping ErrConfig when m or other is nil. The
// operands are captured: reassigning a variable that held one afterwards does
// not change the returned matcher.
func (m RequestMatcher) Or(other RequestMatcher) RequestMatcher {
	if m == nil || other == nil {
		panic(newConfigError("RequestMatcher.Or was given a nil matcher, as receiver or operand; supply both"))
	}

	return func(r Request) bool { return m(r) || other(r) }
}

// Not returns a matcher that accepts exactly the requests m refuses.
//
// Not panics with an error wrapping ErrConfig when m is nil.
func (m RequestMatcher) Not() RequestMatcher {
	if m == nil {
		panic(newConfigError("RequestMatcher.Not was given a nil matcher as receiver; supply one"))
	}

	return func(r Request) bool { return !m(r) }
}

// RequestWithMethod returns a matcher that accepts a request whose method is
// exactly one of methods, compared byte for byte: method names are
// case-sensitive, so "post" does not match POST. When GET is among methods,
// HEAD also matches, because routers such as net/http's ServeMux answer HEAD
// from a GET route and a rule written for GET must cover what the router
// serves. A consumer who needs GET without HEAD writes its own predicate,
// such as func(r Request) bool { return r.Method() == http.MethodGet }.
//
// The names are copied, so changing the caller's slice afterwards does not
// change the matcher.
//
// RequestWithMethod panics with an error wrapping ErrConfig when it is given
// no method, or a name that is empty or not an HTTP token (RFC 9110 §5.6.2).
func RequestWithMethod(methods ...string) RequestMatcher {
	if len(methods) == 0 {
		panic(newConfigError("RequestWithMethod was given no method; name at least one"))
	}

	for _, m := range methods {
		if !isHeaderToken(m) {
			panic(newConfigError("RequestWithMethod was given the method %q, which is not an HTTP token", m))
		}
	}

	names := slices.Clone(methods)
	coversHead := slices.Contains(names, http.MethodGet)

	return func(r Request) bool {
		method := r.Method()

		return slices.Contains(names, method) || (coversHead && method == http.MethodHead)
	}
}

// checkPathArg panics with an error wrapping ErrConfig, naming fn and arg,
// when arg cannot be a path matcher's argument: it is empty, it does not start
// with "/", or it holds a "." or ".." segment. Such a segment could never
// match, because the chain refuses a request path that holds one.
func checkPathArg(fn, arg string) {
	switch {
	case arg == "":
		panic(newConfigError("%s was given an empty path; write it from the root, such as \"/api\"", fn))
	case arg[0] != '/':
		panic(newConfigError("%s was given the relative path %q; write it from the root, starting with \"/\"", fn, arg))
	case hasDotSegment(arg):
		panic(newConfigError("%s was given the path %q, which holds a \".\" or \"..\" segment and could never match", fn, arg))
	}
}

// RequestWithPath returns a matcher that accepts a request whose decoded path,
// Request.Path, is exactly path. The comparison is byte for byte and
// case-sensitive, and a trailing slash is significant: "/orders" matches
// neither "/orders/" nor "/orders/1". Write path decoded ("/café", not
// "/caf%C3%A9"); a request for "/ad%6Din" is judged as "/admin".
//
// Routers differ from this in places. An encoded slash ("%2F") decodes to a
// separator here, and some frameworks route letter case or a trailing slash
// to the same handler. A rule that protects routes should therefore select
// them with RequestWithPathPrefix or a "**" pattern rather than one exact
// path. A consumer who needs another comparison, such as a case-insensitive
// one or one on Request.EscapedPath, writes its own predicate.
//
// RequestWithPath panics with an error wrapping ErrConfig when path is empty,
// does not start with "/", or holds a "." or ".." segment.
func RequestWithPath(path string) RequestMatcher {
	checkPathArg("RequestWithPath", path)

	return func(r Request) bool { return r.Path() == path }
}

// RequestWithPathPrefix returns a matcher that accepts a request whose decoded
// path, Request.Path, is prefix or lies under it, comparing whole segments:
// "/api" matches "/api", "/api/" and "/api/orders", and not "/apix". A
// trailing slash on prefix changes nothing, so "/api" and "/api/" match the
// same requests, and "/" matches every request. The comparison is
// case-sensitive, like RequestWithPath's.
//
// RequestWithPathPrefix panics with an error wrapping ErrConfig when prefix
// is empty, does not start with "/", or holds a "." or ".." segment.
func RequestWithPathPrefix(prefix string) RequestMatcher {
	checkPathArg("RequestWithPathPrefix", prefix)

	base := strings.TrimRight(prefix, "/")
	if base == "" {
		return AnyRequest()
	}

	under := base + "/"

	return func(r Request) bool {
		p := r.Path()

		return p == base || strings.HasPrefix(p, under)
	}
}

// RequestWithPathPattern returns a matcher that accepts a request whose decoded
// path, Request.Path, matches pattern segment by segment. Each segment of
// pattern is one of:
//
//   - a literal, which matches only itself, case-sensitively;
//   - "*", which matches exactly one non-empty segment;
//   - "**", which matches zero or more segments of any content.
//
// So "/users/*/orders" matches "/users/42/orders" but not
// "/users/42/7/orders", and "/api/**" matches "/api", "/api/a" and
// "/api/a/b/". A trailing slash is significant: "/api/" matches only "/api/".
// A wildcard is always a whole segment; a consumer who needs a partial-segment
// or regular-expression match writes its own predicate with path.Match or
// regexp.
//
// Matching walks the path in place, allocates nothing and does not recurse:
// its cost is at most proportional to the number of path segments times the
// number of pattern segments, whatever the pattern holds.
//
// RequestWithPathPattern panics with an error wrapping ErrConfig when pattern
// is empty, does not start with "/", holds a "." or ".." segment, holds an
// empty segment anywhere but at the end ("/a//b"), or holds "*" inside a
// segment ("/files/*.pdf", "/a/***").
func RequestWithPathPattern(pattern string) RequestMatcher {
	const fn = "RequestWithPathPattern"

	checkPathArg(fn, pattern)

	raw := strings.Split(pattern[1:], "/")
	segs := make([]patternSegment, 0, len(raw))

	for i, lit := range raw {
		switch {
		case lit == "" && i < len(raw)-1:
			panic(newConfigError("%s was given the pattern %q, which holds an empty segment", fn, pattern))
		case lit == "**":
			if len(segs) > 0 && segs[len(segs)-1].kind == segmentAny {
				continue // consecutive "**" match what one does
			}

			segs = append(segs, patternSegment{kind: segmentAny})
		case lit == "*":
			segs = append(segs, patternSegment{kind: segmentOne})
		case strings.Contains(lit, "*"):
			panic(newConfigError("%s was given the pattern %q, whose segment %q is not a whole-segment \"*\" or \"**\"", fn, pattern, lit))
		default:
			segs = append(segs, patternSegment{kind: segmentLiteral, literal: lit})
		}
	}

	return func(r Request) bool { return matchSegments(segs, r.Path()) }
}

// segmentKind is what one segment of a path pattern matches.
type segmentKind uint8

const (
	segmentLiteral segmentKind = iota // the literal text, exactly
	segmentOne                        // "*": one non-empty segment
	segmentAny                        // "**": zero or more segments
)

// patternSegment is one parsed segment of a path pattern.
type patternSegment struct {
	kind    segmentKind
	literal string
}

// matches reports whether a segmentLiteral or segmentOne segment accepts the
// path segment seg. segmentAny is handled by the walk in matchSegments.
func (s patternSegment) matches(seg string) bool {
	if s.kind == segmentOne {
		return seg != ""
	}

	return seg == s.literal
}

// nextSegment returns the path segment of rest that starts at index at, and
// the index where the following one starts. Past the last segment, the
// returned index is len(rest)+1, so a walk ends when at > len(rest).
func nextSegment(rest string, at int) (seg string, next int) {
	if end := strings.IndexByte(rest[at:], '/'); end >= 0 {
		return rest[at : at+end], at + end + 1
	}

	return rest[at:], len(rest) + 1
}

// matchSegments reports whether path matches segs. It is the single-backtrack
// wildcard walk over segments: on a mismatch it returns to the most recent
// "**" and lets it absorb one more path segment. An earlier "**" never needs
// revisiting, because the later one can absorb whatever the earlier would
// have. Each backtrack advances that "**" by one segment, so the walk does at
// most (path segments) × (pattern segments) steps, without recursion and
// without allocating. A path that is not absolute matches no pattern.
func matchSegments(segs []patternSegment, path string) bool {
	if path == "" || path[0] != '/' {
		return false
	}

	rest := path[1:]
	pi, si := 0, 0
	starPi, starSi := -1, 0

	for si <= len(rest) {
		if pi < len(segs) {
			if segs[pi].kind == segmentAny {
				starPi, starSi = pi, si
				pi++

				continue
			}

			if seg, next := nextSegment(rest, si); segs[pi].matches(seg) {
				pi++
				si = next

				continue
			}
		}

		if starPi < 0 {
			return false
		}

		_, starSi = nextSegment(rest, starSi)
		pi, si = starPi+1, starSi
	}

	for pi < len(segs) && segs[pi].kind == segmentAny {
		pi++
	}

	return pi == len(segs)
}
