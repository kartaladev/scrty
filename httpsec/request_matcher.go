package httpsec

import (
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kartaladev/scrty/internal/ascii"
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
type RequestMatcher func(request Request) bool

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
// with "/", or it holds a "." or ".." segment or an empty one ("//", which
// includes a prefix ending in "//"). Such a segment could never match, because
// the chain refuses a request path that holds one. A single trailing "/" is not
// an empty segment.
func checkPathArg(fn, arg string) {
	switch {
	case arg == "":
		panic(newConfigError("%s was given an empty path; write it from the root, such as \"/api\"", fn))
	case arg[0] != '/':
		panic(newConfigError("%s was given the relative path %q; write it from the root, starting with \"/\"", fn, arg))
	case hasDotSegment(arg):
		panic(newConfigError("%s was given the path %q, which holds a \".\" or \"..\" segment and could never match", fn, arg))
	case strings.Contains(arg, "//"):
		panic(newConfigError("%s was given the path %q, which holds an empty segment (\"//\") and could never match", fn, arg))
	}
}

// RequestWithPath returns a matcher that accepts a request whose decoded path,
// Request.Path, is exactly path. By default the comparison is byte for byte
// and case-sensitive, and a trailing slash is significant: "/orders" matches
// neither "/orders/" nor "/orders/1". Write path decoded ("/café", not
// "/caf%C3%A9"); a request for "/ad%6Din" is judged as "/admin".
//
// A request that declares RouteFolding is compared the way its router routes.
// On fiber, with its default settings, the comparison ignores the case of the
// ASCII letters A to Z and every trailing slash, so "/admin" also matches
// "/ADMIN" and "/admin/", the paths fiber routes to the same handler. Only
// slashes the client wrote literally are ignored: fiber trims the raw path, so
// an encoded slash ("%2F") stays part of the last segment, and "/admin%2F"
// does not match "/admin", as fiber does not route it there. Under fiber's
// UnescapePath, which decodes before it trims (RouteFold.DecodedPath), every
// trailing slash is ignored and "/admin%2F" matches. Setting fiber's
// CaseSensitive and StrictRouting to true makes the comparison exact again. A
// consumer who needs another comparison, such as a case-insensitive one on a
// request that declares no folding, or one on Request.EscapedPath, writes its
// own predicate.
//
// Routers still differ from this in places. An encoded slash ("%2F") decodes
// to a separator here, and a router that keeps it inside one segment, as
// ServeMux and fiber do, routes it elsewhere. A rule that protects routes
// should select them with RequestWithPathPrefix or a "**" pattern rather than
// one exact path.
//
// The same divergence works in the permit direction. RequestWithPath
// ("/public/report") also matches "GET /public%2Freport", which a router that
// keeps "%2F" inside one segment, such as ServeMux or fiber, routes as one
// segment to another handler (for example "/{doc}"). A permit on exact paths
// there should be paired with a deny for what must stay protected, or with Not
// of a predicate on Request.EscapedPath containing "%2F".
//
// Folding has a permit-direction limit too. fiber folds case only to choose
// the route; the handler sees the case the client sent. A permit that names a
// resource below a ":param" or "*" route, such as RequestWithPath
// ("/files/readme.txt") in front of app.Get("/files/*", serve), therefore
// also permits "/FILES/README.TXT", and the handler is given "README.TXT",
// which can be a different object. Select such a resource with a predicate of
// your own that compares Request.Path exactly, or set CaseSensitive to true.
// The same holds for a trailing slash: RequestWithPath("/readme.txt") in front
// of app.Get("/*", serve) also permits "/readme.txt/", and the handler is
// given "readme.txt/". Use such a predicate there too, or set StrictRouting to
// true.
//
// An argument holding "?", "#" or a percent-escape matches only a path that
// decodes to exactly those bytes, since a decoded path can hold them ("%3F",
// "%25"). Write arguments decoded.
//
// RequestWithPath panics with an error wrapping ErrConfig when path is empty,
// does not start with "/", or holds a "." or ".." segment or an empty one
// ("//").
func RequestWithPath(path string) RequestMatcher {
	checkPathArg("RequestWithPath", path)

	folded := ascii.ToLower(path)
	trimmed := trimTrailingSlashes(path)
	trimmedFolded := ascii.ToLower(trimmed)

	return func(r Request) bool {
		p := r.Path()
		fold := routeFolding(r)

		want, wantFolded := path, folded
		if fold.TrailingSlash {
			p = trimFoldedTrailingSlashes(p, r, fold)
			want, wantFolded = trimmed, trimmedFolded
		}

		if fold.Case {
			return ascii.EqualFold(p, wantFolded)
		}

		return p == want
	}
}

// routeFolding reports the folding r's router declares through RouteFolding,
// and none when r does not implement it.
func routeFolding(r Request) RouteFold {
	if rf, ok := r.(RouteFolding); ok {
		return rf.FoldsRoutes()
	}

	return RouteFold{}
}

// trimTrailingSlashes returns p without its trailing slashes, every one of
// them, as a router that folds trailing slashes reads it. A path made only of
// slashes becomes "/", never "". It returns a substring of p, so it allocates
// nothing.
func trimTrailingSlashes(p string) string {
	for len(p) > 1 && p[len(p)-1] == '/' {
		p = p[:len(p)-1]
	}

	return p
}

// trimFoldedTrailingSlashes returns p, r's decoded path, without the trailing
// slashes r's router folds, as fold declares them. With fold.DecodedPath the
// router trims the decoded path, so every trailing slash goes. Otherwise it
// trims the path as sent, so only the slashes r's escaped path ends with
// literally go: an encoded slash ("%2F") is not trimmed, nor is any slash
// before it, because such a router keeps it inside the last segment and routes
// it there, and a request whose EscapedPath does not end in "/" has nothing
// trimmed, which compares it exactly. A path made only of slashes keeps one.
//
// EscapedPath is read only when p ends in a slash past the root, so a request
// with no trailing slash pays nothing for it. The result is a substring of p.
func trimFoldedTrailingSlashes(p string, r Request, fold RouteFold) string {
	if len(p) <= 1 || p[len(p)-1] != '/' {
		return p
	}

	if fold.DecodedPath {
		return trimTrailingSlashes(p)
	}

	escaped := r.EscapedPath()

	for len(p) > 1 && p[len(p)-1] == '/' && escaped != "" && escaped[len(escaped)-1] == '/' {
		p, escaped = p[:len(p)-1], escaped[:len(escaped)-1]
	}

	return p
}

// RequestWithPathPrefix returns a matcher that accepts a request whose decoded
// path, Request.Path, is prefix or lies under it, comparing whole segments:
// "/api" matches "/api", "/api/" and "/api/orders", and not "/apix". A
// trailing slash on prefix changes nothing, so "/api" and "/api/" match the
// same requests, and "/" matches every request. By default the comparison is
// case-sensitive, like RequestWithPath's. A request that declares RouteFolding
// is compared as its router routes: on fiber with its default settings the
// case of the ASCII letters A to Z is ignored, so "/admin" also selects
// "/ADMIN/users", and fiber's CaseSensitive set to true makes it exact. A
// trailing slash never changes a prefix match.
//
// As for RequestWithPath, an encoded slash ("%2F") decodes to a separator, so a
// permit under a prefix can reach a path that a router keeps as one segment
// elsewhere (ServeMux, fiber); pair a permit with a deny or with Not of a
// predicate on Request.EscapedPath containing "%2F". The permit-direction
// limit of RequestWithPath holds here too: on fiber a permit for a prefix
// above a ":param" or "*" route also permits its case variants, and the
// handler sees the client's case; use a predicate of your own that compares
// Request.Path exactly, or set CaseSensitive to true. An argument holding "?",
// "#" or a percent-escape matches only a path that decodes to exactly those
// bytes: write arguments decoded.
//
// RequestWithPathPrefix panics with an error wrapping ErrConfig when prefix
// is empty, does not start with "/", or holds a "." or ".." segment or an
// empty one: "/a//b" and "/api//" are refused, while the single trailing slash
// of "/api/" is allowed.
func RequestWithPathPrefix(prefix string) RequestMatcher {
	checkPathArg("RequestWithPathPrefix", prefix)

	base := strings.TrimRight(prefix, "/")
	if base == "" {
		return AnyRequest()
	}

	under := base + "/"
	baseFolded, underFolded := ascii.ToLower(base), ascii.ToLower(under)

	// A trailing slash on the request path already lies under the prefix, so
	// a declared trailing-slash fold changes nothing here.
	return func(r Request) bool {
		p := r.Path()

		if routeFolding(r).Case {
			return ascii.EqualFold(p, baseFolded) || ascii.HasPrefixFold(p, underFolded)
		}

		return p == base || strings.HasPrefix(p, under)
	}
}

// RequestWithPathPattern returns a matcher that accepts a request whose decoded
// path, Request.Path, matches pattern segment by segment. Each segment of
// pattern is one of:
//
//   - a literal, which matches only itself, case-sensitively unless the
//     request declares RouteFolding (see below);
//   - "*", which matches exactly one non-empty segment;
//   - "**", which matches zero or more segments of any content.
//
// So "/users/*/orders" matches "/users/42/orders" but not
// "/users/42/7/orders", and "/api/**" matches "/api", "/api/a" and
// "/api/a/b/". By default a trailing slash is significant: "/api/" matches
// only "/api/".
//
// A request that declares RouteFolding is compared as its router routes, a
// segment at a time, so "*" and "**" keep their meaning. On fiber with its
// default settings a literal ignores the case of the ASCII letters A to Z, so
// "/Admin/**" also matches "/ADMIN/users", and trailing slashes the client
// wrote literally are ignored, so "/api/" matches "/api" too. An encoded
// trailing slash ("%2F") stays part of the last segment, as fiber routes it:
// when the pattern ends in a literal it is not ignored, as for RequestWithPath,
// so "/admin/x" does not match "/admin/x%2F"; when the pattern ends in "*",
// which matches that last segment whole, every trailing slash is ignored, so
// "/admin/*" matches "/admin/x%2F", which fiber routes to "/admin/:id" with
// the id "x%2F". A pattern ending in "**" matches either way. fiber's
// CaseSensitive and StrictRouting set to true make the comparison exact. The
// permit-direction limit of RequestWithPath holds here: a permit pattern above
// a ":param" or "*" route on fiber also permits case variants and
// trailing-slash variants, so a permit for "/files/*" also permits
// "/files/a%2F", and the handler sees the path as the client sent it.
//
// A wildcard is always a whole segment; a consumer who needs a partial-segment
// or regular-expression match writes its own predicate with path.Match or
// regexp.
//
// Matching walks the path in place, allocates nothing and does not recurse:
// its cost is at most proportional to the number of path segments times the
// number of pattern segments, whatever the pattern holds.
//
// As for RequestWithPath, an encoded slash ("%2F") decodes to a separator, so a
// permit under a prefix can reach a path that a router keeps as one segment
// elsewhere (ServeMux, fiber); pair a permit with a deny or with Not of a
// predicate on Request.EscapedPath containing "%2F". An argument holding "?",
// "#" or a percent-escape matches only a path that decodes to exactly those
// bytes: write arguments decoded.
//
// RequestWithPathPattern panics with an error wrapping ErrConfig when pattern
// is empty, does not start with "/", holds a "." or ".." segment, holds an
// empty segment anywhere but at the end ("/a//b"), or holds "*" inside a
// segment ("/files/*.pdf", "/a/***").
func RequestWithPathPattern(pattern string) RequestMatcher {
	const fn = "RequestWithPathPattern"

	checkPathArg(fn, pattern)

	segs := parsePattern(fn, pattern)

	// Under a declared trailing-slash fold the request path is compared
	// without its trailing slashes, so the pattern is too.
	trimmedSegs := segs
	if trimmed := trimTrailingSlashes(pattern); trimmed != pattern {
		trimmedSegs = parsePattern(fn, trimmed)
	}

	// An encoded trailing slash ("%2F") belongs to the last segment, which a
	// router that trims the raw path keeps and routes there. A trailing "*"
	// matches that segment whole, so every trailing slash of the decoded path
	// is folded; a trailing literal is compared as RequestWithPath compares it.
	starLast := trimmedSegs[len(trimmedSegs)-1].kind == segmentOne

	return func(r Request) bool {
		p := r.Path()
		fold := routeFolding(r)

		if fold.TrailingSlash {
			if starLast {
				p = trimTrailingSlashes(p)
			} else {
				p = trimFoldedTrailingSlashes(p, r, fold)
			}

			return matchSegments(trimmedSegs, p, fold.Case)
		}

		return matchSegments(segs, p, fold.Case)
	}
}

// parsePattern parses pattern, already checked by checkPathArg, into its
// segments, with each literal also kept ASCII-lowercased for a folded match. It
// panics with an error wrapping ErrConfig, naming fn, as RequestWithPathPattern
// documents.
func parsePattern(fn, pattern string) []patternSegment {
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
			segs = append(segs, patternSegment{kind: segmentLiteral, literal: lit, folded: ascii.ToLower(lit)})
		}
	}

	return segs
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
	folded  string // literal with A-Z folded to a-z
}

// matches reports whether a segmentLiteral or segmentOne segment accepts the
// path segment seg, folding ASCII case when caseFold is set. segmentAny is
// handled by the walk in matchSegments.
func (s patternSegment) matches(seg string, caseFold bool) bool {
	switch {
	case s.kind == segmentOne:
		return seg != ""
	case caseFold:
		return ascii.EqualFold(seg, s.folded)
	default:
		return seg == s.literal
	}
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
// without allocating. A path that is not absolute matches no pattern. Under
// caseFold each literal segment is compared folding ASCII case only.
func matchSegments(segs []patternSegment, path string, caseFold bool) bool {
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

			if seg, next := nextSegment(rest, si); segs[pi].matches(seg, caseFold) {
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

// RequestWithHost returns a matcher that accepts a request whose Request.Host
// names host. The comparison ignores the case of the ASCII letters A to Z only,
// as DNS does (RFC 4343). One trailing dot on host, the rule's own argument, is
// ignored ("example.com." names "example.com"). The request's host is compared
// as the chain hands it on, and the matcher strips no dot of its own, so it
// judges the host the router sees. Every adapter (net/http, fiber, and gin)
// hands the rules a normalised host; a request built with NewHTTPRequest alone,
// outside the chain, is not normalised, and a trailing dot left on it makes the
// request match no host rule. A request whose host holds any
// non-ASCII byte matches nothing, so neither U+017F (long s) nor U+212A (the
// Kelvin sign) stands in for "s" or "k", as a Unicode case fold would let
// them, and the rule never selects a host a router routes elsewhere. It checks the port
// only when host gives one: "example.com" matches "example.com:8443", while
// "example.com:8443" matches only that port and not a request with none. A
// bracketed IPv6 address works with and without a port ("[::1]", "[::1]:8080").
// A request whose Host cannot be read as a host with an optional port matches
// nothing.
//
// The chain normalises the request's host before any rule runs: Middleware
// (net/http), the fiber adapter and the gin adapter lower-case its ASCII letters
// and remove every trailing dot. On net/http and gin the consumer's handler
// reads the same normalised host, so a router behind the chain that compares
// hosts exactly, as ServeMux does, routes the host the rules judged. On fiber
// only the rules' view changes: the handler keeps the host as fasthttp parsed
// it (lower-cased, trailing dots kept), and fiber's Domain router, which
// ignores trailing dots, routes the host the rules judged. That
// guarantee assumes the chain sits in front of the host router: a router that
// picks a handler before the chain runs (the chain mounted per route) has
// already chosen, on the host as sent.
//
// The Host header is chosen by the client unless the server, or a trusted
// proxy through EnableTrustedProxies with ForwardedHost, pins it. A rule that
// protects by host is only as strong as that pinning, and a rule that permits
// by host can be reached by any client that sends the header. A consumer who
// needs another comparison, such as a suffix match, writes its own predicate.
//
// RequestWithHost panics with an error wrapping ErrConfig when host is empty,
// is a URL or holds userinfo or a path ("/", "@"), holds whitespace or a
// control character, has no name, holds a non-ASCII character (write the
// punycode form), or has a port that is not a number or has a leading zero, or
// an unbracketed IPv6 address, or ends in more than one trailing dot (the
// request side removes every dot, so a rule with several could never be told
// from one with a single dot, and is refused as a likely typo).
func RequestWithHost(host string) RequestMatcher {
	const fn = "RequestWithHost"

	if host == "" {
		panic(newConfigError("%s was given an empty host; name one, such as \"example.com\"", fn))
	}

	if strings.ContainsAny(host, "/@") || hasControl(host) || strings.ContainsFunc(host, unicode.IsSpace) {
		panic(newConfigError("%s was given %q, which is not a host: write a bare host, with an optional port, and no scheme, userinfo, path or whitespace", fn, host))
	}

	name, port, hasPort, ok := splitHostPort(host)
	name = strings.TrimSuffix(name, ".")

	switch {
	case strings.HasSuffix(name, "."):
		panic(newConfigError("%s was given %q, which ends in more than one trailing dot; write the host with at most one, as in \"docs.example.\"", fn, host))
	case !isASCII(host):
		panic(newConfigError("%s was given %q, which holds a non-ASCII character; use the punycode form of the host name", fn, host))
	case hasPort && len(port) > 1 && port[0] == '0':
		panic(newConfigError("%s was given %q, whose port has a leading zero and could never equal a received one", fn, host))
	case !ok || name == "":
		panic(newConfigError("%s was given %q, which is not a host with an optional numeric port; bracket an IPv6 address", fn, host))
	case hasPort && !isPort(port):
		panic(newConfigError("%s was given %q, whose port is not a number from 0 to 65535", fn, host))
	}

	return func(r Request) bool {
		// The rule is ASCII, so a host holding any other byte cannot be the
		// one it names: DNS folds the case of ASCII letters only (RFC 4343),
		// and a Unicode fold would equate U+017F with "s" and U+212A with
		// "k", selecting a host the router routes elsewhere.
		got, gotPort, _, ok := splitHostPort(r.Host())
		if !ok || !isASCII(got) || !ascii.EqualFold(got, name) {
			return false
		}

		return !hasPort || gotPort == port
	}
}

// splitHostPort splits a Host value into its host, without the brackets of an
// IPv6 address, and its port. It does not allocate. ok is false when s is
// empty or malformed: an unclosed or misplaced bracket, or two or more colons
// outside brackets.
func splitHostPort(s string) (host, port string, hasPort, ok bool) {
	if s == "" {
		return "", "", false, false
	}

	if s[0] == '[' {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", false, false
		}

		host, rest := s[1:end], s[end+1:]

		switch {
		case host == "":
			return "", "", false, false
		case rest == "":
			return host, "", false, true
		case rest[0] != ':':
			return "", "", false, false
		}

		return host, rest[1:], true, true
	}

	i := strings.IndexByte(s, ':')
	if i < 0 {
		return s, "", false, true
	}

	if strings.IndexByte(s[i+1:], ':') >= 0 {
		return "", "", false, false
	}

	return s[:i], s[i+1:], true, true
}

// isASCII reports whether s holds only ASCII bytes.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}

	return true
}

// isPort reports whether p is a decimal port number, 0 to 65535.
func isPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}

	n := 0

	for _, c := range p {
		if c < '0' || c > '9' {
			return false
		}

		n = n*10 + int(c-'0')
	}

	return n <= 65535
}

// RequestWithHeader returns a matcher that accepts a request when any line of
// the header name equals value, compared byte for byte, so "Blue" does not
// match "blue". The name is case-insensitive. A line is not split at commas:
// the line "a, b" equals "a, b" and not "a". An absent header matches no
// value, the empty one included, while a header sent empty matches "".
// A consumer who needs list elements or another comparison writes its own
// predicate over Request.HeaderValues.
//
// RequestWithHeader panics with an error wrapping ErrConfig when name is not
// an HTTP token, or is Host (use RequestWithHost) or Transfer-Encoding in any
// letter case, which net/http removes from the header map and fasthttp keeps,
// or value holds a control character, a line break included, which no
// received line can hold, or starts or ends with a space or tab, which
// received lines are trimmed of.
func RequestWithHeader(name, value string) RequestMatcher {
	if !isHeaderToken(name) {
		panic(newConfigError("RequestWithHeader was given the header name %q, which is not an HTTP token", name))
	}

	switch {
	case strings.EqualFold(name, "Host"):
		panic(newConfigError("RequestWithHeader was given the header name %q: net/http removes Host from the header map while fasthttp keeps it, so use RequestWithHost", name))
	case strings.EqualFold(name, "Transfer-Encoding"):
		panic(newConfigError("RequestWithHeader was given the header name %q: net/http removes it from the header map while fasthttp keeps it, so a rule on it would differ by framework", name))
	case hasControl(value):
		panic(newConfigError("RequestWithHeader was given a value for %q that holds a control character; no received header line can", name))
	case value != strings.Trim(value, " \t"):
		panic(newConfigError("RequestWithHeader was given a value for %q with leading or trailing whitespace; received header lines are trimmed, so it could never match", name))
	}

	return func(r Request) bool { return slices.Contains(r.HeaderValues(name), value) }
}

// SecureRequest returns a matcher that accepts a request the chain resolved as
// arriving over HTTPS: Request.Secure, which is true for a TLS connection, for
// a trusted proxy's forwarded scheme (EnableTrustedProxies with
// ForwardedProto), and for a deployment declared with WithHTTPSDeployment. A
// forwarded scheme from a peer that is not trusted is ignored.
func SecureRequest() RequestMatcher { return func(r Request) bool { return r.Secure() } }
