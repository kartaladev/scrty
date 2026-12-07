package httpsec

import (
	"log/slog"
	"slices"
	"strings"
)

// acceptedRequests is the set of requests the chain itself answers, read from
// its endpoint inventory (Chain.Endpoints): what a confined session reference
// is always accepted on.
//
// A request belongs to it when its decoded path is an endpoint's, compared as
// the built-ins compare it: exactly, with a path parameter standing for one
// non-empty segment and a subtree for its path and everything beneath it,
// except that a template endpoint's path is compared as sent (percent-encoded),
// each of its parameters one non-empty segment holding no encoded slash; and
// when its method is one that endpoint lists, or the endpoint answers every
// other method 405 itself (OtherMethodsRefused). HEAD counts only where it is
// listed. A spelling no built-in answers, such as "//sessions" or a trailing
// slash, is not in it, and neither is another method on the path of a
// built-in that passes it on to the consumer's handler
// (OtherMethodsPassThrough): HEAD on a GET-only one included.
//
// It is built once, during the chain's wiring, and read concurrently after;
// match allocates nothing.
type acceptedRequests struct {
	// exact holds the exact endpoints' methods by path.
	exact map[string]acceptedMethods

	// prefixed holds the segment and subtree endpoints.
	prefixed []prefixedEndpoint

	// templates holds the template endpoints, matched against the escaped path.
	templates []acceptedTemplate
}

// acceptedTemplate is a template endpoint: its resolved path of literal
// segments and {name} parameters, and the methods it is accepted in.
type acceptedTemplate struct {
	path    string
	methods acceptedMethods
}

// prefixedEndpoint is a segment or subtree endpoint: the path every request
// it answers starts with, held with its trailing slash so matching need not
// build it.
type prefixedEndpoint struct {
	base, baseSlash string
	subtree         bool
	methods         acceptedMethods
}

// acceptedMethods is the methods a confined reference is accepted in on one
// path: every method when an endpoint there answers the others 405 itself,
// else the ones the endpoints there list, exactly.
type acceptedMethods struct {
	any    bool
	listed []string
}

// with is m widened by endpoint e's methods.
func (m acceptedMethods) with(e Endpoint) acceptedMethods {
	if e.OtherMethods == OtherMethodsRefused {
		m.any = true
	}

	for _, method := range e.Methods {
		if !slices.Contains(m.listed, method) {
			m.listed = append(m.listed, method)
		}
	}

	return m
}

// has reports whether a request in method is accepted.
func (m acceptedMethods) has(method string) bool {
	return m.any || slices.Contains(m.listed, method)
}

// newAcceptedRequests builds the set from eps, which the chain has validated:
// each has methods, a path and a match kind.
func newAcceptedRequests(eps []Endpoint) acceptedRequests {
	a := acceptedRequests{exact: make(map[string]acceptedMethods)}

	for _, e := range eps {
		claim := claimOf(e)

		switch claim.match {
		case MatchExact:
			a.exact[claim.base] = a.exact[claim.base].with(e)
		case MatchSegment, MatchSubtree:
			a.prefixed = append(a.prefixed, prefixedEndpoint{
				base:      claim.base,
				baseSlash: claim.base + "/",
				subtree:   claim.match == MatchSubtree,
				methods:   acceptedMethods{}.with(e),
			})
		case MatchTemplate:
			a.templates = append(a.templates, acceptedTemplate{path: claim.base, methods: acceptedMethods{}.with(e)})
		}
	}

	return a
}

// match reports whether a request in method to path is one the chain answers.
// path is the decoded path, which exact, segment and subtree endpoints
// compare; escaped is the path as sent (Request.EscapedPath), which template
// endpoints compare, as dispatch does, so a value with an encoded slash is not
// taken for the endpoint's.
func (a acceptedRequests) match(method, path, escaped string) bool {
	if a.exact[path].has(method) {
		return true
	}

	for _, e := range a.prefixed {
		if e.matches(path) && e.methods.has(method) {
			return true
		}
	}

	for _, e := range a.templates {
		if e.methods.has(method) && templateMatches(e.path, escaped) {
			return true
		}
	}

	return false
}

// matches reports whether path is one the endpoint answers: one non-empty
// segment beneath its base for a segment endpoint; its base or anything
// beneath it for a subtree.
func (e prefixedEndpoint) matches(path string) bool {
	if e.subtree {
		return path == e.base || strings.HasPrefix(path, e.baseSlash)
	}

	rest, ok := strings.CutPrefix(path, e.baseSlash)

	return ok && rest != "" && !strings.Contains(rest, "/")
}

// WithSessionBearerRequests confines session references: a reference then
// authenticates only on a request the chain itself answers and on a request
// matcher matches, and is refused on every other one.
//
// Default: off, so a session reference authenticates on every request, which
// is what the mode's native clients and APIs need. A deployment that hands
// references to page scripts, such as an OpenID Provider's login page
// resuming a parked authorization request, gives this option, so a script
// that steals one cannot call the rest of the application with it (RFC 6750
// section 5, RFC 9700 section 2.3).
//
// The requests the chain itself answers are its listed endpoints
// (Chain.Endpoints), at the paths they resolve to under the base path, each
// matched by its path and by one of its listed methods. HEAD counts only where
// an endpoint lists it. An endpoint that answers every other method 405 itself
// (OtherMethodsRefused), such as the signal stream or the provider's
// endpoints, is matched in every method, so its 405 stands rather than a 401.
// The path is compared as the endpoints compare it: decoded and exact, a path
// parameter standing for one non-empty segment, a subtree for its path and
// everything beneath it, except a template endpoint (MatchTemplate, such as
// "/things/{id}/archive"), which is compared on the path as the client sent
// it, so an encoded slash in a value does not match. A built-in that passes
// the methods it does not answer on to the consumer's handler
// (OtherMethodsPassThrough) does not answer such a request: GET of the
// form-login path, the consumer's own sign-in page, and HEAD of the session
// listing are refused. An endpoint the chain does not enable is not in the
// set. The consumer cannot remove a built-in from it, because each one that
// needs a session would break silently; leave an endpoint disabled instead.
//
// matcher adds the consumer's requests: AnyRequest().Not() admits none, so
// references are confined to the chain's own endpoints, and
// RequestWithPathPrefix("/api/v1") admits that API too (on fiber with its
// default settings, also "/API/V1": the built-in path matchers follow the
// app's routing, see RouteFolding). AnyRequest() admits every request, which
// is the default in effect. A consumer route that calls SwitchActiveRole with
// a session reference must be admitted here.
//
// A reference outside the accepted requests is refused with
// ErrSessionReferenceNotAccepted (401), before its source is checked, its
// shape judged, its session or user loaded, or any DPoP proof verified, so a
// live, an unknown and a malformed reference get the same answer. The refusal
// is not counted against the source (WithSessionBearerLimiter): no reference
// was judged. Requests carrying no Authorization header, another scheme, or an
// access token the chain's resource server accepted are not affected. The
// built-in endpoints a stolen fresh reference still reaches (passkey
// registration, recovery codes, ending sign-ins, revoking consents) are
// protected by binding the reference to a key with EnableDPoP.
//
// The matcher is called once per request carrying a reference the built-ins
// do not answer, never while the chain is built. It must be safe for
// concurrent use; a matcher that panics panics the request, as any consumer
// predicate in the chain does. A nil matcher is a configuration error from
// New. Given twice, the last one wins.
func WithSessionBearerRequests(matcher RequestMatcher) SessionBearerOption {
	return func(b *sessionBearer) error {
		if matcher == nil {
			return newConfigError("WithSessionBearerRequests was given a nil matcher; give " +
				"AnyRequest().Not() to confine session references to the chain's own endpoints")
		}

		b.admitted = matcher

		return nil
	}
}

// confine builds the predicate a presented reference is judged by once the
// chain's endpoints are known, and leaves it nil while confinement is off.
func (b *sessionBearer) confine(c *Chain) {
	if b.admitted == nil {
		return
	}

	builtIns := newAcceptedRequests(c.endpoints)
	admitted := b.admitted

	b.accepts = func(r Request) bool {
		return builtIns.match(r.Method(), r.Path(), r.EscapedPath()) || admitted(r)
	}
}

// reasonReferenceNotAccepted names the confinement refusal in the sampled
// refusal log.
const reasonReferenceNotAccepted = "session-reference-not-accepted"

// msgReferenceNotAccepted is the record a confinement refusal writes.
const msgReferenceNotAccepted = "httpsec: refusing a session reference on a request confinement does not accept"

// notAccepted logs a confinement refusal through the chain's sampled refusal
// log, at most one record per window. The record names the flow, the reason,
// the request's method and the first segment of its path ("api" for
// "/api/v2/profile", or "?" when the segment is not shaped like a route name,
// see firstSegment), so an operator can tell which route to admit. It never
// names the reference, a credential, or the rest of the path, which may name
// what the consumer's route serves or carry an identifier.
func (b *sessionBearer) notAccepted(ex *Exchange) {
	logSampled(ex.Context(), b.ref.sampler, b.ref.log, slog.LevelWarn, b.ref.now(),
		b.ref.flow+sampleKeySeparator+reasonReferenceNotAccepted, msgReferenceNotAccepted,
		slog.String("flow", b.ref.flow),
		slog.String("reason", reasonReferenceNotAccepted),
		slog.String("method", ex.Request.Method()),
		slog.String("segment", firstSegment(ex.Request.Path())))
}

// Bounds of the path segment a confinement refusal logs.
const (
	// maxLoggedSegment is the longest segment logged, in bytes.
	maxLoggedSegment = 32
	// maxLoggedRun is the longest run of letters and digits, without a
	// separator, a logged segment may hold.
	maxLoggedRun = 16
	// hiddenSegment is logged in place of a segment that is not shaped like a
	// route name.
	hiddenSegment = "?"
)

// firstSegment is the path's first segment as a refusal logs it: "api" for
// "/api/v2/profile". A segment is logged only when it looks like a route name,
// because one that does not may be an identifier or a token; otherwise the
// result is "?". A route-name shape is all of:
//
//   - 1 to 32 bytes;
//   - only the characters A-Z, a-z, 0-9, '.', '_' and '-';
//   - not digits only;
//   - no run of more than 16 letters and digits without a separator
//     ('.', '_' or '-'), which rules out hex strings and random tokens.
//
// So "/", "", "//x", a multi-byte segment and an oversized one all give "?".
// The check scans the segment once and does not allocate.
func firstSegment(path string) string {
	segment, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if len(segment) == 0 || len(segment) > maxLoggedSegment {
		return hiddenSegment
	}

	run, digitsOnly := 0, true

	for i := range len(segment) {
		c := segment[i]

		switch {
		case c >= '0' && c <= '9':
			run++
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
			run++
			digitsOnly = false
		case c == '.', c == '_', c == '-':
			run = 0
			digitsOnly = false
		default:
			return hiddenSegment
		}

		if run > maxLoggedRun {
			return hiddenSegment
		}
	}

	if digitsOnly {
		return hiddenSegment
	}

	return segment
}
