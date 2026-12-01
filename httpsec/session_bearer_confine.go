package httpsec

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"
)

// acceptedRequests is the set of requests the chain itself answers, read from
// its endpoint inventory (Chain.Endpoints): what a confined session reference
// is always accepted on.
//
// A request belongs to it when its method is one an endpoint lists, HEAD
// standing for GET, and its raw path is the endpoint's, compared as the
// built-ins compare it: exactly, with a path parameter standing for one
// non-empty segment and a subtree for its path and everything beneath it. A
// spelling no built-in answers, such as "//sessions" or a trailing slash, is
// not in it, and neither is another method on a built-in's path, which the
// built-in passes on to the consumer's handler.
//
// It is built once, during the chain's wiring, and read concurrently after;
// match allocates nothing.
type acceptedRequests struct {
	// exact holds the exact endpoints' methods by path.
	exact map[string][]string

	// prefixed holds the segment and subtree endpoints.
	prefixed []prefixedEndpoint
}

// prefixedEndpoint is a segment or subtree endpoint: the path every request
// it answers starts with, held with its trailing slash so matching need not
// build it.
type prefixedEndpoint struct {
	base, baseSlash string
	subtree         bool
	methods         []string
}

// newAcceptedRequests builds the set from eps, which the chain has validated:
// each has methods, a path and a match kind.
func newAcceptedRequests(eps []Endpoint) acceptedRequests {
	a := acceptedRequests{exact: make(map[string][]string)}

	for _, e := range eps {
		methods := acceptedMethods(e.Methods)
		claim := claimOf(e)

		switch claim.match {
		case MatchExact:
			a.exact[claim.base] = appendMissing(a.exact[claim.base], methods...)
		case MatchSegment, MatchSubtree:
			a.prefixed = append(a.prefixed, prefixedEndpoint{
				base:      claim.base,
				baseSlash: claim.base + "/",
				subtree:   claim.match == MatchSubtree,
				methods:   methods,
			})
		}
	}

	return a
}

// acceptedMethods is methods with HEAD added beside GET.
func acceptedMethods(methods []string) []string {
	out := slices.Clone(methods)
	if slices.Contains(out, http.MethodGet) {
		out = appendMissing(out, http.MethodHead)
	}

	return out
}

// appendMissing appends each of add that list does not already hold.
func appendMissing(list []string, add ...string) []string {
	for _, m := range add {
		if !slices.Contains(list, m) {
			list = append(list, m)
		}
	}

	return list
}

// match reports whether a request in method to path is one the chain answers.
func (a acceptedRequests) match(method, path string) bool {
	if slices.Contains(a.exact[path], method) {
		return true
	}

	for _, e := range a.prefixed {
		if e.matches(path) && slices.Contains(e.methods, method) {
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
// matched by its path and by one of its listed methods, HEAD standing for GET.
// The path is compared as the endpoints compare it: raw and exact, a path
// parameter standing for one non-empty segment, a subtree for its path and
// everything beneath it. A built-in passes the methods it does not answer on
// to the consumer's handler, and such a request is not one the chain answers:
// GET of the form-login path, the consumer's own sign-in page, is refused. An
// endpoint the chain does not enable is not in the set. The consumer cannot
// remove a built-in from it, because each one that needs a session would
// break silently; leave an endpoint disabled instead.
//
// matcher adds the consumer's requests: AnyRequest().Not() admits none, so
// references are confined to the chain's own endpoints, and
// RequestWithPathPrefix("/api/v1") admits that API too. AnyRequest() admits
// every request, which is the default in effect. A consumer route that calls
// SwitchActiveRole with a session reference must be admitted here.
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
		return builtIns.match(r.Method(), r.Path()) || admitted(r)
	}
}

// reasonReferenceNotAccepted names the confinement refusal in the sampled
// refusal log.
const reasonReferenceNotAccepted = "session-reference-not-accepted"

// msgReferenceNotAccepted is the record a confinement refusal writes.
const msgReferenceNotAccepted = "httpsec: refusing a session reference on a request confinement does not accept"

// notAccepted logs a confinement refusal through the chain's sampled refusal
// log, at most one record per window. The record names the flow, the reason
// and the request's method, and never the reference or the path: the first is
// a credential, and the second may name what the consumer's route serves.
func (b *sessionBearer) notAccepted(ex *Exchange) {
	logSampled(ex.Context(), b.ref.sampler, b.ref.log, slog.LevelWarn, b.ref.now(),
		b.ref.flow+sampleKeySeparator+reasonReferenceNotAccepted, msgReferenceNotAccepted,
		slog.String("flow", b.ref.flow),
		slog.String("reason", reasonReferenceNotAccepted),
		slog.String("method", ex.Request.Method()))
}
