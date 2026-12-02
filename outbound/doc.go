// Package outbound sends the HTTP requests scrty itself makes, confined to
// where configuration said, for a bounded time and a bounded size.
//
// A key set fetch, a provider's discovery document and a token exchange all
// leave the process on scrty's behalf, carrying scrty's trust and sometimes a
// client secret. Each one is aimed by configuration, and the answer decides
// what scrty then believes: which keys verify a token, which endpoint a code is
// exchanged at. A request that can be steered somewhere else — by a redirect,
// by a scheme downgrade, by a target nobody declared — is therefore a way to
// choose scrty's answers for it.
//
// Every check is made before the request is sent. A check on the response has
// already let the request leave, and a client secret cannot be unsent.
//
//	c, err := outbound.New(outbound.WithAllowedOrigins("https://idp.example.com"))
//	if err != nil {
//		return err
//	}
//	res, err := c.Get(ctx, "https://idp.example.com/jwks", nil)
//
// With no options: https only, at most DefaultMaxRedirects redirects, each of
// which must stay on the origin the request started with, each call bounded by
// DefaultTimeout and each response body by DefaultMaxResponseBytes.
//
// # Limits, stated
//
// A consumer Transport that follows redirects by itself is never asked to
// consult a redirect policy, so it bypasses the pre-send check. Only the
// final-URL re-check remains, and it runs after the request has already gone
// out: the response is refused and none of its content is returned, but a body
// sent with the request has been sent. A Transport that does not follow
// redirects — which is every Transport net/http builds — keeps the full
// protection.
//
// Confinement is by URL: the scheme, the declared origins, the redirects and
// the bounds above. A declared origin is compared as text, so a host that
// resolves to a link-local or private address is not refused for that, and a
// name that resolves differently between the check and the connection is not
// detected.
//
// # Destination policy
//
// Where the URL is chosen by someone other than the operator, a destination
// policy judges the address itself. WithDialPolicy installs a DialPolicy that
// is called at connect time for every address the host resolved to, so a
// rebinding name is judged by what it resolved to then, and PublicDestinationsOnly
// is the built-in policy that allows only globally reachable addresses. A
// refused connection fails the request with ErrDestinationRefused, which never
// names the address. Default: no policy, and the checks above still apply on
// top of one.
//
// A policy is only worth what it can see, so the client installs it on a
// transport it owns, and refuses a transport it cannot guard: a proxy (the
// policy would judge the proxy's address, not the destination's), a dial
// function of the consumer's own, or a RoundTripper that is no *http.Transport,
// each fails construction with ErrConfig. The transport the library builds
// under a policy uses no proxy, whatever the environment says. A consumer who
// needs a proxy does without a policy for that client and relies on the
// proxy's own egress rules. Without a policy the client keeps net/http's
// default transport, which follows proxy environment variables.
package outbound
