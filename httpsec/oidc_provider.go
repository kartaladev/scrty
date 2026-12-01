package httpsec

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token/signingkey"
)

const optionOIDCProvider = "EnableOIDCProvider"

// The provider's two slots.
const (
	// OrderOIDCProvider is the provider's endpoints that authenticate a request
	// their own way, or not at all: authorization, token, UserInfo, revocation,
	// introspection, metadata, end-session and its confirmation. It is inside
	// CSRF protection and outside Basic, API key and bearer authentication, which
	// would otherwise refuse a client's credentials and access tokens as their own.
	OrderOIDCProvider Order = 250

	// OrderOIDCProviderSession is the provider's endpoints that need a sign-in the
	// chain has judged: the resume and the user's consents. It is inside the
	// bearer and every gate, so a session owing a step is refused as anywhere on
	// the chain, and inside the session-touch step, which records the activity. It
	// is outside the authorization stage, so a consumer's rules do not reach them.
	OrderOIDCProviderSession Order = 850
)

// oidcEndpoints is the provider on the chain: what the options settled, and what
// the endpoints share.
type oidcEndpoints struct {
	provider *oidcprovider.Provider

	// prefix and overrides are where the options placed the endpoints, within
	// the base path, each holding the setting that placed it, so the base path
	// can refuse one that repeats it, and where it answers once resolved.
	prefix    endpointPath
	overrides map[OIDCEndpoint]endpointPath

	// paths is where each endpoint answers: the declared places under the base
	// path, settled by resolvePaths once every option has applied.
	paths [oidcEndpointCount]string

	// outer and inner are the routers registered at the provider's two slots.
	// They are registered empty when the provider is enabled, and resolvePaths
	// fills them from the resolved paths.
	outer *oidcOuterRouter
	inner *oidcInnerRouter

	// routesErr is two routes fillRouters found on one path, a broken library
	// invariant. checkRoutes reports it after the chain's collision check,
	// which refuses two declared operations on one path first and names both
	// settings; this is left for a route nothing declared, so no handler is
	// silently dropped.
	routesErr error

	pagesCarryFrameAncestors bool

	// issuerBasePathWaived is WithoutOIDCIssuerBasePathCheck: under a base path,
	// an issuer that does not cover it, or the provider's paths, is not refused.
	issuerBasePathWaived bool

	// deviceSettings names the options given that only a provider with the device
	// grant serves, so check refuses them on one without.
	deviceSettings []string

	// groups is the endpoint groups, one per file, in the order they are asked.
	groups []oidcEndpointGroup
	// sessions is the manager the chain's bearer resolves sessions through,
	// settled by wireOIDCProvider.
	sessions *session.Sessions
	// readsBearerScheme reports whether a built-in bearer on the chain reads the Bearer scheme, settled
	// by wireOIDCProvider.
	readsBearerScheme bool
	// log is the chain's logger, handed over when the chain is wired.
	log *slog.Logger
	// now reads the chain's clock.
	now func() time.Time

	// The endpoint groups, each declared in the file that serves it.
	authorize     oidcAuthorizeGroup
	resume        oidcResumeGroup
	token         oidcTokenGroup
	revoke        oidcRevokeGroup
	userinfo      oidcUserInfoGroup
	metadata      oidcMetadataGroup
	endSession    oidcEndSessionGroup
	logoutConfirm oidcLogoutConfirmGroup
	consents      oidcConsentsGroup

	deviceAuthorization oidcDeviceAuthorizationGroup
	deviceEntry         oidcDeviceEntryGroup
}

// newOIDCEndpoints returns the provider's state with its groups bound, and the
// defaults its options replace.
func newOIDCEndpoints(p *oidcprovider.Provider, now func() time.Time) *oidcEndpoints {
	op := &oidcEndpoints{
		provider:  p,
		now:       now,
		prefix:    defaultPath(DefaultOIDCProviderPrefix),
		overrides: map[OIDCEndpoint]endpointPath{},
	}

	op.groups = []oidcEndpointGroup{
		&op.authorize, &op.resume, &op.token, &op.revoke, &op.userinfo,
		&op.metadata, &op.endSession, &op.logoutConfirm, &op.consents,
		&op.deviceAuthorization, &op.deviceEntry,
	}

	for _, g := range op.groups {
		g.bind(op)
	}

	return op
}

// oidcHandler is one endpoint's handler. It has the shape of an interceptor, so
// it can pass on a request it does not answer, such as a method it does not serve.
//
// A refusal the protocol lets it answer itself is written to ex.Writer, with nil
// returned. Any other error it returns goes to the chain's error handling, which
// answers StatusForError and no body unless the consumer replaced it.
type oidcHandler func(ex *Exchange, next Next) error

// oidcRoute is a path an endpoint group answers.
type oidcRoute struct {
	path string

	// inner answers at OrderOIDCProviderSession rather than OrderOIDCProvider:
	// behind the bearer and the gates, so the handler reads the sign-in from
	// ex.Session, which the chain has already judged.
	inner bool

	handle oidcHandler
}

// oidcEndpointGroup is the endpoints one file serves. It keeps what those
// endpoints need in its own type, so a group gains a field, an option or a
// limiter without touching what the other groups share.
//
// Embed oidcGroupBase, which supplies everything but routes.
type oidcEndpointGroup interface {
	// bind hands the group the provider's shared state, before any option runs.
	bind(op *oidcEndpoints)

	// routes names the paths the group answers, once the paths are resolved
	// under the base path. Each path is one an operation of the provider's
	// declares (endpoints), so two routes on one path refuse the chain through
	// its collision check before either is served.
	routes() []oidcRoute

	// settle runs during assembly, once every option has been applied and before
	// CSRF protection reads what it needs: build a source guard here with
	// c.resolveSourceGuard, or register with another feature. An error refuses
	// the chain. op.sessions is set by then.
	settle(c *config) error

	// wire takes what exists only once the chain does. op.log is set by then.
	wire(ch *Chain)

	// flushRefusalLogs reports what the group's samplers hold back, for
	// Chain.FlushRefusalLogs.
	flushRefusalLogs() error
}

// oidcGroupBase is what a group embeds: the provider's shared state, as op, and
// nothing to do at each step until the group declares its own.
type oidcGroupBase struct{ op *oidcEndpoints }

func (b *oidcGroupBase) bind(op *oidcEndpoints) { b.op = op }

func (*oidcGroupBase) settle(*config) error { return nil }

func (*oidcGroupBase) wire(*Chain) {}

func (*oidcGroupBase) flushRefusalLogs() error { return nil }

// oidcRouter answers the routes it holds, and passes on everything else.
type oidcRouter struct {
	routes map[string]oidcHandler
}

// Intercept matches the path exactly. A handler judges the method, because what a
// wrong method is answered with differs by endpoint.
func (r *oidcRouter) Intercept(ex *Exchange, next Next) error {
	if h, ok := r.routes[ex.Request.Path()]; ok {
		return h(ex, next)
	}

	return next(ex)
}

// oidcOuterRouter is the router at OrderOIDCProvider, which also stands for the
// provider's groups when the chain flushes, so each is flushed once.
type oidcOuterRouter struct {
	oidcRouter

	op *oidcEndpoints
}

// Intercept answers the routes the outer router holds, and passes on everything else. A 401 coming
// back from the chain for a request to the resume endpoint or the user's consents, which rest on a
// sign-in the chain judges, is challenged here (challengeOIDCSignIn), for the bearer ahead of them
// refuses a request without it ever reaching them. Everything else comes back as it went.
func (r *oidcOuterRouter) Intercept(ex *Exchange, next Next) error {
	path := ex.Request.Path()
	if h, ok := r.routes[path]; ok {
		return h(ex, next)
	}

	err := next(ex)
	if err != nil && r.op.restsOnSignIn(path) {
		return r.op.challengeOIDCSignIn(ex, err)
	}

	return err
}

// oidcInnerRouter is the router at OrderOIDCProviderSession, which declares the
// operations answered at that slot.
type oidcInnerRouter struct {
	oidcRouter

	op *oidcEndpoints
}

func (r *oidcOuterRouter) flushRefusalLogs() error {
	var errs []error

	for _, g := range r.op.groups {
		if err := g.flushRefusalLogs(); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// restsOnSignIn reports whether path is one of the endpoints answering behind the bearer, for the
// sign-in it judged: the resume, the consents list, and the paths under the list's. The paths are read
// at the request, so they are final.
func (op *oidcEndpoints) restsOnSignIn(path string) bool {
	_, revocation := op.consentClient(path)

	return path == op.paths[OIDCResume] || path == op.paths[OIDCConsents] || revocation
}

// consentClient returns the client identifier of path when it is one the consents answer a revocation
// at: the list's path and one non-empty segment. The trailing slash, an empty segment and a deeper path
// are not.
func (op *oidcEndpoints) consentClient(path string) (string, bool) {
	return oneSegmentBelow(path, strings.TrimSuffix(op.paths[OIDCConsents], "/"))
}

// wireOIDCProvider settles the provider's groups against the assembled
// configuration, once every option has been applied.
func (c *config) wireOIDCProvider() error {
	op := c.oidcProvider
	if op == nil {
		return nil
	}

	op.sessions = bearerSessions(c)
	op.readsBearerScheme = bearerReadsScheme(c, DefaultBearerScheme)

	for _, g := range op.groups {
		if err := g.settle(c); err != nil {
			return err
		}
	}

	return nil
}

// bearerReadsScheme reports whether a built-in bearer on the chain reads scheme, which a bearer compares
// without regard to case.
func bearerReadsScheme(c *config, scheme string) bool {
	var reads bool

	_ = eachInterceptor(c, func(b *sessionBearer) error {
		reads = reads || strings.EqualFold(b.scheme, scheme)

		return nil
	})
	_ = eachInterceptor(c, func(b *bearerToken) error {
		reads = reads || strings.EqualFold(b.scheme, scheme)

		return nil
	})

	return reads
}

// wire hands the provider and its groups what exists only once the chain does.
func (op *oidcEndpoints) wire(ch *Chain) {
	op.log = ch.logger

	for _, g := range op.groups {
		g.wire(ch)
	}
}

// EnableOIDCProvider puts provider, the OpenID Provider, on the chain. The provider answers
// the authorization code flow; the login and consent pages are the consumer's, and
// resume a parked request through the OIDCResume endpoint (see PendingOIDCRequest,
// and the README's "OpenID Provider"). The authorization endpoint (OIDCAuthorize)
// takes GET and form POST, and a form POST with no flow cookie is first sent back
// as a GET (see "Cross-site requests", below).
//
// Defaults, each with what replaces it:
//
//   - Paths: its endpoints under DefaultOIDCProviderPrefix, at the paths the
//     OIDCEndpoint constants give (WithOIDCProviderPrefix, WithOIDCProviderPath).
//   - Cookies: OIDCFlowCookie and OIDCBrowserSessionCookie, HttpOnly, Secure,
//     SameSite=Lax and Path=/. Their names have no override, because the __Host-
//     prefix is what stops another host planting one; they lose it and Secure only
//     under oidcprovider.WithLoopbackHTTPIssuer, where a browser would refuse it.
//   - Browser session: on, which skips the login page for a browser signed in
//     already (oidcprovider.WithoutBrowserSessions turns it off, and fails the Basic
//     OP conformance plan).
//   - Authorization throttle: 300 parked or invalid-client requests per source a
//     minute (WithOIDCAuthorizeLimiter, or the chain's WithRateLimiterFactory).
//   - Resume throttle: 30 unknown handles per source a minute (WithOIDCResumeLimiter,
//     or the chain's WithRateLimiterFactory).
//   - Token throttle: 10 failed client authentications per source in 15 minutes
//     (WithOIDCTokenLimiter, or the chain's WithRateLimiterFactory).
//   - End-session throttle: 300 requests per source a minute that park a logout
//     or are refused; one that ends a sign-in without asking is not counted
//     (WithOIDCEndSessionLimiter, or the chain's WithRateLimiterFactory).
//   - Logout confirmation throttle: 30 unknown handles per source a minute
//     (WithOIDCLogoutConfirmLimiter, or the chain's WithRateLimiterFactory).
//   - Revocation and introspection throttles: 10 failed client authentications per
//     source in 15 minutes, each endpoint counted on its own (WithOIDCRevokeLimiter,
//     WithOIDCIntrospectLimiter, or the chain's WithRateLimiterFactory).
//   - Device endpoints: served only when the provider enabled the device grant
//     (oidcprovider.WithDeviceAuthorization), at OIDCDeviceAuthorization and
//     OIDCDeviceEntry. A device option or path given for a provider without the
//     grant fails New. The device authorization endpoint's throttle is the token
//     endpoint's rule with a budget of its own, under namespace
//     "oidc-device-authorization" (WithOIDCDeviceAuthorizationLimiter, or the
//     chain's WithRateLimiterFactory). Code entry is throttled by the provider
//     itself (oidcprovider.WithUserCodeEntryLimiter, WithUserCodeEntryKeyer); New
//     hands the provider the chain's WithRateLimiterFactory, which the provider
//     asks for namespace "oidc-device-entry" unless it holds a limiter of the
//     consumer's, and the chain's source keying (WithIPv6SourcePrefix), as the
//     last step that may refuse the chain. New fails when the factory errs, or the
//     provider already holds another chain's different factory, namespace or
//     prefix. A GET carrying a user code claims it only when Sec-Fetch-Site is
//     same-origin or absent; any other (none, same-site, cross-site) claims
//     nothing, and is sent to the consumer's code-entry page with the code
//     prefilled, and a POST to code entry is refused with 403 unless it is
//     same-origin, none or absent, with CSRF protection on or off (see
//     "Cross-site requests", below); a code-entry page on which that redirect
//     would loop fails New.
//   - Request bodies: DefaultLoginBodyLimit (WithOIDCAuthorizeBodyLimit,
//     WithOIDCResumeBodyLimit, WithOIDCTokenBodyLimit, WithOIDCEndSessionBodyLimit,
//     WithOIDCLogoutConfirmBodyLimit, WithOIDCRevokeBodyLimit,
//     WithOIDCIntrospectBodyLimit, WithOIDCUserInfoBodyLimit,
//     WithOIDCDeviceAuthorizationBodyLimit, WithOIDCDeviceEntryBodyLimit).
//   - Cross-site requests: POST to the authorization, token, revocation,
//     introspection, end-session and (when served) device authorization endpoints
//     skips CSRF protection, at the
//     paths the provider serves them (see "Cross-site requests", below). No
//     option removes it; WithCSRFExemption adds a route, UserInfo's among them.
//
// Every throttle fails closed: a source over its limit, a limiter that cannot answer
// and a source that cannot be attributed are refused alike. The authorization and
// resume and cancel endpoints answer ErrOIDCThrottled, 429 with an empty body, because a
// browser is in front of them and a 401 there reads as "sign the user in", which a page may
// answer by repeating the call. The resume's limiter and WithOIDCResumeBodyLimit govern the
// cancel too. So do the end-session endpoint and the logout confirmation, which a browser
// is in front of too. The token endpoints answer invalid_client, which their clients are
// told to expect.
//
// # Cross-site requests
//
// A relying party reaches the authorization, token, revocation, introspection and
// end-session endpoints from its own origin, and a browser marks such a request
// cross-site. With EnableCSRFProtection, POST to each of them is therefore exempt
// from its Fetch Metadata and Origin check, and keeps every other protection the
// chain applies: the endpoint's throttle, its body limit and its client
// authentication. None of them takes a state-changing decision from a cookie alone.
//
// A browser sends no SameSite=Lax cookie on a cross-site POST. So a form POST to the
// authorization or end-session endpoint with no flow cookie is answered with a 303
// to that endpoint's published address, with its parameters in the query,
// Cache-Control: no-store and Referrer-Policy: no-referrer. Nothing is set, parked or
// charged to its source, and the provider does not judge the request until the GET,
// which carries the browser's cookies. Setting a flow cookie on the POST would replace
// the one the browser's other tabs have requests parked under, so no option turns this
// off. The cost is that values sent by POST, id_token_hint, login_hint, logout_hint and
// state among them, reach the URL as a GET's do, where they can be logged, and a long
// request may meet a proxy's or the server's own URL limit, which on fiber's defaults
// (ReadBufferSize, 8 KiB) is below the size this reads. A form POST holding the flow
// cookie is answered directly, and avoids both.
//
// The device authorization endpoint, while the provider serves it, is exempt as the
// token endpoint is: a device posts it with a client credential and no cookie.
//
// The resume, the cancel, the logout confirmation, /consents and code entry are not
// exempt. The consent stage and the logout confirmation may rest on the provider's browser
// session, a cookie, the cancel ends a request on the flow cookie alone, and a code entry
// claims a code for the browser, so a cross-site POST to any of them is refused as
// ErrCrossSiteRequest (403) before its handler runs.
//
// A GET to code entry carrying user_code claims it only when the browser reports the
// request as from the deployment's own origin: exactly one Sec-Fetch-Site line of
// same-origin, or no Sec-Fetch-Site at all (a client that is no browser, or an older
// browser, an accepted gap). Any other GET, none (a typed or bookmarked URL, a link
// opened from another application), same-site and cross-site among them, claims and
// charges nothing, sets no cookie, and is answered with a 303 to the consumer's
// code-entry page (oidcprovider.Provider.DeviceEntryURL) with user_code set, so the user
// confirms the code there and submits it as a POST. A POST to code entry is refused with
// ErrCrossSiteRequest (403), before its body is read and with nothing claimed or
// charged, when Sec-Fetch-Site is anything but exactly one line of same-origin or none,
// or absent. Both gates hold with or without EnableCSRFProtection, and have no option:
// a claim is a state change no link or sibling site may make. A user_code longer than 64
// bytes is refused as an invalid code before anything is redirected. A code-entry page
// whose path is the code-entry endpoint's, under any spelling (case, trailing slash,
// empty segment, percent-encoding), fails New, because the redirect would come back to
// the endpoint as cross-site again without end.
//
// The exemption follows the paths the provider serves (WithOIDCProviderPrefix,
// WithOIDCProviderPath) and compares each exactly, with the path as the client sent
// it: a trailing slash, another case, a dot segment or an escaped spelling such as
// "/oauth2/%74oken" names another route, which is judged as any route is.
//
// UserInfo is not exempt either, though a client may POST its access token there
// (RFC 6750 section 2.2): the token travels in the request and no cookie is
// involved, so a cross-site page cannot make a browser send one on a user's
// behalf, but the Origin check still judges a browser client of another origin.
// Trust that origin through the CORS layer or WithCSRFTrustedOrigins, or exempt the
// route with WithCSRFExemption(http.MethodPost, <the UserInfo path>).
//
// # Logout
//
// The end-session endpoint (OIDCEndSession, "/oauth2/logout" by default) is
// RP-Initiated Logout 1.0: GET or POST, with id_token_hint, post_logout_redirect_uri,
// state and client_id. A form POST with no flow cookie is first sent back as a GET
// (see "Cross-site requests", above), and what follows is what the request that
// reaches the provider is answered with. A valid hint whose sid names the sign-in of the browser's
// own session ends that sign-in without asking, and the answer is a 303 to the
// registered post_logout_redirect_uri (with state), or else to the provider's
// LoggedOutURL. Any other request ends nothing: it is parked under a handle bound to
// the flow cookie, and the answer is a 303 to the provider's LogoutURL with the
// handle as the "req" query parameter. So does every request when the provider is
// built with oidcprovider.WithLogoutConfirmation or WithoutBrowserSessions. A
// request that cannot be judged, or whose hint fails its checks, is refused with
// ErrOIDCInvalidEndSession and never redirected.
//
// The logout page (LogoutURL, the consumer's own, on the issuer's origin) asks the
// user, naming no one, as PendingRequest refuses a logout's handle and RP-Initiated
// Logout section 2 requires the question and not a name. It posts the answer to the
// confirmation endpoint
// (OIDCLogoutConfirm, "/oauth2/logout/confirm") from the same browser, with its
// cookies, as Content-Type application/json:
//
//	{"req": "<the handle>", "confirmed": true}
//
// Anything but an explicit true is a decline, which ends nothing. The answer is
// 200 {"redirect_to": "..."} and the page navigates there: the client's
// post_logout_redirect_uri after a confirmed logout that asked for it, otherwise
// LoggedOutURL. A handle that is unknown, expired, spent, bound to another browser
// or no logout request answers 400 ErrOIDCUnknownHandle alike. The confirmation is
// not exempt from CSRF protection, so a page of another origin cannot post it.
//
// A confirmation ends the sign-in of the browser's own session, whichever sign-in
// the request's hint named. Ending a sign-in revokes the grants that do not outlive
// it (those without offline access) and tells each client that registered a
// back-channel logout URI, then deletes its sessions, then its browser
// session, clearing the cookie.
//
// A retry behaves as follows. The handle is spent last of all, and the browser
// session goes after everything but the handle and a final sweep of grants and codes,
// because it is what lets the browser ask again. A failure (a store outage, answered as
// the chain's error handling does, a 500 by default) leaves the browser its session, its
// cookie and the handle, and posting the same answer again, or asking again at
// end-session, finishes the logout and tells no client twice. The one failure that
// cannot leave them is that final sweep's, its delete having succeeded: a retry from that
// browser finds no session and answers success, and a code written between the passes
// can still make tokens until it expires. While a logout is failing that browser session
// stays usable, and nothing falls back on a hint or a session of the sign-in to finish,
// which would let an ID token's holder end a sign-in from another browser. After a
// success the same post is an unknown handle, 400, and only unknown handles count
// against the confirmation's throttle.
//
// # Consents
//
// The user's allowed applications are listed at OIDCConsents ("/oauth2/consents"):
// GET answers a JSON list of {client_id, client_name, scopes, offline_access,
// last_given_at}, of the signed-in caller's own consents and no one else's. DELETE
// at the same path followed by "/" and a client's identifier forgets the consent
// and revokes the caller's grants and outstanding codes of that client, offline
// access included, so the next authorization asks again; a client the caller
// holds neither a consent nor a grant of answers ErrOIDCForeignConsent (404). Both
// need a full session, answer behind the bearer and the gates, are never cached,
// and refuse a cross-site state-changing request like the resume does. The group answers
// every path below the list's, so no endpoint of the chain's may lie there; New
// refuses one that does.
//
// # What revokes grants
//
// A grant outlives a sign-in only when it holds offline access. Each event below
// has a default and an option that keeps the grants instead, and an option
// naming a provider the chain supplies:
//
//   - A sign-in's end through any session manager on the chain (logout, end-session,
//     session management, a deletion) ends the grants that gave no offline access.
//     There is no option to keep these: it is what a sign-in's end means.
//   - Session management's "end every other sign-in" revokes every grant, offline
//     access included, when the request's body is {"revoke_application_access":true}.
//     Default: not revoked.
//   - An account recovery revokes all the user's grants. Default: revoked, through
//     the chain's provider. recovery.WithoutRecoveryGrantRevocation keeps them;
//     recovery.WithGrantRevoker names another revoker.
//   - An MFA enrolment reset (mfa.ResetEnrolment) revokes all the user's grants when
//     ResetDeps.Grants is given. Default: revoked then; mfa.WithoutResetGrantRevocation
//     keeps them.
//   - A suspected passkey clone revokes them when the manager is built with
//     passkey.WithGrantRevoker(provider). There is no default: a chain with a
//     provider and EnablePasskeys refuses a manager given neither that nor
//     passkey.WithoutCloneGrantRevocation, which keeps them.
//   - A password change keeps them. Default: kept. WithPasswordChangeGrantRevocation
//     revokes them all before the new password is written, and fails the change
//     when the revocation fails.
//   - A completed password reset or accepted invitation (EnablePasswordReset)
//     revokes them all with cause "password_reset" when the manager is built with
//     passwordreset.WithGrantRevoker(provider). There is no default: a chain with
//     a provider refuses a manager given neither that nor
//     passwordreset.WithoutGrantRevocation, which keeps them. A revocation that
//     fails does not undo the reset; it is logged and reported as
//     scrty_grant_revoke_failed.
//
// A passkey manager takes a session manager, not a store: passkey.Deps.Sessions
// must report whether its ends reach the provider, which a bare session.Store
// cannot. The manager given to EnablePasskeys must be built over a *session.Sessions
// built with session.WithEndObserver(provider), or New refuses the chain, unless the manager
// ends no session at all: passkey.WithoutSessionRevocationOnRemoval and
// passkey.WithoutSessionRevocationOnClone both given.
//
// A session manager's report of an end, which nothing retries, that the provider could
// not carry through to its grants is logged and reported as the event
// scrty_grant_end_failed, from outside the end's path. A logout the browser asked for
// reports no such thing: it answers an error, and asking again finishes it.
//
// # The provider's lifecycle
//
// The chain neither starts nor stops provider. oidcprovider.Provider.Start is optional and
// launches nothing, because back-channel delivery starts itself at the first ended
// sign-in. Call oidcprovider.Provider.Shutdown when the application stops, which is
// what ends that delivery; a provider that has delivered nothing has nothing to end.
//
// # What refuses the chain
//
// A chain that could not serve the provider correctly does not build. Each of
// these is a configuration error naming this option:
//
//   - no bearer mode (EnableSessionBearer, EnableBearerToken, or EnableSessionCookie,
//     whose cookie session counts as one), because a resume needs a sign-in credential;
//   - built-in bearers, the cookie session among them, over more than one session manager, whatever their schemes,
//     because a live sign-in of any but the one the endpoints read would read as ended
//     and have its grants ended (see "What the resume endpoint reads");
//   - no EnableJWKSEndpoint, or one given a *signingkey.Keys other than the
//     *signingkey.Keys the provider signs with. Only two of them can be told apart:
//     a wrapper on either side may hold the very keys the other publishes, and
//     builds;
//   - enabling it twice;
//   - two of its paths, or one of them and another endpoint of the chain, that
//     collide as the chain's collision check judges every built-in: one request
//     path that both would answer, or two operations on one path although their
//     methods differ. Only the consents list and a revocation declare they share
//     a path;
//   - a session manager on the chain that does not report sign-in ends to provider
//     (session.WithEndObserver), because grants would then outlive a logout. The
//     one a passkey manager was built over is among them;
//   - oidcprovider.WithDPoP disagreeing with EnableDPoP;
//   - an oidcprovider.WithAssertionTokenEndpoint audience other than the public URL
//     of the token endpoint (see the issuer's path, below);
//   - a client requiring DPoP while EnableDPoP is off, or one requiring a certificate
//     binding while EnableCertificateBinding is off. A client of the consumer's own
//     registry cannot be listed here, and is judged as it is read;
//   - no EnableCSRFProtection while the provider keeps a browser session, which
//     oidcprovider.WithoutBrowserSessions turns off, or on a chain with
//     EnableSessionCookie, whatever the provider keeps, since the session cookie
//     then resumes an authorization; and, on such a chain, a WithCSRFExemption
//     route covering POST to the resume endpoint;
//   - no EnableSecurityHeaders, or security headers whose document profile does not
//     forbid framing: no Content-Security-Policy (removed, or only reported), no
//     frame-ancestors directive, or one naming any source but 'none', 'self'
//     (in any case) and named https origins such as https://ext.example.org:8000.
//     A wildcard source, a scheme-only source, a wildcard host and an http origin
//     are refused. A policy set with WithHeader is read from its text.
//     WithOIDCPagesCarryFrameAncestors states the consumer's pages protect
//     themselves instead. A route-matched profile (WithHeaderProfile) is chosen
//     per request and cannot be seen at construction, so only the document
//     profile is judged;
//   - a path or prefix that needs escaping in a URL path, such as one holding a
//     space, "?", "#" or "%", because it could not be published and compared
//     unescaped;
//   - an issuer whose path holds a character outside letters, digits, "-", ".",
//     "_", "~" and "/", a percent-escape included, even one that decodes to an
//     allowed character (https://id.example.com/au%74h), with or without a base
//     path. The issuer's checks read its path decoded while the OpenID
//     configuration is placed by its path as written, and only a path with no
//     escape is the same string both ways. The error names the issuer. There is
//     no override: write the issuer's path without escapes;
//   - under WithBasePath, an issuer that does not cover the base path and every
//     path the provider serves, which WithoutOIDCIssuerBasePathCheck waives, and
//     that waiver given without WithBasePath, which has no check to waive.
//
// # The issuer's path
//
// The issuer states the public URL, and the path the chain serves is planned
// apart from it, with no option of its own. An endpoint reached at the issuer's
// path plus its served path, behind a router that strips the issuer's path (such
// as http.StripPrefix("/auth", chain.Middleware()(next)) for the issuer
// https://id.example.com/auth), is published at that public URL. A served path
// already at or under the issuer's path is taken to be public as it stands.
//
// At construction a chain cannot tell whether a router strips the prefix, so a
// chain mounted without stripping must include the issuer's path in its prefix
// (WithOIDCProviderPrefix("/auth/oauth2")); otherwise the published URLs do not
// reach it.
//
// # What the resume endpoint reads
//
// The sign-in is read from the Authorization header, once, and nowhere else. A session
// that a consumer's interceptor publishes from the query, a cookie or a header of its
// own does not resume, even when the interceptor records the credential with
// Exchange.RecordPresentedToken: recording says which credential authenticated, not
// where it was presented. A consumer's own bearer reaches the endpoint by reading the
// Authorization header. A consent stage may stand on the browser session's cookie
// alone, as that session is the provider's own.
//
// The chain has one session manager, the built-in bearers', which New requires them all to share,
// and the endpoint reads the sign-in from it. A consumer's own bearer must publish a session that
// manager holds, as WithSessions requires of the sessions it is given. One published from any other
// manager reads as ended: the resume ends that family's grants and browser sessions at the provider,
// and answers it as a sign-in to redo (ErrOIDCReauthenticate).
//
// A 401 from the resume endpoint or from the user's consents (the list, and a revocation under it)
// always carries a WWW-Authenticate challenge, including when the bearer ahead of them refused the
// request. With DPoP off, a request that presented an Authorization line with the Bearer scheme whose
// token the chain refused is challenged with error="invalid_token" (RFC 6750 section 3.1), provided a
// built-in bearer reads that scheme. Any other 401 there is challenged with no code. With DPoP on, a
// refusal of the proof, for a nonce or for want of a caller carries DPoP's own challenge alone, as
// anywhere on the chain. Only these endpoints are challenged: a refusal elsewhere on the chain is
// answered as it is there.
func EnableOIDCProvider(provider *oidcprovider.Provider, opts ...OIDCProviderOption) Option {
	return func(c *config) error {
		if err := requireDep(optionOIDCProvider, "provider", provider); err != nil {
			return err
		}

		if c.oidcProvider != nil {
			return newConfigError("%s was given twice; one chain has one provider", optionOIDCProvider)
		}

		op := newOIDCEndpoints(provider, c.now)

		for _, opt := range opts {
			if opt == nil {
				continue
			}
			if err := opt(op); err != nil {
				return err
			}
		}

		// The routers are registered now, so they keep their place among the
		// chain's interceptors, and filled once the base path is settled
		// (resolvePaths), so every path in them is where the endpoint answers,
		// whichever order WithBasePath came in.
		op.outer = &oidcOuterRouter{op: op}
		op.inner = &oidcInnerRouter{op: op}

		c.oidcProvider = op
		c.register(op.outer, OrderOIDCProvider)
		c.register(op.inner, OrderOIDCProviderSession)
		c.wire(op.wire)

		// The token endpoint and UserInfo verify bound credentials, so DPoP has
		// something to verify for on a chain with only the provider.
		c.bindingVerifiers = append(c.bindingVerifiers, optionOIDCProvider)

		c.enable(optionOIDCProvider, func() error { return op.check(c) })
		c.checkAfterWiring(func() error { return op.checkReporting(c) })

		return nil
	}
}

// resolvePaths settles where each endpoint answers under base, and fills the
// routers from those paths. It works from the declared places every time, never
// from an earlier result, so resolving twice cannot prefix twice.
//
// Two endpoints on one path are not refused here: the chain's collision check
// refuses them, naming both settings, right after every path is resolved and
// before anything is served.
func (op *oidcEndpoints) resolvePaths(base string) {
	op.settlePaths(base)
	op.routesErr = op.fillRouters()
}

// resolvePaths and declaredPaths stand for the provider among the chain's
// interceptors, where the base path finds them: the outer router is the one
// registered value that holds the provider.
func (r *oidcOuterRouter) resolvePaths(base string) { r.op.resolvePaths(base) }

func (r *oidcOuterRouter) declaredPaths() []declaredPath { return r.op.declaredPaths() }

// declaredPaths reports the prefix and the endpoint paths the consumer set: the
// prefix first, then each endpoint's own path in endpoint order.
func (op *oidcEndpoints) declaredPaths() []declaredPath {
	paths := []endpointPath{op.prefix}

	for e := range oidcEndpointCount {
		if p, ok := op.overrides[e]; ok {
			paths = append(paths, p)
		}
	}

	return declarations(paths...)
}

// settlePaths works out where each endpoint answers under base: at its own path
// when the consumer gave it one, and otherwise at the prefix followed by its
// suffix. The prefix is never empty, as WithOIDCProviderPrefix refuses one, so
// joining the suffix to the resolved prefix is joining it before resolving.
func (op *oidcEndpoints) settlePaths(base string) {
	op.prefix.resolve(base)

	for e := range oidcEndpointCount {
		if p, ok := op.overrides[e]; ok {
			p.resolve(base)
			op.overrides[e] = p
			op.paths[e] = p.at()

			continue
		}

		op.paths[e] = op.prefix.at() + oidcEndpointNames[e].suffix
	}
}

// fillRouters gathers each group's routes into the two registered routers. The
// routers are given fresh maps, so filling them again replaces what an earlier
// fill put there.
//
// A path two routes name keeps the first, in group order, and is never
// overwritten; the first such path is returned as an error, which checkRoutes
// reports once the chain's collision check has judged the declared operations.
// The error is a broken library invariant, not a configuration error: every
// route is declared, so the collision check refuses a consumer's duplicate
// first, and only a group that routes a path it did not declare reaches this.
func (op *oidcEndpoints) fillRouters() error {
	outer, inner := op.outer, op.inner
	outer.routes = map[string]oidcHandler{}
	inner.routes = map[string]oidcHandler{}

	var dup error

	for _, g := range op.groups {
		for _, route := range g.routes() {
			_, atOuter := outer.routes[route.path]
			_, atInner := inner.routes[route.path]

			switch {
			case atOuter || atInner:
				if dup == nil {
					dup = fmt.Errorf("httpsec: internal: the OIDC provider routes %q twice, "+
						"and the collision check did not refuse it", route.path)
				}
			case route.inner:
				inner.routes[route.path] = route.handle
			default:
				outer.routes[route.path] = route.handle
			}
		}
	}

	return dup
}

// checkRoutes reports two routes fillRouters found on one path, as the broken
// library invariant it is, not as a configuration error. It runs after the
// chain's collision check, so two declared operations on one path are refused
// there, naming both settings, and only a duplicate the inventory does not
// explain comes here.
func (op *oidcEndpoints) checkRoutes() error {
	return op.routesErr
}

// checkIssuerPath refuses a provider whose issuer's path the chain cannot serve
// as it is written, and, under a base path, a provider whose issuer does not
// cover what it serves.
//
// Always, base path or not: the issuer's path may hold only the characters an
// endpoint path may (checkEndpointPath), with no percent-escape, not even one
// that decodes to such a character. The checks here and publicPath read the
// decoded path, while servedPaths places the OpenID configuration by the
// escaped one; an issuer such as https://id.example.com/au%74h would pass as
// "/auth" and still have discovery served at the root. With no escape the two
// forms are one string. Decoding instead is no remedy, since an escaped "/"
// ("%2F") would become a separator. There is no override: a plain issuer path
// costs the consumer nothing.
//
// Under a base path, unless waived (WithoutOIDCIssuerBasePathCheck), it is
// judged on what is served: the issuer's path, one trailing slash aside, must
// be the base path or lie under it, and every endpoint of the provider, and the
// key set, must lie under the issuer's path. Otherwise the OpenID configuration
// would be served at the root, outside the base (servedPaths places it under
// the issuer only when the token endpoint is there), or publicPath would put
// the issuer's path in front of a path that already carries the base, and the
// metadata would name a URL the chain does not serve.
//
// The waiver given without a base path is refused: there is no check to waive,
// and a configuration that says otherwise is a wiring mistake. Both are read
// after every option has applied, so the order of the options does not matter.
//
// The OAuth authorization server metadata is not judged: RFC 8414 section 3
// places it at the host root whatever the issuer.
func (op *oidcEndpoints) checkIssuerPath(c *config) error {
	if op.issuerBasePathWaived && c.basePath == "" {
		return newConfigError("%s was given %s without WithBasePath: with no base path there is no issuer "+
			"check to waive; give the waiver only where the base path is set",
			optionOIDCProvider, optionWithoutOIDCIssuerBasePathCheck)
	}

	issuer := op.provider.Issuer()

	// The provider refuses an issuer that is no absolute URL, so this is a
	// backstop: refuse rather than judge a path that could not be read.
	u, err := url.Parse(issuer)
	if err != nil {
		return newConfigError("%s has the issuer %q, which is no URL: %v", optionOIDCProvider, issuer, err)
	}

	if escaped := u.EscapedPath(); indexNonEndpointPathByte(escaped) >= 0 {
		return newConfigError("%s has the issuer %q, whose path %q holds a character an endpoint path may not: "+
			"an issuer's path holds only letters, digits, \"-\", \".\", \"_\", \"~\" and \"/\", with no "+
			"percent-escape, so that the path the issuer is checked by and the path the OpenID configuration "+
			"is served on are one string; write the path without escapes",
			optionOIDCProvider, issuer, escaped)
	}

	if c.basePath == "" || op.issuerBasePathWaived {
		return nil
	}

	refuse := func(why string, args ...any) error {
		return newConfigError("%s has the issuer %q, which under the base path %q set by WithBasePath must "+
			"cover the base path and every path the provider serves: "+why+"; give the issuer the base path, "+
			"as in %q, or waive the check with %s if a gateway routes the rest",
			append(append([]any{optionOIDCProvider, issuer, c.basePath}, args...),
				issuerWithPath(issuer, c.basePath), optionWithoutOIDCIssuerBasePathCheck)...)
	}

	issuerPath := strings.TrimSuffix(u.Path, "/")
	if !underPrefix(issuerPath, c.basePath) {
		return refuse("its path is not the base path or under it, so the OpenID configuration would be " +
			"served outside the base path")
	}

	// The token endpoint first: it decides where servedPaths puts the OpenID
	// configuration, so it is the path a refusal is most useful naming.
	served := make([]string, 0, len(op.paths)+2)
	served = append(served, op.paths[OIDCToken])

	for e := range oidcEndpointCount {
		if op.served(e) {
			served = append(served, op.paths[e])
		}
	}

	if j, ok := findInterceptor[*jwksEndpoint](c); ok {
		served = append(served, j.path.at())
	}

	for _, p := range served {
		if p != "" && !underPrefix(p, issuerPath) {
			return refuse("%q is served outside the issuer's path, so the metadata would name a URL the "+
				"chain does not serve", p)
		}
	}

	return nil
}

// issuerWithPath is issuer with its path replaced by path, for an error to
// suggest; issuer itself when it is no URL.
func issuerWithPath(issuer, path string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return issuer
	}

	return u.Scheme + "://" + u.Host + path
}

// check is what can be judged once every option has been applied, and the paths
// resolved under the base path.
func (op *oidcEndpoints) check(c *config) error {
	for _, check := range []func(*config) error{
		op.checkDeviceSettings,
		op.checkIssuerPath,
		op.checkBearer,
		op.checkJWKS,
		op.checkDPoP,
		op.checkBindings,
		op.checkCSRF,
		op.checkAssertionEndpoint,
		op.checkFrameAncestors,
	} {
		if err := check(c); err != nil {
			return err
		}
	}

	return nil
}

// hasInterceptor reports whether an interceptor of type T is registered.
func hasInterceptor[T any](c *config) bool {
	return slices.ContainsFunc(c.registrations, func(r registration) bool {
		_, ok := r.interceptor.(T)

		return ok
	})
}

// findInterceptor returns the first registered interceptor of type T.
func findInterceptor[T any](c *config) (T, bool) {
	for _, r := range c.registrations {
		if v, ok := r.interceptor.(T); ok {
			return v, true
		}
	}

	var zero T

	return zero, false
}

// checkBearer requires a bearer mode, whichever one, the cookie session counting
// as one: the resume is how a sign-in reaches the provider, and the provider's
// sign-in-dependent endpoints read the sign-in only through one. It requires
// every built-in bearer and the cookie session to share one manager, for the
// endpoints read one: a live sign-in of any other would read as ended, and the
// resume would end its family.
//
// A bearer given no manager is passed over: its own option refuses it, whichever
// comes first, and it says what is missing better than this would.
func (op *oidcEndpoints) checkBearer(c *config) error {
	if !hasInterceptor[*bearerToken](c) && !hasInterceptor[*sessionBearer](c) && !hasInterceptor[*sessionCookie](c) {
		return newConfigError("%s needs a bearer mode, because a resume needs a sign-in credential: "+
			"enable EnableSessionBearer, EnableBearerToken or EnableSessionCookie", optionOIDCProvider)
	}

	var shared *session.Sessions

	same := func(m *session.Sessions) error {
		if m == nil {
			return nil
		}

		if shared != nil && shared != m {
			return newConfigError("%s reads every sign-in through one session manager, and the chain's bearers "+
				"(EnableBearerToken, EnableSessionBearer, EnableSessionCookie) were given more than one, so a "+
				"live sign-in of the other would read as ended and have its grants ended: give them all the "+
				"same manager", optionOIDCProvider)
		}

		shared = m

		return nil
	}

	if err := eachInterceptor(c, func(b *sessionBearer) error { return same(b.sessions) }); err != nil {
		return err
	}

	// Defensive: a chain with the cookie session refuses every bearer mode beside
	// it (the cookie-plus-bearer rule), so the cookie session's manager is the only
	// one on such a chain and a mismatch cannot reach this check. It is folded in
	// all the same, so the one-manager rule does not rest on that other rule.
	if err := eachInterceptor(c, func(s *sessionCookie) error { return same(s.sessions) }); err != nil {
		return err
	}

	return eachInterceptor(c, func(b *bearerToken) error { return same(b.sessions) })
}

// checkJWKS requires the key set endpoint, and refuses one that publishes other
// keys than the provider signs with, wherever that can be known.
func (op *oidcEndpoints) checkJWKS(c *config) error {
	var endpoints int

	err := eachInterceptor(c, func(j *jwksEndpoint) error {
		endpoints++

		// Only two managers can be told apart: a wrapper on either side may hold
		// the very keys the other publishes.
		published, ok := j.keys.(*signingkey.Keys)
		if signs := op.provider.SigningManager(); ok && signs != nil && signs != published {
			return newConfigError("%s signs with other keys than EnableJWKSEndpoint publishes, so no "+
				"client could verify what the provider issues: give both the same manager",
				optionOIDCProvider)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if endpoints == 0 {
		return newConfigError("%s needs EnableJWKSEndpoint, because clients verify what the provider "+
			"issues with the keys it publishes", optionOIDCProvider)
	}

	return nil
}

// checkDPoP refuses a provider and a chain that disagree about DPoP. The provider
// cannot be changed once built, so the consumer states it there too.
func (op *oidcEndpoints) checkDPoP(c *config) error {
	switch stated := op.provider.DPoPEnabled(); {
	case dpopUnverified(op.provider, c):
		return newConfigError("%s was given a provider built with oidcprovider.WithDPoP on a chain "+
			"without EnableDPoP, so no proof would be verified: add EnableDPoP, or remove WithDPoP",
			optionOIDCProvider)
	case !stated && c.dpopEnabled:
		return newConfigError("%s was given a provider built without oidcprovider.WithDPoP on a chain "+
			"with EnableDPoP, so it would refuse every dpop_jkt: add WithDPoP, or remove EnableDPoP",
			optionOIDCProvider)
	}

	if c.dpop == nil {
		return nil
	}

	for _, endpoint := range []OIDCEndpoint{OIDCToken, OIDCUserInfo} {
		if err := op.checkDPoPURL(c.dpop, op.paths[endpoint]); err != nil {
			return err
		}
	}

	return nil
}

// dpopUnverified reports whether p is built with DPoP and chain c does not verify proofs: a
// DPoP-scheme request would then reach the chain's handlers unverified. It is the rule for a provider
// the chain serves (checkDPoP) and for one a FromProvider source trusts, whichever is on the chain.
func dpopUnverified(p *oidcprovider.Provider, c *config) bool {
	return p.DPoPEnabled() && !c.dpopEnabled
}

// checkDPoPURL refuses DPoP settings under which no proof naming the published URL of the endpoint
// on path served could be accepted: a client takes that URL from the metadata, and the chain compares
// it with DPoP.PublicURL followed by the request's path, or with the request's own URL when there is
// no PublicURL. A consumer whose router strips the issuer's path names that path in PublicURL, as no
// request says it. Only the token and UserInfo endpoints are held to this, as they are what a client
// is told to send a proof to; the rest may be served as a consumer likes.
func (op *oidcEndpoints) checkDPoPURL(v *dpopVerifier, served string) error {
	published, err := url.Parse(op.publicURL(served))
	if err != nil {
		return newConfigError("%s has an issuer that is no URL", optionOIDCProvider)
	}

	base := strings.TrimSuffix(published.String(), served)
	path := (&url.URL{Path: served}).EscapedPath()

	if v.publicURL == nil {
		if path == published.EscapedPath() {
			return nil
		}

		return newConfigError("%s publishes %q, but a request reaches the chain at %q with nothing to say "+
			"the rest, so no DPoP proof could be accepted: set DPoP.PublicURL to %q",
			optionOIDCProvider, published.String(), served, base)
	}

	if normalisedURL(v.publicURL.Scheme, v.publicURL.Host, v.publicURL.EscapedPath()+path) ==
		normalisedURL(published.Scheme, published.Host, published.EscapedPath()) {
		return nil
	}

	return newConfigError("%s publishes %q, but EnableDPoP's PublicURL %q puts a request to %q at another "+
		"URL, so no proof could be accepted: set DPoP.PublicURL to %q",
		optionOIDCProvider, published.String(), v.publicURL.String(), served, base)
}

// checkBindings refuses a client the chain could not verify. A client requiring
// DPoP needs EnableDPoP to verify the proofs, and one requiring a certificate
// binding needs EnableCertificateBinding, or every token it was issued would be
// refused wherever it was presented. The provider answers only for the clients it
// can list; a client of the consumer's own registry is judged as it is read.
func (op *oidcEndpoints) checkBindings(c *config) error {
	switch binding, _ := unverifiedBinding(op.provider, c); binding {
	case bindingNameDPoP:
		return newConfigError("%s was given a provider with a client requiring DPoP on a chain without "+
			"EnableDPoP, so no proof would be verified: add EnableDPoP, with oidcprovider.WithDPoP on the "+
			"provider, or drop the client's RequireBinding", optionOIDCProvider)
	case bindingNameCertificate:
		return newConfigError("%s was given a provider with a client requiring a certificate binding on a "+
			"chain without EnableCertificateBinding, so no certificate would be verified: add "+
			"EnableCertificateBinding, or drop the client's RequireBinding", optionOIDCProvider)
	}

	return nil
}

// The sender constraints unverifiedBinding names.
const (
	bindingNameDPoP        = "DPoP"
	bindingNameCertificate = "a certificate binding"
)

// unverifiedBinding names a sender constraint a client of p requires that chain c does not verify,
// and the option that would verify it; both are "" when c verifies every constraint p's clients
// require. It is the one rule for a provider the chain serves and for one a FromProvider source
// trusts, as either's tokens are verified on c. Only the clients p can list are judged
// (oidcprovider.Provider.RequiresBinding): a client of the consumer's own registry is judged as it is
// read, and a provider built with oidcprovider.WithDPoP whose clients require no DPoP is not refused.
func unverifiedBinding(p *oidcprovider.Provider, c *config) (binding, enable string) {
	switch {
	case p.RequiresBinding(oidcprovider.BindingDPoP) && !c.dpopEnabled:
		return bindingNameDPoP, "EnableDPoP"
	case p.RequiresBinding(oidcprovider.BindingMTLS) && c.certBinding == nil:
		return bindingNameCertificate, "EnableCertificateBinding"
	default:
		return "", ""
	}
}

// checkCSRF requires CSRF protection while the provider keeps a browser session,
// because the consent stage may then answer from a cookie; and on a chain with the
// cookie session whatever the provider keeps, because the session cookie then
// drives the resume, which hands authorization codes to clients: a page on another
// site must not drive it with only SameSite=Lax and the content-type check in its
// way. A chain with the cookie session and no provider may still opt out. On such
// a chain no CSRF exemption may cover the resume either (checkResumeJudged).
func (op *oidcEndpoints) checkCSRF(c *config) error {
	cookie := hasInterceptor[*sessionCookie](c)

	if l, protected := findInterceptor[*csrfLayer](c); protected {
		if cookie {
			return op.checkResumeJudged(c, l)
		}

		return nil
	}

	if cookie {
		return newConfigError("%s on a chain with EnableSessionCookie resumes an authorization with the "+
			"session cookie, so it needs EnableCSRFProtection, whether or not the provider keeps browser "+
			"sessions; WithoutCSRFProtection is available on a cookie chain without the provider",
			optionOIDCProvider)
	}

	if !op.provider.BrowserSessionsEnabled() {
		return nil
	}

	return newConfigError("%s keeps a browser session, whose cookie can answer a consent, so it needs "+
		"EnableCSRFProtection; a provider built with oidcprovider.WithoutBrowserSessions needs none",
		optionOIDCProvider)
}

// checkResumeJudged refuses any CSRF exemption covering the resume on a chain with the
// cookie session: the cookie there resumes an authorization, so an exempt resume would
// let a page on another site post one for a request an attacker parked with their own
// client, wherever the browser attaches the cookie, and the code would go to the
// attacker. Every exemption the layer applies is judged (appliedExemptions): the
// consumer's WithCSRFExemption routes, the provider's own exempt endpoints and the
// back-channel logout prefix of the chain's OIDC login, so the guarantee does not rest
// on the endpoint collision check refusing a back-channel prefix placed over the
// resume. Each is judged against every spelling the router answers at the resume
// (coversRoute), so a "*" segment, an escape, the base path, a moved prefix and a
// back-channel prefix followed by the resume's last segment are all caught. No
// legitimate use needs it: the sign-in page can always obtain the CSRF token.
func (op *oidcEndpoints) checkResumeJudged(c *config, l *csrfLayer) error {
	resume := op.paths[OIDCResume]
	if !op.served(OIDCResume) || resume == "" {
		return nil
	}

	exempt, err := l.appliedExemptions(c)
	if err != nil {
		return err
	}

	for i, e := range exempt {
		if !e.coversRoute(http.MethodPost, resume) {
			continue
		}

		// appliedExemptions lists the consumer's WithCSRFExemption routes first.
		if i < len(l.exemptions) {
			return newConfigError("WithCSRFExemption(%q, %q) covers %s %s, the resume endpoint of %s, on a "+
				"chain with EnableSessionCookie, where the session cookie resumes an authorization: a page on "+
				"another site could then resume a request an attacker parked; drop the exemption, since the "+
				"sign-in page can always obtain the CSRF token", e.method, e.pattern, http.MethodPost, resume,
				optionOIDCProvider)
		}

		if e.prefix != "" {
			return newConfigError("the CSRF exemption of the OIDC back-channel logout endpoint, %s %s{provider} "+
				"(WithOIDCBackchannelLogoutPath), covers %s %s, the resume endpoint of %s, on a chain with "+
				"EnableSessionCookie, where the session cookie resumes an authorization: a page on another site "+
				"could then resume a request an attacker parked; give the two endpoints paths apart",
				e.method, e.prefix, http.MethodPost, resume, optionOIDCProvider)
		}

		return newConfigError("the CSRF exemption of %s %s, an endpoint of %s, covers %s %s, its resume "+
			"endpoint, on a chain with EnableSessionCookie, where the session cookie resumes an authorization: "+
			"give the endpoints their own paths", e.method, e.pattern, optionOIDCProvider, http.MethodPost, resume)
	}

	return nil
}

// checkAssertionEndpoint refuses an assertion audience the token endpoint is not
// served on. The provider has already held it to the issuer's origin, so only its
// path is left to compare, and a client naming it would otherwise be refused at
// every request.
func (op *oidcEndpoints) checkAssertionEndpoint(*config) error {
	endpoint := op.provider.AssertionTokenEndpoint()
	if endpoint == "" {
		return nil
	}

	u, err := url.Parse(endpoint)
	if err != nil || u.EscapedPath() != op.publicPath(op.paths[OIDCToken]) {
		return newConfigError("%s serves the token endpoint at %q, but the provider accepts assertions "+
			"naming %q: state the served URL with oidcprovider.WithAssertionTokenEndpoint",
			optionOIDCProvider, op.publicURL(op.paths[OIDCToken]), endpoint)
	}

	return nil
}

// publicURL is the URL a request is answered at when the chain serves it on
// path served: the issuer's origin, then served when it is at or under the
// issuer's own path, and the issuer's path before it otherwise.
//
// A chain cannot tell at construction whether a router strips the issuer's path
// before it, so this is the rule a consumer follows: the issuer states the public
// URL, and a chain mounted without stripping includes the path in its prefix.
func (op *oidcEndpoints) publicURL(served string) string {
	u, err := url.Parse(op.provider.Issuer())
	if err != nil {
		return served
	}

	return u.Scheme + "://" + u.Host + op.publicPath(served)
}

// publicPath is the path of publicURL, escaped. A served path needs no escaping
// (the options refuse one that does), so it is compared with the issuer's path
// decoded, and either is escaped where it is published.
func (op *oidcEndpoints) publicPath(served string) string {
	u, err := url.Parse(op.provider.Issuer())
	if err != nil {
		return served
	}

	base := strings.TrimRight(u.Path, "/")
	if underPrefix(served, base) {
		return (&url.URL{Path: served}).EscapedPath()
	}

	return (&url.URL{Path: base}).EscapedPath() + served
}

// plainHTTPAllowed reports whether the provider's issuer uses the http scheme,
// which construction permits only for oidcprovider.WithLoopbackHTTPIssuer on a
// loopback host. The endpoints that would otherwise insist on https answer
// plain http then.
func (op *oidcEndpoints) plainHTTPAllowed() bool {
	return issuerIsPlainHTTP(op.provider)
}

// issuerIsPlainHTTP reports whether p's issuer has the http scheme, compared as parsed,
// so that a scheme spelled in capitals is the same one.
func issuerIsPlainHTTP(p *oidcprovider.Provider) bool {
	u, err := url.Parse(p.Issuer())

	return err == nil && u.Scheme == "http"
}

// checkFrameAncestors requires the protection against framing the consumer's
// pages rest on, unless the consumer states those pages carry it themselves.
func (op *oidcEndpoints) checkFrameAncestors(c *config) error {
	if op.pagesCarryFrameAncestors {
		return nil
	}

	if l, ok := findInterceptor[*securityHeaders](c); ok && l.forbidsFraming() {
		return nil
	}

	return newConfigError("%s found that the chain's security headers do not forbid framing, and the "+
		"login and consent pages must not be framed: enable EnableSecurityHeaders with a "+
		"Content-Security-Policy whose frame-ancestors holds only 'none', 'self' or https origins; "+
		"if those pages carry frame-ancestors themselves, say so with "+
		"WithOIDCPagesCarryFrameAncestors", optionOIDCProvider)
}

// checkReporting refuses a session manager that does not report sign-in ends to
// the provider, because grants would then outlive a logout. It asks the manager,
// after the chain's wiring has run, because a manager can gain an observer then.
func (op *oidcEndpoints) checkReporting(c *config) error {
	if slices.ContainsFunc(c.sessionManagers, func(m *session.Sessions) bool {
		return !m.ReportsEndsTo(op.provider)
	}) {
		return newConfigError("%s found a session manager on the chain that does not report sign-in "+
			"ends to the provider, so grants would outlive a logout: build every manager with "+
			"session.WithEndObserver(provider)", optionOIDCProvider)
	}

	// A passkey manager ends sessions through its own manager, which can be a
	// different one from the chain's.
	if p := c.passkeysOf(); p != nil && !p.deps.Passkeys.ReportsEndsTo(op.provider) {
		return newConfigError("%s found the manager given to EnablePasskeys over a session manager that "+
			"does not report sign-in ends to the provider, so grants would outlive a passkey removal: "+
			"build the passkey manager's Deps.Sessions with session.WithEndObserver(provider)", optionOIDCProvider)
	}

	return nil
}

// consentsSharedPath is what the provider's two consent operations declare
// they share: the list answers the path, and a revocation the path and one
// segment.
const consentsSharedPath = "scrty.oauth2.consents"

// endpoints declares the operations answered at the provider's outer slot,
// OrderOIDCProvider, so the inventory lists each at the slot that serves it.
func (r *oidcOuterRouter) endpoints() []Endpoint {
	outer, _ := r.op.endpoints()

	return outer
}

// endpoints declares the operations answered at the provider's inner slot,
// OrderOIDCProviderSession: the resume and the user's consents. A revocation
// is answered by oidcConsentClients, registered at the same slot.
func (r *oidcInnerRouter) endpoints() []Endpoint {
	_, inner := r.op.endpoints()

	return inner
}

// endpoints declares every operation of the provider, split by the slot that
// answers it: outer at OrderOIDCProvider, inner at OrderOIDCProviderSession.
// Each operation is in exactly one of the two. Each answers 405 to a method it
// does not serve on its path. The discovery documents are declared where they
// are served, which the issuer decides.
func (op *oidcEndpoints) endpoints() (outer, inner []Endpoint) {
	placedBy := func(e OIDCEndpoint) string {
		if _, ok := op.overrides[e]; ok {
			return "WithOIDCProviderPath for " + e.String()
		}

		return "WithOIDCProviderPrefix"
	}

	at := func(e OIDCEndpoint, id string, req Requirement, methods ...string) Endpoint {
		return declare(optionOIDCProvider, placedBy(e), id, op.paths[e], MatchExact, OtherMethodsRefused, req, methods...)
	}

	revoke := at(OIDCConsents, OperationOAuth2ConsentsRevoke, RequiresSession, http.MethodDelete)
	revoke.Path = withSegment(op.paths[OIDCConsents], "client")
	revoke.Match = MatchSegment

	list := at(OIDCConsents, OperationOAuth2ConsentsList, RequiresSession, http.MethodGet)
	list.SharesPath = consentsSharedPath
	revoke.SharesPath = consentsSharedPath

	openid, oauth := op.metadata.servedPaths()

	document := func(id, path string) Endpoint {
		return declare(optionOIDCProvider, optionOIDCProvider, id, path, MatchExact, OtherMethodsRefused, RequiresNothing,
			http.MethodGet, http.MethodHead)
	}

	outer = []Endpoint{
		at(OIDCAuthorize, OperationOAuth2Authorize, RequiresNothing, http.MethodGet, http.MethodPost),
		at(OIDCToken, OperationOAuth2Token, RequiresClientAuthentication, http.MethodPost),
		at(OIDCUserInfo, OperationOAuth2UserInfo, RequiresBearer, http.MethodGet, http.MethodPost),
		at(OIDCRevoke, OperationOAuth2Revoke, RequiresClientAuthentication, http.MethodPost),
		at(OIDCIntrospect, OperationOAuth2Introspect, RequiresClientAuthentication, http.MethodPost),
		at(OIDCEndSession, OperationOAuth2EndSession, RequiresNothing, http.MethodGet, http.MethodPost),
		at(OIDCLogoutConfirm, OperationOAuth2EndSessionConfirm, RequiresNothing, http.MethodPost),
		at(OIDCCancel, OperationOAuth2AuthorizeCancel, RequiresNothing, http.MethodPost),
	}

	if op.deviceServed() {
		outer = append(outer,
			at(OIDCDeviceAuthorization, OperationOAuth2DeviceAuthorization, RequiresClientAuthentication, http.MethodPost),
			at(OIDCDeviceEntry, OperationOAuth2DeviceEntry, RequiresNothing, http.MethodGet, http.MethodPost),
		)
	}

	outer = append(outer,
		document(OperationOAuth2OpenIDConfiguration, openid),
		document(OperationOAuth2AuthorizationServerMetadata, oauth),
	)

	inner = []Endpoint{
		at(OIDCResume, OperationOAuth2AuthorizeResume, RequiresSession, http.MethodPost),
		list,
		revoke,
	}

	return outer, inner
}
