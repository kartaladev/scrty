// Package httpsec puts scrty's authentication, session, policy and
// authorization decisions in front of an HTTP handler.
//
// The decisions run as one ordered chain of interceptors. Each one reads and
// writes only through the small Request and ResponseWriter ports carried on an
// Exchange, so the same chain runs unchanged behind net/http and behind an
// integration for another framework: adapting a framework means implementing
// those two ports, not rewriting an interceptor. The library's own adapter for
// net/http is NewHTTPRequest and NewHTTPResponseWriter.
//
// # Slots
//
// An interceptor is registered at an Order, and the chain runs in ascending
// order with the lowest slot outermost and the handler innermost. The named
// slots are spaced, and the positions either side of each are deliberately
// free, so a consumer registers immediately before or after a built-in with
// Before and After rather than picking a number a later release may want.
//
// # Defaults, and replacing them
//
// Every behaviour here has a default that needs no configuration: a chain built
// with New and nothing else runs, and every built-in an Enable option turns on
// arrives already wired to sensible values. Each of those defaults is named in
// the godoc of the option that replaces it, and each port says what the library
// supplies when a consumer wires none of their own. Where a default is the safe
// answer rather than the convenient one — the login body bound before it is
// parsed, an unmatched authorization rule denying, a client address that cannot
// be attributed refused — the convenient answer is the option, never the
// starting point.
//
// # Request matchers
//
// A RequestMatcher is a predicate over a Request. It selects the requests an
// authorization rule decides (EnableAuthorization) and the requests a header
// profile applies to (WithHeaderProfile), and any func(Request) bool is one.
// The built-ins are AnyRequest, RequestWithMethod, RequestWithPath,
// RequestWithPathPrefix, RequestWithPathPattern, RequestWithHost,
// RequestWithHeader and SecureRequest, and And, Or and Not compose them. A
// built-in given an argument that cannot work panics when it is built, with an
// error wrapping ErrConfig. The path matchers compare the decoded path,
// case-sensitively with a trailing slash significant, unless the request
// declares RouteFolding: on fiber they follow the app's own CaseSensitive and
// StrictRouting settings. A rule for GET also covers HEAD. ExampleRequestMatcher
// writes a rule set with them.
//
// # Writing a first factor of your own
//
// An interceptor a consumer registers has everything a built-in has, including
// how the caller is published. An interceptor that authenticates a request
// calls WithCaller, which publishes the authentication result and the principal
// it resolved together. Publishing with authenticate.WithAuthentication alone
// announces the event without the caller, and every guard behind the
// interceptor — each of which reads identity.PrincipalFromContext — then
// refuses a caller that has just been authenticated, indistinguishably from a
// missing credential.
//
// An interceptor that authenticates on a session publishes the result and the
// session together with Exchange.PublishSession, and returns the error it
// reports, which refuses a session that belongs to no family and publishes
// nothing; the chain answers it with 500. SessionFromContext then
// returns the session to the handler, and the session-touch step records its
// activity after the handler, through the session manager the chain was wired
// with: the first enabled built-in's, or the one WithSessions names,
// which a chain whose only authenticator is the consumer's own needs. The
// interceptor then calls Exchange.EvaluatePerRequest, which runs the
// per-request policy phase with the challenge handling the built-ins apply: a
// denial is returned, and a challenge is marked where its gate reads it, a
// session entering the enrolment-only state being stored before the request
// goes on. It refuses, running no policy, anything but the pair PublishSession
// published. The built-in bearer authenticators resolve their sessions through
// PublishSession and the same per-request handling, so a consumer's
// interceptor refuses and marks exactly as they do.
//
// # Bearer modes
//
// A chain runs one bearer mode. The default is the signed token
// (EnableBearerToken): every credential-issuing endpoint mints a token through
// the consumer's generator, naming its session through the token's jti. The
// opt-in alternative is the session reference (EnableSessionBearer): the
// session's own identifier is the credential, and form login, magic link,
// federated login redemption, passwordless passkey login, second-factor
// verification and recovery completion issue it in place of a token. Both
// modes run the same resolution core after extraction, so they refuse
// identically, including a superseded session presented after its renewal
// window, which is refused with ErrAuthenticationRequired joined to
// session.ErrReused once its family is revoked. Enabling both modes, or
// giving a credential-issuing endpoint a token generator in the
// session-reference mode, is a configuration error from New.
//
// A session reference authenticates on every request by default, as native
// clients and APIs need. A deployment that hands one to page scripts, such as an
// OpenID Provider's login page resuming an authorization request, confines it
// with WithSessionBearerRequests: the reference then authenticates only on the
// chain's own endpoints and on the requests the consumer's matcher admits, and
// any other request carrying one is refused with ErrSessionReferenceNotAccepted
// before a store is asked. The session cookie is never confined.
//
// The renewal endpoint (EnableSessionRenewal) issues in either mode too: it
// rotates the request's session with a grace window and answers with the
// successor's credential. Under the manager's unused-successor recovery, a
// renewed credential presented after its window is refused on every request
// but a renewal, which alone the core lets through to that endpoint, with
// nothing published on the way.
//
// # Browsers and native clients: two chains
//
// A chain delivers cookies or tokens, never both. EnableSessionCookie
// authenticates a browser by a session cookie and every sign-in on that chain
// sets it; EnableBearerToken and EnableSessionBearer authenticate a native
// client by a credential in the Authorization header and every sign-in on that
// chain returns one. New refuses a chain that enables both. A deployment that
// serves both kinds of client builds two chains over one session manager, so a
// sign-in is one session whichever client holds it:
//
//   - Browsers use the cookie chain, at the default paths, with
//     EnableCSRFProtection and EnableSecurityHeaders beside the cookie.
//   - Native clients and APIs use the token chain. Under WithBasePath when it
//     serves built-in endpoints (sign-in, renewal), so its paths do not meet
//     the cookie chain's. A token chain that only verifies access tokens has no
//     built-in endpoint to move, and WithBasePath refuses it; it is mounted
//     under a mux prefix instead, with WithPathPrefix on its resource server
//     naming the same prefix.
//
// On a cookie chain a request carrying the session cookie and an Authorization
// header, of any scheme or value, is refused with ErrAuthenticationRequired at
// OrderSessionCookieGuard, before Basic authentication or a resource server
// reads it; neither credential silently wins. Only the OpenID Provider's outer
// endpoints are exempt (see EnableSessionCookie). An API that takes access
// tokens from a same-origin page therefore belongs on the token chain: the
// browser attaches the cookie on its own, so a request from that page carries
// both.
//
// A refused cookie is expired in the response when the pipeline judged the
// reference it names: missing, expired, unreadable, reused, or refused at the
// renewal endpoint. It is kept when no verdict was reached: an outage, a
// throttled source or a limiter that cannot answer, a CSRF failure. Under the
// manager's unused-successor recovery, a superseded cookie that must be
// renewed is refused with ErrAuthenticationRequired joined to
// session.ErrRenewalRequired, kept only on a chain with EnableSessionRenewal
// (expired otherwise, since nothing can renew it), and not charged to its
// source; a page that receives that refusal posts to the renewal endpoint,
// which sets the successor's cookie. See EnableSessionCookie for the full
// list.
//
// New refuses a cookie chain, whether it uses EnableSessionCookie or a
// consumer's own CookieAuthenticator, whose pages may be framed: another site
// could frame them and act through the user's cookie. The layer must be
// enabled (EnableSecurityHeaders) with a document policy that forbids framing,
// which the default profile does, and every route profile (WithHeaderProfile)
// must forbid it too, as APIHeaders does. Pages not ready for the nonce policy enable it
// with the framing-only form
// EnableSecurityHeaders(WithHeader("Content-Security-Policy", "frame-ancestors
// 'none'")), which sends nosniff, Referrer-Policy and HSTS too and breaks no
// inline script. A deployment whose proxy or CDN sets the headers gives
// WithoutSecurityHeaders instead, and answers for them itself; an OpenID
// Provider chain that does so also gives WithOIDCPagesCarryFrameAncestors. The
// CSRF check is made first. A chain with no cookie authenticator is not
// affected.
//
//	browsers, err := httpsec.New(
//		httpsec.EnableCSRFProtection(),
//		httpsec.EnableSecurityHeaders(),
//		httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{Sessions: sessions, Users: users}),
//	)
//	natives, err := httpsec.New(
//		httpsec.WithBasePath("/api"),
//		httpsec.EnableFormLogin(loginDeps),
//		httpsec.EnableBearerToken(bearerDeps),
//	)
//	mux.Handle("/api/", natives.Middleware()(handler))
//	mux.Handle("/", browsers.Middleware()(handler))
//
// # One binary: the provider and its API
//
// The OpenID Provider needs the browser's sign-in, so it runs on the cookie
// chain (EnableOIDCProvider). The API that takes its access tokens runs on a
// token chain that runs no provider of its own, mounted under a mux prefix
// with a resource server whose FromProvider names the provider the cookie
// chain serves; the token is verified through it with no network call:
//
//	api, err := httpsec.New(
//		httpsec.EnableDPoP(httpsec.DPoP{PublicURL: "https://app.example.com"}),
//		httpsec.EnableResourceServer("https://app.example.com/api",
//			httpsec.WithPathPrefix("/api/"),
//			httpsec.FromProvider(provider),
//		),
//	)
//	mux.Handle("/api/", api.Middleware()(handler))
//
// A token chain that trusts a DPoP-bound provider must enable DPoP, as above.
//
// # One API handler behind both chains
//
// The same handler can serve first-party pages and third-party clients: mount
// it at "/app/api/" behind the cookie chain, with the prefix stripped, and at
// "/api/" behind the token chain. Check scopes on the token mount only. A
// third-party token carries the grant the user gave that client, so its scopes
// bound what the client may do; the cookie carries the user, who is not limited
// to a client's grant, so the cookie mount has no scopes to check.
//
//	requireScope := func(scope string, next http.Handler) http.Handler {
//		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
//			auth, ok := authenticate.AuthenticationFromContext(r.Context())
//			if !ok || !slices.Contains(auth.Principal.Scopes, scope) {
//				http.Error(w, "forbidden", http.StatusForbidden)
//
//				return
//			}
//
//			next.ServeHTTP(w, r)
//		})
//	}
//
//	mux.Handle("/app/api/", browsers.Middleware()(http.StripPrefix("/app", apiHandler)))
//	mux.Handle("/api/", natives.Middleware()(requireScope("orders:read", apiHandler)))
//
// # A credential field reads the body, and only the body
//
// Form login, the MFA verify endpoint and the MFA enrolment endpoints each
// bind a credential field from the parsed POST body. A credential in the URL
// query never authenticates, because a query string reaches access logs,
// proxy logs and the Referer header. Request.FormValue looks in the posted
// form first and falls back to the URL query, on every adapter, for consumer
// interceptors that legitimately read a query parameter; only these
// credential reads narrow to the body alone. The narrowing carries two
// consequences, both deliberate: a body is read as a form only when it
// declares "application/x-www-form-urlencoded", so a "multipart/form-data"
// submission is refused with ErrCredentialsMissing rather than parsed; and a
// urlencoded body that does not parse yields no credential at all, rather
// than the pairs that did parse before the error. An MFA method that declares
// a JSON body instead is read under the same rule: the body only, and only
// when it declares a JSON media type.
//
// # Failing closed
//
// A refusal leaves the chain as an error and nothing else: this package writes
// no body for one, and never renders the error's text. StatusForError is the
// one public mapping from a refusal to the status it is answered with, so a
// consumer's own error handling agrees with the library on everything it does
// not handle itself. An error the mapping does not recognise is a server
// fault, never a quiet success, and a request whose interceptor returned an
// error never reaches the downstream handler. LookupStatus returns the same
// status and also reports whether the library recognised the error as its own,
// so an error handler chaining several mappers leaves the library's refusals
// and dependency failures to it and answers only the rest.
//
// The refusals this package defines itself are ErrAuthenticationRequired,
// ErrCredentialsMissing and ErrRequestTooLarge; everything else a consumer
// sees is the refusal the core that decided it returned, unwrapped and
// unrenamed. A request that must satisfy a challenge before it continues is
// refused with a *ChallengeError, which carries the challenge as fields and
// names only its kind in text.
//
// A locked account's login is the one refusal concealed by default: form
// login, Basic and account recovery's password proof answer it as a wrong
// password, joined to the lock so a consumer's handler still sees it, and
// WithLockDisclosure answers it with the lock itself, mapped to 429.
//
// Form login, Basic, the re-proof and account recovery's password proof resolve
// the identifier before the lockout, and judge, count and hold failures under
// the account it names (the user identifier of the resolution's Details), so a
// renamed account keeps its lockout and a later holder of its old username
// inherits none of it. A successful login or re-proof clears them, and the
// password change that ends recovery clears them through the password-change
// gate. This needs an authenticator that exposes an
// authenticate.IdentifierResolver: scrty's password provider and FirstOf do, and
// a consumer's wrapper around one must forward ResolveIdentifier and EmailLogin.
// One that exposes none keeps the identifier as typed as its key, and a rename
// then leaves its lockout state behind.
//
// A successful password change at the resolve endpoint
// (EnablePasswordChangeGate with WithPasswordChangeEndpoint) ends the user's
// other sessions by default, after the consumer's function succeeds and never
// when it refuses, keeping the session the request arrived with and its rotated
// successor. Provider grants of the ended sign-ins that do not hold
// offline_access end with them. WithoutPasswordChangeSessionRevocation keeps
// the other sessions: they then outlive the change, including one signed in
// with the old password.
//
// A password attempt that finds every verification slot of the authenticator
// busy (authenticate.WithPasswordVerificationLimit) is refused with
// authenticate.ErrVerificationBusy, which StatusForError maps to 503, and the
// response carries Retry-After: 1. The chain answers 503 only for its own
// acquisition, made before the account is loaded or judged, and counts it as
// no failure, so it says nothing about the account. An authenticator, or a
// recovery password check, that returns the busy error itself does so after
// the account was judged, where a 503 would tell a locked account or a valid
// recovery code apart: that late busy is answered as the user-store outage
// (authenticate.ErrUnavailable) it stands for, 401 and charged to the source
// as an outage is, with no Retry-After. An error matching both is the outage.
// An authenticator that does not offer authenticate.VerificationSlots is not
// bounded here and cannot be answered busy.
//
// The ready-made renderer is the prblmsec module,
// github.com/kartaladev/scrty/httpsec/prblmsec: it answers each refusal as an
// RFC 9457 problem document through prblm, with the status StatusForError
// gives and a type a client can act on, and delivers a challenge's token. Set
// its prblm handler's Write as WithErrorHandler on net/http; gin and fiber use
// prblm's own adapters, as that module documents.
//
// WithErrorHandler replaces what a refusal is answered with on the net/http
// chain only. A framework that already owns how a request is refused keeps that
// ownership: on gin the refusal goes to gin's error channel, and on fiber to
// fiber's error handler.
//
// # Rate limits
//
// Every limiter the chain builds comes from one factory: the in-memory default,
// a limiter of its own per flow in this process, or the consumer's
// (WithRateLimiterFactory), for example one backed by storage every replica
// shares. Each flow asks for its own namespace, limit and window, so replacing
// the storage keeps every flow's own policy. The sites, by namespace:
//
//   - "password-login": EnableFormLogin and EnableBasicAuth, one limiter the
//     two endpoints share, so a source spraying passwords across both spends
//     one allowance: failed logins and locked-account refusals per source, 50
//     per 15 minutes.
//   - "api-key": EnableAPIKey, failures per source, 20 per minute.
//   - "magic-link-redeem": EnableMagicLink, failures per source, 10 per 15
//     minutes.
//   - "oidc.handoff": EnableOIDCLogin's handoff redemption, failures per
//     source, 10 per 5 minutes unless WithOIDCHandoffRateLimit says otherwise.
//   - "passkey-login": EnablePasskeys' passwordless begin, every begin per
//     source, 30 per 15 minutes.
//   - "account-recovery": EnableAccountRecovery's complete endpoint, failures
//     per source, 10 per 15 minutes.
//   - "account-recovery-start": EnableAccountRecovery's start endpoint, every
//     start per source, 10 per hour.
//   - "mfa-verify": EnableMFA's verification throttle, failures per user, 5
//     per 15 minutes.
//   - "mfa-enrol-begin": EnableMFAEnrolment, every begin per user, 5 per hour.
//   - "mfa-enrol-confirm": EnableMFAEnrolment, failed confirmations per user,
//     5 per 15 minutes.
//   - "recovery-user": the recovery.Recoverer EnableAccountRecovery builds,
//     failed recoveries per user, 5 per 15 minutes.
//
// A flow given a limiter of its own (WithLoginLimiter, WithBasicAuthLimiter,
// WithAPIKeyLimiter, WithMFAVerifyLimiter and the like) uses that one, and the
// factory is never asked for it. The two password endpoints then run under
// flows of their own, "password-login-form" and "password-login-basic", so the
// IPv6 aggregate each is given is built under "password-login-form-ipv6-aggregate"
// or "password-login-basic-ipv6-aggregate" and shares nothing with the other
// endpoint's. The components a consumer builds and hands
// the chain — the recovery.Codes of RecoveryDeps and the passkey.Passkeys of
// PasskeyDeps — build their limiters themselves, through their own factory
// options (recovery.WithCodesLimiterFactory, passkey.WithConfirmLimiterFactory).
// Every source guard the chain builds keys IPv6 clients by the chain's prefix
// (WithIPv6SourcePrefix), and also counts them by an aggregate: by default a
// /56 at 4 times the flow's limit, over the flow's window, built from the
// factory under "<flow>-ipv6-aggregate" even for a flow that was given a
// limiter of its own, so a client rotating through the /64s of its allocation
// cannot buy a fresh allowance with each. For a flow given its own limiter, the
// limit and window are the ones that limiter reports (its Policy). Set it with
// WithIPv6Aggregate, or
// turn it off with WithoutIPv6Aggregate; the default is skipped when the source
// prefix is /56 or wider.
//
// # A dependency's failure never reaches a record or a returned error's text
//
// When a consumer-supplied dependency fails — a store, a user loader, a
// contact resolver, a sender, a rate limiter — this package writes neither the
// dependency's error text nor a value it may quote into a log record or into
// the text of an error it returns. A record instead carries a fixed reason
// naming what failed and the error's Go type; a returned error carries fixed
// library text of its own. In both cases the dependency's error stays
// reachable: a record's message and WithLogger together tell an operator which
// check failed and with what kind of error, and a returned error still matches
// the original by errors.Is and errors.As, and StatusForError maps it exactly
// as it would have mapped the dependency's own error. A consumer who wants the
// dependency's full text — a row a store could not read, a bucket key a
// limiter quoted back — logs it inside their own implementation of the port
// the failure came from; that implementation is the only place that knows what
// the text may contain.
//
// A few records are a deliberate exception, and keep the library's own text on
// purpose because it is not a dependency's: EnableBearerToken's debug record
// of a token that failed verification, so an operator can tell an expired
// token from a wrong signature or a wrong audience; EnableOIDCLogin's WARN
// record of a back-channel logout token that failed verification, naming the
// rule it failed; and the OIDC manager's record of an invalid ID token. Each
// is named again on the option or method that writes it. No other dependency
// text, and no personal data beyond what a capability's own godoc names (the
// throttled source address, the opaque user reference in MFA and policy
// records), is ever added to a record.
//
// # The SSO callback and the authorization response's iss
//
// EnableOIDCLogin's callback reads the response's "iss" parameter (RFC 9207)
// and forwards it, as received, to the relying party in oidc.CallbackParams,
// for a code response and an error response alike. The relying party checks
// it against the provider's issuer before the flow is spent, as the
// provider's IssuerResponse says: by default a present "iss" must equal the
// issuer exactly, and an absent one is refused only when the provider's
// discovery document advertises authorization_response_iss_parameter_supported.
// A response that names another issuer, or lacks a required one, is refused
// with the answer an authentication failure gets.
//
// A repeated "iss" (or a repeated code, state or error) is refused at the
// handler, whatever the provider's IssuerResponse, because a parameter
// that appears twice can mean two things to two readers. So is an error link
// with no state, or without the flow cookie: it is refused as an invalid
// state before the relying party is asked, so no issuer check runs and
// nothing is spent.
//
// A refusal on "iss" leaves the flow unspent and its cookie in place, so a
// response forged by another authorization server cannot cancel the login: the
// genuine callback that follows still completes. A parked request is not
// resumed on such a refusal; the user gets the plain refusal. Each refusal is
// logged through the sampled refusal log by its reason only, "issuer-mismatch"
// or "issuer-missing", with the provider's registered name; the received value
// is never logged. The check runs before the flow is found, so a forged
// callback naming no flow of the browser's reaches it too: an issuer refusal,
// like an invalid state, emits no failed-login event. To give up the check for
// a provider whose "iss" legitimately differs from its issuer, set that
// provider's IssuerResponse to oidc.IssuerResponseIgnored, which also gives up
// the mix-up defence it provides.
//
// # Administration endpoints
//
// EnableAdminEndpoints serves user, role and assignment administration from
// the chain, under /admin by default. Only super administrators are served:
// installations are run by one governance team, and a caller without a super
// role would be refused by the store's write guards anyway. A later change will
// add delegated administration. The callers admitted are the chain's own cookie
// session, a provider access token carrying the administration scope, and, with
// WithAdminSessionBearer, a session a built-in bearer authenticated; every other
// credential is refused. See EnableAdminEndpoints for the order a request is
// judged in, and ExampleEnableAdminEndpoints_isolated for serving them from a
// chain of their own.
//
// # Sweeping expired state
//
// Some built-ins keep one-time state in managers the chain builds itself: the
// pending challenges of EnableMFA's challenge methods, and the issued codes and
// hold tokens of the recovery core EnableAccountRecovery builds. No task built
// outside the chain can reach those managers, so Chain.ExpiryTasks returns the
// tasks that delete their expired records, one per enabled component, for an
// expiry.Runner or a scheduler. Components the consumer builds and hands to the
// chain, such as a session store or a passkey.Passkeys, are swept through their
// own packages' tasks.
package httpsec
