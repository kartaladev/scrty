# scrty

Authentication and authorization for Go applications.

## Modules

| Module | Contents |
|---|---|
| `github.com/kartaladev/scrty` | Core packages. Production builds import only the standard library. |
| `github.com/kartaladev/scrty/test` | Shared test helpers and conformance suites. No other scrty module imports it; run the suites from your own tests to check your implementations. |
| `github.com/kartaladev/scrty/httpsec/prblmsec` | Answers refusals as [RFC 9457 problem details](#problem-details-rfc-9457) through prblm. |
| `github.com/kartaladev/scrty/<integration>` | One nested module per framework, driver, scheduler or DI container, added as scrty grows. |

Importing the core module adds no framework, driver or test tooling to your module graph. A test in
this repository enforces that.

## Install

Add the core module, and any nested module you use. Every published module is released in lockstep, so
use one version for all of them:

```sh
go get github.com/kartaladev/scrty@v0.7.0
go get github.com/kartaladev/scrty/store/pgxstore@v0.7.0
go get github.com/kartaladev/scrty/httpsec/prblmsec@v0.7.0
```

- [CHANGELOG.md](CHANGELOG.md) lists what each release changes, and states every breaking change.
  While the major version is 0, no compatibility is promised between minor releases.
- [SECURITY.md](SECURITY.md) says how to report a vulnerability, privately, and how fixes are
  disclosed.
- [RELEASING.md](RELEASING.md) is the procedure a maintainer follows to cut a release.

**Supported versions.** Only the latest minor release receives security fixes, which today is the
`0.7.x` line, as [SECURITY.md](SECURITY.md) states.

## Supported Go versions

scrty requires **Go 1.27** or later. Every module declares `go 1.27`.

The floor is 1.27, not 1.26, because scrty's JOSE stack reads and writes JSON through
`encoding/json/v2`, which reaches the standard library in Go 1.27. On Go 1.26 it builds only under
`GOEXPERIMENT=jsonv2`, and scrty does not ask the applications that embed it to set a
build-environment flag.

Security fixes go to the latest minor release only, per [SECURITY.md](SECURITY.md).

## Identifiers are not secrets

`pkg/id` identifiers are sortable UUIDv7 values. They embed a timestamp and a partly predictable
counter, so never use one as a credential, session token or link secret. Those come from
`crypto/rand` in the packages that mint them.

## Endpoints and the base path

Every built-in endpoint answers at a default path that says what it does. Each path, and each
option that changes it, is a documented constant (`httpsec.DefaultLoginPath` and the rest), so a
client, a test or a proxy rule can name the same thing the library does. Nothing needs configuring.

| Endpoint | Default path | Replace with |
|---|---|---|
| Password sign-in | `POST /sign-in/password` | `httpsec.WithLoginRequestPath` |
| Magic link request, redeem | `POST /sign-in/magic-link`, `POST /sign-in/magic-link/redeem` | `httpsec.WithMagicLinkRequestPath`, `httpsec.WithMagicLinkConsumePath` |
| Passwordless passkey sign-in | `POST /sign-in/passkey/{begin,finish}` | `httpsec.WithPasskeyPasswordlessPrefix` |
| Sign-out | `POST /sign-out` | `httpsec.WithLogoutRequestPath` |
| SSO start, callback | `GET /sso/login/{provider}`, `GET /sso/callback/{provider}` | `httpsec.WithOIDCAuthorizePath`, `httpsec.WithOIDCCallbackPath` |
| SSO handoff, back-channel logout | `POST /sso/handoff`, `POST /sso/backchannel-logout/{provider}` | `httpsec.WithOIDCHandoffPath`, `httpsec.WithOIDCBackchannelLogoutPath` |
| Passkey registration | `POST /passkeys/register/{begin,finish,confirm,confirm-email}` | `httpsec.WithPasskeyRegistrationPrefix` |
| Passkey list, rename, remove | `GET /passkeys`, `POST /passkeys/rename`, `POST /passkeys/remove` | `httpsec.WithPasskeyCredentialsPrefix` |
| Second factor: begin, verify, list methods | `POST /mfa/challenge/{method}`, `POST /mfa/verify/{method}`, `GET /mfa/methods` | `httpsec.WithMFABeginPrefix`, `httpsec.WithMFAVerifyPrefix`, `httpsec.ListingPath` |
| Second-factor enrolment | `POST /mfa/enrol/begin/{method}`, `/mfa/enrol/confirm/{method}`, `/mfa/enrol/confirm-email/{method}` | `httpsec.WithEnrolmentBeginPrefix` and the two like it |
| Re-authentication | `/reauth/methods`, `/reauth/challenge/{method}`, `/reauth/verify/{method}`, `/reauth/password` | `httpsec.WithReauthenticationPrefix` |
| Session renewal, signal stream | `/session/renewal`, `GET /session/signals` | `httpsec.WithRenewalPath`, `httpsec.SessionSignals.Path` |
| Session management | `/sessions`, `/sessions/{handle}` | `httpsec.WithSessionManagementPrefix` |
| Account recovery | `/recovery/{start,complete,finish,cancel,codes}` | `httpsec.WithRecoveryStartPath` and the four like it |
| Key set | `GET /.well-known/jwks.json` | `httpsec.WithJWKSEndpointPath` |
| OpenID Provider | `/oauth2/*` | `httpsec.WithOIDCProviderPrefix`, `httpsec.WithOIDCProviderPath` |

The sign-in methods sit under `/sign-in`, the relying-party (SSO) side under `/sso`, and `/oauth2`
means only "scrty is the provider". The password-change endpoint has no default: it exists only
when you give `httpsec.WithPasswordChangeEndpoint` a path. A successful change there ends the
user's other sessions by default (the caller's own session stays), after your function succeeds and
never when it refuses; `httpsec.WithoutPasswordChangeSessionRevocation` keeps them, which lets a
session signed in with the old password outlive the change. To let the user choose, opt out and call
`session.Sessions.EndOtherSignIns` from your own function once the new password is written. Grants of
the ended sign-ins that lack `offline_access` end with them.
A session signed in more than 15 minutes ago is refused at that endpoint before anything changes, and
the current password can be required too: see "The password-change endpoint" under Account recovery.

`Chain.Endpoints()` lists every operation the chain answers, each at its resolved path, with a
stable `OperationID` (`scrty.sign-in.password`, `scrty.mfa.verify`, ...), the methods it answers
and what a request needs to reach it. It does not list the interceptors you register yourself,
or the pages you serve.

### The base path

`httpsec.WithBasePath("/auth")` answers every built-in endpoint under `/auth`. A path setting is
the path within the base: with `WithBasePath("/auth")`, password sign-in answers
`/auth/sign-in/password`, and `WithLoginRequestPath("/signin")` makes it `/auth/signin`. The
unprefixed path passes through to your application. The default is no base path, under which
every endpoint answers at its own path.

```go
chain, err := httpsec.New(
	httpsec.WithBasePath("/auth"),
	httpsec.EnableFormLogin(deps), // POST /auth/sign-in/password
	httpsec.EnableLogout(logoutDeps), // POST /auth/sign-out
)
```

The key set, the provider's endpoints and everything the chain derives from a path (the exemptions
the gates give sign-out, the three cookie scopes, the CSRF and CORS exemptions, the URLs the
provider publishes) follow the base path.

**What does not move:**

- **Your pages.** The magic-link confirm page (`magiclink.WithConfirmPath`), the provider's login,
  consent, logout and logged-out pages, and every redirect destination are served by your
  application, often on another origin. The magic-link redeem endpoint that the confirm page posts
  to is the chain's, and does move.
- **Authorization rules.** They describe your own routes and keep judging them.
- **Routes you give the chain.** Recovery cool-down routes, cross-site exemptions and
  header-profile matchers name the moved paths; see the migration steps.
- **Interceptors you register.** They answer where you wrote them to.
- **A prefix a proxy already strips.** The chain matches the path it receives and never reads
  `X-Forwarded-Prefix`. If your proxy or `http.StripPrefix` removes `/auth` before the chain sees
  the request, set no base path. Setting both answers nothing: every built-in path passes through.
- **The authorization server metadata.** With the provider, the OpenID configuration sits at the
  issuer followed by `/.well-known/openid-configuration`, so an issuer that includes the base path
  keeps it under the base. The OAuth authorization server metadata is always at the host root, at
  `/.well-known/oauth-authorization-server` followed by the issuer's path (RFC 8414 section 3). A
  gateway that forwards only `/auth/*` must route it to the chain as well.

A base path that leaves something stale fails `httpsec.New` rather than the first request: a base
path on a chain with no built-in endpoint, a path you set that repeats the base path, an issuer
that does not cover the base path (`httpsec.WithoutOIDCIssuerBasePathCheck` waives it, for a
gateway that routes `/.well-known/*` to the chain), a cool-down route or cross-site exemption left
at a pre-base path (`httpsec.WithoutBasePathRouteCheck`), and a provider whose registered redirect
URL cannot reach the callback (`httpsec.WithoutOIDCRedirectPathCheck`). Each waiver's godoc says
what it gives up. A base path that repeats a default's first segment, such as `/sso`, answers
`/sso/sso/login/{provider}`: that is what was configured, and it is not refused.

### Browsers and native clients: two chains

A chain delivers cookies or tokens, never both. `httpsec.EnableSessionCookie` signs a browser in
with a `__Host-scrty-session` cookie and every sign-in on that chain sets it; a token chain
(`EnableBearerToken` or `EnableSessionBearer`) returns a credential instead. `httpsec.New` refuses
a chain that enables both. To serve browsers and native clients, build two chains over one session
manager, so a sign-in is one session whichever client holds it:

```go
browsers, err := httpsec.New(
	httpsec.EnableCSRFProtection(),
	httpsec.EnableSecurityHeaders(),
	httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{Sessions: sessions, Users: users}),
)
natives, err := httpsec.New(
	httpsec.WithBasePath("/api"), // its sign-in answers at /api/sign-in/password
	httpsec.EnableFormLogin(loginDeps),
	httpsec.EnableBearerToken(bearerDeps),
)

mux.Handle("/api/", natives.Middleware()(handler))
mux.Handle("/", browsers.Middleware()(handler))
```

**Security headers.** Like CSRF protection, this is a decision the cookie chain must make:
`httpsec.New` fails with `ErrConfig` when a cookie authenticator (`EnableSessionCookie`, or your own
`CookieAuthenticator`) is registered and the chain's pages may be framed, because another site could
frame them and act through the user's cookie. The CSRF check comes first. Enable the layer with its
default profile, or, for pages not ready for the nonce policy, with a policy that restricts only
framing (it still sends `nosniff`, `Referrer-Policy`, COOP and HSTS):

```go
httpsec.EnableSecurityHeaders() // the full default profile, frame-ancestors 'none' included

httpsec.EnableSecurityHeaders(
	httpsec.WithHeader("Content-Security-Policy", "frame-ancestors 'none'"), // framing only
)
```

A policy that is report-only, has no `frame-ancestors`, or allows a source other than `'none'`,
`'self'` or a named https origin (a wildcard, a scheme-only source, an `http` origin) is refused too,
and so is a route profile given to `WithHeaderProfile` that does not forbid framing: `APIHeaders()`
does, and the error names any profile that does not.
A deployment whose proxy or CDN sets the headers gives `httpsec.WithoutSecurityHeaders()` instead,
and sets `frame-ancestors`, `nosniff`, HSTS and `Referrer-Policy` there; the library cannot check
it. On an OpenID Provider chain that opts out, also give `WithOIDCPagesCarryFrameAncestors`.
Giving both `EnableSecurityHeaders` and `WithoutSecurityHeaders` is an error. Chains with no cookie
authenticator are not affected.

A token chain that serves built-in endpoints (sign-in, renewal) moves them under `WithBasePath`.
One that only verifies access tokens has no built-in endpoint to move, and `WithBasePath` refuses
it: mount it under a mux prefix and give its resource server `WithPathPrefix` for the same prefix
(see [Resource server](#resource-server)).

**Confining a session reference.** A session reference (`EnableSessionBearer`) authenticates on every
request by default, which is what native clients and APIs need. A deployment that hands a reference to
page scripts, such as an OpenID Provider's login page resuming an authorization request, gives
`httpsec.WithSessionBearerRequests`, so a script that steals the reference cannot call the rest of the
application with it:

```go
httpsec.EnableSessionBearer(deps,
	httpsec.WithSessionBearerRequests(httpsec.RequestWithPathPrefix("/api/v1")), // or AnyRequest().Not() for the chain's own endpoints only
)
```

The reference then authenticates on the chain's own endpoints, matched by path and method under
`WithBasePath`, and on the requests the matcher admits. Anywhere else it is refused with
`httpsec.ErrSessionReferenceNotAccepted` (401) before any store call, without being counted against the
source. The chain's own endpoints cannot be removed from that set: a stolen, fresh reference still
reaches the ones that need a session, so bind it to a key with `EnableDPoP`. The session cookie is not
confined. A consumer route that calls `SwitchActiveRole` with a reference must be admitted by the matcher.

A host-only session cookie name must carry the `__Host-` prefix, which is the default. A name with
the `__Secure-` prefix is for a cookie that is shared across subdomains, so use it only together
with `httpsec.WithSessionCookieDomain`.

**On Fiber, keep `encryptcookie` away from the session cookie.** The Fiber adapter reads the
`Cookie` header as it arrived, so it still sees a duplicated or quoted session cookie that fasthttp's
parser would clean up. Fiber's `encryptcookie` middleware rewrites cookies in the parsed copy, so the
chain would read the ciphertext and no sign-in would stick: the request is refused, never
authenticated. List the session cookie's name in `encryptcookie.Config.Except`:

```go
app.Use(encryptcookie.New(encryptcookie.Config{
	Key:    key,
	Except: []string{httpsec.DefaultSessionCookieName},
}))
app.Use(fibersec.Middleware(browsers))
```

The cookie is already an opaque random identifier, so encrypting it adds nothing.

**On Fiber, path rules follow fiber's routing.** With fiber's defaults (`CaseSensitive: false`,
`StrictRouting: false`) the app routes `/ADMIN` and `/admin/` to the `/admin` handler, so the path
matchers (`RequestWithPath`, `RequestWithPathPrefix`, `RequestWithPathPattern`) ignore ASCII letter
case and trailing slashes too, and a deny rule for `/admin` cannot be passed by changing the case.
Only literal trailing slashes fold: fiber routes `/public%2F` to `/:doc`, not `/public`, and so does
the matcher. The encoded slash stays part of the last segment, so a pattern ending in `*` matches it
with that segment: `RequestWithPathPattern("/admin/*")` selects `/admin/x%2F`, which fiber routes to
`/admin/:id`. With `UnescapePath: true` fiber decodes first and routes `/admin%2F` to `/admin`, and
the matcher folds it too. The setting is read from the serving app on every request, and a mounted
sub-app follows its parent. Set `CaseSensitive: true` and `StrictRouting: true` for exact matching. One
limit: fiber folds only to choose the route, and the handler sees the path as the client sent it, so
a permit naming a resource below a `:param` or `*` route (`/files/readme.txt` in front of
`/files/*`) also permits `/FILES/README.TXT`, and `RequestWithPath("/readme.txt")` in front of
`/*` also permits `/readme.txt/`, whose handler is given `readme.txt/`. Select such a resource with
an exact predicate of your own, or set `CaseSensitive: true` (case) and `StrictRouting: true`
(trailing slash). A predicate over `Request.Path` sees the path as sent and can read
`httpsec.RouteFolding`; a `Request` wrapper of your own must forward `FoldsRoutes`.

### Migrating

Adopting a base path, or upgrading from a build that used the earlier default paths:

1. Set `httpsec.WithBasePath`, and make every path you set explicitly relative to it. A path that
   repeats the base is refused.
2. Update each OIDC provider's registered redirect URL, now ending in `/sso/callback/{name}` under
   the base. `httpsec.New` refuses to build until they agree. A back-channel logout URI
   registered with a provider is not checked: update it to include the base path yourself.
3. Give the OpenID Provider an issuer that includes the base path, or waive the check when your
   gateway routes `/.well-known/*` to the chain.
4. Rewrite the cool-down routes, cross-site exemptions and header-profile paths that name built-in
   endpoints to the moved paths. `httpsec.New` finds the first two; a header-profile matcher is a
   function it cannot read, so compare against `Chain.Endpoints()`.
5. Point resource servers at the moved key set URL (the provider's published `jwks_uri` follows
   it), and route `/.well-known/oauth-authorization-server/...` at the host root if you use it.
6. Update client code that calls a built-in endpoint by its earlier default path, and consumer
   pages that post to the provider's resume or logout-confirm endpoints. The earlier defaults were
   `/login`, `/logout`, `/login/magic` and `/login/magic/consume`, `/passkey/login/{begin,finish}`,
   `/passkey/register/*`, `/passkey/credentials`, `/oauth2/authorization/{provider}`,
   `/login/oauth2/callback/{provider}`, `/login/oauth2/handoff`,
   `/logout/oauth2/backchannel/{provider}`, `/mfa/begin/{method}` and `/reauth/begin/{method}`;
   each is now the path in the table above. Option names did not change, only their defaults.

## OIDC

`oidc` logs users in through external OpenID Connect providers; `httpsec.EnableOIDCLogin` answers
the HTTP endpoints for it. Wire the pieces in order:

```go
registry, err := oidc.NewRegistry(oidc.Provider{
	Name:         "corp",
	Issuer:       "https://idp.example.com",
	ClientID:     "scrty",
	ClientSecret: corpClientSecret,
	RedirectURL:  "https://app.example.com/sso/callback/corp",
})

broker, err := oidc.NewBroker(oidc.NewMemoryLinkStore(), users)
relyingParty, err := oidc.NewRelyingParty(registry, broker)
handoffs, err := oidc.NewHandoff(oidc.NewMemoryHandoffStore(), users)

chain, err := httpsec.New(
	// ... your other chain options ...
	httpsec.EnableOIDCLogin(httpsec.OIDCDeps{RelyingParty: relyingParty, Handoff: handoffs},
		httpsec.WithOIDCTokens(tokens),
		httpsec.WithOIDCSessions(sessions),
	),
)
```

`users` is your `identity.UserLoader` (and `identity.UserProvisioner`, if you enable just-in-time
provisioning with `oidc.WithBrokerJIT`); `tokens` and `sessions` are the `token.Generator` and
`*session.Sessions` the rest of your chain already issues through. `oidc.NewMemoryLinkStore` and
`oidc.NewMemoryHandoffStore` are the zero-configuration, per-process defaults; a multi-replica
deployment supplies durable stores instead. Every constructor's godoc names its remaining defaults,
and every option names the default it replaces.

A provider that lists `SigningAlgs: []string{"HS256"}` (or `HS384`, `HS512`) verifies tokens with
`ClientSecret` as the HMAC key, and `oidc.NewRegistry` refuses a secret shorter than the hash: 32, 48
and 64 bytes. The default, RS256, uses the provider's published keys and needs no such secret.

### Endpoints

| Default path | Method | Purpose | Replace with |
|---|---|---|---|
| `/sso/login/{provider}` | GET | starts a login | `httpsec.WithOIDCAuthorizePath` |
| `/sso/callback/{provider}` | GET | the provider's callback | `httpsec.WithOIDCCallbackPath` |
| `/sso/handoff` | POST | redeems the handoff code | `httpsec.WithOIDCHandoffPath` |
| `/sso/backchannel-logout/{provider}` | POST | back-channel logout | `httpsec.WithOIDCBackchannelLogoutPath` |

`{provider}` is the one path segment naming a provider registered with `oidc.NewRegistry`.

### The handoff landing page

By default the callback does not create a session. It redirects the browser to your allowlisted
destination (`httpsec.WithOIDCAllowedRedirects`, `httpsec.WithOIDCAllowedOrigins`) with a single-use
`handoff` code appended to the URL. The page that destination loads must, before loading any
third-party resource (an analytics script, a font, an image from another origin — anything that
could read the URL through its own request or the `Referer` header):

1. read the `handoff` query parameter, and
2. remove it from the visible URL with `history.replaceState`, for example:

   ```js
   const url = new URL(window.location.href);
   const handoff = url.searchParams.get("handoff");
   url.searchParams.delete("handoff");
   history.replaceState(null, "", url);
   ```

and only then POST the code as the `handoff` form field to `/sso/handoff` (or your
`httpsec.WithOIDCHandoffPath`), which answers with the session's access token, refresh token and
the destination to send the user on to. A consumer who conveys the login another way (a
backend-for-frontend, say) replaces this whole step with `httpsec.WithOIDCCallbackSuccess`, and no
handoff code is issued.

A handoff code is never a bearer credential: it is bound to the client that started the login, so a
code an attacker obtained for their own account cannot sign a victim's browser into it.

- **Cookie binding, the default.** With the code, the callback sets the `__Host-scrty-handoff`
  cookie (`httpsec.OIDCHandoffCookie`): a fresh 256-bit binder, `HttpOnly`, `Secure`,
  `SameSite=Lax`, `Path=/`, living as long as the code. Only its SHA-256 digest is stored. The
  landing page must be on the same site as the chain and POST with the browser's cookies, which a
  same-origin `fetch` does by default:

  ```js
  const res = await fetch("/sso/handoff", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ handoff }),
  });
  ```

  A browser that dropped the cookie (a cookie blocker, a private window that discards it) is
  refused like a wrong code, `401`, and the code stays redeemable until it expires. A second login
  completed in the same browser before the first code is redeemed replaces the cookie, so only the
  newer code redeems there.
- **Verifier binding, for a single-page application on another site or a native app.** Such a
  client holds no first-party cookie. Enable `httpsec.WithOIDCHandoffVerifier()`, then, as PKCE
  does: draw a verifier of 43 to 128 unreserved characters, start the login with
  `handoff_challenge=BASE64URL(SHA-256(verifier))` (unpadded), and POST the code with the verifier
  in the `handoff_verifier` field:

  ```js
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = base64url(new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  sessionStorage.setItem("handoff_verifier", verifier);
  location.assign("https://app.example.com/sso/login/corp?handoff_challenge=" + challenge);

  // later, on the landing page:
  await fetch("https://app.example.com/sso/handoff", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ handoff, handoff_verifier: sessionStorage.getItem("handoff_verifier") }),
  });
  ```

  where `base64url` encodes bytes as unpadded base64url. A login started without a challenge is still
  bound by cookie. A malformed or repeated challenge, or any `handoff_challenge` while the option is
  off, refuses the start with `400` and stores no flow. A durable flow store must keep the challenge.
  The POST above is cross-origin, so the chain's CORS settings must allow the client's origin and the
  `application/x-www-form-urlencoded` content type.

  On the server the override is one option, and the redirect allowlists stay yours:

  ```go
  httpsec.EnableOIDCLogin(deps, // deps is the httpsec.OIDCDeps from the wiring above
  	httpsec.WithOIDCTokens(tokens),
  	httpsec.WithOIDCSessions(sessions),
  	httpsec.WithOIDCAllowedRedirects("https://spa.example.org/landing"),
  	httpsec.WithOIDCAllowedOrigins("https://spa.example.org"),
  	httpsec.WithOIDCHandoffVerifier(),
  )
  ```

  The option is refused at construction beside `httpsec.WithOIDCCallbackSuccess` and on a cookie
  chain, which issue no code. A store of your own (`oidc.HandoffStore`, `oidc.FlowStore`) must keep
  what binds the code: `HandoffRecord.Binding` (a record without a valid one is refused with
  `oidc.ErrHandoffUnbound`) and `oidc.Flow.HandoffChallenge`. To replace the redemption step
  (`httpsec.WithOIDCHandoffRedeemer`), refuse a code whose `oidc.BindingProof` does not prove its
  binding before anything else, as `(*oidc.Handoff).Redeem` does.

No option issues an unbound code; a consumer who wants no handoff at all uses
`httpsec.WithOIDCCallbackSuccess`.

### The order a credential is issued in

Everywhere the chain hands out a credential (form login and the other first factors, magic-link and
OIDC handoff redemption, session renewal, re-proof, and account recovery), it issues the credential
before it stores a session or spends anything: the session is built and marked, the credential is
issued, the session is stored in one write, and only then is the credential handed out. A credential
that cannot be issued (a key source that is down, a generator that fails) is a dependency failure,
never a refusal, and is not counted as a failed guess. It stores nothing, supersedes nothing and
spends nothing: a login stores no session that nobody holds, a renewal leaves the presented
credential with the standing it had (it is not later read as reuse), and a one-time code or link
stays usable. The one exception is a passkey login's challenge, which any attempt spends. Your own
code follows the same order through `session.Sessions.Prepare` and
`session.Prepared.Commit` (`CreateIssuing` and `RotateWithGraceIssuing` wrap it).

### Logout

`httpsec.EnableLogout` on the same chain, with no `LogoutDeps.EndSession` of its own, automatically
gains RP-initiated logout: ending a session that a federated login created also returns the
provider's end-session URL, for the client to send the browser to next
(`httpsec.WithOIDCRPInitiatedLogout(false)` turns this off). A provider that supports OpenID
Connect back-channel logout can be configured with an end-session and back-channel logout URL that
points at `/sso/backchannel-logout/{provider}`; scrty verifies the logout token and ends the
matching sessions without any browser involved.

### Second factor and provider assurance

A login through OIDC is not exempt from the second factor by its kind. For a user who is required
to use one (`policy.WithMFARequiredForAll`, or your own rule), the login needs evidence of a second
factor: either the provider asserted one in the ID token, or the user answers scrty's own
challenge. Only `api-key` logins are exempt by kind.

**What counts as the provider's assertion.** Only the `amr` and `acr` claims of the ID token that
passed verification are read, and they are matched exactly (case-sensitive) as configured. By
default a provider is trusted when its `amr` contains `mfa` (RFC 8176's value for "more than one
authentication method"); single-method values such as `otp` or `hwk` are not accepted by default,
because on their own they do not show that a second factor was used. Replace the default per
provider, as a whole, with `oidc.WithProviderAssurance`:

```go
relyingParty, err := oidc.NewRelyingParty(registry, broker,
	oidc.WithProviderAssurance("corp", oidc.Assurance{
		AcceptedAMR: []string{"mfa", "hwk"},
		AcceptedACR: []string{"gold"},
		RequestACR:  []string{"gold"},
		Match:       oidc.AssuranceMatchAny,
	}),
)
```

- `Match` is `AssuranceMatchAny` by default (any configured criterion is enough) or `AssuranceMatchAll`.
- `acr` is matched as a set, never as a minimum: its values are the provider's and have no order
  scrty knows. To accept "silver or above", list every value at or above silver.
- `RequestACR` is sent to the provider as `acr_values`. It is a request the provider may ignore,
  never evidence: the returned token is always checked against `AcceptedAMR` and `AcceptedACR`.
- A provider configured with neither accepted set never meets assurance, which is valid and means
  "always use the local second factor". A claim that is absent, empty or malformed counts as
  nothing asserted, so providers that emit no `amr` fall back to the local second factor.
- A configuration for a provider that is not registered, an empty value in a list, a `RequestACR`
  value containing whitespace, or an unknown `Match` fails `oidc.NewRelyingParty` with `oidc.ErrConfig`.

**Per-user rules.** `oidc.WithAssuranceEvaluator` replaces the matching step with your own rule,
for example "administrators need `hwk`". It receives the user, the provider, the verified issuer
and the asserted values, never the raw token, and cannot widen where the values come from. It
runs on every request of a federated session, so it must be fast and free of side effects, and an
error it returns denies:

```go
type adminsNeedAHardwareKey struct{ admins []identity.UserID }

func (e adminsNeedAHardwareKey) MeetsAssurance(_ context.Context, in oidc.AssuranceInput) (bool, error) {
	if slices.Contains(e.admins, in.User) {
		return slices.Contains(in.AMR, "hwk"), nil
	}

	return slices.Contains(in.AMR, "mfa"), nil
}

evaluator := adminsNeedAHardwareKey{admins: []identity.UserID{"root"}}

relyingParty, err := oidc.NewRelyingParty(registry, broker, oidc.WithAssuranceEvaluator(evaluator))
```

**What happens when assurance is not met.** The requirement policy has three modes for a required
user's OIDC login, chosen with `policy.WithMFARequirementFederatedAssurance`:

| Mode | Assurance met | Assurance not met |
|---|---|---|
| `FederatedAssuranceChallenge` (default) | allowed | challenged for the local second factor; a user with no usable enrolment goes to the enrolment path if it admits OIDC, otherwise is refused with enrolment required |
| `FederatedAssuranceRefuse` | allowed | refused with `policy.ErrFederatedAssuranceNotMet` (403); the handoff code is not consumed |
| `FederatedAssuranceExempt` | allowed | allowed |

Choose Refuse when the provider must be the only authority for the second factor. Choose Exempt
only when you accept the bypass it is: a required user is let in on the provider's word alone,
whatever the provider asserted, with no look at the requirement, the assurance or any enrolment.
A provider that does not enforce a second factor then lets required users in without one. Marking
`factor.OIDC` exempt with `policy.WithMFAExemption` is the same bypass. The mode governs the
requirement policy only; `policy.WithMFAFederatedChallengeWhenUnmet(true)` on the second-factor
challenge policy separately challenges an enrolled user's unmet OIDC login, required or not.

**Wire the source into the requirement policy.** Policy matches nothing itself: the OIDC relying party
is the `policy.FederatedAssuranceSource`. Give it to the policies you build, then put them in the
chain's engine:

```go
source := policy.WithFederatedAssuranceSource(relyingParty)

requirement, err := policy.NewMFARequirement(nil, lookups,
	policy.WithMFARequiredForAll(),
	policy.WithMFARequirementFederatedAssurance(mode),
	source,
)
```

`httpsec.New` refuses to assemble a chain with OIDC login enabled and a requirement policy in
Challenge or Refuse mode that has no source. Fix it with `WithFederatedAssuranceSource(relyingParty)`,
with Exempt mode, or with a `WithMFAExemption` rule that exempts `oidc`. Wire `httpsec.EnableMFA`
on the same chain, since the policies can raise a challenge.

**Per-request re-matching.** The redemption stores the provider's asserted values on the session;
it does not store a verdict. Every request of a federated session matches them again against the
provider's current configuration. Tightening a provider's accepted set therefore takes effect on
existing sessions at their next request, and a provider removed from the registry never matches.
A session whose local second factor was satisfied stays allowed. A consumer who creates sessions
in `httpsec.WithOIDCCallbackSuccess` records all three of `session.WithFirstFactor(factor.OIDC)`,
`session.WithExternalSession` (the result's provider, issuer, session ID and ID token) and
`session.WithFederatedAssurance` (its `AMR` and `ACR`). Without any one of them the session carries
no assurance, so a required user is challenged or refused on every request.

**Limits to know.**

- **Freshness is not checked.** `auth_time` and `max_age` are not read, so an `mfa` that a
  long-lived provider SSO session asserted hours ago is accepted.
- **Providers that emit no `amr`** meet no assurance under the default. Their required users are
  challenged locally, or refused with enrolment required if they have no usable enrolment.
  Exempt mode restores the old behaviour explicitly.
- **Account recovery.** `recovery.WayBackDeps.Admits` replaces the old exemption rule. A linked
  OIDC identity counts as a way back only when its login would be admitted without a local second
  factor; with no `Admits`, it never counts. Wire the requirement policy's own answer so the two
  cannot disagree:

  ```go
  deps.Admits = requirement.AdmitsWithoutLocalSecondFactor
  ```

  That answer is the requirement policy's alone, so under `WithMFAFederatedChallengeWhenUnmet(true)`
  the check may count a login the challenge policy then challenges; wire an `Admits` that answers
  false for such users.

### Sign-in hook and upstream access

By default the library's broker resolves an identity through its link alone. A **link** is one stored
record: the provider's name, the verified issuer and the verified subject, pointing at a user
reference. The library never matches an identity to a user by e-mail. "Linked" means that a record
exists for this exact provider, issuer and subject, and it is what the hook's `linked` argument
reports: the user the identity is linked to, or empty when it has no link.

A consumer who needs more (adopt an account imported earlier, create a user on the first sign-in,
read the provider's UserInfo) sets a **sign-in hook** for one provider with
`oidc.WithBrokerSignInHook`. The hook runs on every login through that provider. It receives the
verified `oidc.ExternalIdentity`, an `oidc.Upstream` (the provider's upstream access for this
callback) and `linked`, and returns an `oidc.SignInDecision`. Nothing changes for a provider with no
hook, or for a broker that does not implement `oidc.UpstreamBroker` or whose `AcceptsUpstream` does
not name the login's provider. A wrapper that embeds the library broker by pointer under another name (a type alias
such as `type libraryBroker = oidc.Broker`, embedded as `*libraryBroker`; a field named `Broker` clashes
with the method) and overrides `Broker` keeps that override on unhooked providers; it overrides `BrokerUpstream` too to intercept hooked sign-ins.

#### Decide, then apply

The hook decides, and does not write. Its writes go in the decision's `Apply`, which the broker runs
only once it has accepted the decision. The broker works in this order:

1. It looks up the link. A store fault is a failure, never "no link".
2. It calls the hook.
3. It runs every check, with nothing written: the decision names a user, an existing link names that
   same user, the user loads and is active, and the one-link rule below holds.
4. It inserts the link, if the identity has none. If a racing sign-in inserted it first, the broker
   re-reads it and refuses a link that names another user.
5. It runs `Apply`, with the link inserted and confirmed (a concurrent sign-in may still remove it).
6. It reloads the user and builds the principal. A user that `Apply` left inactive is refused, and the
   link stays.

A decision the broker refuses therefore runs no `Apply` and leaves nothing behind, whether the cause is
a conflict, a lost race, a second link or a missing user (a link inserted during a race is removed
again). A hook that wrote before returning would not have that guarantee,
which is why writes belong in `Apply`. `Apply` runs on every sign-in that carries one, so it must be
safe to repeat, and it should write for the user the decision named, not for one it looked up itself.

A decision takes one of three shapes:

- **Keep `linked`.** Return `SignInDecision{User: linked}`. A hook should prefer `linked` whenever it
  is set: a decision that names a different user than an existing link is refused, because only an
  operator re-points a link.
- **Adopt an existing user.** Return `SignInDecision{User: existing}` for an identity with no link.
  The broker links the identity to that user, after its checks.
- **Provision a new user.** Return `SignInDecision{User: fresh, Provision: true, Apply: create}`,
  where `fresh` is a reference the hook chose (a new UUID, say) and `create` creates the user under
  it. `Apply` is required. The reference must not load; one that does is refused, since provisioning
  never adopts, and neither does one already named by another identity's link, from any provider:
  both are refused as `oidc.ErrNoLinkedAccount`, so the reference must be fresh. Without a lister
  (allow-many over a consumer's own store) the second check is skipped, so unguessable references
  matter more. The link is written first, with an empty username, and `Apply` creates the user
  after. Two racing first sign-ins of one identity pick two references, only one link insert wins,
  and the loser is refused before its `Apply`, so no orphan user is created. If `Apply` fails, the
  link stays and the login fails; on the next sign-in the hook receives that reference as `linked`
  and can provision it again.

#### Refusing

Return `oidc.ErrNoLinkedAccount` or `oidc.ErrProvisioningRefused` to refuse the login as an
authentication failure (401). Any other error from the hook or from `Apply` fails the login as a
broker failure, with fixed text: the error's own text reaches neither the caller nor a log, because
it may quote the subject, an e-mail or the access token. A hook that wants its text logs it itself.
The error stays reachable through `errors.As` for concrete types you declare.

A verified-domain policy is a refusal like any other:

```go
// hasDomain reports whether email's domain, the text after the last '@', is domain.
func hasDomain(email, domain string) bool {
	i := strings.LastIndex(email, "@")
	return i >= 0 && strings.EqualFold(email[i+1:], domain)
}

hook := func(ctx context.Context, ext oidc.ExternalIdentity, up oidc.Upstream, linked identity.UserID) (oidc.SignInDecision, error) {
	if linked != "" {
		return oidc.SignInDecision{User: linked}, nil
	}
	if !ext.EmailVerified || !hasDomain(ext.Email, "corp.example") {
		return oidc.SignInDecision{}, oidc.ErrProvisioningRefused
	}
	// ... adopt or provision ...
}
```

Compare after the last `@`, never the first: a quoted local part may hold an `@`. Require
`ext.EmailVerified`, as above.

#### One link per user

By default the broker keeps one link per user for each provider and issuer. A decision that would
give a user a second link from the same provider and issuer is refused as
`oidc.ErrNoLinkedAccount` before `Apply` runs. A link inserted while a racing sign-in linked the same
user is removed again, alone, before the login is refused. Two racing sign-ins may both be refused,
and the next one succeeds. A sign-in through an existing link applies the rule too, so a user who
somehow holds two links from one provider and issuer is refused through either until one is removed.
Links to other providers and issuers never count.

The rule reads and removes links through `oidc.LinkStore`'s own `ListByUser` and `DeleteLink` (which
removes the one stored link and no other), so every link store, a consumer's own included, must
implement both; a store that lists or removes wrongly makes the rule act on what it reports, and the
link store conformance suite checks both. `oidc.WithBrokerSignInHookAllowManyLinks(provider)` lifts
the rule for a provider: a user may then be linked to several identities of one provider and
issuer. Turning it off later refuses, through every such
link, each user that already holds several, until an operator removes the extra links.

#### E-mail matching is your rule

Matching on e-mail is the most common way to adopt an account, and it is a rule the hook owns. Match
only an e-mail whose `email_verified` claim is true, and only at a provider that controls the domain
of that address. If the provider lets anyone register an address it does not control, anyone who
registers the address of an existing user takes over that user's account. The one-link default limits
what a mistaken match can reach; it does not make the match safe.

#### Upstream and UserInfo

`oidc.Upstream` holds the access token of the token response that carried the verified ID token,
bound to that token's subject. It prints as `[redacted]` under every `fmt` verb and as a `slog`
value, also as a field of your own struct, so a stray `%+v` does not leak the token. The library
keeps no reference to it once the callback returns, and it never reaches a record, an event, an error
or a response. A provider that issues no access token still logs the user in; only `UserInfo` and
`AccessToken` have nothing to offer (`HasAccessToken` says so).

`up.UserInfo(ctx)` makes one GET to the provider's UserInfo endpoint with the token, through the
relying party's outbound client, so its scheme, origin, timeout and size limits apply. The endpoint
is `Provider.UserInfoEndpoint` when pinned, else the discovery document's `userinfo_endpoint`. A
discovered endpoint off the issuer's origin is dropped with a warning, and only `UserInfo` then
fails; a provider whose UserInfo lives on another host needs the pin. The answer must be a 200 with a
JSON object whose `sub` equals the ID token's subject. The members come back unchanged, with every
number a `json.Number` so that a large numeric identifier keeps every digit. A repeated member name,
a signed (`application/jwt`) answer or a body that is not one object fails the call. Every failure
wraps `oidc.ErrUserInfoFailed`, except a cancelled or expired context, which returns the context's own
error. The text never holds the token or any part of the answer. Nothing is cached.

`up.AccessToken()` returns the plain token, for provider APIs other than UserInfo. Keeping it out of
logs, errors and storage is the caller's duty from there on; prefer `UserInfo` when it is enough.

UserInfo members are the provider's statements, not verified claims. Assurance (`amr`, `acr`) is
still read from the ID token alone, as described in "Second factor and provider assurance".

#### An example

This hook adopts an account imported earlier by the verified e-mail, and keeps the linked user on
every later sign-in. It matches `ExampleWithBrokerSignInHook` in the package's examples:

```go
accounts := importedAccounts{"alice@corp.example": "u-7"} // your user store, by e-mail

hook := func(ctx context.Context, ext oidc.ExternalIdentity, up oidc.Upstream, linked identity.UserID) (oidc.SignInDecision, error) {
	user := linked // the identity's link decides, once it has one
	if user == "" {
		// Match by e-mail only when the provider verified it.
		if !ext.EmailVerified {
			return oidc.SignInDecision{}, oidc.ErrNoLinkedAccount
		}
		var ok bool
		if user, ok = accounts[ext.Email]; !ok {
			return oidc.SignInDecision{}, oidc.ErrNoLinkedAccount
		}
	}
	info, err := up.UserInfo(ctx)
	if err != nil {
		return oidc.SignInDecision{}, err // a broker failure; the login fails
	}
	return oidc.SignInDecision{
		User: user,
		// Writes for the decided user only, and safe to repeat.
		Apply: func(ctx context.Context) error {
			return accounts.refreshProfile(ctx, user, info)
		},
	}, nil
}

broker, err := oidc.NewBroker(oidc.NewMemoryLinkStore(), accounts,
	oidc.WithBrokerSignInHook("corp", hook))
```

To create the user on a first sign-in instead, return a provisioning decision. `admin.Importer`
writes a user under an identifier you choose, and requires an actor in the context; the actor is
attached with `admin.WithSystemActor`:

```go
fresh := identity.UserID(newUUID()) // a canonical lower-case UUID, chosen by the hook
return oidc.SignInDecision{
	User:      fresh,
	Provision: true,
	Apply: func(ctx context.Context) error {
		outcome, err := importer.Import(admin.WithSystemActor(ctx, "sso-signin"), admin.ImportedUser{
			ID:       fresh,
			Username: ext.Email,
			Email:    ext.Email,
			Active:   true,
		})
		if err != nil {
			return err
		}
		// Importer creates or updates. On a first sign-in anything but a creation means
		// another writer holds the reference, so fail rather than write over that user.
		if outcome != admin.ImportCreated {
			return errors.New("provisioning reference already in use")
		}
		return nil
	},
}, nil
```

**Provisioning is create-only on a first sign-in.** The broker cannot tell a user that another
writer creates under `fresh`, between its checks and `Apply`, from a resume. So:

- References must be fresh random values that no other writer produces, such as a new UUID. Never
  derive one from the subject, an e-mail or a counter.
- `Apply` on a first sign-in (`linked` is empty) must create only, and fail when the user exists.
  `admin.Importer` is not create-only by itself, which is why the snippet fails on any outcome but
  `admin.ImportCreated`. That check narrows the window and does not close it: the existing user has
  been updated by the time the outcome is known, so the references must be unguessable. A sign-in
  that fails this way is a broker failure and leaves its link for an operator.
- Only a resume, a sign-in through the identity's own link, may meet a user that already exists. If
  an earlier `Apply` failed after the link was written, the next sign-in receives that reference as
  `linked`, and the hook may provision it again.

The hook runs inside the login request, bounded only by its context: a slow hook, UserInfo fetch or
`Apply` holds the login for as long, so bound your own calls.

#### Options that conflict with the hook

A hook on a provider that `WithBrokerJIT`, `WithBrokerClaimMirror` or `WithBrokerRoleSync` also
turns on is a configuration error from `oidc.NewBroker`, because two writers of one user would
contradict each other. There is no override. A hooked provider that the relying party's registry does
not hold fails `oidc.NewRelyingParty`. A hooked provider that is brokered without upstream access,
through `Broker` rather than `BrokerUpstream`, fails with `oidc.ErrUpstreamRequired`, and the hook is
not called.

#### Just-in-time provisioning or a hook

The two are separate ways to take a user in, and one provider uses one of them:

| | Just-in-time (`WithBrokerJIT`) | Sign-in hook |
|---|---|---|
| Decides | the library, by its own rules | your code, per login |
| Creates users | creates, then links | links, then your `Apply` creates (`Provision`) |
| Adopts an existing user | no | yes, by whatever rule the hook states |
| Upstream access and UserInfo | no | yes |
| Role sync, claim mirroring | available | not on the same provider |

### Security limits

- Provider configuration is trusted operator input: whoever writes it directs the client secret,
  and every outbound request, to whatever host they name.
- The discovery/key-set cache, the default flow store and the default login-start and handoff rate
  limiters are per process; a multi-replica deployment needs a shared `oidc.FlowStore` and a shared
  `httpsec.WithRateLimiterFactory` (or `httpsec.WithOIDCLoginStartLimiter` and
  `httpsec.WithOIDCHandoffLimiter`).
- One source may start 300 logins a minute (`httpsec.WithOIDCLoginStartLimiter`); beyond it a
  start is refused with `429` and stores no flow. Many sources together can still fill the default
  memory flow store; the remedy is a durable flow store or a larger cap.
- A handoff code is fixed at 60 seconds and travels in a URL; a refused code stays redeemable for
  the rest of that window.
- Back-channel logout-token replay is bounded by the token's issued-at time, not a used-once store,
  so a captured token is replayable within `oidc.WithLogoutTokenMaxAge`.
- A provider's `amr`/`acr` is accepted without a freshness check: see "Second factor and provider
  assurance" above for what that lets through and how to opt out of trusting it.
- Role sync and password-hash claim mirroring, both off by default, hand the provider ongoing
  influence over local roles and a standby credential; see their godoc before enabling them.

The full list, with the reasoning behind each one, is in the `oidc` package's "Limits" godoc
(`go doc github.com/kartaladev/scrty/authenticate/oidc`).

## OpenID Provider

`httpsec.EnableOIDCProvider` makes the chain an OpenID Provider for the authorization code flow.
The provider itself is `oidcprovider.Provider`, and the login and consent pages are yours: the
library parks each authorization request under a handle, sends the browser to your page, and your
page resumes the request once the user has signed in.

### Wiring

```go
// With a durable refresh-token store (WithRefreshTokenStore), every replica needs the same
// successor key, 32 bytes or more, from your configuration. It serves this purpose alone.
// Over the default in-memory stores, one is drawn for you.
successorKey := mustDecode(os.Getenv("OP_REFRESH_SUCCESSOR_KEY"))

provider, err := oidcprovider.New(oidcprovider.Deps{
    Issuer:       "https://id.example.com",
    Clients:      clients,
    Keys:         keys, // the same *signingkey.Keys EnableJWKSEndpoint publishes
    Users:        users,
    LoginURL:     "https://id.example.com/login",
    ConsentURL:   "https://id.example.com/consent",
    LogoutURL:    "https://id.example.com/logout",
    LoggedOutURL: "https://id.example.com/bye",
}, oidcprovider.WithRefreshSuccessorKey(successorKey))
if err != nil {
    return err
}
// When the application stops, provider.Shutdown(ctx) ends back-channel delivery. The chain
// neither starts nor stops the provider, and provider.Start is optional.

// Every session manager on the chain reports sign-in ends to the provider, or grants
// would outlive a logout. New refuses a chain with one that does not.
sessions, err := session.New(session.WithStore(store), session.WithEndObserver(provider))
if err != nil {
    return err
}

chain, err := httpsec.New(
    httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: users}),
    httpsec.EnableJWKSEndpoint(keys),
    httpsec.EnableCSRFProtection(),
    httpsec.EnableSecurityHeaders(),
    httpsec.EnableOIDCProvider(provider),
)
```

`EnableOIDCProvider`'s godoc lists every wiring mistake `New` refuses. Its endpoints answer under
`/oauth2` (`WithOIDCProviderPrefix`, `WithOIDCProviderPath`).

A passkey manager on the same chain takes a session manager, never a store: `passkey.Deps.Sessions`
must be a `*session.Sessions` (or a wrapper with a `ReportsEndsTo` method) built with
`session.WithEndObserver(provider)`, because a bare `session.Store` ends sessions with no report a provider
could see. `New` refuses a chain whose passkey manager is built over a session manager that does not
report to the provider, and one whose manager was told neither `passkey.WithGrantRevoker(provider)` nor
`passkey.WithoutCloneGrantRevocation()`.

### The login and consent pages

Both pages are on the issuer's origin: the same scheme, host and port. `oidcprovider.New` refuses a
URL on another, because the flow cookie, `__Host-scrty-op-flow`, is not sent to it.

A page receives the handle as the `req` query parameter. To show the user who is asking, it reads
the pending request, which holds the client's name and the scopes and no secret:

```go
view, err := httpsec.PendingOIDCRequest(ctx, provider, httpsec.NewHTTPRequest(r), r.URL.Query().Get(oidcprovider.HandleParam))
```

A page in the browser resumes with `fetch`, with the sign-in in the `Authorization` header, and then
navigates. The resume answers 200 with the next URL, and never a redirect, so that the browser's
navigation is the page's own:

```js
const res = await fetch("/oauth2/authorize/resume", {
  method: "POST",
  headers: { "Authorization": `Bearer ${credential}`, "Content-Type": "application/json" },
  body: JSON.stringify({ req: handle }),
});
if (res.ok) window.location = (await res.json()).redirect_to;
```

The consent page posts to the same endpoint, `{"req": handle, "scopes": ["openid", "profile"]}` to
grant or `{"req": handle, "deny": true}` to deny. While the browser session is on, which is the
default, it needs no `Authorization` header, because the browser session answers for the user who
signed in. Under `oidcprovider.WithoutBrowserSessions` there is no browser session to answer, so the
consent page sends the sign-in in the `Authorization` header as the login page does.

| Answer | Means | What the page does |
|---|---|---|
| 200 `{"redirect_to": ...}` | the next page, or the client with a code or an error | navigates there |
| 400, `ErrOIDCUnknownHandle` | the handle is unknown, expired, spent or bound to another browser | the user starts again from the relying party |
| 400, `ErrOIDCConsentMalformed` | the answer does not fit the request | answers again; the handle is unspent |
| 401, `ErrAuthenticationRequired` | no sign-in, or something else than one: an API key, Basic credentials, a second `Authorization` line, or a session an interceptor read from anywhere but the `Authorization` header are refused | signs the user in, and resumes again |
| 401, `ErrOIDCReauthenticate` | the sign-in is too old for the request's `prompt` or `max_age`, or a consent stage came with no valid browser session (it ended, idled out, or the provider has none) | authenticates the user again, and resumes again |
| 413, `ErrRequestTooLarge` | the body is over the resume body limit | sends less |
| 429, `ErrOIDCThrottled` | the source is over its limit, the limiter could not answer, or the source could not be attributed. The answer has an empty body and no `WWW-Authenticate` | waits, and does not sign the user in again: this is not a sign-in problem |
| the chain's refusal for that state | the session owes a second factor, an enrolment, a recovery or a password change, or a bound sign-in came without its proof | finishes that step, and resumes again |

The sign-in is read only from the `Authorization` header, through the chain's bearer, never from the
query. A request must carry exactly one `Authorization` line, as at the token endpoint, and a consumer's
own interceptor that publishes a session must read it from that header: one reading the query or a
cookie is refused, even when it records the credential with `RecordPresentedToken`. A session a late
renewal alone could recover cannot resume.

The authorization endpoint's refusals of a throttled source answer 429 too, with no `Location`. Both
browser endpoints do so rather than the 401 the chain's other throttled flows answer, because a 401
here reads as "sign the user in" and a page may loop on it. The token endpoints keep their 401.

A server-rendered page can skip the `fetch`, and resume through the Go API: `provider.Resume`, with
`ResumeInput` built from the cookies `httpsec.OIDCFlowCookie` and `httpsec.OIDCBrowserSessionCookie`.
It then answers for what the chain would have judged: `SignIn` cannot say a session owes a step, so
the page must not pass one that does. The page must also set `ResumeResult.BrowserSessionSecret`
as a cookie, named `httpsec.OIDCBrowserSessionCookie`, `HttpOnly`, `Secure`, `SameSite=Lax` and with
`Path=/`, or single sign-on silently fails: the next authorization finds no browser session, and
shows the login page again.

Under an issuer built with `oidcprovider.WithLoopbackHTTPIssuer`, for local development, both cookies
lose the `__Host-` prefix and `Secure`, because a browser refuses the prefix over plain http.

### Pages served outside the chain

`New` requires `EnableSecurityHeaders`, with a document profile forbidding framing, because the login
and consent pages must not be framed. If your pages are served outside the chain, have them carry
`frame-ancestors` themselves, and state that with `httpsec.WithOIDCPagesCarryFrameAncestors()`. The
chain takes the statement on trust, as it cannot see those pages.

### A login finished in another browser

The flow cookie binds a request to the browser that started it, so a resume from any other browser
is an unknown handle. A magic link opened elsewhere, or a recovery completed on another device, signs
the user in there, but cannot finish the request. The user starts again from the relying party. This
is deliberate: the binding is what stops someone else's browser completing a request.

One browser's tabs share one flow cookie, so requests parked in several tabs can each be resumed.

### Federated sign-in without a page script

A login page does not have to run a script to offer a federated sign-in. The application's frontend
is a plain OpenID Connect client of the application's own provider, so the frontend's own flow is the
standard authorization code flow. The brokering to the upstream provider happens inside the application,
between the provider's login stage and the resume.

The login page's "Sign in with Corp" control is a link to the relying party's login endpoint, with
the login page's own address as the destination:

```go
// loginURL is Deps.LoginURL; handle is the req query parameter the page received.
next := loginURL + "?" + url.Values{"req": {handle}}.Encode()
ssoLink := "/sso/login/corp?" + url.Values{"next": {next}}.Encode()
```

The SSO path `/sso/login/{provider}` and the `next` parameter are the defaults
(`httpsec.DefaultOIDCAuthorizePath`, `httpsec.DefaultOIDCNextParam`), and both can be overridden.

The destination is trusted without an allowlist entry only on an exact match: `next` must equal
`LoginURL()` in scheme, host, port and path, and its query must be exactly one non-empty `req`. Any
other destination, such as a different port or path, a second parameter or a repeated `req`, is an
ordinary destination, checked against `httpsec.WithOIDCAllowedRedirects` and
`httpsec.WithOIDCAllowedOrigins` and conveyed by the handoff code as before.

Server-side completion is off by default. Turn it on with `httpsec.WithOIDCProviderCompletion()` and
give `OIDCDeps` a `Users` loader, which completion requires:

```go
httpsec.EnableOIDCLogin(httpsec.OIDCDeps{RelyingParty: relyingParty, Handoff: handoffs, Users: users},
	httpsec.WithOIDCTokens(tokens),
	httpsec.WithOIDCSessions(sessions),
	httpsec.WithOIDCProviderCompletion(),
),
```

When the callback succeeds and the destination is the login page of a parked request, the server
completes the sign-in itself, and no session credential reaches the browser (only the provider's browser-session cookie is set):

1. It checks that the handle is a live request of this browser. An unknown, expired or foreign handle
   is refused as `ErrOIDCUnknownHandle` and charged to the source, as the resume endpoint charges it.
2. It loads the user, and applies the same post-authentication policy and federated-assurance check
   the handoff redemption applies.
3. It stores the session, and judges it under the chain's per-request policy.
4. It resumes the request, the same call the resume endpoint makes, and confirms the sign-in.
5. It sets the provider's browser session cookie and answers **303** to the client, with the
   authorization code, or to the consent page when consent is needed. When the client's own error
   response answers the request instead (`login_required`, say), the session is ended and the browser
   is redirected to that error response.

Completion decides from the provider's resume outcome (`oidcprovider.ResumeResult.Outcome`), never
from the redirect's query, so a client's registered redirect URI may carry any query parameter,
`error` included.

A failure after the session is stored ends that session. The one redirect after the session ends is
the client's error response, and a refusal that cannot be answered there sends none. A resume outcome completion does not
know ends the session and is refused with `httpsec.ErrOIDCReauthenticate`.

**When a step is owed.** If the post-authentication policy owes a step (a second factor, an
enrolment, a password change), or the per-request policy raises a challenge, the server does not
resume. It falls back to the handoff: it conveys a handoff code to `<LoginURL>?req=<handle>`, and
your login page redeems it and finishes the step, exactly as the script path does. That destination
is trusted under the same exact-match rule when the code is redeemed, so the page's destination is
never rewritten to `/`. A deployment whose users are never owed a step never meets the fallback, but
the login page must still handle it.

**Wiring refusals.** `httpsec.New` refuses `WithOIDCProviderCompletion` in these cases: the chain has
no OpenID Provider, `OIDCDeps.Users` is missing (or holds a nil pointer), `OIDCDeps.Handoff` is
missing, a callback success handler (`WithOIDCCallbackSuccess`) or a custom redeemer
(`WithOIDCHandoffRedeemer`) is also set, the login's session manager is not the one the chain's
built-in session bearer (`EnableSessionBearer`) reads, a provider's callback URL is off the issuer's
origin, or the login URL carries a query. It also refuses a user loader (`OIDCDeps.Users`) given
without completion, since nothing would call it.

**One SSO login at a time per browser.** The relying party's flow cookie has a single name, so a
second SSO login started in the same browser before the first returns invalidates the first. The
first callback is answered as an invalid state, and the user starts again. Held account recoveries
are cancelled before the resume, as in a redemption; if the resume then fails, the user is signed in
at the upstream provider but the recoveries are gone.

**A failed login returns to the login page.** When a brokered login for a parked request fails, at
the start or at the callback, the browser goes back to `<LoginURL>?req=<handle>&error=<code>` with
**303**, `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. The request stays parked, so the
page can show the message and let the user retry, choose another way in, or cancel. The code is one of
`access_denied`, `temporarily_unavailable` or `server_error`, and none names an account: every
refusal is `access_denied`, with no description. A failure that is neither a refusal nor an outage,
such as a failed sign-in hook or a store fault, is `server_error` once the flow is spent, and the
chain logs it at error level with the cause's Go type, because a redirect would otherwise hide it.
An unspent flow, an invalid state, a hung-up caller, a re-authentication refusal and an unknown
provider keep their plain error. A page that ignores `error` leaves the user on a
usable login page, and the request expires as usual.

- The query parameter is `error` (`httpsec.DefaultOIDCLoginErrorParam`). Rename it with
  `httpsec.WithOIDCLoginErrorParam`; construction refuses a name the page already reads (`req`,
  `handoff`) and the option without `WithOIDCProviderCompletion`.
- `httpsec.WithOIDCFailToClient()` replaces the return: the request is ended and the client's
  redirect URI is answered with the error, `state` and `iss`. It needs `WithOIDCProviderCompletion`.

**Cancelling.** A login page ends a request the user gave up on with a POST to
`/authorize/cancel` under the provider prefix (`httpsec.OIDCCancel`, operation
`httpsec.OperationOAuth2AuthorizeCancel`), with the body `{"req": handle}`. It needs no signed-in
session, follows the resume endpoint's TLS, origin, flow-cookie and throttle rules, and answers 200
with `redirect_to`, the client's redirect URI carrying `access_denied`. An unknown handle is refused as
the resume refuses it.

**The grace window.** A request that expired a moment ago, and is still bound to this browser, is
still answered at the client's redirect URI with `access_denied`, rather than refused as an unknown
handle. The window is 10 minutes by default; `oidcprovider.WithPendingRequestGrace` sets it, between
0 and 30 minutes, and `WithPendingRequestGrace(0)` answers no expired request.

### The browser session

After a login stage resumes, the provider sets `__Host-scrty-op-session`. While it is valid, an
authorization in that browser skips the login page, unless `prompt` asks for `login` or
`select_account` or `max_age` is not met; `prompt=none` answers from it; and the consent stage may
rest on it. That is single sign-on between your relying parties.

It lives no longer than the sign-in as far as the provider can tell: it takes the sign-in's absolute
deadline and the session manager's `IdleTimeout()` without use, and it ends when the sign-in ends.
Activity elsewhere does not extend it, which errs short.

What it does not see is a marker placed on the sign-in afterwards, such as a required password
change. An admin's forced change that matters must end the sign-in, which does reach it. It issues no
sign-in credential, and only the provider reads it.

`oidcprovider.WithoutBrowserSessions()` turns it off, and CSRF protection stops being required. Every
request then shows the login page, `prompt=none` always answers `login_required`, and every logout
asks. **This fails the OpenID Foundation's Basic OP conformance plan**, whose `prompt=none` modules
expect a second request in the same browser to succeed.

### Logout

The end-session endpoint, `/oauth2/logout`, is OpenID Connect RP-Initiated Logout 1.0: `GET` or
`POST` with `id_token_hint`, `post_logout_redirect_uri`, `state` and `client_id`. A valid hint whose
`sid` names the sign-in of the browser's own session ends that sign-in without asking, and the answer
is a 303 to the client's registered `post_logout_redirect_uri` (with its `state`), or else to your
`LoggedOutURL`. Every other request ends nothing: it is parked under a handle bound to the flow
cookie, and the browser goes by a 303 to your `LogoutURL` with the handle as `req`. A provider built
with `oidcprovider.WithLogoutConfirmation` asks every time, and so does one built with
`oidcprovider.WithoutBrowserSessions`. A request that cannot be judged, or whose hint fails its checks,
is refused with 400 `ErrOIDCInvalidEndSession` and is never redirected.

Your logout page asks the user, and posts the answer to the confirmation, `/oauth2/logout/confirm`,
from the same browser. It cannot name who is asking: `PendingRequest` refuses a logout's handle, and
RP-Initiated Logout section 2 requires the question, not a name.

```js
const res = await fetch("/oauth2/logout/confirm", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ req: handle, confirmed: true }), // false, or anything else, declines
});
if (res.ok) window.location = (await res.json()).redirect_to;
```

The page sends no `Authorization` header: the browser's cookies answer. It must send `Content-Type:
application/json`, and the confirmation stays under CSRF protection, so only a page of the issuer's
origin can post it. A confirmation ends the sign-in of the browser's own session, whichever sign-in the
request's hint named, so holding someone's ID token ends nothing of theirs from another browser. A
decline ends nothing and goes to `LoggedOutURL`.

| Answer | Means | What the page does |
|---|---|---|
| 200 `{"redirect_to": ...}` | answered | navigates there |
| 400, `ErrOIDCUnknownHandle` | the handle is unknown, expired, spent, bound to another browser, or no logout request | sends the user back to the relying party |
| 429, `ErrOIDCThrottled` | the source is over its limit | waits |
| the chain's error handling, a 500 by default | a store failed | posts the same answer again |

**A retry.** Ending a sign-in revokes the grants that do not outlive it (those without `offline_access`)
and tells each client that registered a back-channel logout URI, then deletes its sessions,
then its browser session and cookie, and spends the handle last of all. A store failing anywhere in that
answers a 500 and leaves the browser its session, its cookie and the handle, so posting the same answer
again, or the relying party's request again, finishes the logout and tells no client twice. While a logout
is failing that browser session stays usable, and the user is not logged out: only the success says so.
Nothing falls back on a hint or a session of the sign-in to finish, because that would let an ID token's holder
end a sign-in from another browser. After a success the same post is an unknown handle, and only unknown
handles count against the throttle.

A caller serving these answers off the chain owes the same order: `EndSession` and `ConfirmLogout` end the
grants and name the sign-in in `Ended`, the caller deletes the sign-in's sessions and finishes with
`EndSignIn(Ended)`, clears the cookie, and for a confirmation calls `SpendLogout(handle, flowSecret)`.

### Consents

`GET /oauth2/consents` lists the signed-in user's own consents as `[{client_id, client_name, scopes,
offline_access, last_given_at}]`. `DELETE /oauth2/consents/<client_id>` forgets the user's consent to
that client and revokes their grants and outstanding codes of it, offline access included, so the next
authorization asks again. A client the caller holds neither a consent nor a grant of is a 404
`ErrOIDCForeignConsent`. Both need a full session, are never cached, and refuse a cross-site request.
The endpoint answers every path below `/oauth2/consents`, so `New` refuses a chain endpoint placed
there. A consumer who wants other member names serves its own page from `provider.Consents`.

### What revokes grants

A grant outlives a sign-in only when it holds `offline_access`. Each other event has a default and an
option that changes it:

| Event | Default | Keep or change with |
|---|---|---|
| A sign-in ends (logout, end-session, session management, a deletion) | grants without offline access end | none: it is what an end means |
| Session management ends every other sign-in | grants survive | the request body `{"revoke_application_access":true}` revokes every grant, offline access and the current sign-in's included |
| Account recovery completes | all the user's grants revoked, through the chain's provider: once before its codes are spent, and again after its sessions end | `recovery.WithoutRecoveryGrantRevocation` keeps them; `recovery.WithGrantRevoker` names another revoker |
| Second-factor enrolment reset (`mfa.ResetEnrolment`) | all revoked when `ResetDeps.Grants` is given; with it nil, **none**, since the package cannot see a provider, so a consumer using the provider must set it | `mfa.WithoutResetGrantRevocation` keeps them |
| A suspected passkey clone suspends a credential | none until decided: the chain refuses a manager told neither | `passkey.WithGrantRevoker(provider)` revokes all; `passkey.WithoutCloneGrantRevocation` keeps them |
| Password change | grants kept, except that the other sessions the change ends (default) take their grants without `offline_access` with them | `httpsec.WithPasswordChangeGrantRevocation` revokes all before the new password is written; `httpsec.WithoutPasswordChangeSessionRevocation` keeps the other sessions and their grants |

`mfa.ResetEnrolment` revokes nothing when `ResetDeps.Grants` is nil, because it cannot see a provider and
no change is wanted where none is in use. A consumer using the provider sets `Grants` to `provider`, or a reset
leaves the user's refresh tokens working.

A clone's revocation that fails leaves the refusal standing, is logged every time, and is reported as
`scrty_grant_revoke_failed` on a request a chain watches: suspending happens once, so nothing asks again.

A recovery revokes twice, and only the first failure stops it. The first runs once the proofs pass and
before the issued and saved codes are spent, so a failure there is a dependency failure
(`recovery.ErrDependency`, 500 on the chain) with those codes unspent and nothing charged, and the user
retries. An MFA proof is verified before it, so a wrong code ends nothing, and a retry after the failure
needs the next MFA code. The second runs after the sessions end, as a live session could have minted a
grant in between. Its proofs are spent, so a failure there does not stop the recovery: it completes with
`recovery.Result.GrantsNotRevoked` set, the failure is logged and reported as `scrty_grant_revoke_failed`,
and the chain's `scrty_recovery_completed` carries the cause `event.CauseGrantsNotRevoked`. The default
response does not change, and a `httpsec.WithRecoveryResponder` reads the flag, to tell the user and call
`provider.RevokeUserGrants` again. A held recovery revokes nothing when it starts, and takes both steps at its finish.

Keeping grants gives up what each option's godoc says: after a recovery, a reset or a clone, a grant
kept is a way back in for whoever took it, for as long as its refresh token lives. A consumer who runs
its own flow calls `provider.RevokeUserGrants(ctx, user, cause)`.

### Cross-site requests

A relying party calls the provider from its own origin, which a browser marks cross-site. With
`EnableCSRFProtection`, `POST` to these endpoints skips the cross-site check, because that is how
they are reached; each keeps its throttle, its body limit and its client authentication:

| Endpoint | Path (default) | Cross-site `POST` |
|---|---|---|
| Authorization | `/oauth2/authorize` | exempt |
| Token | `/oauth2/token` | exempt |
| Revocation | `/oauth2/revoke` | exempt |
| Introspection | `/oauth2/introspect` | exempt |
| End-session | `/oauth2/logout` | exempt |
| Resume | `/oauth2/authorize/resume` | refused, 403 `ErrCrossSiteRequest` |
| Logout confirmation | `/oauth2/logout/confirm` | refused |
| Consents | `/oauth2/consents` | refused |

The last three may rest on the browser session, a cookie, so a cross-site page can never reach them:
a consent answer or a logout confirmation posted from another site, with the victim's handle in it, is
refused before the handler runs.

The exemptions follow the paths the provider serves (`WithOIDCProviderPrefix`,
`WithOIDCProviderPath`) and are exact, compared with the path as the client sent it. A trailing slash,
another case, a dot segment or an escaped spelling such as `/oauth2/%74oken` is another route, and is
judged as any route is. Only `POST` is exempt. No option removes the exemptions.

UserInfo is not exempt, though a client may `POST` its access token there (RFC 6750 section 2.2). The
token travels in the request and no cookie is involved, so nothing about it can be forged cross-site;
but a browser client on another origin sends an `Origin` the check judges. Trust that origin through
`EnableCORS` or `WithCSRFTrustedOrigins`, or exempt the route yourself:
`httpsec.WithCSRFExemption(http.MethodPost, "/oauth2/userinfo")`.

### Failures the client is answered

A resume that fails after the request was read answers the client at its redirect URI where it can:
`server_error` for a store failure, `unauthorized_client` for a client that lost the code grant and
`invalid_scope` for a client left with no usable scope. A client removed, or a redirect URI no longer
registered, is still refused with no redirect. The login page's own way to end a request is the
cancel endpoint (see "Federated sign-in without a page script").

**The bearer challenge.** On a chain with a built-in bearer, every 401 the chain answers carries a
`WWW-Authenticate: Bearer` challenge (`DPoP` with DPoP required, both with DPoP optional), with
`error="invalid_token"` when a bearer token was presented and refused. A response that already names the scheme gets no second one. `httpsec.WithoutBearerChallenge()`
turns it off; a chain without a built-in bearer refuses the option.

**Opt-in hardening, all off by default.**

- `oidcprovider.WithPendingRequestLimit(n)` caps live parked requests; at the cap a new request is
  answered `temporarily_unavailable`. The ceiling counts through `oidcprovider.PendingRequestStore.CountLive`, which every store implements.
- `httpsec.WithOIDCThrottle429()` answers a throttled source at the token, revocation, introspection
  and device-authorization endpoints with 429 and `Retry-After`, in place of `invalid_client`.
- `oidcprovider.WithStrictRevocation()` answers the revocation of a valid JWT access token with
  `unsupported_token_type`, in place of success with nothing revoked.
- `httpsec.WithOIDCEntryRedirects()` sends a refused device user code back to the code-entry page with
  `result=invalid` or `result=throttled`, in place of a 400 or 429.

### Defaults

| Setting | Default | Replace with |
|---|---|---|
| Endpoint paths | under `/oauth2` | `WithOIDCProviderPrefix`, `WithOIDCProviderPath` |
| Authorization throttle | 300 parked or invalid-client requests per source a minute | `WithOIDCAuthorizeLimiter`, `WithRateLimiterFactory` |
| Resume throttle | 30 unknown handles per source a minute | `WithOIDCResumeLimiter`, `WithRateLimiterFactory` |
| Token throttle | 10 failed client authentications per source in 15 minutes | `WithOIDCTokenLimiter`, `WithRateLimiterFactory` |
| Authorization form body | `DefaultLoginBodyLimit` | `WithOIDCAuthorizeBodyLimit` |
| Resume body | `DefaultLoginBodyLimit` | `WithOIDCResumeBodyLimit` |
| End-session throttle | 300 requests per source a minute that park a logout or are refused; one ending a sign-in without asking is not counted | `WithOIDCEndSessionLimiter`, `WithRateLimiterFactory` |
| Logout confirmation throttle | 30 unknown handles per source a minute | `WithOIDCLogoutConfirmLimiter`, `WithRateLimiterFactory` |
| End-session and confirmation bodies | `DefaultLoginBodyLimit` | `WithOIDCEndSessionBodyLimit`, `WithOIDCLogoutConfirmBodyLimit` |
| Browser session | on | `oidcprovider.WithoutBrowserSessions` |
| Expired request | answered `access_denied` for 10 minutes past expiry | `oidcprovider.WithPendingRequestGrace` |
| Failed brokered login | returns to the login page with `error=<code>` | `WithOIDCFailToClient`, `WithOIDCLoginErrorParam` |
| Bearer challenge on a 401 | on, with a built-in bearer | `WithoutBearerChallenge` |
| Exempt from CSRF | `POST` to authorization, token, revocation, introspection and end-session | add a route with `httpsec.WithCSRFExemption`; the provider's own cannot be removed |
| Cookie names | `__Host-scrty-op-flow`, `__Host-scrty-op-session` | none: the prefix is what stops another host planting one |

The throttles are per process unless the limiter is shared between replicas. They fail closed: a
limiter that cannot answer, and a source that cannot be attributed, are refused like a source over its
limit, 429 at the authorization, resume, end-session and logout confirmation endpoints and
`invalid_client` at the token endpoints.

## Resource server

`httpsec.EnableResourceServer(resourceID, opts...)` lets the chain accept OAuth access tokens on an
API's routes, whether the tokens come from the chain's own OpenID Provider or from an identity
provider you do not run. It is named for the role it plays beside `EnableOIDCProvider`. The resource
identifier is an absolute URI with no fragment that names the API, and a token is accepted only when
its audience names it.

A token that resource server recognises and refuses is refused for good: it is never handed to a
later credential mode, so a refused access token cannot be read as something else. A token it does
not recognise passes on, so the chain's session tokens, session references and API keys still reach
their own modes.

### A provider and its API on one chain

```go
chain, err := httpsec.New(
    httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: users}),
    httpsec.EnableJWKSEndpoint(keys),
    httpsec.EnableCSRFProtection(),
    httpsec.EnableSecurityHeaders(),
    httpsec.EnableDPoP(httpsec.DPoP{PublicURL: "https://id.example.com"}),
    httpsec.EnableOIDCProvider(provider),
    httpsec.EnableResourceServer("https://api.example.com/orders",
        httpsec.WithPathPrefix("/api/"),
        httpsec.FromProvider(provider),
    ),
)
```

`FromProvider` trusts the tokens `provider` issues, JWT and opaque alike. On a chain that runs a
provider it must be that provider; one binary can also run the provider on another chain (below). The grant is checked on every request, so a
revoked grant, an expired token, or a user who has become inactive is refused on the next request.
A client whose tokens name the API sets `oidcprovider.Client.DefaultAudience` (or asks for it with
the `resource` parameter, from `Client.Resources`). A token whose audience is only the issuer is
meant for UserInfo, and the resource server refuses it.

### A provider on the cookie chain, its API on a token chain

The provider needs the browser's sign-in, so a binary that serves browsers runs it on the cookie
chain. The API runs on a token chain mounted under a mux prefix, whose resource server trusts that
provider through `FromProvider`, with no network call and the same checks as on the provider's own
chain:

```go
api, err := httpsec.New(
    httpsec.EnableDPoP(httpsec.DPoP{PublicURL: "https://app.example.com"}),
    httpsec.EnableResourceServer("https://app.example.com/api",
        httpsec.WithPathPrefix("/api/"),
        httpsec.FromProvider(provider), // served by the cookie chain
    ),
)

mux.Handle("/api/", api.Middleware()(handler))
mux.Handle("/", browsers.Middleware()(handler)) // EnableSessionCookie and EnableOIDCProvider
```

The token chain must verify every binding the provider's tokens can carry, as the provider's own chain
must: `EnableDPoP` when the provider is built with DPoP, and `EnableCertificateBinding` when a
client requires a certificate binding. Otherwise `New` refuses the chain.

One API handler can serve both kinds of caller: mount it at `/app/api/` behind the cookie chain with
`http.StripPrefix("/app", api)`, and at `/api/` behind the token chain. Check scopes on the token
mount only (`identity.Principal.Scopes`, or `authorize.HasAnyScope`). A third-party token carries
the grant the user gave that client, so its scopes limit the client; the cookie carries the user,
who is not limited to a client's grant.

**A cookie plus an `Authorization` header is refused.** On a cookie chain, a request carrying the
session cookie and any `Authorization` header, of any scheme or value, is refused with
`ErrAuthenticationRequired` before Basic authentication or a resource server reads it, so neither
credential silently wins. Only the provider's outer endpoints (authorization, token, userinfo,
revocation, introspection, end-session, device authorization, discovery and the key set) are
exempt. An API that takes access tokens from a same-origin page therefore belongs on the token
chain: the browser attaches the cookie on its own, and the request would carry both.

### An API that only verifies

```go
chain, err := httpsec.New(
    httpsec.EnableDPoP(httpsec.DPoP{PublicURL: "https://api.example.com"}),
    httpsec.EnableResourceServer("https://api.example.com/orders",
        httpsec.FromIssuer("https://idp.example.com"),
    ),
)
```

### Sources

A resource server holds one or more sources. Each is scoped to the resource server and verifies the
tokens it recognises.

| Source | Trusts | Verified by |
|---|---|---|
| `FromProvider(op)` | the chain's own provider | the provider, on every request |
| `FromIssuer(issuer)` | an issuer's JWT access tokens | the issuer's key set, found from its metadata (`WithJWKSURL` pins it) |
| `FromIntrospection(issuer, endpoint, clientID)` | opaque or JWT tokens | the issuer's introspection endpoint, RFC 7662, on every request |

- **Revocation follows the source.** A provider token is refused at once. A JWT from `FromIssuer` is
  valid until it expires unless `WithJWTIntrospection(httpsec.IntrospectionConfig{...})` asks the
  issuer about each one. An introspected token is refused at once, or within the bound
  `WithIntrospectionCache(maxAge, maxEntries)` sets; the cache is off by default.
- **Opaque tokens need a way to be recognised.** An introspection source claims every opaque token no
  other source claims, and only while no other mode on the chain reads the `Bearer` scheme. Give it
  `WithOpaquePrefix("op.")` to claim only tokens with that prefix, which a chain with session-reference
  bearers, signed bearer tokens (`EnableBearerToken`) or API keys under `Bearer` requires. `FromIntrospection` authenticates with
  `WithIntrospectionSecret` or `WithIntrospectionKey`.
- **An unreachable issuer is not the caller's fault.** A key set or an introspection endpoint that
  cannot answer is a dependency failure, answered 500, never a 401.
- **Fetches are confined.** Metadata, key sets and introspection go through `outbound.New()`: https
  only, redirects kept on the origin, bounded in time and size. `WithOutboundClient` replaces it, for
  a proxy or a private certificate authority.
- **Verification refusals are throttled.** Per client address and source, 20 a minute by default, and
  an address over its budget is refused before a key set is fetched or an endpoint is called.
  `WithRefusalLimiter` replaces it, and `WithRateLimiterFactory` shares it between replicas. Binding
  and nonce answers are not counted, so an ordinary DPoP client is never throttled for answering a
  nonce challenge.

### Prefixes

By default a resource server covers every path, and is then allowed only as the chain's one resource
server. `WithPathPrefix` confines it to the paths under its prefixes, so that one binary can serve
several APIs, each trusting its own sources, even the same issuer:

```go
chain, err := httpsec.New(
    httpsec.EnableDPoP(httpsec.DPoP{PublicURL: "https://api.example.com"}),
    httpsec.EnableResourceServer("https://api.example.com/orders",
        httpsec.WithPathPrefix("/orders/"),
        httpsec.FromIssuer("https://idp.example.com", httpsec.WithSourceAudience("orders")),
    ),
    httpsec.EnableResourceServer("https://api.example.com/billing",
        httpsec.WithPathPrefix("/billing/"),
        httpsec.WithResourceAliases("https://billing.example.com"),
        httpsec.FromIssuer("https://idp.example.com"),
    ),
)
```

A prefix begins and ends with `/`, is absolute rather than relative to the chain's base path, and
matches whole segments, so `/orders/` does not cover `/orders-v2/1`. Prefixes may not overlap. A
token is judged by the resource server covering the request's path, then by its source: a token for
`/billing` sent to `/orders/1` is refused as an invalid token, though both trust its issuer. A token
the library can tell is an access token (the provider's own, an `at+jwt`, a JWT from a source's
issuer) on a path no resource server covers is refused too.

The audience a token must name is the resource identifier, any `WithResourceAliases`, and the
source's own `WithSourceAudience` for an issuer that spells the API differently.

### Bound tokens by default

Every source requires a token bound to a DPoP key or a certificate (RFC 9449, RFC 8705), so the chain
must enable DPoP or certificate binding; a resource server counts as a feature that verifies bound
credentials, and requiring bound tokens does not require proofs at sign-in. A token with no binding,
or whose confirmation names only a method the chain cannot check, is refused. A bound token is
held to its binding: a missing or wrong proof, a replayed proof or a missing nonce is answered as the
DPoP section describes, and a certificate mismatch as the certificate-binding section does.

`WithUnboundTokens()` opts one source out. It is a construction error on a chain whose DPoP is
required, and the provider source takes no opt-out. Tokens must also be typed `at+jwt` (RFC 9068);
`WithUntypedTokens(claim, value)` accepts untyped JWTs, but only together with a claim that tells an
access token from an ID token.

### Who the caller is

A source resolves the caller by one strategy, and each strategy is a source option:

| Strategy | Option | Default for | The caller |
|---|---|---|---|
| Local user | `WithLocalUsers(loader)` | `FromProvider` (the provider's own `UserLoader`) | the user the subject names, reloaded on every request, so roles are current; a missing, inactive or mismatched user is refused as an invalid token |
| Claims only | `WithClaimsOnly()` | `FromIssuer`, `FromIntrospection` | a user principal named `<issuer>#<subject>`, with the token's scopes and no role |
| Claims mapper | `WithClaimsMapper(provider, fn)` | none | whatever `fn` returns from the verified claims, as `httpsec.MappedCaller` |
| Linked user | `WithLinkedUsers(links, provider, users)` | none | the local user the identity link for the issuer and subject names |

An external subject is never taken as a local user identifier: subject `42` at a remote issuer is not
local user `42`, and only a link makes it so. `MappedCaller`'s zero value is a local user, so a mapper
that forgets `External: true` is judged as one and fails closed. Each strategy's refusal is
`httpsec.ErrInvalidToken`; a loader, link store or mapper that fails is a dependency failure, 500.

What a handler sees: `identity.PrincipalFromContext` works unchanged, and the principal carries the
token's scopes (`Principal.Scopes`) beside any roles. `httpsec.AccessTokenFromContext(ctx)` returns
a copy of the accepted token's issuer, subject, client, audience, scopes, authentication time,
`acr`, `amr` and, for a remote or introspected token, its claims. The principal's first factor is
`factor.AccessToken` for the provider source and `factor.ExternalAccessToken` for the others.

### Multi-factor authentication

Neither access-token kind is exempt from an MFA requirement, and neither is ever challenged: a token
cannot answer a second-factor prompt, so a caller that does not meet the requirement is refused 401
with `insufficient_user_authentication`.

- **Provider tokens** are judged on every request by the second-factor marker the library records on
  the grant's sign-in, or by re-matching the federated evidence the grant recorded. A grant from before
  the upgrade carries no marker, so an MFA-required user signs in again once.
- **External tokens** are judged by the federated-assurance rules from the token's `acr` and `amr`,
  which need the policy's assurance source, as an OIDC login does.
- **A claims-only caller names no local user**, so the requirement is not looked up for it.

### Challenges

A refused access token is answered 401 with `WWW-Authenticate: Bearer error="invalid_token"` (RFC
6750), or under `DPoP` with `algs` when the token came under `DPoP` or its source requires DPoP
binding (RFC 9449). The response carries one challenge. The bearer challenge also covers:

| Refusal | Status | Challenge |
|---|---|---|
| a refused token | 401 | `error="invalid_token"` |
| a repeated `Authorization` header | 400 | `error="invalid_request"` |
| a scope a chain rule or guard needs (`httpsec.ErrInsufficientScope`) | 403 | `error="insufficient_scope", scope="orders:write"` |
| a sign-in older than a recency guard allows (`httpsec.ErrInsufficientUserAuthentication`) | 401 | `error="insufficient_user_authentication", max_age=300` (RFC 9470) |

`authorize.HasAnyScope` and `HasAllScopes` refuse with `*authorize.MissingScopesError`, which names the
scopes and whether all were needed, still matching `authorize.ErrAccessDenied`; find it with
`errors.As`. `httpsec.WithoutBearerChallenge` writes no challenge, and a scope refusal then stays a
plain 403. A recency guard refuses an access-token caller with
`*httpsec.InsufficientUserAuthenticationError`, which carries the window and also matches
`httpsec.ErrReauthenticationRequired`, so existing handling keeps matching; it judges the token's
authentication time, and a token that states none is refused. A session caller keeps today's 403.

### Session-only endpoints

On a path a resource server covers, every endpoint that acts on the caller's sign-in session refuses
an access-token caller with `httpsec.ErrAuthenticationRequired`, before changing anything, and no
option relaxes it: password change, passkeys, second factors and saved codes, re-authentication,
session renewal and management, the provider's resume and consent, the active-role switch, and logout.
A client holding only an access token signs out through the provider's token revocation (RFC 7009)
and end-session endpoints. The session-signal stream keeps its answer.

### Defaults

| Setting | Default | Replace with |
|---|---|---|
| Coverage | every path, one resource server per chain | `WithPathPrefix` |
| Audience | the resource identifier | `WithResourceAliases`, `WithSourceAudience` |
| Binding | required, DPoP or certificate | `WithUnboundTokens` (not on `FromProvider`, not where DPoP is required) |
| Token type | `at+jwt` | `WithUntypedTokens(claim, value)` |
| Algorithms | `RS256`, `ES256` | `WithAlgorithms` |
| Clock skew | none | `WithClockSkew`, at most five minutes |
| Caller | local user for the provider, claims only for the rest | `WithLocalUsers`, `WithClaimsOnly`, `WithClaimsMapper`, `WithLinkedUsers` |
| Key-set location | the issuer's metadata | `WithJWKSURL` |
| Outbound requests | `outbound.New()` | `WithOutboundClient` |
| JWT revocation | valid until `exp` | `WithJWTIntrospection` |
| Introspection cache | none | `WithIntrospectionCache` |
| Refusal throttle | 20 per address and source a minute, in memory | `WithRefusalLimiter`, `WithRateLimiterFactory` |
| Order | `httpsec.OrderResourceServer` (425) | none |

Every wiring mistake, a source with no issuer, an option a source does not take, overlapping
prefixes, a binding requirement with nothing to verify it, a provider that is not the chain's, is a
configuration error from `New`.

## CLI clients

A command-line program has no web server to receive a redirect and no secret to keep. Register it as
a public native client, and choose between two flows.

### Loopback redirect with PKCE: the preferred flow

The program listens on a loopback address, opens the user's browser at the authorization endpoint
and receives the code on `http://127.0.0.1:<port>/callback` (RFC 8252). A native client's loopback port
may vary, so the registered URI names none. It needs a browser on the
same machine, and it never asks the user to type a code, so there is nothing to phish.

```go
oidcprovider.Client{
    ID:              "acme-cli",
    Type:            oidcprovider.Public,
    ApplicationType: oidcprovider.Native, // allows http to a loopback IP literal
    RedirectURIs:    []string{"http://127.0.0.1/callback"},
    GrantTypes:      []oidcprovider.GrantType{oidcprovider.GrantAuthorizationCode, oidcprovider.GrantRefreshToken},
    Scopes:          []string{"openid", "offline_access"},
}
```

PKCE is required of every client by default. Use this flow whenever the program runs where a browser
does.

### The device grant: when there is no browser

A program on a server over SSH, a container or a television cannot open a browser. The device grant
(RFC 8628) lets it show a short code, and the user enters that code on another device. It is off
until you turn it on twice: the provider, then each client.

```go
provider, err := oidcprovider.New(deps,
    // The consumer's code-entry page, on the issuer's origin.
    oidcprovider.WithDeviceAuthorization("https://id.example.com/activate"),
)

oidcprovider.Client{
    ID:              "acme-cli",
    Type:            oidcprovider.Public,
    ApplicationType: oidcprovider.Native,
    GrantTypes:      []oidcprovider.GrantType{oidcprovider.GrantDeviceCode, oidcprovider.GrantRefreshToken},
    Scopes:          []string{"openid", "offline_access"},
}
```

A client that lists `GrantDeviceCode` on a provider without the option is refused, and the metadata
advertises `device_authorization_endpoint` only when the grant is on. The chain serves the device
authorization and code-entry endpoints when the grant is enabled. The client side needs no scrty
code: `golang.org/x/oauth2` has it.

```go
conf := &oauth2.Config{
    ClientID: "acme-cli", // a public client: no secret
    Scopes:   []string{"openid", "offline_access"},
    Endpoint: oauth2.Endpoint{
        DeviceAuthURL: issuer + "/oauth2/device-authorization",
        TokenURL:      issuer + "/oauth2/token",
    },
}

// A deadline of its own: polling stops when the authorization expires, and no later
// than this.
ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
defer cancel()

da, err := conf.DeviceAuth(ctx)
if err != nil {
    log.Fatal(err)
}

// Show the page and the code, and ask the user to check that the code matches. Do not
// open VerificationURIComplete (it is empty unless the client was registered with
// DeviceCompleteURI) or fill the code in for the user.
fmt.Printf("Open %s and enter the code %s\n", da.VerificationURI, da.UserCode)

// DeviceAccessToken polls at da.Interval and obeys slow_down. It returns when the user
// approves, or with an error when the user denies or the code expires.
token, err := conf.DeviceAccessToken(ctx, da)
if err != nil {
    log.Fatal(err)
}

// The refresh token (offline_access) keeps the CLI signed in. TokenSource refreshes it.
client := conf.Client(ctx, token)
req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/oauth2/userinfo", nil)
if err != nil {
    log.Fatal(err)
}
res, err := client.Do(req)
if err != nil {
    log.Fatal(err)
}
defer func() { _ = res.Body.Close() }()
fmt.Println(res.StatusCode == http.StatusOK)
```

This is `Example_deviceCLI` in the `test` module, which the build compiles, so it cannot drift from
`golang.org/x/oauth2`'s API.

### The code-entry page

The provider renders nothing. The page at the URL you gave `WithDeviceAuthorization` is yours, and it
has a fixed contract with the chain:

- **It posts the code.** A form with a `user_code` field, posted to the code-entry endpoint,
  `/oauth2/device` by default (`OIDCDeviceEntry`, moved by `WithOIDCProviderPrefix` and
  `WithOIDCProviderPath`). The endpoint is not exempt from the cross-site check, so the form belongs
  to your page's own origin. It reads the code however the user typed it: case, spaces and dashes do
  not matter.
- **It renders the form, and never redirects to the code-entry endpoint.** The entry page is a page,
  not a hop. A GET to the endpoint that carries a code is sent back to the entry page (see the next
  point), so a page that sends the browser on to the endpoint would loop between the two. The chain
  refuses, at construction, an entry page whose path is the endpoint's, under any spelling.
- **A link claims nothing unless the browser says it is from your own origin.** A GET to the
  code-entry endpoint with `user_code` claims the code only when `Sec-Fetch-Site` is exactly one line
  of `same-origin`, or the header is absent (a client that is no browser, or an older browser).
  Every other GET, `none` (a typed or bookmarked URL, a link opened from a chat or mail application),
  `same-site` (a sibling site) and `cross-site` among them, claims and charges nothing, sets no
  cookie, and is answered with a 303 to your entry page with `user_code` in the query. The user then
  confirms the code on your page and submits it as a POST. This holds with or without CSRF
  protection, and has no option. A browser that sends no `Sec-Fetch-Site` is not gated: that gap is
  accepted, and the POST below and the user's own confirmation are what remain for it.
- **A POST is refused unless it is the user's own.** A POST to the code-entry endpoint is refused with
  403 (`ErrCrossSiteRequest`), before its body is read and with nothing claimed or charged, when
  `Sec-Fetch-Site` is anything but exactly one line of `same-origin` or `none`, or absent. This holds
  with or without `EnableCSRFProtection`: the flow cookie is `SameSite=Lax`, so a sibling site's POST
  would carry it.
- **A user code is in the URL, so it is in logs.** The code appears in the query of the entry page
  and of `verification_uri_complete`, and so in access logs, browser history and the `Referer`
  header of anything your entry page loads or links to. Treat it as short-lived and low-value but not
  secret: keep it out of your logs and analytics where you can, set `Referrer-Policy: no-referrer`
  on the entry page, and load no third-party resources there.
- **It sends the browser to sign in.** The endpoint answers 303: to your login page, or to your
  consent page when the browser already has a session, with the handle as `req` as for any
  authorization request. Your pages resume it as they do for the code flow.
- **It is the landing page.** After the user answers, the browser lands on the entry URL with
  `result=approved`, `denied` or `expired` (`oidcprovider.DeviceResultParam`,
  `DeviceResultApproved`, `DeviceResultDenied`, `DeviceResultExpired`). Show "you can return to your
  device", or the refusal. An entry URL that already carries a `result` or `user_code` query is
  refused at construction.
- **A wrong code is one answer.** An unknown, expired, already-claimed or used-up code is a 400 with
  no body, and a source that has failed too often is a 429. Render "that code didn't work" for both.
  The reason is never told, so a guesser learns nothing.
- **Never auto-submit a prefilled code.** When a client is registered with `DeviceCompleteURI`, the
  device shows a link with the code in it, and your page may fill the code in. It must still show the
  code and wait for the user to submit it. Typing the code is how the user confirms that it is the one
  their own device shows (RFC 8628 section 3.3.1): a page that submits on load makes a link in a phishing
  message enough.
- **Consent is always asked.** A device request is never consented to silently, whatever the client's
  `FirstParty` or `OfflinePreAuthorized` settings say. `provider.PendingRequest` carries a
  `Device` view with the code and the time of the request, so your consent page can ask "did you start
  this on a device showing `BCDF-GHJK`?" with Deny as prominent as Approve.

A page that wants its own URL or its own HTTP handling calls `provider.EnterUserCode` itself. The
throttle and the binding to the browser are inside that call, so they hold on any path to it.

### Phishing

The device grant is the one flow where a user approves a request that began somewhere else, and
attackers use that: they start a flow, send the victim the code, and wait for the victim to approve
(RFC 10027; the Storm-2372 campaign of 2025). No protocol removes this, so the defaults make the
request as visible as they can and leave the rest to you:

- Enable the grant only for the clients that need it. Prefer the loopback flow for every client that
  can open a browser.
- Leave `Client.DeviceCompleteURI` off. Turn it on only for a television or a QR code, whose users
  cannot type, and then keep the code-entry page from submitting on load.
- Keep the consent page honest: name the client, show the code, and show when the device asked.
  Consent cannot be skipped, but a page that hides what it asks is a page that helps the attacker.
- Tell users to approve only a code they asked for, on a device they hold.

### Keys, replicas and stores

- **`WithUserCodeKey`.** A user code has about 34.6 bits, so the store holds it only as an HMAC under a
  key you supply, and a copy of the store cannot be reversed by trying every code. A provider over
  the default in-memory store draws a key at start. With a durable store
  (`WithDeviceAuthorizationStore`, for example the one in `sqlstore`, `pgxstore` or `gormstore`),
  `New` fails without the key, and **every replica must be given the same one**, or none finds a
  code another issued. It is 32 bytes or more, from your configuration, and serves this purpose
  alone. Rotating it ends the codes in flight and nothing else.
- **The chain's throttle settings reach code entry.** The provider throttles code entry itself, and
  `httpsec.EnableOIDCProvider` hands it the chain's `WithRateLimiterFactory` (under namespace
  `oidc-device-entry`) and `WithIPv6SourcePrefix`, so entry is counted where the chain's other
  throttles are and IPv6 sources are keyed the same way. Two chains over one provider may share one
  factory, and their entries count together. A second chain with a different factory, namespace or
  prefix fails `New` rather than split the counts. A limiter you give with
  `WithUserCodeEntryLimiter`, or a keyer with `WithUserCodeEntryKeyer`, is kept as you gave it.
- **Durable stores.** `sqlstore.NewDeviceAuthorizationStore`, `pgxstore.NewDeviceAuthorizationStore` and
  `gormstore.NewDeviceAuthorizationStore` keep device authorizations in PostgreSQL. Pass one to
  `WithDeviceAuthorizationStore`, with `WithUserCodeKey`.
- **The migration.** A durable store needs the security-state set, whose
  baseline creates the `scrty_op_device_authorizations` table and the device grant columns. Apply it
  before starting a provider over a durable store.
- **Sweeping.** Records are swept by the `oidc-provider.device-authorizations` expiry task. Records
  in flight are lost with an in-memory store, and the device starts again.

### Stated limits

- **Distributed guessing is bounded, not prevented.** One source may fail 5 times in 10 minutes
  (`DefaultUserCodeEntryLimit`, `DefaultUserCodeEntryWindow`), charged before the code is looked up, so
  a burst gets no extra tries. A code lives 10 minutes, and the code space is about 34.6 bits. An
  attacker with many sources can therefore try more codes than one has, and a given code is hard to
  hit, not impossible. There is no ceiling across all sources, because it would let one attacker lock
  every user out. If you want one, build a `ratelimit.Limiter` with a global key, and give it with
  `WithUserCodeEntryLimiter`: a deliberate trade that you own.
- **The per-source limit is per process** unless the limiter is shared between replicas.
- **A restart loses the flows in flight** over the in-memory store or the drawn key.
- **Open authorizations are not capped per client.** Each lives 10 minutes by default (at most 30) and is swept.
- **A client's credentials are not secret.** A public client's ID is in its binary, as RFC 8628 section
  5.6 accepts: all it lets anyone do is start their own flow.

### Device grants and sign-out

A device grant follows the rule code grants follow, from OpenID Connect Back-Channel Logout section 2.7:
the user's sign-in that approved it is its sign-in, and a grant without `offline_access` ends when
that sign-in ends. One with `offline_access` survives. A program that wants to stay signed in asks for
`offline_access`, and the consent page, always shown, makes that request visible.

`Client.DeviceGrantsOutliveSignIn` keeps a device client's grants past the end of the approving
sign-in, `offline_access` or not. It contradicts `EndGrantsWithSignIn` (including a public web client's
default of it, unless `KeepPublicWebGrantsPastSignIn` turns that off), and setting both fails
construction. Replaying a spent device code ends its grant, as replaying a spent authorization code does.

## Letting required users enrol

By default, a user who must use a second factor and has none is refused outright: enrolment is a
Go API (`BeginEnrolment` / `ConfirmEnrolment` on the method, e.g. `mfa.TOTP`) the consumer puts
behind their own authorised route, reached however they choose. The enrolment path is the
alternative: turned on explicitly, it lets such a user bind a second factor themselves, from a
session confined to that one purpose, right after they sign in. The path enrols every configured
method that implements `mfa.Enroller`, or those you name
with `httpsec.WithEnrolmentMethods`; `httpsec.EnableMFAEnrolment` checks that for you.

`ConfirmEnrolment` serves consumers enrolling out of band, and must never be reachable from a
session the enrolment path confines. Once a device proof is recorded on a generation, that call
cannot confirm that generation, but it carries no mailbox proof of its own: a begin followed by a
valid code confirms, and so does begin, prove, begin again, then confirm, because a new begin clears
the proof.

Because a password alone would otherwise be enough to bind a second factor of an attacker's
choosing, the path is off unless both halves are turned on together:

```go
methods := []mfa.Method{totp} // one mfa.Method per second factor offered, e.g. mfa.NewTOTP

lookups, err := mfa.LookupsFor(methods...)

requirement, err := policy.NewMFARequirement(requirementLookup, lookups,
	policy.WithMFAEnrolmentPath(), // policy.WithEnrolmentFirstFactors, policy.WithEnrolmentPathUntil
)

chain, err := httpsec.New(
	// ... your other chain options (login, sessions) ...
	httpsec.EnableMFA(methods), // each method verifies at "/mfa/verify/<name>" (httpsec.WithMFAVerifyPrefix);
	// a challenge method also begins at "/mfa/challenge/<name>" (httpsec.WithMFABeginPrefix);
	// httpsec.WithMFAMethodListing turns on GET /mfa/methods, off by default
	httpsec.EnableMFAEnrolment(httpsec.EnrolmentDeps{
		Users:  users,        // identity.UserLoader
		Sender: queuedSender, // a non-blocking notify.Sender, e.g. notify.NewQueuedSender
	}),
)
```

### Flow

1. **Begin** (`POST /mfa/enrol/begin/<name>`, e.g. `/mfa/enrol/begin/totp`) provisions a secret and
   returns it, with a QR-code URI, to the confined session the login just received.
2. **Confirm** (`POST /mfa/enrol/confirm/<name>`, e.g. `/mfa/enrol/confirm/totp`, form field
   `code`) proves the device with a code from it. The device is proven, but the enrolment does not
   count yet.
3. **Emailed code** (`POST /mfa/enrol/confirm-email/<name>`, e.g. `/mfa/enrol/confirm-email/totp`,
   form field `code`) — by default, an out-of-band code is sent to the user's address once the
   device is proven, and entering it here is what completes the enrolment. This is what stops a
   password holder from binding an authenticator the account's owner never sees: the mailbox owner
   takes part in every binding.
4. **Verify** (`POST /mfa/verify/<name>`, e.g. `/mfa/verify/totp`, `httpsec.EnableMFA`'s own
   endpoint) resolves the session's pending second-factor challenge with a fresh code, exactly as
   it would for an enrolment made out of band. Only this step marks the session satisfied and
   rotates its handle. After a valid code, verification judges the post-authentication phase again
   with the second factor counted as met, because a challenge registered after the second-factor
   policy was hidden behind it at login. A deny refuses verification with the policy's reason and
   leaves the session pending, under the credential the caller arrived with. A challenge that
   surfaces (a password change, say) is completed as a login completes one: the session is satisfied,
   rotated and marked with it, and verification answers with a `*httpsec.ChallengeError` of that kind
   carrying the rotated session and its credential, instead of calling the responder. The caller's
   old credential is superseded, so the consumer's error handler must deliver `ce.Token`; the default
   handler writes only the status, so a chain without `WithErrorHandler` leaves the caller without a
   working credential, as at a login challenge. The [`prblmsec`](#problem-details-rfc-9457) renderer does
   that by default, as `access_token`. The same
   line as at re-authentication holds: a consumer policy that raises `policy.ChallengeMFA` without
   reading `policy.Input.MFASatisfied` hides whatever is registered after it. The begin endpoint
   (`POST /mfa/challenge/<name>`) and verification both refuse a caller other than the session's own
   user, which only a consumer's interceptor can publish, before anything is counted or issued.

Every other request a confined session makes — the password-change endpoint, a consumer route,
the authorizer, the handler — is refused with the enrolment challenge until verification succeeds;
only logout is let through as well.

### Defaults

| What | Default | Replaced by |
|---|---|---|
| Endpoint path prefixes | `/mfa/enrol/begin`, `/mfa/enrol/confirm`, `/mfa/enrol/confirm-email`, each with `/<name>` appended per method | `httpsec.WithEnrolmentBeginPrefix`, `WithEnrolmentConfirmPrefix`, `WithEnrolmentEmailConfirmPrefix` |
| Methods enrolled | every method `EnableMFA` was given that implements `mfa.Enroller` and supports the path | `httpsec.WithEnrolmentMethods` |
| First factors admitted | `password`, `magic-link`, unrecorded | `policy.WithEnrolmentFirstFactors` |
| Confined session lifetime | 15 minutes | `httpsec.WithEnrolmentSessionLifetime` |
| Begin limit | 5 per hour, per user, in-memory | `httpsec.WithEnrolmentBeginLimiter` |
| Confirmation failure limit | 5 per 15 minutes, per user, in-memory | `httpsec.WithEnrolmentConfirmLimiter` |
| Emailed-code confirmation | on | `httpsec.WithoutEnrolmentEmailConfirmation` |
| Notification on completion | on | `httpsec.WithoutEnrolmentNotification` |
| Contact address / provisioning label | the username | `httpsec.WithEnrolmentContactResolver` / `WithEnrolmentLabelResolver` |
| Rollout deadline | none (path stays open) | `policy.WithEnrolmentPathUntil` |

### Stated limits

- **OIDC is off the first-factor allowlist.** A stolen provider account usually includes its
  mailbox, so the emailed code would add no assurance, and the notification might reach the
  attacker too. The same limit, less starkly, applies to `magic-link`, which is on the allowlist by
  default: a consumer who finds that unacceptable takes it off.
- **A password holder can spend a user's begin budget.** Every begin is counted, not only failed
  ones, because it generates a secret and can send an email; whoever holds the password alone can
  therefore lock a user out of the path for up to an hour.
- **Confined sessions still count toward the concurrent-session cap**, when one is configured. Each
  occupies a slot for at most the confined lifetime.
- **The in-memory limiters are per replica.** A multi-replica deployment needing an exact,
  shared count supplies its own `ratelimit.Limiter`.
- **There is no route allowlist.** Every path a confined session may reach is a fixed option; there
  is no way to add another. A consumer interceptor placed between the bearer slot and the gate
  still runs, and sees the session's principal, exactly as it would for a session pending MFA.

### A lost authenticator

`mfa.ResetEnrolment` is the operator's undo: it removes the user's enrolment on every method it is given, ends every session of the
user (so one already satisfied by the lost authenticator stops working), and notifies the user by
default. It is a Go API, not an HTTP endpoint — put it behind whatever authorised administrative
route the rest of the operator surface already uses. With the enrolment path on, the user's next
login goes straight back into the confined state above; with it off, they are refused until
enrolled out of band.

## Account recovery

`recovery` lets a user who has lost every authenticator their account depends on get back in with
two independent proofs, never one; `httpsec.EnableAccountRecovery` answers the HTTP endpoints for
it. Wire the pieces in order:

```go
codes, err := recovery.NewCodes() // WithCodesSetSize, WithCodesLowThreshold, WithCodesStore, WithCodesLimiter, ...

mfaReset, err := recovery.MFAEnrolments(totp) // one AuthenticatorKind per kind of authenticator recovery resets

chain, err := httpsec.New(
	// ... your other chain options, including a binding route (see below) ...
	httpsec.EnableAccountRecovery(httpsec.RecoveryDeps{
		Users:    users,        // identity.UserLoader
		Sessions: sessions,     // *session.Sessions
		Sender:   queuedSender, // a non-blocking notify.Sender, e.g. notify.NewQueuedSender
		Codes:    codes,
	},
		httpsec.WithRecoveryTokens(tokens), // required unless EnableFormLogin is also on the chain
		httpsec.WithRecoveryCore(
			recovery.WithProofs(recovery.ProofSaved, recovery.ProofIssued),
			recovery.WithRepudiationContact("Contact support@example.com if you did not request this."),
			recovery.WithAuthenticatorKinds(mfaReset),
		),
	),
)
```

`recovery.WithProofs`, `recovery.WithRepudiationContact` and `recovery.WithAuthenticatorKinds` have
no default: a chain that enables recovery names at least these. A recovery completes with two
proofs of different kinds, at least one of them a recovery code (`recovery.ProofSaved`,
`recovery.ProofIssued`); `recovery.ProofPassword` also needs `httpsec.EnableFormLogin` on the same
chain, and `recovery.ProofMFA` needs `recovery.WithMFAMethods`.

### Endpoints

| Default path | Method | Purpose | Enabled when |
|---|---|---|---|
| `/recovery/start` (`httpsec.WithRecoveryStartPath`) | POST | emails an issued code | `recovery.ProofIssued` |
| `/recovery/complete` (`httpsec.WithRecoveryCompletePath`) | POST | completes a recovery with two proofs | always |
| `/recovery/finish` (`httpsec.WithRecoveryFinishPath`) | POST | finishes a held recovery | a delay or a risk hook is configured |
| `/recovery/cancel` (`httpsec.WithRecoveryCancelPath`) | POST | cancels a held recovery | a delay or a risk hook is configured |
| `/recovery/codes` (`httpsec.WithRecoveryCodesPath`) | GET / POST | counts / regenerates saved codes | `recovery.ProofSaved` |

### A binding route

A completed recovery does not produce a full session: it produces a recovery-pending session,
confined to the endpoints that can bind a new authenticator, following the enrolment path's own
confinement pattern (above). `EnableAccountRecovery` fails construction without one of:

- the MFA enrolment path (`httpsec.EnableMFAEnrolment`), whose verify endpoint resolves the
  binding, exactly as it does for an ordinary enrolment; or
- a password-change resolve endpoint (`httpsec.EnablePasswordChangeGate` with
  `httpsec.WithPasswordChangeEndpoint`), whose success clears the confinement without rotating the
  session — the recovery minted it for this caller already.

Passkey registration (see [Passkeys](#passkeys)) is a third binding route.

A recovery issues the recovery session's access token before it spends anything, and stores the
session, already recovery-pending, as the last step. A token generator that fails is a dependency
failure, not a refusal: the proofs stay unspent, nothing is removed, ended or replaced, no source or
user is charged, a held recovery stays pending, and the same request succeeds once the generator
does. The core's own hook is `recovery.WithCredentialIssuer`, optional on a bare `recovery`
recoverer (the result then carries no credential, and issuing one afterwards costs the user the
spent proofs if it fails); the chain supplies its own, which replaces one passed through
`httpsec.WithRecoveryCore`.

### The password-change endpoint

`httpsec.EnablePasswordChangeGate` holds a session that owes a password change, and with
`httpsec.WithPasswordChangeEndpoint` it serves the resolve endpoint that changes it, calling your
`httpsec.ChangePasswordFunc`. Two options decide what the endpoint asks of the caller first:

```go
func passwordChange(sessions *session.Sessions, change httpsec.ChangePasswordFunc) httpsec.Option {
	return httpsec.EnablePasswordChangeGate(sessions,
		httpsec.WithPasswordChangeEndpoint("/account/password", change),
		httpsec.WithPasswordChangeRecency(5*time.Minute),
		httpsec.WithPasswordChangeCurrentPassword(), // reads "current_password"
	)
}
```

- **Recent authentication, always.** A full session that last proved its user's identity longer ago
  than `httpsec.DefaultRecentAuthenticationWindow` (15 minutes) is refused with a
  `*httpsec.ReauthenticationRequiredError` (403) before the cookie rotates, a grant is revoked, your
  function runs or the other sessions end. The client re-authenticates
  (`httpsec.EnableReauthentication`) and repeats the request.
  `httpsec.WithPasswordChangeRecency(d)` replaces the window; zero or less is a configuration
  error, and there is no way to switch the check off. A recovery-pending session is exempt, since
  its authentication is the recovery that confines it. A session that owes a password change is not
  exempt: its user can sign in again, and that sign-in is recent.
- **The current password, opt-in.** `httpsec.WithPasswordChangeCurrentPassword()` checks it through
  the chain's form login before anything else, with the same source guard, verification slot,
  pre-authentication and account lockout as a login, for the session's own user. It reads the form
  field or JSON member `httpsec.DefaultPasswordChangeCurrentPasswordField` (`current_password`), or
  the name you pass. A wrong password is 401 and counts as a failed attempt; a missing one is 400
  and counts nothing. OWASP ASVS 5.0 requirement 6.2.3 asks for it, so a consumer who must conform
  turns this on or checks it in their own function.

Either option without `WithPasswordChangeEndpoint`, and the second on a chain without form login,
fails construction with `httpsec.ErrConfig`. The recency check runs first, then the current-password
check, then everything else.

### The MFA reset kind

By default a recovery removes every authenticator the user holds, except one they proved
possession of in that same recovery. `recovery.MFAEnrolments(totp, ...)` is the
`recovery.AuthenticatorKind` that reaches MFA enrolments: it lists a user's confirmed enrolments and
removes them through each method's `mfa.Method.RemoveEnrolment`, then reads each method's enrolment again and fails the reset, with an error matching `mfa.ErrEnrolmentNotRemoved`, when a method still holds one (or the re-read fails), so a method's `Enrolled` must read its own writes. Register it, and any of a consumer's own
`recovery.AuthenticatorKind` implementations, with `recovery.WithAuthenticatorKinds`.
`recovery.WithResetReported` removes only what the user names as lost instead, and
`recovery.WithResetPolicy` hands the decision to a consumer function.

### "Is there another way back in?"

`recovery.NewWayBackCheck` reports whether a user could still recover their account without the
saved codes they have not generated yet — a saved code already held, a password or enrolled
authenticator paired with an issued code, or a linked login that `WayBackDeps.Admits` says would
be admitted without a local second factor (see "Second factor and provider assurance"):

```go
check, err := recovery.NewWayBackCheck(recovery.WayBackDeps{
	Users:       users, // identity.UserLoader
	Codes:       codes,
	Kinds:       []recovery.AuthenticatorKind{mfaReset},
	IssuedCodes: true, // recovery.ProofIssued is enabled
})

ok, err := check.HasWayBack(ctx, userID)
```

The passkey manager calls it before letting a passwordless-only user register their first
passkey without saved codes: such a user's passkey stays pending until they have generated a set and
proved they kept it.

### Holds, cool-down and regeneration

- **No waiting period by default.** A recovery that presents its two proofs completes at once.
  `recovery.WithHoldDelay` holds every recovery for a fixed time before it can complete, and
  `recovery.WithCancelLink` is required with any hold — a delay or `recovery.WithRisk`'s hook: the
  held-recovery notice links to it, so a normal login, a password re-authentication, or the link
  itself, cancels a recovery the real user did not make.
- **A cool-down after recovery.** `httpsec.EnableRecoveryCooldown(records, d, routes...)` refuses
  the routes a consumer marks as sensitive — changing the account's email address, say — for `d`
  after the user's latest completed recovery. It is per user, not per session, so logging out and
  back in does not end it, and it is independent of `EnableAccountRecovery`: it only reads the
  record store.
- **Regeneration.** `GET`/`POST /recovery/codes` count and regenerate a user's saved codes for a
  full session. A `POST` needs a session whose authentication time (sign-in, satisfied second
  factor or re-authentication) is within the freshness window, its end included, and is refused
  with `recovery.ErrReauthenticationRequired` (403) otherwise. A stale session becomes fresh by a
  re-proof (`httpsec.EnableReauthentication`) or by signing in again; on a chain with the MFA slot
  and without re-authentication, signing in again is the only way, so a stale session regenerates
  its codes only after signing in again.

### Defaults

| What | Default | Replaced by |
|---|---|---|
| Codes per set | 10 | `recovery.WithCodesSetSize` |
| Issued code lifetime | 15 minutes | `recovery.WithIssuedCodeTTL` |
| Recovery-pending session lifetime | 15 minutes | `recovery.WithPendingSessionLifetime` (via `httpsec.WithRecoveryCore`) |
| Regeneration freshness window | 15 minutes | `httpsec.WithRecoveryRegenerationFreshness` |
| Authenticator reset | everything held, except what was proved | `recovery.WithResetReported`, `recovery.WithResetPolicy` |
| Other sessions of the user | ended on recovery | `recovery.WithoutSessionRevocation` |
| Waiting period | none | `recovery.WithHoldDelay`, `recovery.WithRisk` |
| Cool-down after recovery | off | `httpsec.EnableRecoveryCooldown` |
| Recovery record store (`RecoveryDeps.Records`) | in-memory, one process only | `recovery.NewMemoryRecordStore` replaced by a durable `recovery.RecordStore` |
| Issued-code token store | in-memory, one process only | `recovery.WithIssuedCodeStore` |
| Hold token store | in-memory, one process only | `recovery.WithHoldTokenStore` |

Each in-memory default above holds its state in the process that created it and forgets it on
restart; a second replica never sees the first one's records or tokens. A deployment running more
than one replica supplies durable stores instead: `pgxstore.NewRecoveryRecordStore`,
`gormstore.NewRecoveryRecordStore` or `sqlstore.NewRecoveryRecordStore` for `RecoveryDeps.Records`, and
`pgxstore.NewOneTimeStore`, `gormstore.NewOneTimeStore` or `sqlstore.NewOneTimeStore` — the same `onetime.Store`
implementation — for both `recovery.WithIssuedCodeStore` and `recovery.WithHoldTokenStore`.

## Password reset and invitations

`passwordreset` lets a user who forgot their password set a new one through a single-use emailed
link, and lets an administrator invite a user created without a password to set their first.
`httpsec.EnablePasswordReset` answers the two HTTP endpoints.

```go
resets, err := passwordreset.New(passwordreset.Deps{
	Users:      users,        // identity store: LoadByEmail, LoadByUserID, conditional Update
	Policy:     policy,       // the same *password.Policy the rest of the application uses
	Tokens:     tokenStore,   // onetime.Store; durable when you run more than one replica
	Sender:     queuedSender, // a non-blocking notify.Sender, e.g. notify.NewQueuedSender
	LinkOrigin: "https://app.example",
	Sessions:   sessions,     // *session.Sessions
},
	passwordreset.WithGrantRevoker(provider), // or passwordreset.WithoutGrantRevocation()
)

chain, err := httpsec.New(
	// ... your other chain options ...
	httpsec.EnablePasswordReset(resets),
)

tasks := passwordreset.ExpiryTasks(resets) // register with your expiry runner
```

An administrator invites a user with `resets.Invite(ctx, userID)`. The invited user follows the
same link, page and endpoint as a reset.

### The page you build

The emailed link is `LinkOrigin` + `/password-reset/confirm` (`passwordreset.WithPagePath`) +
`#token=<token>`. The page is yours: it is not an endpoint of the chain, and `WithBasePath` does not
move it. The token is in the URL fragment, which a browser never sends to a server, so no access log
records it. The page must:

1. read the token from `location.hash` (`#token=...`) and clear it from the address bar;
2. show a new-password form;
3. `POST` `token` and `password` to the redeem endpoint, as a form or as JSON.

```js
const token = new URLSearchParams(location.hash.slice(1)).get("token");
history.replaceState(null, "", location.pathname);

const res = await fetch("/password-reset/redeem", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ token, password }),
});
```

A token in the query string of the redeem request is not read.

### Endpoints

| Default path | Method | Purpose | Answers |
|---|---|---|---|
| `/password-reset` (`httpsec.WithPasswordResetRequestPath`) | POST | asks for a reset link; body `email` (form or JSON) | `202`, empty, `Cache-Control: no-store`; `413` for a body over the bound; a refused or failed automation challenge (`EnableAutomationChallenge`) is answered before any lookup |
| `/password-reset/redeem` (`httpsec.WithPasswordResetRedeemPath`) | POST | sets the password; body `token` and `password` | see below |

The request endpoint answers the same `202` whether the address has an account, is unverified, is
inactive, was refused by a check, the body is malformed or could not be read, a dependency stalled
(the manager's work is bounded, 10 seconds by default, `passwordreset.WithRequestTimeout`), or the
source is throttled; mail is sent only for an address with a verified, active account. Only a body
over the bound and a failed automation challenge answer differently, and neither depends on an
account. The redeem endpoint answers:

| Status | Meaning |
|---|---|
| `204` | the password is set, and the user's sessions are ended; nobody is signed in |
| `400` | the token is invalid, expired, spent, of another kind, in the query, or older than the last password change; also a token store that cannot be reached, which the token manager cannot tell from an invalid token (counted against the source) |
| `409` | the password changed while the reset ran; the token is spent, ask for a new link |
| `413` | the body is over 64 KiB |
| `422` | the password policy refuses the new password (a NUL byte included); the token is still usable. Rarely, a rule refuses only at the write, after the token is spent; then ask for a new link |
| `500` | a dependency failed. Before the token was consumed the token is still usable; after it (encoder, history, write) the token is spent and the user asks for a new link |

A failure after the token was spent is reported as `AuthnPasswordChangeFail` naming the user.

Every redeem answer carries `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. A reset
signs nobody in: the user signs in with the new password.

### After a reset

A completed reset ends the user's sessions, revokes their grants when a revoker is set, clears
their lockout failures (a held account is unlocked), sends a notice with no link to the verified
email, reports `AuthnPasswordChange`, and raises `credential_changed` on a chain with session
signals. A chain that runs the OpenID Provider refuses a manager that has not decided about grants.

### Stated limits

- Pass the same `*password.Policy` the application uses elsewhere; a weaker one here is a way
  round the rules.
- Response time of the request endpoint is not equalised: the lookup and the token write remain
  measurable, as for magic links. Use a queued sender.
- A failure from the password write on (encoder, history, breach lookup) happens after the token is
  consumed; the user asks for a new link.
- A token-store outage at redeem answers `400` and is counted, like an invalid token; the user
  retries once the store is back.
- A token issued within the clock skew between replicas of a password change may still redeem; run
  replicas on synchronised clocks (NTP).
- The notice goes to the verified email; if an attacker controls that mailbox, it reaches them.
- `passwordreset.WithChecks` keeps SSO-only or passkey-only accounts without a password; a check
  that returns an error refuses.

### Defaults

| What | Default | Replaced by |
|---|---|---|
| Reset lifetime | 30 minutes | `passwordreset.WithResetLifetime` |
| Invitation lifetime | 72 hours | `passwordreset.WithInvitationLifetime` |
| Reset tokens per user | 3 per hour | `passwordreset.WithIssuanceLimit` |
| Bound on a request's work | 10 seconds | `passwordreset.WithRequestTimeout` |
| Page path | `/password-reset/confirm` | `passwordreset.WithPagePath` |
| Sessions of the user | ended | `passwordreset.WithoutSessionRevocation` |
| Grants of the user | undecided (a provider chain refuses) | `passwordreset.WithGrantRevoker`, `passwordreset.WithoutGrantRevocation` |
| Sender | must be non-blocking | `passwordreset.WithSynchronousDelivery` |
| Who may get a password | every active user with a verified email | `passwordreset.WithChecks` |
| Request throttle | 10 per source per hour | `httpsec.WithPasswordResetRequestLimiter` |
| Redeem throttle | 10 refusals per source per 15 minutes | `httpsec.WithPasswordResetRedeemLimiter` |
| Policy refusals count against the source | yes | `httpsec.WithPasswordResetCountRefusals(false)` |
| Body bound | 64 KiB | `httpsec.WithPasswordResetBodyLimit` |

## Passkeys

`passkey` adds WebAuthn passkeys: registration and management, passwordless login, the passkey as a
second factor, and clone handling. The core package has no WebAuthn dependency; the verifier
behind the `passkey.Verifier` port lives in the nested module
`github.com/kartaladev/scrty/authenticate/passkey/webauthn`, which you add to your own `go.mod` and pass in.
Each snippet below is mirrored by an `Example` function in `authenticate/passkey` and `authenticate/passkey/webauthn` that
compiles and runs in this repository's tests.

### The relying party

The relying party has no default. Its ID is a bare host (no scheme, port, path or trailing dot, and
not an IP address), its origins are `https` origins on that host or a subdomain of it (`http` only
on `localhost`), and a malformed one is an error wrapping `passkey.ErrConfig` at construction:

```go
relyingParty := passkey.RelyingParty{
	ID:      "example.com",
	Name:    "Example Co",
	Origins: []string{"https://example.com", "https://app.example.com"},
}
```

**Changing the relying-party ID orphans every registered passkey**, because authenticators scope
their credentials to it. Choose it once, and keep it.

Advise your users to keep **two passkeys, one of them synced** (held by a platform or password
manager that backs it up), so losing a device does not lock them out. Saved recovery codes and
account recovery (above) are the way back when both are gone.

### Wiring the adapter and the manager

```go
verifier, err := webauthn.New(relyingParty) // github.com/kartaladev/scrty/authenticate/passkey/webauthn

manager, err := passkey.New(passkey.Deps{
	Verifier: verifier,
	Users:    users,       // identity.UserLoader
	Sender:   queuedSender, // a non-blocking notify.Sender, e.g. notify.NewQueuedSender
	Sessions: sessions,     // the *session.Sessions the chain uses (httpsec.PasskeyDeps.Sessions)
},
	passkey.WithRepudiationContact("Contact support@example.com if you did not do this."),
)
```

`Verifier`, `Users`, `Sender`, `Sessions` and the repudiation contact have no default (`Sessions` may be
left out only with both `passkey.WithoutSessionRevocationOnRemoval` and
`passkey.WithoutSessionRevocationOnClone` given). `Sessions` takes a session manager, never a bare
`session.Store`; on a chain with `EnableOIDCProvider` it must be built with `session.WithEndObserver(provider)`.
Everything else has a default:

| What | Default | Replaced by |
|---|---|---|
| Credential store | in-memory, one process only | `passkey.Deps.Credentials` |
| User-handle store | in-memory, one process only | `passkey.Deps.Handles` |
| Challenge store | in-memory, one process only | `passkey.Deps.Challenges` |
| Attestation | off: none requested, every authenticator accepted, only its AAGUID kept | `webauthn.WithAttestationRecord`, `webauthn.WithTrustedAttestation` |
| Response to a suspected clone | refuse, suspend the credential, end the user's sessions, notify | `passkey.WithCloneResponse`, `passkey.WithClonePolicy` |
| Other sessions of the user when a passkey is removed | ended; the removing session stays | `passkey.WithoutSessionRevocationOnRemoval`, or per request the posted `other_sessions` field (`keep` or `end`; anything else, an empty value or a repeated field is a 400, `httpsec.ErrMalformedRequest`) |
| Sessions of the user when a passkey is suspended as a clone | every session ended | `passkey.WithoutSessionRevocationOnClone` |
| Second factor at a passwordless login | a user-verified passkey meets it | `passkey.WithoutSecondFactorAtLogin` |
| Endpoint paths | `/passkeys/register`, `/passkeys`, `/sign-in/passkey` | `httpsec.WithPasskeyRegistrationPrefix`, `WithPasskeyCredentialsPrefix`, `WithPasskeyPasswordlessPrefix` |
| Challenge lifetime | 5 minutes (also the timeout in the creation options) | `passkey.WithChallengeTTL` |
| Registration challenges per user | 10 per hour; the window is fixed | `passkey.WithRegistrationChallengeLimit` |
| Passkeys per user | 25, every state counted | `passkey.WithPerUserLimit` |
| Freshness to register or remove a passkey | the session's authentication time (sign-in, satisfied second factor or re-authentication) within 15 minutes, the end included | `passkey.WithManagementFreshness` |
| Second factor a session must have met to register or remove a passkey | any MFA method usable against the session's first factor: inside a chain with an MFA slot, the slot's methods (the passkey method among them when it is on the slot); otherwise `passkey.Deps.MFAMethods`. The user's own active passkeys count too, whatever the first factor, when the passkey method is among those methods or the chain serves passwordless login that proves the second factor. A password session that owes a challenge steps up through the passkey method at `/mfa/verify`; a passkey-first session cannot meet the second factor through it (same channel; a re-proof at `/reauth` with the passkey refreshes freshness only) and signs in again with user verification, by password then the passkey step-up, or by a re-proof at `/reauth` with a second factor on another channel. Accepted fail-closed limit: `WithoutSecondFactorAtLogin`, the passkey method on the slot, and a policy completing a passkey-first session without a second factor leave that session unable to manage passkeys until it meets the second factor on another channel; a user whose only second factor is the passkey cannot. The method is recognised by identity, so a wrapped passkey method opens no route. A failed MFA or passkey lookup refuses with fixed text | `passkey.RegistrationContext.MFAMethods` and `PasswordlessLogin`, for a direct caller of the manager; the own-passkeys rule itself has no override |
| User verification | required | `passkey.WithUserVerification` |
| Resident (discoverable) key | required; a non-resident passkey serves only as a second factor | `passkey.WithResidentKey` |
| Emailed confirmation code | 6 digits, valid 10 minutes, 5 attempts | not configurable: the store contract fixes the attempts (`passkey.MaxEmailCodeAttempts`) |
| Request body caps | 64 KiB registration (`passkey.RegistrationBodyLimit`), 16 KiB assertion (`passkey.AssertionBodyLimit`) | not configurable |
| A consumer challenge kind raised on a passkey request (`WithChallengeEnforcer`) | refused with a `ChallengeError` of that kind on every passkey registration and management endpoint | `httpsec.WithPasskeyRegistrationResolving(kinds...)`: the four registration endpoints serve the named kinds under every other rule, nothing is marked, and listing, rename and removal still refuse them; no kinds, `ChallengeNone`, a built-in kind or an undeclared kind is `ErrConfig` at `New` |
| Passwordless begin throttle | 30 per 15 minutes per source, in this process's memory | `httpsec.PasswordlessLimiter` |
| Passwordless ceremony cookie | `passkey_ceremony` (`httpsec.DefaultPasswordlessCookieName`) | `httpsec.PasswordlessCookieName` |
| Log sampling | each refusal, clone or queue failure reason at most once a minute, and never a clone's failed grant revocation, which nothing asks again | `passkey.WithLogInterval` |

The removal endpoint (`POST <prefix>/remove`) reads the optional `other_sessions` field from the same
form body as `id`: `keep` keeps the user's other sessions, `end` ends them, and absent applies the
manager's default (end). Asking to end them on a manager wired with no `Sessions` is a
`passkey.ErrConfig` refusal and changes nothing.

Three overrides, compiled as `ExampleWithCloneResponse`, `ExampleWithoutSessionRevocationOnRemoval`
and `ExampleWithoutSecondFactorAtLogin` in `passkey/example_test.go` (`ExampleKeepOtherSessions` shows the
per-call `Remove` options):

```go
// Allow a suspected clone and only warn; or decide each one yourself (the policy wins).
passkey.WithCloneResponse(passkey.CloneSignalOnly)
passkey.WithClonePolicy(func(_ context.Context, signal passkey.CloneSignal) passkey.CloneAction {
	if signal.BackupState { // a synced passkey's counter is unreliable
		return passkey.CloneAllow
	}

	return passkey.CloneRefuseSuspend
})

// Keep the user's other sessions on removal, and on a suspected clone (each has its own option).
passkey.WithoutSessionRevocationOnRemoval()
passkey.WithoutSessionRevocationOnClone()

// A direct Remove call chooses per call: passkey.KeepOtherSessions() or passkey.EndOtherSessions().

// A passwordless login no longer meets the second factor; MFA follows where policy requires it.
passkey.WithoutSecondFactorAtLogin()
```

The in-memory stores hold one process's records and forget them on restart; behind several replicas
a ceremony must also finish on the replica that began it. A deployment that runs more than one
replica supplies durable stores. The credential store seals the emailed confirmation code at rest,
so it takes a `seal.Cipher`; `sqlstore`, `pgxstore` and `gormstore` each have the two constructors:

```go
credentials, err := sqlstore.NewPasskeyCredentialStore(db, cipher) // cipher: seal.NewAEADCipher over a seal.Keyring
handles, err := sqlstore.NewPasskeyHandleStore(db)

manager, err := passkey.New(passkey.Deps{
	Verifier:    verifier,
	Credentials: credentials,
	Handles:     handles,
	Users:       users,
	Sender:      queuedSender,
	Sessions:    sessions,
},
	passkey.WithRepudiationContact("Contact support@example.com if you did not do this."),
)
```

### Recovery codes and the way-back check

A user who signs in with passkeys alone has no password to fall back on. So, by default, a first
passkey registered by a user with no other way back in stays **pending** until they have generated
a set of saved recovery codes and confirmed they kept it, and passwordless login refuses a manager
with no recovery wired. The way-back check needs the passkey recovery kind and is part of the
manager's own dependencies, so build the kind first with `passkey.NewRecoveryKind`, over the same
credential store the manager will use (create the in-memory store yourself, with
`passkey.NewMemoryCredentialStore`, so both share it):

```go
contact := passkey.WithRepudiationContact("Contact support@example.com if you did not do this.")

credentials := passkey.NewMemoryCredentialStore() // or your own store; the manager must get this one

deps := passkey.Deps{Verifier: verifier, Credentials: credentials, Users: users, Sender: queuedSender, Sessions: sessions} // and your other stores

codes, err := recovery.NewCodes()

wayBack, err := recovery.NewWayBackCheck(recovery.WayBackDeps{
	Users:       users,
	Codes:       codes,
	Kinds:       []recovery.AuthenticatorKind{passkey.NewRecoveryKind(credentials)},
	IssuedCodes: true, // recovery.ProofIssued is enabled
})

deps.Recovery = &passkey.RecoveryDeps{Codes: codes, WayBack: wayBack}

manager, err := passkey.New(deps, contact)
```

Register `manager.RecoveryKind()` with `recovery.WithAuthenticatorKinds` too, so a recovery removes
the passkeys a user lost; do not also pass the passkey MFA method to `recovery.MFAEnrolments`.

`passkey.WithOptionalRecoveryCodes` is the alternative for accounts only the operator can recover:
a passkey is active at once, and the registration result reports that recovery is not set up so
your interface can prompt for it. It trades the safety net for convenience; the default is the safe
one.

```go
optional, err := passkey.New(deps, contact, passkey.WithOptionalRecoveryCodes())
```

### Enabling registration, passwordless login and the MFA method

```go
chain, err := httpsec.New(
	// ... your other chain options (sessions, login) ...
	httpsec.EnableMFA([]mfa.Method{totp, manager.MFAMethod()}, // each verified at /mfa/verify/<name>
		httpsec.WithMFATokens(tokens),
	),
	httpsec.EnablePasskeys(
		httpsec.PasskeyDeps{Passkeys: manager, Sessions: sessions, Users: users},
		httpsec.WithPasskeyPasswordlessLogin(httpsec.PasswordlessTokens(tokens)),
	),
	// Required beside EnableMFA and EnablePasskeys: the step-up a session uses
	// before it manages passkeys.
	httpsec.EnableReauthentication(httpsec.WithReauthenticationTokens(tokens)),
)
```

- `EnablePasskeys` alone serves registration and management for a signed-in session:
  `POST /passkeys/register/begin` and `/finish` (plus `/confirm` and `/confirm-email`
  for a pending passkey), and `GET /passkeys` with `POST .../rename` and `.../remove`.
- `WithPasskeyPasswordlessLogin` is off unless given. It adds `POST /sign-in/passkey/begin` and `/finish`,
  tied together by an `HttpOnly`, `Secure`, `SameSite=Strict` ceremony cookie, and signs a user in
  with a discoverable passkey alone. `PasswordlessTokens` names the token generator, and may be
  left out when the chain has form login to take one from.
- A consumer challenge kind raised on the request (declared with `httpsec.WithChallengeEnforcer`)
  is refused with a `ChallengeError` of that kind on every registration and management endpoint,
  because the gate enforcing it is yours and may sit after the passkey slot. A gate that lets
  registration through so that the binding resolves its kind names the kind in
  `httpsec.WithPasskeyRegistrationResolving(kinds...)`; the four registration endpoints then serve it,
  and listing, rename and removal still refuse it. See the defaults table below.
- The passkey is a second-factor method named `passkey`, beside TOTP: `EnableMFA` serves it at
  `/mfa/challenge/passkey` and `/mfa/verify/passkey`. A user-verified passkey login already meets the
  second factor, so it is not asked again.
- A passkey is also a binding route for a recovered or enrolment-only session, once the passkey
  method is among the enrolling methods.

### Attestation

Attestation is **off by default**: no statement is requested and any authenticator is accepted,
which is what lets synced passkeys register. Two options in the adapter change that:

```go
webauthn.New(relyingParty, webauthn.WithAttestationRecord()) // record the format and statement, accept every authenticator
```

Recording collects data that can identify the user's authenticator model and batch, which the
default does not. To **require** trusted attestation, give the verifier a FIDO metadata source. The
metadata is fetched through scrty's confined outbound client, never the verification library's
own, and that client's response cap must be raised, because the production BLOB is several
megabytes and the default is 1 MiB:

```go
client, err := outbound.New(
	outbound.WithAllowedOrigins("https://mds3.fidoalliance.org"),
	outbound.WithMaxResponseBytes(32<<20),
)

verifier, err := webauthn.New(relyingParty, webauthn.WithTrustedAttestation(webauthn.MetadataFromMDS(client)))
```

The source caches the BLOB until its `nextUpdate` and for at most 24 hours, and a failed refresh
refuses every trusted registration rather than trusting stale data. Trusted mode excludes synced
passkeys, which carry no attestation. `webauthn.MetadataBlob` takes a BLOB you fetch yourself.

### Stated limits

- **The relying-party ID cannot change** without orphaning every passkey (above).
- **Only discoverable credentials sign a user in.** Passwordless login never asks for a username,
  so it cannot be used to learn which usernames exist.
- **A passkey is never a recovery proof.** It is an authenticator recovery can reset, and a way back
  only while it is active.
- **Counters are judged by the store's write.** Authenticators that always report zero, as synced
  passkeys do, are never treated as clones.

## Per-route guards

`httpsec.NewGuards` builds the guards a consumer puts in front of one net/http route, on top of
the chain's rules. Every guard fails closed: a request with no caller is refused 401, one with no
authorizer 403, and only then is the guard's own question asked.

### Recent authentication

`RequireRecentAuthentication()` lets a route run only when the caller proved their identity
recently: the session's authentication time (sign-in, satisfied second factor or
re-authentication) is within the window, its end included. `RequireAuthenticationWithin(d)` sets
the window for one route. A stale session, a session with no recorded authentication time, and a
caller with no session at all (an API key, Basic) are refused with a
`*httpsec.ReauthenticationRequiredError` (403, `httpsec.ErrReauthenticationRequired`) that carries
the window, so an error handler can tell the client how recent a proof it needs.

An access-token caller (see "Resource server") is judged by its token's authentication time instead: a
stale token, or one that states none, is refused with a `*httpsec.InsufficientUserAuthenticationError`
(401, `error="insufficient_user_authentication"` with `max_age`), which also matches
`httpsec.ErrReauthenticationRequired`.

- **The window is fixed.** Calling the route does not extend it, nor does a session renewal; only
  an authentication moves the time.
- **Stack it inside the privilege guards**, `privileged(recent(route))`, so a caller who may not
  act at all is told access denied rather than sent to re-authenticate.
- **Use the chain's clock.** A consumer who sets `httpsec.WithClock` passes the same clock to
  `httpsec.WithGuardClock`.
- **A window longer than the session's absolute lifetime is never reached**: the session ends
  first.

```go
guards, err := httpsec.NewGuards(nil, httpsec.WithChainAuthorizer())
if err != nil {
	return err
}

privileged := guards.ResourcePrivileges("projects", "project").RequireAny("delete")
mux.Handle("DELETE /projects/{id}", privileged(guards.RequireRecentAuthentication()(deleteProject)))
```

### Defaults

| What | Default | Replaced by |
|---|---|---|
| Recency window | 15 minutes (`httpsec.DefaultRecentAuthenticationWindow`) | `httpsec.WithRecentAuthenticationWindow`, per route `RequireAuthenticationWithin` |
| Guard clock | system clock | `httpsec.WithGuardClock` |
| Authentication time | the request's session | `httpsec.WithAuthenticationTime` |
| Refusal response | the refusal's status, no body | `httpsec.WithGuardErrorHandler` |

## Re-authentication

`httpsec.EnableReauthentication()` lets a signed-in session prove its user again, so a stale session
becomes fresh for the recency guard without signing in again. It is off by default; without it a
stale user signs in again. It has no factor of its own: second factors are the MFA slot's
(`httpsec.EnableMFA`), under its per-user verification throttle, and the password is form login's
(`httpsec.EnableFormLogin`), under the account lockout and the password-login source guard. At
least one of the two must be enabled. A re-proof challenge store (`httpsec.WithReauthenticationChallengeStore`)
on a chain without the MFA slot is a configuration error from `httpsec.New`, since nothing there issues
re-proof challenges; a slot of TOTP alone accepts one.

```go
chain, err := httpsec.New(
	httpsec.EnableBearerToken(bearerDeps),
	httpsec.EnableFormLogin(loginDeps),
	httpsec.EnableMFA([]mfa.Method{totp}, httpsec.WithMFATokens(tokens)),
	httpsec.EnableReauthentication(httpsec.WithReauthenticationTokens(tokens)),
)
```

### Endpoints

Only a full session is served: a resolved caller, no pending challenge of any kind, and not confined
to enrolment or recovery. Anything else is refused: a session owing a challenge is refused by that
challenge's gate with its challenge error, not by these endpoints, and a request with no resolved
caller is refused as authentication required.

| Request | What it does | Default response |
|---|---|---|
| `GET /reauth/methods` | how the session's user may re-prove | `{"methods":[{"name":…,"channel":…,"begins":…}],"password":…}` |
| `POST /reauth/challenge/{method}` | begins a second factor that has a begin step (a passkey) | the method's begin data as JSON |
| `POST /reauth/verify/{method}` | re-proves with a second factor | the login document: `access_token`, `refresh_token`, `valid_until` |
| `POST /reauth/password` | re-proves with the password, read from the `password` form field or JSON member | the login document |

Every default response is marked `Cache-Control: no-store`, and each has a replaceable responder;
a consumer's responder owns its headers. The password endpoint checks the password of the session's
own user: a `username` in the request is ignored. A successful re-proof sets the session's
authentication time to now on the chain's clock (a second factor on a different channel from the
session's first factor also records the second factor as satisfied; a same-channel re-proof, such as a
passkey session re-proved with the passkey, refreshes freshness only), rotates the session, and answers with the rotated session's credential; the credential
the caller arrived with stops working. The credential is issued inside the rotation, before anything
is stored, so a re-proof or an MFA verification whose credential cannot be issued (a token generator
that fails) stores nothing and leaves the credential the caller arrived with working. A re-proof that
loses a race with a renewal of the same session, or with a concurrent re-proof or MFA verification
of it (through this server or any other manager sharing the session store), is refused 409
(`httpsec.ErrSessionRenewalConflict`) inside the winner's in-flight window, and a failed re-proof
changes nothing. A password re-proof runs the chain's post-authentication phase like a login, with
the input marked as a re-authentication, so a session cap admits it rather than counting it as a new
session.

A second-factor re-proof runs the same phase after the response verifies, with the input a login of the
session's user and first factor builds, also marked as a re-authentication: it carries the login's own
second-factor proof when the session met its second factor at sign-in (a user-verified passkey login),
and the evidence the provider asserted when the session is federated. Every deny refuses with the policy's
reason, the same-channel refusal included, and any challenge other than a second factor's refuses as it
does at the password re-proof. A second-factor challenge does not refuse, since one was just verified,
but what it hid is judged: the engine answers with the first challenge in registration order, so the
phase is asked again with the second factor counted as met (`policy.Input.MFASatisfied`, beside
`Reauthenticating`), and a deny or another challenge that surfaces then refuses the same way. A
password change owed behind the second-factor policy therefore still refuses the re-proof. The
library's policies answer that second judgement: `policy.NewMFA` allows, and `policy.NewMFARequirement`
allows, in its challenge mode, an enrolled user's federated session whose provider did not meet its requirement, while its refusals, the refuse
mode's included, stand. The line: a consumer policy that raises `policy.ChallengeMFA` without reading
`MFASatisfied` raises it again, the challenge is dropped, and whatever is registered after it stays
hidden. A caller other than the session's own user, which only a consumer's interceptor can publish,
is refused as authentication required before anything is counted or judged, at the begin endpoint as
at verification, so no challenge is issued for them. A refusal leaves the session as it was.

### The factor policy

A user re-proves with the strongest factor they hold. A user enrolled on any of the MFA slot's
methods re-proves with one of them, whatever its channel (a passkey sign-in re-proves with the
passkey), and is refused the password with `httpsec.ErrReauthenticationMethodNotUsable` (403)
before the body is read. A user with no second factor re-proves with the password. The password
endpoint looks the methods up in configuration order and stops at the first one the user is enrolled
on, which alone refuses the password; the listing asks every method. An enrolment lookup that fails
refuses the request; it never falls back to the password.
`httpsec.RequireSecondFactorForReauthentication()` refuses the password to everyone.

**There is no "any factor" option.** A password re-proof by a user who holds a second factor would
make the session fresh at single-factor strength, and freshness is what admits registering a
passkey and regenerating recovery codes. A phisher who holds the password and the session cookie
could then plant an authenticator that later meets both factors. The option would weaken a
guarantee the library makes, so it does not exist.

**Users without a password.** Whether a user has a password is not known without loading them, so
the listing offers the password to every user with no second factor. A user who signed in only
through an OIDC provider then fails a password re-proof as a wrong password would. A deployment
with such users filters the password out in `httpsec.WithReauthenticationMethodsResponder`, which
receives the decision and runs on the request carrying the session.

### Stated limits

- **The default re-proof challenge store serves one process.** A challenge begun on one replica
  cannot be answered on another. A deployment running more than one replica passes a shared
  `onetime.Store` to `httpsec.WithReauthenticationChallengeStore`, as it does for the MFA
  challenges.
- **Re-proof has no budget of its own.** Second-factor failures share the MFA slot's per-user
  throttle with login, and password failures the account lockout, so a stolen session can spend the
  user's allowance there, as anyone who knows the username already can at login.

### "Re-authentication required", from three places

Three refusals mean the caller must re-authenticate: `httpsec.ErrReauthenticationRequired` (the
recency guard, carried by `*httpsec.ReauthenticationRequiredError`),
`recovery.ErrReauthenticationRequired` (recovery-code regeneration) and
`passkey.ErrReauthenticationRequired` (passkey registration and management). Each names its own
condition, and all three map to 403. A consumer who wants to send the client to re-authenticate
matches them together:

```go
if errors.Is(err, httpsec.ErrReauthenticationRequired) ||
	errors.Is(err, recovery.ErrReauthenticationRequired) ||
	errors.Is(err, passkey.ErrReauthenticationRequired) {
	// send the client to GET /reauth/methods
}
```

### Defaults

| What | Default | Replaced by |
|---|---|---|
| Endpoints | off | `httpsec.EnableReauthentication` |
| Prefix | `/reauth` (`httpsec.DefaultReauthenticationPrefix`) | `httpsec.WithReauthenticationPrefix` |
| Chain slot | 655 (`httpsec.OrderReauthentication`) | — |
| Factor policy | strongest held: a second factor if enrolled, else the password | `httpsec.RequireSecondFactorForReauthentication` (stricter only) |
| Re-proof challenge lifetime | 5 minutes | `httpsec.WithReauthenticationChallengeTTL` |
| Re-proof challenges issued | 10 per user, per method, per hour | `httpsec.WithReauthenticationChallengeLimit` |
| Re-proof challenge store | in-memory, one process only; required whenever the MFA slot was given a store and has a method with a begin step (give both the same one); giving one on a chain without the MFA slot fails `New` with `ErrConfig` | `httpsec.WithReauthenticationChallengeStore` |
| MFA challenge store, beside re-authentication | in-memory, one process only; giving one without `httpsec.WithReauthenticationChallengeStore`, while the MFA slot has a method with a begin step, fails `New` with `ErrConfig` naming both (a slot of TOTP alone builds without a re-proof store) | `httpsec.WithMFAChallengeStore` |
| Re-proof of a second factor | runs the post-authentication phase with the login's own input; every deny refuses; a second-factor challenge does not refuse, but the phase is judged again with the second factor counted as met, and what surfaces then refuses; the session's own user only, at begin and verify | a consumer policy reads `policy.Input.Reauthenticating` and `MFASatisfied` and decides what a re-proof means; no switch turns the phase off |
| Re-proof whose credential cannot be issued | stores nothing; the caller's credential keeps working | — |
| Lost rotation race, through any manager sharing the store | 409 `httpsec.ErrSessionRenewalConflict` inside the winner's in-flight window: 30 seconds for a strict rotation (`session.DefaultRenewalGrace`), the renewal's grace for a renewal; after it, 401 (`ErrExpired` until the store's sweep, `ErrNotFound` after) | `httpsec.WithRenewalGrace` (a renewal winner only) |
| Re-proof response | the login document, `Cache-Control: no-store` | `httpsec.WithReauthenticationResponder` |
| Begin response | the method's data, `Cache-Control: no-store` | `httpsec.WithReauthenticationBeginResponder` |
| Method listing response | the JSON above, `Cache-Control: no-store` | `httpsec.WithReauthenticationMethodsResponder` |

## Session management

Users can see where they are signed in and sign out other devices. A sign-in is a session family:
renewals do not show as extra devices, and a sign-in's handle is its family identifier, which is not
a secret and never a session identifier.

```go
sessions, err := session.New(session.WithSessionMetadata()) // record address and user agent

chain, err := httpsec.New(
	httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: users}),
	httpsec.EnableSessionManagement(),
	httpsec.EnableSignInNotice(queuedSender), // optional: tell the user about a new device
	// ...
)
```

### Endpoints

| Request | Answer |
|---|---|
| `GET /sessions` | 200 `{"sessions":[{"handle","created_at","last_used_at","first_factor","pending","current","client_ip","user_agent"}]}` |
| `DELETE /sessions/{handle}` | 204; ends that sign-in's whole family. The current sign-in's own handle ends it, as a logout does |
| `DELETE /sessions` | 204; ends every sign-in but the current one, keeping a successor a racing renewal inserts |

- Only a full session reaches them. A session owing a second factor, an enrolment, a recovery step
  or a password change is refused with the challenge it owes, as on any other route.
- Ending needs a recent authentication, judged as the recency guard judges it (`httpsec.ErrReauthenticationRequired`,
  403). Listing does not.
- The request's own sign-in is marked `current`, also when it presents a predecessor still inside
  its renewal grace window. A sign-in owing a second factor or a recovery step is listed with
  `pending` set, because an unknown pending sign-in is what a user most needs to see.
- A malformed, unknown or foreign handle is `httpsec.ErrSessionHandleNotFound` (404), and nothing
  is revoked.
- Every response to a request under the prefix carries `Cache-Control: no-store`, including a
  refusal from an earlier layer, such as a bearer refusing a revoked session reference.
- A store failure is 500 with fixed text (`session.ErrListUnavailable` for the listing). A request
  whose own context ended fails with the context's error.
- `client_ip` and `user_agent` are empty unless the manager records sign-in metadata, which is off
  by default because both are personal data.

### Notices

- **Passkey removal** notifies the user by default, naming the passkey and the time, never its
  credential ID. `httpsec.WithoutPasskeyRemovalNotification` turns it off for the removal endpoint
  (`passkey.WithoutRemovalNotice` for a single `Remove` call). A refused removal sends nothing, and
  a failure to send keeps the removal.
- **Sign-in from an unseen device** is opt-in (`httpsec.EnableSignInNotice`). After a login stores
  a sign-in, it is compared with the user's other live sign-ins. When none matches, and the
  consumer's `httpsec.SeenDevices` port (if any) has not seen the device either, the user is sent a
  notice with the time and the device's browser and platform family ("Firefox on Linux", or "an
  unrecognised device"). It never carries a token, a handle, the client address or the raw user
  agent.
  - A user's first sign-in is not notified.
  - A sign-in whose session was never stored is not notified.
  - All of its work runs after the sign-in, off the request path, so it never delays the response.
    It runs on a context the request's end does not cancel, bounded by a timeout, and a panic in it
    is recovered.
  - At most 32 notices are in progress at once. A sign-in that completes while that many are is
    not notified: its notice is dropped, never queued, and the drop is logged at WARN, sampled,
    naming no user. The sign-in's response is the same either way.
  - A failure, a timeout or a panic is logged without its text and does not affect the sign-in.

### Defaults

| What | Default | Replaced by |
|---|---|---|
| Endpoints | off | `httpsec.EnableSessionManagement` |
| Prefix | `/sessions` (`httpsec.DefaultSessionManagementPrefix`) | `httpsec.WithSessionManagementPrefix` |
| Recency to end a sign-in | 15 minutes (`httpsec.DefaultRecentAuthenticationWindow`) | `httpsec.WithSessionManagementRecency` |
| Session manager | the chain's (`httpsec.WithSessions`, or the first built-in's); none fails `New` | `httpsec.WithSessions` |
| Listing response | the JSON above, `Cache-Control: no-store` | `httpsec.WithSignInListResponder` |
| End response | 204, `Cache-Control: no-store` | `httpsec.WithSignInEndResponder` |
| Caching under the prefix | `Cache-Control: no-store` on every response | none: a listing of sign-ins is never cacheable |
| Sign-in metadata | not recorded | `session.WithSessionMetadata` |
| Unseen-device notice | off; needs metadata recording and a sender, or `New` fails | `httpsec.EnableSignInNotice` |
| Same device | equal user agents | `httpsec.WithSignInMatcher` |
| Device history beyond live sign-ins | none | `httpsec.WithSeenDevices` |
| Notice recipient | the principal's username | `httpsec.WithSignInNoticeRecipient` |
| Notice text | plain English, no brand | `httpsec.WithSignInNoticeMessage` |
| Notice work timeout | 30 seconds (`httpsec.DefaultSignInNoticeTimeout`) | `httpsec.WithSignInNoticeTimeout` |
| Notices in progress at once | 32 (`httpsec.DefaultSignInNoticeConcurrency`); beyond it a notice is dropped and logged | `httpsec.WithSignInNoticeConcurrency` |
| Notice device text | browser and platform family, never the raw user agent | `httpsec.WithSignInNoticeMessage` (it receives only the family text) |
| Passkey removal notice | on | `httpsec.WithoutPasskeyRemovalNotification` |

## Session signals

`httpsec.EnableSessionSignals` adds a Server-Sent Events stream that tells a front end what happened
to its own sign-in: that it ended and why, or that a deadline is close. It is off by default, needs
no data migration, and carries no session identifier or credential. The session store decides
whether a sign-in has ended, and a message on the bus only wakes the stream to read it, so a lost
message costs at most a heartbeat and half a second.

### Enabling it

```go
chain, err := httpsec.New(
	httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: users}),
	httpsec.EnableSessionSignals(httpsec.SessionSignals{}), // every default; see below
)
```

The stream answers `GET` at `Path` after every authentication interceptor, in the slot
`httpsec.OrderSessionSignals`. Headers, proxies, CORS, CSRF, rate limits, authentication and the
pending-session gates apply below it as on any protected route. Holding a stream open is not
activity: it never moves the sign-in's idle deadline.

A sign-in is required: a caller authenticated with none, by Basic, an API key or a token bound to
no session, is refused with 403, and no credential at all with 401.

### Who may open a stream

CORS alone only decides which response headers an origin gets, so the stream applies a cross-site
check of its own, whether or not CSRF protection is enabled. A refusal is 403,
`httpsec.ErrCrossSiteStream`, before the stream takes a place. It is logged with sampling and is not
reported as a CSRF attack.

- `Sec-Fetch-Site` of `same-origin` or `none` passes. Any other value, `same-site` included, passes
  only for a trusted origin.
- With no `Sec-Fetch-Site`, no `Origin` or the request's own origin passes, and any other origin only
  when trusted. Old browsers and non-browser clients send neither header.
- `Origin: null` never passes.
- **Trusted depends on how the stream authenticated.** A cookie needs an origin `EnableCORS` names,
  exactly or by pattern, with `AllowCredentials`; `*` never counts. A credential in the
  `Authorization` header, which a page can send only if it already holds it, needs any origin the
  policy allows, and `*` counts. With no CORS layer, nothing cross-origin is trusted. A consumer's
  bearer on a header of its own is judged as a cookie, the stricter of the two.

**The limit.** Over HTTPS on a current browser, a foreign page cannot open a cookie stream. Over
plain HTTP, or from a browser without Fetch Metadata, a cross-site tag or navigation sends neither
header and passes, because non-browser clients send neither header either and must pass. So set
`SameSite` and `Secure` on the session cookie.

The CORS allowlist is the override. There is no switch to turn the check off, because a stream a
foreign page can hold open uses up the victim's places.

### The `EventSource` client (cookie session)

`EventSource` gives up for good on any answer other than a 200 stream, and cannot read a status. So
a cap, a dependency failure or a throttled sign-in answers 200 with only a longer `retry`, and the
browser comes back later on its own, while 401, 403, 400, 405 and 501 stop it.

```js
// Use a module script (<script type="module">), so these names stay out of the page's globals.
const signals = "/session/signals";
let source, fallback, hiddenAt = null, ended = false;

function connect() {
  clearTimeout(fallback); // the previous stream's timer must not start polling for this one
  source?.close();
  hiddenAt = null;
  source = new EventSource(signals);

  // No session event: a proxy is holding the stream back, or a cap was reached.
  fallback = setTimeout(startPolling, 10_000);

  source.addEventListener("session", (e) => {
    clearTimeout(fallback);
    stopPolling();
    showDeadlines(JSON.parse(e.data));
  });
  source.addEventListener("session_expiring", (e) => warn(JSON.parse(e.data)));
  source.addEventListener("session_ended", (e) => finish(JSON.parse(e.data).reason));
}

// Report the end once, with the first reason: session_ended carries the real one.
function finish(reason) {
  if (ended) return;
  ended = true;
  clearTimeout(fallback);
  source?.close();
  signedOut(reason);
}

// A dead EventSource can sit with no error event on iOS and after sleep in Firefox, so it is
// rebuilt when the page comes back (this also notes when it was hidden). JavaScript cannot see heartbeat comments, so a healthy
// stream cannot be told from a silently dead one: rebuild only after a minute away, or when the
// stream is not open. A shorter absence costs nothing, and a stream that died silently in it
// is found only by the next error or the next longer absence.
async function rebuild(force) {
  if (document.visibilityState === "hidden") {
    if (hiddenAt === null) hiddenAt = Date.now();
    return;
  }
  if (ended) return;
  const away = hiddenAt === null ? 0 : Date.now() - hiddenAt;
  hiddenAt = null;
  if (!force && source?.readyState === EventSource.OPEN && away < 60_000) return;

  // Probing an ordinary endpoint first keeps a 401 final.
  let probe;
  try {
    probe = await fetch("/api/me");
  } catch {
    return; // offline: the answer is unknown, so try again on the next event
  }
  if (probe.status === 401) return finish("unauthenticated");
  if (probe.ok) connect();
}

document.addEventListener("visibilitychange", () => rebuild(false));
// pageshow also fires on the first load, which connect() below already covers.
window.addEventListener("pageshow", (event) => event.persisted && rebuild(true));
window.addEventListener("online", () => rebuild(false));

connect();
```

- `/api/me` is any ordinary endpoint of yours that needs the sign-in.
- From another origin, pass `{ withCredentials: true }` and allow that origin with
  `AllowCredentials`.
- The cap of 4 per sign-in refuses the fifth tab, not an existing one. Share one stream between tabs
  (`BroadcastChannel` or a `SharedWorker`), and prefer HTTP/2, since browsers also limit HTTP/1.1
  connections per host.

### The `fetch()` client (bearer)

A bearer client has no `EventSource` to retry for it, so it reads the stream itself. A dropped
connection is its normal failure, so it retries on every error.

```js
// readEvents yields { name, data, retry } for each event. It handles an event split across
// chunks, a multi-byte character split across chunks, CR, LF and CRLF line ends, and comments.
async function* readEvents(body) {
  const reader = body.getReader();
  const decoder = new TextDecoder(); // UTF-8
  let rest = "", skipLF = false, event = { name: "", data: [], retry: undefined };

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return; // an event cut off before its blank line is dropped
      let text = decoder.decode(value, { stream: true }); // keeps half a character for the next chunk
      if (skipLF && text) { // the LF of a CRLF split in two
        if (text.startsWith("\n")) text = text.slice(1);
        skipLF = false;
      }
      if (text) skipLF = text.endsWith("\r");

      const lines = (rest + text).split(/\r\n|\r|\n/);
      rest = lines.pop(); // the unfinished line

      for (const line of lines) {
        if (line === "") {
          if (event.name || event.data.length || event.retry !== undefined) {
            yield { name: event.name, data: event.data.join("\n"), retry: event.retry };
          }
          event = { name: "", data: [], retry: undefined };
        } else if (!line.startsWith(":")) { // a line starting with ":" is a comment
          const i = line.indexOf(":");
          const field = i < 0 ? line : line.slice(0, i);
          const v = i < 0 ? "" : line.slice(i + 1).replace(/^ /, "");
          if (field === "event") event.name = v;
          else if (field === "data") event.data.push(v);
          else if (field === "retry" && /^\d+$/.test(v)) event.retry = Number(v);
        }
      }
    }
  } finally {
    reader.cancel().catch(() => {});
  }
}

// Only these answers are final: a retry would not change them. Anything else, such as a
// gateway's 502 or a 429, is a failure to wait out.
const final = [400, 401, 403, 405, 501];
const maxDelay = 300_000; // 5 minutes

async function follow(signal) {
  let retry = 5_000, failures = 0;

  while (!signal.aborted) {
    let healthy = false;

    try {
      // Read now, on every attempt. Never capture it outside this loop.
      const token = currentAccessToken();
      const response = await fetch("/session/signals", {
        headers: { Authorization: `Bearer ${token}` },
        signal,
      });

      if (final.includes(response.status)) return stopFor(response.status);

      if (response.ok) {
        for await (const event of readEvents(response.body)) {
          if (event.retry !== undefined) retry = event.retry;
          if (event.name === "session") healthy = true;
          if (event.name) handle(event); // on session_ended, handle should abort signal: see below
        }
      }
    } catch (error) {
      if (signal.aborted) return;
      // A network failure or a dropped connection: retry below.
    }

    // A stream that never sent a session event (a cap, a failure, a 502) is a failure. The
    // delay starts at the server's retry, doubles on each repeat, gains up to 30% jitter, and
    // stops growing at maxDelay.
    failures = healthy ? 0 : failures + 1;
    const backoff = retry * 2 ** Math.max(0, Math.min(failures - 1, 10));
    await sleep(Math.min(maxDelay, backoff * (1 + Math.random() * 0.3)));
  }
}
```

Your `handle` should abort `signal` on `session_ended`, because otherwise the client reconnects once, gets 401, and reports that in place of the event's reason. A sleep between attempts does not end early on an abort, so a page that needs to stop at once should also ignore what a late attempt delivers.

Read the current credential on every attempt: reconnecting with a token captured before a renewal
presents a superseded token, which revokes the sign-in's whole family. A 200 with a `retry` and no
`session` event is a cap, a dependency failure, a throttle or a closing replica, so the client waits
and tries again. Fall back to polling if the first `session` event does not arrive. Whether
`stopFor(401)` should first try to renew the token is yours to decide.

### Defaults

Every field's zero value is its default, so `SessionSignals{}` works. A value outside its range is
refused when the chain is built.

| Field | Default |
|---|---|
| `Path` | `/session/signals` (`httpsec.DefaultSessionSignalsPath`) |
| `Signals` | `SignalSessionEnded`, `SignalSessionExpiring` |
| `Heartbeat` | 15 seconds, ±10% per stream; 5 to 60 seconds allowed |
| `ExpiryWarning` | 2 minutes |
| `AssuranceWindow` | 15 minutes (`httpsec.DefaultRecentAuthenticationWindow`); set it to your guards' window |
| `MaxPerSignIn` | 4 |
| `MaxPerUser` | 16 |
| `MaxStreams` | 10 000, per replica |
| `MaxPerSource` | 0, off |
| `MaxAge` | 1 hour, ±10% per stream; `httpsec.NoMaxAge` turns it off |
| `ReconnectDelay` | 5 seconds, ±30% per stream |
| `BusyDelay` | 30 seconds, ±30% per refusal |
| `Users` | the built-in bearer's user loader; a chain with no built-in bearer must set it |
| `ReloadContext` | none: reads run on a context with none of the request's values |
| `ReloadTimeout` | half of `Heartbeat`, within 2 to 10 seconds |
| `RetryableError` | none: every failure the chain would answer with a 5xx on `Path`, and a per-request policy's throttle, is retried |
| `Bus` | in-process, so with several replicas `session_ended` arrives within a heartbeat and half a second, and other signals reach only the replica that raised them |
| `BusQueue` | 1024, for a consumer's `Bus` only |
| `BusTimeout` | 5 seconds, for a consumer's `Bus` only |

### What a stream does

A stream's first bytes are a `retry` and a `session` event stating the sign-in's two deadlines and
when it last authenticated. It then waits. Signals raised for it, such as `credential_changed` and
your own `app.*`, go out as they arrive. What it says about the sign-in itself it says only when the
store has just told it, and every read below acts on what the store then answers:

| At | It reads | And sends |
|---|---|---|
| each heartbeat | the sign-in and the user | a `:` comment at once, and what the read finds |
| a `session_ended` on the bus | the same, at once, then at most once a second | only what the read finds |
| a warning, a lapse or a deadline falling due | the same, first | only what the read finds |

What a read finds is `session` if a deadline or `authenticated_at` moved, `session_expiring` or
`assurance_lapsed` if one has fallen due, `session_ended` if the sign-in is gone, and nothing if it
holds and has not moved.

If the sign-in is gone or its user is not active, the stream sends `session_ended` with the reason
and closes, and a reconnection with that credential gets 401. At `MaxAge` it closes with no event, and
the client reconnects and is judged again. When the client leaves, or a write fails, nothing is sent.
`CloseSessionSignals` and a panic close it too, as the sections below say.

A reason on the bus names the end only if the store says gone within two heartbeats of its arrival,
and a report of `reuse` is not relabelled by a later one. With no such report the reason is `expired`
if a deadline the stream holds has passed. Otherwise the stream waits half a second for a report,
because a session manager reports an end only after the store's write has returned, and a read can land
in between: a logout must not read as `ended` for that. It goes on sending comments meanwhile, holds
back what is queued, and then says `ended`. An end with no report to come, as on another replica with
the default bus, pays that half second on top of its heartbeat.

While the store cannot answer, a stream stays open and goes on sending comments, says nothing else,
and ends only at the sign-in's absolute deadline, with `expired`: the idle deadline may have moved in
a store it cannot read. A store failing or timing out is logged with sampling.

A read runs beside the stream, at most one at a time, and what asks for one while it runs is served
when it returns. So a store that hangs stops neither the heartbeat, signals, `MaxAge`,
`CloseSessionSignals` nor a client leaving, and past `ReloadTimeout` the read counts as a failure at
once. A store that ignores its context costs one goroutine per stream until it returns, and that
stream reads nothing further until then. Its place is free as soon as the stream closes, which does
not wait for the read. The first read runs on the opening request, so such a store holds that request
until it returns, holding no place.

A stream's reads never present its sign-in, so a renewal, a rotation or a step-up elsewhere leaves it
open, and it follows the sign-in to its new deadlines. It follows a renewal it took no part in too,
including a thief's stream opened before the victim renewed, and `MaxAge` is what bounds that.
`NoMaxAge` gives that bound up, along with the re-judging of a token or a policy.

A panic in a stream, or in a loader or store it calls, is logged through the chain's logger with its
type, phase, family and frames, and never its value. The stream then closes and frees its place.

### The signals

| Signal | Data | Sent when |
|---|---|---|
| `session` | `idle_deadline`, `absolute_deadline`, `authenticated_at` | always first, and when a read finds one moved |
| `session_ended` | `reason`: `logout`, `ended`, `reuse`, `all_ended`, `provider_logout` or `expired` | the sign-in ended, whatever the narrowing says |
| `session_expiring` | `deadline`: `idle` or `absolute`, and `at` | a deadline is within `ExpiryWarning` |
| `assurance_lapsed` | `authenticated_at` | the last authentication is older than `AssuranceWindow` |
| `credential_changed` | `kind`: `password`, `passkey` or `second_factor` | the user's credentials changed, and this stream's sign-in did not end with it |
| `app.<name>` | your own JSON | you publish it |

`logout` means a logout: the chain's own, or your call to `Sessions.Logout`, which ends the whole
sign-in, a renewal's successor included. `ended` names no one's fault: it is what a sign-in revoked by
an administrator says, what `Sessions.Delete` says, since one deleted session has no reason anyone
named, and what a stream says with no report at all and no deadline passed (with one passed, it says
`expired`). So a logout of your own calls `Logout` and not `Delete`, or other tabs hear `ended`.

A stream never carries the audit feed, and no option makes it: no failed sign-ins, lockouts,
rate-limit, CSRF, host or DPoP refusals, no client addresses, and nothing about another user. Those
belong to `WithSecurityEvents`, which is the operator's.

`credential_changed` is not in the default set: add `SignalCredentialChanged` to `SessionSignals.Signals` to
have it raised. With it out of the set the chain raises and publishes nothing, and `ReportCredentialChange`
returns nil. With it in, the chain raises it itself after a password change, a passkey registered or removed,
and a second factor enrolled. A recovery raises it for the second factors and passkeys it removed, for
a stream still open: by default a recovery ends the user's other sign-ins, so their streams hear
`session_ended` instead, and only `recovery.WithoutSessionRevocation` leaves one to hear this. A
consumer's own kinds of authenticator raise nothing. `recovery.Result.Removed` lists what went, and
its `ID`s are yours to keep out of responses and logs.

For a change you make elsewhere, such as an admin console or a reset of your own, report it **after
it commits**, because a raised signal cannot be recalled:

```go
err := chain.ReportCredentialChange(ctx, userID, httpsec.CredentialPassword)
```

It names only the kind. It returns `ErrSessionSignalsDisabled` without `EnableSessionSignals`,
`ErrInvalidSignal` for another kind, and, with `credential_changed` in the set, `ErrSignalsBusy` if your
bus's queue is full or the streams have closed. With it out of the set it returns nil whatever the bus
could take.

To send a signal of your own to every open stream of a user:

```go
err := chain.PublishSignal(ctx, userID, "app.roles_changed", json.RawMessage(`{"roles":["editor"]}`))
```

The name is `app.` and 1 to 63 of `[a-z0-9._-]`, starting with a letter or digit. The data is JSON of
at most 8 KiB, valid UTF-8, on one line, so compact it and do not `MarshalIndent` it, and it arrives
byte for byte. Anything else returns `ErrInvalidSignal` and sends nothing. A client's `?signals=`
narrowing applies. A user with no open stream is not an error.

Both calls route by `UserID` alone, so a `UserID` must be unique across one chain, as the session store
and the lockout store already assume. A multi-tenant consumer encodes its tenant into it: two tenants
sharing a `UserID` hear each other's signals, whatever `ReloadContext` carries. An end naming one
sign-in routes by its family and is not affected; a user-wide end crosses tenants, as the store's own
delete does, which is one more reason to encode the tenant into the `UserID`.

A stream can follow a thief who holds the session, so put nothing sensitive in the data: send a
pointer, and let the client fetch the details through its own authorised request. A signal that is
dropped is gone, and the default bus reaches only this replica's streams, so never rely on one alone.
The out-of-band notice stays the record.

### Running it

Each heartbeat reads the sign-in and the user, so 10 000 streams at 15 seconds is about 670 session
reads and 670 user reads per second on one replica. Jitter of ±10% spreads them out. `Heartbeat` can
go to 60 seconds, which is about 170 of each. A shared bus lets you lengthen it without delaying
`session_ended`, because a signal wakes the stream at once. Without one, a sign-in ended on another
replica takes up to a heartbeat and half a second to arrive.

The session read is one sign-in's, not the user's. Every `session.Store`, a consumer's own included,
implements `ListByFamily(ctx, user, family, now)`, so a read costs one family's rows, and another
family's row that will not decode cannot fail it. The sealing store reads it without decrypting
anything. The memory store has no index, so its `ListByFamily` saves copying the user's other
sign-ins and still scans every record. A store of yours that embeds a concrete store, such as
`*session.MemoryStore`, and overrides `ListByUser` inherits the embedded `ListByFamily`, which does not
read the override: override both reads, or embed the `session.Store` interface, which forwards both.

Keep 1.1 × `Heartbeat` below the shortest idle timeout on the path. The longest gap between two bytes
is 1.1 × `Heartbeat` plus the time of a write, because a comment goes out when its beat falls due,
even while a read hangs: about 16.5 seconds at the default, and about 66 seconds at the 60-second
maximum, which is past a proxy's 60-second default.
The Envoy and corporate-proxy lines below rest on secondary sources and were not checked against
those products' own documentation.

- **nginx:** set `proxy_buffering off` on this path, and `proxy_read_timeout` above `Heartbeat` (its
  default is 60 s). The stream sends `X-Accel-Buffering: no`, which works only where the proxy
  honours it: `proxy_ignore_headers` can disable it.
- **AWS ALB:** keep the idle timeout (default 60 s) above `Heartbeat`.
- **CloudFront:** allows 30 s between packets by default, so keep `Heartbeat` below it.
- **API Gateway:** a hard 15-minute limit on a streamed response, so set `MaxAge` below it.
- **Envoy:** set the route's `timeout` to `0s`.
- **Compression middleware:** exclude this path. A compressor that holds output back delivers
  nothing while every write succeeds, and the place stays held. The stream sends
  `Cache-Control: no-transform`, but whether middleware honours it is unverified, so do not rely on it.
- **`http.Server.HTTP2.WriteByteTimeout`:** set it. Over HTTP/2 nothing else bounds a write to a
  stalled TCP connection, because the adapter's write deadline cannot.
- **TCP keepalive and dead peers:** a peer that vanishes holds its place until a write fails, keepalive
  gives up or `MaxAge` passes. Keep keepalive on, which is the usual state: connections accepted from
  Go's `net.Listen` have it on, and fasthttp's `ListenAndServe` listens through it. fasthttp's
  `TCPKeepalive` field is not a switch that turns it off, because the server acts on the field only
  when it is true. A listener you build yourself must enable keepalive itself.
- **A gateway sharing one upstream HTTP/2 connection:** Go's server allows 250 concurrent streams on
  a connection (its documented minimum is 100). Raise `http.Server.HTTP2.MaxConcurrentStreams` above
  what that gateway will carry.
- **fasthttp and fiber:** `Concurrency` counts every stream, so size it above `MaxStreams` plus your
  ordinary load. `MaxConnsPerIP` counts connections, so a shared proxy address reaches it quickly.
- **Kubernetes:** set `terminationGracePeriodSeconds` longer than the shutdown context, and add a
  `preStop` wait so the load balancer stops sending new streams first.
- **Corporate proxies:** some buffer a response until it ends, whatever it asks. The client's polling
  fallback is what covers them.
- **`http.StripPrefix`:** `Path` is the path the chain sees, so the inner one.
- **Error responders:** yours must not redirect on this path. A redirect to a login page fails an
  `EventSource` for good.
- **A response-writer wrapper of your own:** it needs `Unwrap`. Without it the adapter cannot reach
  the connection's write deadline, and one with no `Flush` either is answered 501
  (`httpsec.ErrStreamingUnsupported`), as `http.TimeoutHandler` is.

### Shutting down

`http.Server.Shutdown` waits for active handlers and cancels nothing, so an open stream holds it until
its deadline. Register `CloseSessionSignals` with it:

```go
srv.RegisterOnShutdown(func() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := chain.CloseSessionSignals(ctx); err != nil {
		slog.Warn("session signal streams still closing", "error", err)
	}
})
```

Go runs it in a goroutine of its own and does not wait for it, so `Shutdown` is what then waits for the
handlers. Keep the timeout inside `Shutdown`'s own deadline.

Each stream closes with no event. Its last bytes are a `retry` of its own between 1 second and 3 ×
`ReconnectDelay`, so a drained replica's clients spread out, and your load balancer can send them
elsewhere. A stream requested afterwards gets 200 with only such a `retry`, and `Connection: close`,
and is not registered: a 503 would stop an `EventSource` for good. A store failing on that request
changes none of this. On HTTP/1.1 that closes the connection. On HTTP/2 Go's server takes it as a
graceful GOAWAY for the whole connection: requests already on it finish, and the client's next request
of any kind opens a new one. The call returns when every body has
returned, or with its context's error. A body blocked in a write to a stalled client does not stop it
returning, and a second call ends nothing new and waits on its own context.

On fiber, fasthttp's `Done()` at shutdown ends streams too, and the call still ends a consumer's bus
and refuses new streams. A chain never closed keeps its bus's two goroutines, and a signal still queued
for the bus when it closes can be lost.

### What an operator can read

`chain.SessionSignalStats()` takes no lock on the delivery path, and is for your metrics, not for an
untrusted caller.

| Field | What it says |
| --- | --- |
| `Open` | streams holding a place on this replica |
| `RefusedByCap` | requests a cap answered with only a `retry` |
| `ReloadFailures` | reads on open streams that failed, timed out or panicked, and requests a failing dependency answered with only a `retry`, which is where a tenant-scoped store with no `ReloadContext` shows |
| `Throttled` | requests a per-request policy's throttle answered with only a `retry`; no dependency failed, so they are not in `ReloadFailures` |
| `ConsecutiveReloadFailures` | reads in a row that failed, added up over the open streams, so judge it against `Open` |
| `BusSubscribed` | a consumer's bus has its subscription up |
| `BusDropped` | signals a consumer's bus could not take, its queue being full |
| `BusPublishFailures` | calls to a consumer's `Publish` that failed, timed out or panicked |
| `StreamDropped` | signals a stream's own queue dropped, so one stalled tab does not read as a bus falling behind |

### Limits

- **Concurrent streams.** At most `MaxPerSignIn` (4) for a sign-in, `MaxPerUser` (16) for a user and
  `MaxStreams` (10 000) overall, each counted per replica, so with N replicas a user can hold N times
  `MaxPerUser`. `MaxPerSource` can cap a client address, and is off because every client shares one
  address behind a proxy with no trusted-proxy setting. A request over a cap gets 200 with only a
  longer `retry`, and existing streams are kept. It is logged at WARN with sampling, and counted in
  `chain.SessionSignalStats()`.
- **A dependency that fails.** A session or user store that cannot answer a request for the stream,
  at an authenticator's read or at the stream's first, gets the same 200 with only a longer `retry`,
  because a browser gives up for good on a 5xx. Only `GET` on `Path` is answered so, and every other
  5xx of the chain stands. It takes the same WARN, and counts in `ReloadFailures`. A rate limit of
  yours on this path stays yours when it writes its own answer, or returns an error
  `httpsec.StatusForError` maps below a 5xx, except a per-request policy's `ErrThrottled`, which maps to
  401 and answers 200 as the throttle bullet below says. Any other error is taken for a failing dependency,
  because a store failing inside your authenticator must not end an `EventSource` for good. A
  refusal of your own that maps to a 5xx can say so through `RetryableError`: returning false sends
  it through the chain's error mapping and your error handler, and counts no failure. A 5xx is final
  for a browser, so return false only for what a retry would not change. `authenticate.ErrUnavailable`
  maps to 401, not a 5xx, so it is not retried and an `EventSource` stops on it: an authenticator of
  your own that wants a browser to retry through an outage returns an error that maps to a 5xx here.
- **A throttled sign-in.** A policy denying with `ratelimit.ErrThrottled` at the chain's per-request
  phase, about the sign-in it judged, answers 200 with only a longer `retry`, logged with sampling and
  counted in `Throttled`, because a 401 would end an `EventSource` that a retry would satisfy. Only that
  throttle retries. Any other `ErrThrottled`, as from Basic, an API key or a concealed lock, keeps the
  chain's mapping, because a session on the request says who is signed in, not whose credential was
  refused. A per-request throttle fires only after a credential succeeded, so a policy used as a guess
  throttle over a password verified on every request answers a right password with 200 and a wrong one
  with 401 on this path. A limit on guesses belongs at pre-authentication or stateless, where it fires
  before the credential is judged. `RetryableError` is asked about the throttle, with the policy's own
  reason, and returning false sends it through the chain's mapping.
- **A provider's logout.** A back-channel logout that ends sessions through the session manager
  reaches their streams as `session_ended` with the reason `provider_logout`. One that names no
  upstream session, under `BackchannelLogoutScopeAll`, ends every session of the user, and says
  `all_ended`. Streams are matched by a digest of the issuer and the upstream session, and the raw
  values stay out of a stream, the bus and the logs. On another replica with no shared bus, it arrives within a heartbeat and half a second.
- **Logs.** Everything the stream logs goes to the logger given to the chain (`httpsec.WithLogger`),
  never with a token or session identifier. The exception is an adapter's own recover, for a consumer
  who calls `Stream` directly, which writes to `slog.Default`. A panic's record holds its type and at
  most 32 frames, never its value. A stream holds the request's `Origin` cut to 256 bytes, the same as
  a cross-site refusal's record, since `Sec-Fetch-Site: none` passes with one of any size. Only logs
  read it, so a longer origin is named in part.
- **An adapter of your own.** `ResponseWriter.Stream(ctx, contentType, body)` takes the stream's type,
  and sets it only when the head is committed, so a refusal has nothing of it to take back: an error
  from `Stream` leaves `Content-Type` as it found it, and your own type set before a refused `Stream`
  stays on the refusal. An empty `contentType` sets none. An adapter over a framework that cannot
  deliver an open response returns `httpsec.ErrStreamingUnsupported`, without running `body`. One
  refusal cannot be helped: a response-writer wrapper above the bottom of the `Unwrap` chain can be
  asked whether it flushes only once the status is named, and if it then says
  `http.ErrNotSupported`, `Stream` still refuses, but a real server has already copied the headers, so
  the client receives 200 with the stream's type, and on gin with what the refusal renders. No real
  library is known to have that shape.
- **The chain's authorizer.** It runs above the stream's slot, so it is not consulted for the stream
  at all. What runs below the slot, including an interceptor you register there to gate the stream, is
  not run again until the client reconnects, which `MaxAge` bounds.

## Scheduled jobs (later work)

A deployment on durable stores must run these `expiry.Task`s on a schedule. Each deletes expired
state. Collect them and run them through `expiry.Runner`, the `expiry/sweep` scheduler, or a job of
your own. A durable store is swept only when you do: expired rows are unusable, but they pile up. A
wiring guide, and a helper that gathers the tasks, are later work.

- `oidcprovider.ExpiryTasks(provider)`: `oidc-provider.pending-requests` (it keeps a request for the
  grace window past its expiry), `oidc-provider.browser-sessions`, `oidc-provider.codes`,
  `oidc-provider.grants`, `oidc-provider.refresh-tokens`, `oidc-provider.access-tokens`,
  `oidc-provider.assertion-ids` and `oidc-provider.device-authorizations` (with the device grant).
- `(*httpsec.Chain).ExpiryTasks()`: `mfa-challenges:<method>`, `reauth-challenges:<method>` and the
  account-recovery tasks `recovery-issued-codes`, `recovery-finish-tokens` and `recovery-cancel-tokens`.
- `session.ExpiryTask`: `sessions`.
- `admin.UsernameReservationExpiryTask`: `username-reservations`.
- `lockout.ExpiryTask`: `login-attempts`.
- `ratelimit.ExpiryTask`: `ratelimit`, for a limiter store that needs pruning.
- `oidc.FlowExpiryTask`: `oidc-flows`. `oidc.HandoffExpiryTask`: `oidc-handoffs`.
- `magiclink.ExpiryTask`: `magiclink-tokens`.
- `(*passkey.Passkeys).ExpiryTasks()`: `passkey-login-challenges` and `passkey-registration-challenges`.
- `onetime.ExpiryTask` and `onetime.ExpiryTaskNamed`: for your own one-time tokens.

The signing-key manager is not an expiry task: it rotates (hourly by default) and reloads (every
minute) on its own once started, and only needs `Start`.

## Behind a reverse proxy

By default the chain attributes a request to its TCP peer, judges it secure only over TLS, and takes
its host from the `Host` header. Forwarded headers are neither read nor removed. That is the safe
answer when nothing sits in front of the application, and the wrong one behind a proxy: every client
shares the proxy's rate-limit bucket.

`httpsec.EnableTrustedProxies` names the proxies whose forwarded headers are believed, the one header
family they write, and the fields of it to trust:

```go
chain, err := httpsec.New(
	httpsec.EnableTrustedProxies(httpsec.TrustedProxies{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, // the proxies, never 0.0.0.0/0
		Headers: httpsec.XForwarded(
			httpsec.ForwardedFor,
			httpsec.ForwardedProto,
			httpsec.ForwardedHost("app.example.com"), // the allowlist is required
		),
		MaxHops: 1, // the default: only the peer is a trusted hop
	}),
	// ...
)
```

The same configuration answers the client, the scheme and the host on net/http, gin and fiber. The
adapters hand the chain the raw peer and headers; gin's `SetTrustedProxies` and fiber's
`TrustProxy`/`ProxyHeader` have no effect on it. A handler reads the resolved values with
`httpsec.ClientFromContext`.

Two limits to know. A custom adapter that does not remove the consumed headers hides them from the
chain's interceptors, but not from its framework's own handlers, which still see what the client
and proxy sent. And a proxy connected over a Unix socket has no IP address, so no prefix can trust
it: its forwarded headers are ignored, and there is no override today.

### Defaults

| Behaviour | Default | Override |
|---|---|---|
| Forwarded headers | ignored | `EnableTrustedProxies` |
| Trusted hops skipped | 1 | `TrustedProxies.MaxHops` |
| A catch-all prefix (`0.0.0.0/0`, `::/0`) | refused at construction | `TrustAllProxies()` |
| A forwarded host outside the allowlist | refused 400 (`ErrHostNotAllowed`), before any interceptor | none: name the host in `ForwardedHost` |
| Consumed headers (`Forwarded`, `X-Forwarded-*`, the certificate header) | removed from every request | `KeepForwardedHeaders()` |
| TLS ending upstream with no forwarded headers | requests are plain HTTP | `WithHTTPSDeployment()` (not with trusted proxies) |

### nginx

```nginx
location / {
    proxy_pass http://app:8080;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host  $host;
}
```

`$proxy_add_x_forwarded_for` appends the peer nginx saw to whatever the client sent. The chain reads
the list from the right, so a client's own entries are never reached. `proxy_set_header` replaces
the client's `X-Forwarded-Proto` and `X-Forwarded-Host`; a header nginx does not set is passed
through as the client sent it, which is why each field is trusted only when named.

### Traefik

```yaml
entryPoints:
  web:
    address: ":80"
    forwardedHeaders:
      insecure: false   # do not pass through forwarded headers from untrusted clients
      # trustedIPs: ["10.30.0.0/16"]  # only when another proxy sits in front of Traefik
```

Traefik writes `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` itself. Whether it
replaces a `X-Forwarded-Proto` or `X-Forwarded-Host` the client sent in every configuration and
version is **not verified** here. Before trusting `ForwardedHost` or `ForwardedProto` behind Traefik,
send a request with forged `X-Forwarded-Host: evil.example` and `X-Forwarded-Proto: https` through
your deployment and check that the chain refuses the host and sees the scheme Traefik terminated.
Until then, trust `ForwardedFor` alone.

## Passwords

`password.NewPolicy()` decides whether a new password may be set. With no options it requires 15 to
128 characters (counted in code points, never trimmed or normalised) and refuses the bundled list of
common passwords; it is safe to use as it stands. Each option adds or replaces one rule and leaves
the others alone.

| Behaviour | Default | Override |
|-----------|---------|----------|
| Length | 15 to 128 code points | `password.MinLength`, `password.MaxLength` (floors 8 and 64) |
| Common passwords | the bundled list, case-insensitive | `password.CommonPasswords`, `password.WithoutCommonPasswords` |
| Words tied to the user or the service | none | `password.ContextWords` |
| Breached passwords | no check | `password.Breached(password.PwnedPasswords(client), password.Refuse)` |
| Your own rules | none | `password.WithRule(name, check)` |
| Reuse | no history | `password.NoReuse(history, depth)` |
| Encoder for a change | Argon2id at its defaults | `password.WithEncoder` |

Rules run cheapest first and the first refusal ends the check, so a short or common candidate never
causes a breach lookup or a history read. A refusal matches `password.ErrPasswordRejected` (422) and
names its rule; its text never carries the candidate, a hash or a context word.

An encoder with a byte limit, as bcrypt's 72 bytes, has a longer candidate refused as too long by
the check, so a check and a change agree. The built-in bcrypt encoder states its limit through the
optional `password.InputLimiter` method `MaxInputBytes() int`; your own encoder implements it the
same way to get the same answer from the check. An encoder that states none gets no byte check, and
`Policy.Change` answers its `password.ErrTooLong` as a too-long refusal (422), never as a failure.

### The breach check says what a failed lookup means

The breach check is opt-in, and it has no default failure mode, because the safe answer and the
convenient one differ and the choice is yours. Only the first five characters of the password's
SHA-1 leave the process, through the confined outbound client.

- `password.Refuse` fails the check with `password.ErrLookupUnavailable` (500) while the corpus
  cannot be asked: no password is set during an outage.
- `password.Accept` lets the candidate through that rule and the next rule runs: an outage never
  stops a password change.
  It is not silent: each such candidate writes one ERROR record with fixed text and the failure's
  Go type, never the candidate, its hash or the error's text. The record goes to `slog.Default()`
  as it is when the policy is built; `password.WithPolicyLogger(l)` replaces it with your logger.

Either way, a caller who cancelled the request gets the context's own error, not a lookup failure.

### Upgrading outdated hashes at login

Every `password.Encoder` embeds `password.Upgrader` (and `password.Recognizer`), so each, a
consumer's own included, can say a stored hash was made with weaker parameters: any one parameter below the encoder's (Argon2id memory, iterations, threads,
salt or key length; scrypt N, r, p, salt or key length; bcrypt cost) is enough, even if another is
above, and the new hash has exactly the encoder's parameters. By default nothing is rehashed. Give
form login (`httpsec.WithLoginRehash`), Basic (`httpsec.WithBasicAuthRehash`) or the password
re-proof (`httpsec.WithReauthenticationRehash`) a write, and a request whose password verified asks
the current encoder; when it says so, the password is encoded again (one more key derivation on
that request) and the write receives the user, the hash it replaces and the new hash. A login
challenged for a second factor still upgrades; one refused after the password verified does not.
The write's error is logged, without any hash, and never changes the outcome.

Rehashing does not move users between algorithms. The upgrade is reached only once the password
verified, and a built-in encoder does not verify another algorithm's hash, so moving users from,
say, bcrypt to Argon2id at login needs a consumer encoder that verifies both and encodes with the
new one.

Write the new hash only while the replaced one is still stored, or a password change that landed
meanwhile is undone. `password.ConditionalProvisionerRehash(store)` does that for the library's
identity stores:

```go
rehash, err := password.ConditionalProvisionerRehash(identityStore) // a nil store is an error here
if err != nil {
	return err
}

httpsec.EnableFormLogin(deps, httpsec.WithLoginRehash(rehash))
```

It is one call to the store: an update conditional on the replaced hash
(`identity.WithUserPasswordIf`), which the store decides in the `UPDATE`'s own `WHERE`. When the
stored hash changed meanwhile, nothing is written, the store reports `identity.ErrNotUpdated`, and
the write treats that as done: the newer password stays, and the next login upgrades it. The
password's age is not moved, because a rehash is not a password change. A consumer store must
honour the condition too; the identity conformance suite (`test/identity`) checks it.

### Your own rules

`password.WithRule(name, check)` adds a rule you own, such as a ban on your company's name. `check`
is a `password.RuleFunc`, `func(ctx, candidate string, user *identity.Details) (bool, error)`: true
accepts, false refuses.

```go
policy, err := password.NewPolicy(
    password.WithRule("no-company-name", func(_ context.Context, candidate string, _ *identity.Details) (bool, error) {
        return !strings.Contains(strings.ToLower(candidate), "acme"), nil
    }),
)
```

- **Order.** Your rules run after the length check, the common list and the context words, in the
  order added, and before the breach lookup, so a cheap local refusal never spends a network call.
- **The refusal names the rule.** It is a `password.RejectedError` with `Rule` set to your name, so
  it matches `password.ErrPasswordRejected` (422) and not the reuse refusal, and the problem's `rule`
  member carries it unchanged.
- **An error fails closed.** A rule that returns an error fails the check and the change with
  `password.ErrRuleFailed`, whose text names the rule and nothing else; the rule's own error stays
  reachable through `errors.Is`. It is never taken for a refusal.
- **Limits.** The name is 1 to 64 ASCII letters, digits, `-` and `_`, not a built-in rule's and not
  used twice, and `check` is not nil, or `NewPolicy` fails. `check` must be safe for concurrent use and
  must not keep `candidate`. A panic in it is not recovered: the rule is yours.

### Inactive accounts

A correct password for an inactive account is refused as a wrong password is, in status, headers,
problem type and time taken: the provider joins `authenticate.ErrAccountInactive` beneath
`authenticate.ErrAuthenticationFailed`, and only after the password verified, so nothing tells a
client the account exists. `errors.Is(err, authenticate.ErrAccountInactive)` still holds in your own
error handler.

`httpsec.WithInactiveDisclosure()` answers that case 403 instead, with the `account-inactive` problem
type, and no `WWW-Authenticate` header on a Basic refusal. It governs form login and Basic, and gives
up one thing: whoever holds an account's password learns the account is inactive, which is no more
than that the password is right. A wrong password for an inactive account is never disclosed.

## Request matchers

`httpsec.RequestMatcher` is a predicate over a request. It chooses which requests an authorization
rule decides (`httpsec.EnableAuthorization`) and which a header profile applies to
(`httpsec.WithHeaderProfile`); any `func(httpsec.Request) bool` is one, so a function literal works
wherever a matcher is taken.

| Matcher | Selects |
|---|---|
| `AnyRequest()` | every request |
| `RequestWithMethod(methods...)` | a request whose method is one of those named |
| `RequestWithPath(path)` | exactly that path |
| `RequestWithPathPrefix(prefix)` | the prefix and everything under it, by whole segments |
| `RequestWithPathPattern(pattern)` | a path matching a pattern with whole-segment `*` and `**` |
| `RequestWithHost(host)` | a request for that host |
| `RequestWithHeader(name, value)` | a request carrying that header with that value |
| `SecureRequest()` | a request that arrived over TLS, or that a trusted proxy says did |

`And`, `Or` and `Not` combine them:

```go
reports := httpsec.RequestWithMethod("GET").And(httpsec.RequestWithPathPattern("/reports/**"))

chain, err := httpsec.New(
    httpsec.EnableAuthorization(authorizer,
        authorize.Rule[httpsec.Request]{Match: reports, Require: authorize.PermitAll()},
        authorize.Rule[httpsec.Request]{Match: httpsec.RequestWithPathPrefix("/admin/"), Require: authorize.DenyAll()},
        authorize.Rule[httpsec.Request]{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
    ),
)
```

- **A mistake panics when the matcher is built**, not when a request arrives: no method, a path that
  is empty, relative, or holds a `.` or `..` segment, a partial-segment wildcard, a malformed host
  (a leading-zero port or a non-ASCII name included) or a bad header name (`Host` and
  `Transfer-Encoding` included) or a header value with leading or trailing space or tab. The panic value is an error that wraps `httpsec.ErrConfig`, and its message
  names the function and the argument. Build matchers at startup, not from request data. A matcher
  built in a package-level `var` panics at program start.
- **A path argument holding `//` is refused at build** with the same panic, and the chain refuses a
  request path holding an empty segment (`//`) with 400 before any rule runs, so such a path could
  never match.
- **The path matchers compare the decoded path, case-sensitively, with a trailing slash
  significant, unless the request declares how its router folds paths** (`httpsec.RouteFolding`).
  fiber's does: with its defaults, a rule for `/admin` also selects `/ADMIN` and `/admin/`, the paths
  fiber routes to the same handler, and `CaseSensitive: true` with `StrictRouting: true` makes the
  match exact again. Write the argument decoded (`/café`, not `/caf%C3%A9`). An encoded slash
  (`%2F`) decodes to a separator, where `ServeMux` and fiber keep it inside one segment. A rule that
  protects routes should therefore use a prefix or a `**` pattern.
- **`RequestWithMethod("GET")` also matches `HEAD`**, because a router such as `ServeMux` answers
  `HEAD` from a `GET` route and a rule for `GET` must cover what is served. For `GET` alone, write
  `func(r httpsec.Request) bool { return r.Method() == http.MethodGet }`.

`RequestWithHost`, `RequestWithHeader` and `SecureRequest` read what the client sent unless a
trusted proxy or the server pins it; see their godoc.

## Security headers

`httpsec.EnableSecurityHeaders` is off until you enable it, except that a chain with a cookie
authenticator will not build without it (or the opt-out `httpsec.WithoutSecurityHeaders`), as
[Browsers and native clients](#browsers-and-native-clients-two-chains) explains. Once enabled, with no
options, every response the chain produces, its own refusals included, carries:

- `Content-Security-Policy` with a fresh per-response nonce, `'strict-dynamic'`,
  `object-src 'none'`, `base-uri 'none'` and `frame-ancestors 'none'`;
- `X-Content-Type-Options: nosniff`;
- `Referrer-Policy: strict-origin-when-cross-origin`;
- `Cross-Origin-Opener-Policy: same-origin-allow-popups`, so a popup-based OIDC
  login keeps working;
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`, only on a
  request the chain judges secure (TLS, `WithHTTPSDeployment`, or a trusted
  proxy's forwarded scheme).

`X-XSS-Protection`, `X-Frame-Options`, `Cross-Origin-Embedder-Policy` and
`Origin-Agent-Cluster` are never sent unless you add them with `WithHeader`.
The layer does not wrap the response writer, so a handler's own value for a
header wins and flushing and hijacking work as without it.

The layer is outside every built-in interceptor. A consumer interceptor you
register ahead of it (`httpsec.Before(httpsec.OrderSecurityHeaders)`) runs outside
it, and a response that interceptor writes carries no security headers; register
yours at or after the layer's slot to have its responses marked.

```go
chain, err := httpsec.New(
    httpsec.EnableSecurityHeaders(
        httpsec.WithCSP(httpsec.StrictCSP(httpsec.CSPDirective("img-src", "'self'", "data:"))),
        httpsec.WithHeaderProfile(httpsec.APIHeaders(), httpsec.RequestWithPathPrefix("/api/")),
    ),
)
```

Every profile is editable with the same editors (`WithHeader`, `WithoutHeader`,
`WithCSP`): `APIHeaders(opts...)` edits the API profile, and
`NewHeaderProfile(opts...)` starts a profile of your own from nothing. The first
profile whose matcher selects a request applies. `WithHSTS`, `WithCSPReportOnly`
and the reporting options belong to the layer, not to a profile, and a profile
given one fails construction.

A policy with no directive is refused at construction, whether it is the zero
`CSPPolicy` given to `WithCSP` or an empty (or blank) value given to
`WithHeader("Content-Security-Policy", "")`. The same holds for
`Content-Security-Policy-Report-Only`. To send no policy, use
`WithoutHeader("Content-Security-Policy")`. This is a breaking change before the
first tag: an empty policy used to be sent as it was.

### Rolling a policy out

`WithCSPReportOnly()` sends the policy as `Content-Security-Policy-Report-Only`,
so browsers report what it would block and block nothing.
`WithCSPReportOnlyPolicy(p)` sends a stricter candidate beside the enforced
policy, with the same nonce. `WithReportingEndpoint("csp", "https://reports.example.com/csp")`
adds `Reporting-Endpoints`, `report-to` and `report-uri`; the endpoint must be an
absolute `https` URL, and receiving the reports is up to you.

### A static page: hashes instead of a nonce

A page that is cached cannot carry a per-response nonce. `HashCSP("sha256-...")`
lists the script hashes you supply, which your build computes, and generates no
nonce. `HashCSP(...).With(httpsec.CSPDirective(...))` adds directives.

### Giving the nonce to a page

The handler reads the nonce with `httpsec.CSPNonce(r.Context())`. It finds none
on a route a profile without a nonce serves.

**`html/template`.** Pass the nonce as data and put it on each script you own;
do not inject it into every tag a template or a proxy can find (OWASP's advice).

```go
nonce, _ := httpsec.CSPNonce(r.Context())
err := page.Execute(w, struct{ Nonce string }{nonce})
```

```html
<script nonce="{{.Nonce}}" src="/app.js"></script>
```

**Vite.** Vite's `html.cspNonce` option adds a `nonce` attribute to the `<script>`
and `<style>` tags it emits, and a placeholder
`<meta property="csp-nonce" nonce="PLACEHOLDER" />` whose nonce Vite uses when
it needs one, in development and in the build. Vite's documentation says the
placeholder must be replaced with a unique value for each request. Serve the
built `index.html` through a handler that does so (the placeholder text is
whatever you set `html.cspNonce` to):

```go
nonce, _ := httpsec.CSPNonce(r.Context())
w.Header().Set("Content-Type", "text/html; charset=utf-8")
_, _ = io.WriteString(w, strings.ReplaceAll(indexHTML, "PLACEHOLDER", nonce))
```

**Next.js.** The Next.js guide has its own proxy generate the nonce, put it in
the request's `Content-Security-Policy` header and an `x-nonce` request header,
and has Next.js read the nonce from the `'nonce-{value}'` in that header while
rendering. It requires dynamic rendering for nonces. So a Next.js application
owns its own policy: where a route's pages are rendered by Next.js, give that
route a profile that sends no `Content-Security-Policy`, so the two policies do
not meet, and keep the other headers:

```go
httpsec.WithHeaderProfile(
    httpsec.NewHeaderProfile(
        httpsec.WithHeader("X-Content-Type-Options", "nosniff"),
        httpsec.WithHeader("Referrer-Policy", "strict-origin-when-cross-origin"),
    ),
    httpsec.RequestWithPathPrefix("/app/"),
)
```

Sources: the [OWASP CSP Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html),
[web.dev: Strict CSP](https://web.dev/articles/strict-csp),
[Vite's CSP section](https://vite.dev/guide/features#content-security-policy-csp) and
[Next.js's CSP guide](https://nextjs.org/docs/app/guides/content-security-policy).

## CORS

`httpsec.EnableCORS` is off until you enable it, and then needs an explicit list
of origins. It runs inside the chain, in `OrderCORS`, so it behaves the same on
net/http, gin and fiber, and answers a preflight before any authentication or
the authorizer could refuse it.

```go
chain, err := httpsec.New(
    httpsec.EnableSecurityHeaders(),
    httpsec.EnableCORS(httpsec.CORSPolicy{
        AllowedOrigins: []string{"https://app.example.com"},
        AllowedHeaders: []string{"Authorization", "Content-Type"},
        ExposedHeaders: []string{"WWW-Authenticate"},
    }, httpsec.WithOriginPattern("https://*.preview.example.com")),
)
```

Once enabled:

- an origin is allowed only when it equals one on the list, after both are
  lower-cased and stripped of a default port, or matches a `WithOriginPattern`
  pattern, whose `*` is one whole host label followed by at least two more;
- `*` alone allows every origin without credentials: any request carrying an
  `Origin`, `null` included, gets `Access-Control-Allow-Origin: *`, and no
  origin is ever reflected;
- every response the layer or an interceptor behind it answers carries
  `Vary: Origin`, allowed or not. `Origin` is added to any `Vary` your
  middleware or an earlier interceptor set, never in place of it. A consumer
  interceptor you register ahead of the layer (`httpsec.Before(httpsec.OrderCORS)`)
  runs outside it, and a response that interceptor writes carries no
  `Vary: Origin` unless it adds one; register yours at or after the layer's
  slot to have its responses marked;
- an allowed origin gets `Access-Control-Allow-Origin` with its own origin and,
  on actual responses, the exposed headers, also on the chain's own refusals,
  so a page can read a 401's `WWW-Authenticate`;
- a preflight gets 204: with the allow headers when its origin, method (default
  `GET`, `HEAD`, `POST`) and every requested header are allowed, and with no
  CORS header otherwise. `Access-Control-Max-Age` defaults to 600 seconds;
  `WithoutPreflightCaching()` sends `0` instead;
- with DPoP enabled, `DPoP` is allowed and `DPoP-Nonce` and `WWW-Authenticate`
  are exposed; with CSRF protection reading a token header, that header is
  allowed. `WithoutAutomaticCORSHeaders()` turns these additions off.

Construction refuses no origins, `null`, a scheme other than http or https, an
origin with a path, query, fragment or userinfo, `*` with `AllowCredentials` or
beside other origins, a wildcard outside `WithOriginPattern`, a pattern with
fewer than two labels after its wildcard (`https://*.com`), and a `MaxAge`
below one second or set beside `WithoutPreflightCaching()`. scrty holds no
public-suffix list, so `https://*.co.uk` is accepted like
`https://*.example.com`; do not name a pattern under a public suffix.

With `AllowCredentials`, an origin or pattern on cleartext http is refused too,
because anyone on the network path to that page could act for the user; so is a
cleartext origin that CSRF protection would trust, through
`WithCSRFTrustedOrigins` or the CORS list. An http origin on a loopback host
(`localhost`, a loopback IP literal) is exempt; write the IPv4 form as
`127.0.0.1`, because `[::ffff:127.0.0.1]` builds but never matches the Origin a
browser sends. Without credentials CORS itself accepts an http origin, but it is
still refused when CSRF protection trusts it, which is the default once cookie
sign-in is on. Serve the origin over https, or give
`httpsec.WithCleartextOrigins()` for a frontend on plain http inside a network
you trust: it gives up that protection.

`ResponseWriter` requires `AddHeader(name, value)`, which keeps the values
already set (net/http's `Header().Add`). An adapter of your own must implement
it; the CORS layer uses it to extend `Vary`.

## CSRF protection

`httpsec.EnableCSRFProtection` refuses state-changing requests another site
makes the user's browser send. It is off until you enable it, and required as
soon as an interceptor authenticates by a cookie: `New` fails unless you give
`EnableCSRFProtection` or say plainly that you opt out with
`WithoutCSRFProtection()`.

```go
chain, err := httpsec.New(
    httpsec.EnableCORS(httpsec.CORSPolicy{AllowedOrigins: []string{"https://app.example.com"}}),
    httpsec.EnableCSRFProtection(
        httpsec.WithCSRFExemption(http.MethodPost, "/webhooks/payments"),
    ),
)
```

Every request whose method is not exactly `GET`, `HEAD` or `OPTIONS` is judged
in `OrderCSRF`, before any authentication:

- `Sec-Fetch-Site: same-origin` or `none` passes; any other value is refused
  unless the `Origin` is trusted;
- without `Sec-Fetch-Site`, an `Origin` that differs in scheme, host or port
  from the request's own is refused unless it is trusted, and `Origin: null`
  never matches;
- a request with neither header is not a browser's, and passes.

Trusted origins are every origin `EnableCORS` lists or matches by a pattern (a
CORS `*` trusts none), plus those `WithCSRFTrustedOrigins` adds;
`WithoutCORSOriginsTrustedForCSRF()` stops trusting the CORS ones. The refusal
is `httpsec.ErrCrossSiteRequest`, answered 403.

**Behind a proxy that ends TLS**, the request's own origin is the one the chain
resolves. Without `EnableTrustedProxies` or `WithHTTPSDeployment()`, the chain
sees a plain-HTTP request for the proxy's upstream address, so an older browser
that sends no Fetch Metadata, only `Origin: https://app.example.com`, is refused.
Configure one of them.

### The token

A request authenticated by a cookie must also carry its sign-in's token, in the
`X-CSRF-Token` header or the `csrf_token` field of a URL-encoded form
(`WithCSRFTokenNames` renames both). A request authenticated only by an
`Authorization` header needs none. The page reads the token from the request it
was served on:

```go
func page(w http.ResponseWriter, r *http.Request) {
    token, ok := httpsec.CSRFToken(r.Context())
    // render token into a <meta> tag or a hidden csrf_token field
}
```

- By default the token is 32 random bytes made when the sign-in is created and
  stored on it. It survives renewal and rotation, and a new
  sign-in gets a new one. It is compared in constant time.
- A sign-in made before CSRF protection was enabled holds no token, and its
  unsafe cookie requests are refused until the user signs in again.
- The header is read first, then the form field of an
  `application/x-www-form-urlencoded` body of at most 1 MiB, never the query
  string. A multipart form must send the token in the header. A body over
  1 MiB that carries the token only in the field is refused (403).
- `WithCSRFTokens` replaces the source, for example with an HMAC over the
  sign-in's family under your own key. `CSRFToken` and the check then both read
  through it, and sign-ins no longer store a token.

An interceptor of your own that authenticates by a cookie implements
`httpsec.CookieAuthenticator` and calls `httpsec.CheckCSRFToken(ex, session)`
before handing the session on. A check that passes also makes that sign-in the
one `CSRFToken` reads, so your page gets its token with nothing more to
publish.

- Register it **after** `OrderCSRF` (at `OrderBearerToken`, for example). With
  `EnableCSRFProtection`, `New` refuses a cookie authenticator at or before
  `OrderCSRF`: it would run before the request was judged, and its token would
  go unchecked. There is no override.
- `CheckCSRFToken` fails closed when CSRF protection never judged the request,
  for example when it is called outside the chain: the error wraps
  `httpsec.ErrConfig`, is answered 500, and your interceptor publishes no
  session. On a chain built with `WithoutCSRFProtection()` it passes.
- On a `GET`, `HEAD` or `OPTIONS`, and on an exempt route, it checks no token
  and passes.

### Exemptions

`WithCSRFExemption(method, path)` exempts one route, such as a provider's
webhook, from both checks. Every other protection still applies to it.

- The method and the path are matched exactly, against the path as the client
  sent it (`Request.EscapedPath`), neither decoded nor cleaned. Write the
  pattern as clients send it. `/webhooks/payments/`, `/Webhooks/payments`,
  `/webhooks/payments/../../settings` and any other encoding, such as
  `/webhooks%2Fpayments` or `/webhooks/p%61yments`, are other routes and are
  judged, whatever your framework's router decodes them to.
- A `*` segment matches exactly one path segment that, decoded, is not empty,
  `.` or `..` and holds no `/`: `/webhooks/*/events` matches
  `/webhooks/stripe/events`, not `/webhooks/a/b/events` or
  `/webhooks/a%2Fb/events`.
- Construction refuses an exemption with no method, of `GET`, `HEAD` or
  `OPTIONS`, of `/` alone, with an empty pattern, a relative path, dot or empty
  segments, a `*` inside a segment, or no segment but wildcards. No option
  exempts every route; that is `WithoutCSRFProtection()`.
- Construction also refuses a fixed segment that is a malformed percent-encoding
  (`%zz`), decodes to `.`, `..` or something holding `/` (`%2e%2e`, `%2E`,
  `a%2Fb`), or holds a character a request always escapes, such as a space or
  `é` (`/webhooks/café`): it could never match, so write it in its escaped form
  (`/webhooks/caf%C3%A9`, `/webhooks/a%20b`). An escaped segment is kept and
  matches only that escaped form.
- With `EnableOIDCProvider`, `POST` to the provider's authorization, token,
  revocation, introspection and end-session endpoints is exempt, at the paths
  the provider serves them, because relying parties call them cross-site. The
  resume, the logout confirmation and `/consents` stay judged (see "OpenID
  Provider").
- With OIDC login, `POST` to the back-channel logout endpoint (the
  `WithOIDCBackchannelLogoutPath` prefix followed by one provider name) is
  exempt by default, because the provider calls it server to server. The
  prefix is matched as a literal, never as a pattern, so a `*` in it widens
  nothing. A prefix that cannot be exempt as written (one holding a
  percent-encoding, a character a request escapes such as `/idp/déconnexion`,
  or an empty or dot segment) fails construction; fix the
  path or give `WithoutBackchannelLogoutExemption()`, which removes the
  exemption.

### Defaults

| What | Default | Replaced by |
|---|---|---|
| Protection | off; required with a cookie authenticator | `httpsec.EnableCSRFProtection`, or `httpsec.WithoutCSRFProtection` |
| Trusted origins | the CORS layer's, never `*` | `httpsec.WithCSRFTrustedOrigins`, `httpsec.WithoutCORSOriginsTrustedForCSRF` |
| Token names | header `X-CSRF-Token`, field `csrf_token` | `httpsec.WithCSRFTokenNames` |
| Token source | 32 random bytes stored on the sign-in | `httpsec.WithCSRFTokens` |
| Exempt routes | the OIDC back-channel logout endpoint, and the provider's authorization, token, revocation, introspection and end-session endpoints | `httpsec.WithCSRFExemption`, `httpsec.WithoutBackchannelLogoutExemption` |

## DPoP

`httpsec.EnableDPoP` binds the tokens the chain issues to a key the client
holds (RFC 9449). The client signs a short proof for every request, so a token
copied out of a log, a proxy or a browser extension is of no use without the
private key. It needs a feature that verifies bound credentials (today
`EnableBearerToken`, `EnableSessionBearer` or `EnableResourceServer`; your own handler that checks
proofs does not count), and is off until you enable it. It also needs the host
your proofs name, declared by you: `PublicURL`, or trusted proxies that name
their allowed hosts with `ForwardedHost`. The chain never takes it from the
request's own `Host` header, which the client chooses, so a chain with neither
is a construction error:

```go
chain, err := httpsec.New(
    httpsec.EnableFormLogin(loginDeps),
    httpsec.EnableBearerToken(bearerDeps), // or EnableSessionBearer
    httpsec.EnableDPoP(httpsec.DPoP{PublicURL: "https://app.example.com"}),
)
```

Behind a reverse proxy, you may declare the host through the proxy instead:
`EnableTrustedProxies` with `ForwardedHost("app.example.com")`. Trusted
proxies without `ForwardedHost` do not count.

Once enabled:

- both bearer modes accept `Authorization: DPoP <token>` with one `DPoP` proof
  header; unbound tokens still work as `Bearer`, unless `Require` is set;
- every issuing endpoint (login, second factor, passkey login, magic link, OIDC
  handoff, recovery, re-authentication, renewal) checks a request's proof
  before it spends anything, and binds the sign-in and the token to the
  proof's key (`cnf.jkt`). The token response says `"token_type": "DPoP"`;
- a bound token presented as `Bearer`, or with a proof from another key, is
  refused (401, `ErrInvalidDPoPProof`) with
  `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256"`. A request
  with no token gets a `DPoP` and a `Bearer` challenge, or only the `DPoP` one
  when DPoP is required. The challenge is always on with `EnableDPoP`; to
  change it, remove or replace the header in a `WithErrorHandler` (or a
  guard's `WithGuardErrorHandler`);
- a sign-in's binding is fixed when it is created: a second factor and a
  renewal keep it, and a re-authentication may bind a sign-in that was not;
- one exception: on a chain with the cookie session (`EnableSessionCookie`),
  sign-in, re-proof and renewal neither read nor bind a proof for the session,
  which the cookie alone carries. The OpenID Provider's tokens on that chain
  still bind to the proof's key.

### Defaults

| Field | Default |
|---|---|
| `Require` | `false`: accepted, not required. It governs issued tokens: a cookie-session chain reads no proof at sign-in or renewal |
| `ProofMaxAge` | 60 seconds either side of the chain's clock |
| `Algorithms` | `ES256` only; `none` and HMAC are refused at construction |
| `MaxProofSize` | 8 KiB, refused before anything is parsed |
| `Replay` | in memory, per process |
| `Nonce` | off |
| `NonceLifetime` | 5 minutes, when nonces are on; the floor is 10 seconds (`MinDPoPNonceLifetime`) |
| `PublicURL` | none, and none is refused at construction unless trusted proxies name their allowed hosts (`ForwardedHost`; see "Behind a reverse proxy") |

With more than one replica, give `Replay` a store they share, or a proof can be
replayed once on each replica within its lifetime.

### Server nonces

Nonces are off by default: the 60-second lifetime and the replay store already
bound replay, and a nonce costs the client a round trip whenever it has none.
When you turn them on, they are sealed with your key material, so every
replica accepts a nonce any of them issued without a shared store. The chain
holds no key of its own, so `NonceCipher` is required (a construction error
without it). The cipher your sessions already seal with serves, and nonces are
sealed with their own additional data, so a nonce never opens as anything else;
a keyring kept for nonces alone is better, so rotating it touches nothing else:

```go
keyring, err := seal.NewKeyring(seal.WithKeyringEncryptionKey("2026-11", key))
// ...
cipher, err := seal.NewAEADCipher(keyring)
// ...
httpsec.EnableDPoP(httpsec.DPoP{
    PublicURL:   "https://app.example.com",
    Nonce:       true,
    NonceCipher: seal.SessionCipher(cipher),
})
```

A proof without a current nonce is refused (401, `ErrDPoPNonceRequired`, which
also matches `ErrInvalidDPoPProof`) with `error="use_dpop_nonce"` and a fresh
nonce in `DPoP-Nonce`. The client signs a new proof with it and retries. A
response to a proof whose nonce is past half its lifetime carries the next
one. Every response that hands out a nonce is `Cache-Control: no-store`, and
each replica issues one nonce at a time, shared by its requests. With
`EnableCORS`, `DPoP` is allowed and `DPoP-Nonce` and
`WWW-Authenticate` are exposed for you.

A client with `Nonce: true` keeps the last `DPoP-Nonce` it saw, from the
`use_dpop_nonce` 401 and from later responses, puts it in the next proof's
`nonce` claim, and retries once on that 401:

```js
let nonce; // the last DPoP-Nonce seen; headersFor signs a proof with it and sets Authorization and DPoP
let res = await fetch(url, { headers: await headersFor(url, nonce) });
nonce = res.headers.get("DPoP-Nonce") ?? nonce;
if (res.status === 401 && res.headers.get("WWW-Authenticate")?.includes("use_dpop_nonce")) {
  res = await fetch(url, { headers: await headersFor(url, nonce) }); // a new proof, nonce set
  nonce = res.headers.get("DPoP-Nonce") ?? nonce;
}
```

### In the browser

The browser's WebCrypto makes the key pair and signs the proofs. The private
key is generated non-extractable, so no script can read it out; keep the
`CryptoKeyPair` in IndexedDB so the same key signs every request of the
sign-in it is bound to. A key that is lost leaves its token unusable, and the
user signs in again.

```ts
// dpop.ts
const encoder = new TextEncoder();

function base64url(bytes: ArrayBuffer | Uint8Array): string {
  let binary = "";
  for (const b of new Uint8Array(bytes)) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function createDPoPKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
}

export interface ProofOptions {
  accessToken?: string; // the token sent as "Authorization: DPoP"; none at sign-in
  nonce?: string;       // the last DPoP-Nonce the server sent
}

export async function dpopProof(
  keys: CryptoKeyPair,
  method: string,
  url: string,
  options: ProofOptions = {},
): Promise<string> {
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", keys.publicKey);
  const target = new URL(url, globalThis.location?.href);

  const header = { typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y } };
  const claims: Record<string, unknown> = {
    jti: crypto.randomUUID(),
    htm: method.toUpperCase(),
    htu: target.origin + target.pathname,
    iat: Math.floor(Date.now() / 1000),
  };
  if (options.accessToken) {
    claims.ath = base64url(await crypto.subtle.digest("SHA-256", encoder.encode(options.accessToken)));
  }
  if (options.nonce) {
    claims.nonce = options.nonce;
  }

  const input = `${base64url(encoder.encode(JSON.stringify(header)))}.${base64url(encoder.encode(JSON.stringify(claims)))}`;
  // WebCrypto's ECDSA signature is r || s, the encoding JWS uses for ES256.
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, encoder.encode(input));

  return `${input}.${base64url(signature)}`;
}
```

`htu` is the URL as the browser sends it, without query or fragment, and the
chain compares the path as sent, percent-encoding intact. When the page calls
the API through another host, such as a frontend server's rewrite, set
`PublicURL` to the origin the browser sees.

The test module signs in with a proof this file produced
(`test/testdata/dpop/`), so a change on either side that breaks the other
fails there.

#### React

One fetch wrapper signs every request and retries once when the server asks
for a nonce:

```ts
// dpopFetch.ts
import { createDPoPKey, dpopProof } from "./dpop";

let keys: Promise<CryptoKeyPair> | undefined; // load from IndexedDB in a real app
let nonce: string | undefined;

export async function dpopFetch(url: string, init: RequestInit = {}, accessToken?: string): Promise<Response> {
  keys ??= createDPoPKey();
  const method = init.method ?? "GET";

  const send = async () => {
    const headers = new Headers(init.headers);
    headers.set("DPoP", await dpopProof(await keys!, method, url, { accessToken, nonce }));
    if (accessToken) headers.set("Authorization", `DPoP ${accessToken}`);
    return fetch(url, { ...init, headers });
  };

  let res = await send();
  nonce = res.headers.get("DPoP-Nonce") ?? nonce;
  if (res.status === 401 && res.headers.get("WWW-Authenticate")?.includes('error="use_dpop_nonce"')) {
    res = await send(); // a new proof, with the nonce just received
    nonce = res.headers.get("DPoP-Nonce") ?? nonce;
  }
  return res;
}
```

```tsx
import { useEffect, useState } from "react";
import { dpopFetch } from "./dpopFetch";

export function Orders({ accessToken }: { accessToken: string }) {
  const [orders, setOrders] = useState<{ id: string }[]>([]);

  useEffect(() => {
    dpopFetch("/api/orders", {}, accessToken).then((r) => r.json()).then(setOrders);
  }, [accessToken]);

  return <ul>{orders.map((o) => <li key={o.id}>{o.id}</li>)}</ul>;
}

// Sign-in: the response's token_type is "DPoP".
export async function signIn(username: string, password: string): Promise<string> {
  const res = await dpopFetch("/sign-in/password", { method: "POST", body: new URLSearchParams({ username, password }) });
  return (await res.json()).access_token;
}
```

A retry sends the body again, so pass one that can be read twice, such as a
string or `URLSearchParams`, not a stream.

#### Next.js

The private key lives in the browser, so proofs are signed in client
components; a Server Component or a route handler holds no key and cannot sign
one. Use the same `dpopFetch` from a component marked `"use client"`:

```tsx
"use client";

import { useEffect, useState } from "react";
import { dpopFetch } from "@/lib/dpopFetch";

export default function Orders({ accessToken }: { accessToken: string }) {
  const [orders, setOrders] = useState<{ id: string }[]>([]);

  useEffect(() => {
    dpopFetch(`${process.env.NEXT_PUBLIC_API_ORIGIN}/api/orders`, {}, accessToken)
      .then((r) => r.json())
      .then(setOrders);
  }, [accessToken]);

  return <ul>{orders.map((o) => <li key={o.id}>{o.id}</li>)}</ul>;
}
```

Calling the API's own origin keeps `htu` equal to the URL the chain sees. If
requests go through a Next.js rewrite instead, the browser signs the frontend's
URL, and the chain needs `PublicURL` set to that origin.

#### htmx

This sample assumes server nonces are off; with `Nonce: true`, add the nonce
the client last saw to the proof, as in "Server nonces".

A proof is signed asynchronously, and `htmx:configRequest`, where headers are
set, is not. `htmx:confirm` fires before every request and can hold it:
`preventDefault()` stops it, and `detail.issueRequest()` sends it later, so the
proof is made there and added in `htmx:configRequest`:

```js
import { createDPoPKey, dpopProof } from "./dpop.js";

const keys = createDPoPKey(); // load from IndexedDB in a real app
const proofs = new WeakMap();
let accessToken; // set after sign-in

document.body.addEventListener("htmx:confirm", (evt) => {
  if (!accessToken || proofs.has(evt.detail.elt)) return;

  evt.preventDefault();
  keys
    .then((k) => dpopProof(k, evt.detail.verb, evt.detail.path, { accessToken }))
    .then((proof) => {
      proofs.set(evt.detail.elt, proof);
      evt.detail.issueRequest(true); // true skips hx-confirm's window.confirm()
    });
});

document.body.addEventListener("htmx:configRequest", (evt) => {
  const proof = proofs.get(evt.detail.elt);
  if (!proof) return;

  proofs.delete(evt.detail.elt);
  evt.detail.headers["Authorization"] = `DPoP ${accessToken}`;
  evt.detail.headers["DPoP"] = proof;
});
```

`issueRequest(true)` skips the `window.confirm()` of `hx-confirm`; on an element
that has one, ask the question in the `htmx:confirm` handler first. Each
request gets a new proof, because a proof is accepted once.

## Automation challenge

`httpsec.EnableAutomationChallenge` puts a challenge of your choosing, a
CAPTCHA, a managed challenge or a proof of work, in front of the chain's
unauthenticated flows, so credential stuffing and enumeration cost more. scrty
bundles no vendor: you implement `httpsec.ChallengeVerifier` over the service
you use, and the chain asks it. Nothing asks for a challenge until you enable
it.

```go
// stubVerifier shows the shape of a verifier. It is a stub, not an
// integration: a real one sends the response token to your challenge
// service, with your secret, and reads its verdict.
type stubVerifier struct {
    check func(ctx context.Context, token string) (bool, error)
}

func (v stubVerifier) Verify(
    ctx context.Context, req httpsec.Request, signals httpsec.ChallengeSignals,
) (httpsec.ChallengeDecision, error) {
    // Ordinary traffic is not asked; a source with recent failures is, and so
    // is a fresh IPv6 /64 inside an aggregate others failed from. The
    // identifier signal is not a reason to challenge on its own: it can tell
    // a known account from an unknown one (see the stated limits below), so
    // read it only together with other evidence of automation.
    if !signals.SourceHasFailures && !signals.SourceAggregateHasFailures {
        return httpsec.ChallengeNotNeeded, nil
    }

    token := req.Header("X-Challenge-Response") // wherever your page puts it
    if token == "" {
        return httpsec.ChallengeRefuse, nil
    }

    ok, err := v.check(ctx, token)
    if err != nil {
        return 0, err // an outage, not a refusal: answered 500
    }
    if !ok {
        return httpsec.ChallengeRefuse, nil
    }

    return httpsec.ChallengePass, nil
}

chain, err := httpsec.New(
    httpsec.EnableFormLogin(loginDeps),
    httpsec.EnableAutomationChallenge(stubVerifier{check: myService.Check}),
)
```

Once enabled:

- form login, the magic-link request, the passwordless passkey begin and the
  recovery start ask the verifier, after their source limit and before their
  own work and any account lookup. Basic is not in that default: it carries
  credentials on every request, so a challenge would be consulted on every API
  call. Name it to challenge it, as in
  `WithChallengeFlows(httpsec.ChallengeFlowBasicAuth, httpsec.ChallengeFlowFormLogin)`;
  the option replaces the default selection with the flows it names, and may
  name only flows the chain enables. A flow it does not enable, or the default
  selection over a chain that enables none of the four default flows (a chain
  with only Basic, say), fails `New` with `ErrConfig` naming `WithChallengeFlows`
  or the flow, because the verifier would never be asked and the chain would
  look protected when it is not;
- `ChallengePass` and `ChallengeNotNeeded` let the request through;
  `ChallengeRefuse` refuses it with `ErrChallengeRequired` (403). The refusal
  counts against the flow's source limit like a failed attempt, never against
  the account's or the identifier's lockout; `WithoutChallengeRefusalCounting()` stops the count.
  The magic-link request has no source limit, so a refusal there is counted
  nowhere;
- a verifier error is a dependency failure: `ErrChallengeUnavailable` (500)
  with fixed text, the verifier's error reachable through `errors.Is` and
  `errors.As` but never in the text or a log record, charged to nothing. A
  client that hangs up while the verifier runs fails with its context's error;
- the verifier is told (`ChallengeSignals`):
  - `SourceHasFailures`: whether the source has recent failures;
  - `SourceAggregateHasFailures`: whether the IPv6 aggregate holding the source
    (`WithIPv6Aggregate`, a /56 by default) has recent failures, from any
    source inside it. A client rotating through the /64s of its allocation
    arrives at each one clean, so this is what shows it. It is reported apart
    from the source's own signal, which keeps its meaning, and is false for
    IPv4 (IPv4-mapped addresses included) and for a guard with no aggregate
    (`WithoutIPv6Aggregate`);
  - `IdentifierHasFailures`, at form login and Basic (when named) only: whether
    the username has failures within the failure window of the chain's lockout
    policy (`lockout.WithFailureWindow`), so the challenge and the lockout
    agree on what "recent" means.

  Whatever cannot answer, a limiter or attempt store that fails, reads as having
  failures, so the verifier asks. A limiter that answers is trusted.

### Defaults

| Setting | Default |
|---|---|
| Verifier | none: the seam is off |
| Flows | form login, magic-link request, passwordless begin and recovery start; Basic only when named (`WithChallengeFlows`) |
| Refusal | counted against the source limit (`WithoutChallengeRefusalCounting`) |
| Aggregate signal | the source's IPv6 aggregate, the chain's `WithIPv6Aggregate` prefix (/56); false for IPv4 and with `WithoutIPv6Aggregate` |
| Identifier signal | form login and Basic only: a failed login for the username within the lockout policy's failure window (24 hours when the chain's engine holds no lockout policy; `lockout.WithFailureWindow`). Always false at the other three flows |

### Stated limits

- The in-memory limiter and the shared limiters of `redisstore`, `sqlstore` and
  `pgxstore` all report recent failures (`ratelimit.Limiter.HasRecentFailures`). A
  limiter you write yourself implements it too, and the verifier trusts its
  answer: one that says "no recent failures" when it has some keeps the verifier
  from being asked for that source. A shared limiter that cannot reach its store, or
  that is answering for an outage, reports failures too.
- The magic-link request has no source limit, so a refusal there is counted
  nowhere. Adding one to that endpoint is outside this seam.
- The identifier signal is withheld at the recovery start, the magic-link request
  and the passwordless begin. A sign-in by an account's owner clears its recorded
  failures and nobody clears an unknown name's, so at a flow that answers alike
  for both, the signal would let a verifier answer whether an account exists. At
  form login and Basic it stays, with that residual: after one failed attempt
  each, an unknown username reports failures and a known one whose owner has since
  signed in does not. The lockout reset already lifts a known account's lockout
  and not an unknown name's, so the signal tells a client no more than that.
  Do not refuse on the identifier signal alone.
- The passwordless begin's limiter counts every begin, so there
  `SourceHasFailures` means the source has begun before in the window.

## Certificate-bound tokens (mTLS)

`httpsec.EnableCertificateBinding` binds the tokens the chain issues to the
TLS client certificate the client signed in with (RFC 8705). It suits
service-to-service callers that already hold a certificate and no browser key:
a token copied out of a log is of no use without the certificate's private
key. Like DPoP, it needs a feature that verifies bound credentials
(`EnableBearerToken` or `EnableSessionBearer`), and it is off until you enable
it:

```go
chain, err := httpsec.New(
    httpsec.EnableFormLogin(loginDeps),
    httpsec.EnableBearerToken(bearerDeps), // or EnableSessionBearer
    httpsec.EnableCertificateBinding(),
)

srv := &http.Server{
    Handler: chain.Middleware()(app),
    TLSConfig: &tls.Config{
        ClientAuth: tls.RequireAndVerifyClientCert, // the TLS server judges the certificate
        ClientCAs:  clientCAs,
        MinVersion: tls.VersionTLS12,
    },
}
```

Once enabled:

- every issuing endpoint (login, second factor, passkey login, magic link, OIDC
  handoff, recovery, re-authentication of an unbound sign-in) whose request
  presents a client certificate binds the sign-in and the token to the
  certificate's thumbprint, `cnf.x5t#S256`: base64url of the SHA-256 of its
  DER encoding. A request without a certificate gets an unbound token. The
  token is still presented as `Bearer`, and the token response says
  `"token_type": "Bearer"`;
- a certificate-bound token, or session reference, is accepted only on a
  request presenting the same certificate. Another certificate, or none, is
  refused with `ErrCertificateBinding` (401). The request's certificate is read
  once, in the `OrderMTLS` slot;
- on a chain with the cookie session (`EnableSessionCookie`), sign-in, re-proof
  and renewal neither read nor bind a certificate for the session, which the
  cookie alone carries. The OpenID Provider's tokens on that chain still bind;
- with DPoP enabled too, a sign-in that carries a valid proof is bound to the
  DPoP key only, whether or not it also presents a certificate. A token carries
  one confirmation, and a DPoP key survives proxies that do not forward
  certificates;
- a token carrying `cnf.x5t#S256` presented while certificate binding is off
  is refused with `ErrCertificateBinding`, never accepted as a plain bearer
  token, by `EnableBearerToken` and `EnableSessionBearer` alike and whatever
  scheme (`Bearer` or `DPoP`) carried it;
- `EnableCertificateBinding` together with `EnableDPoP(httpsec.DPoP{Require:
  true})` is refused by `New` with an error wrapping `httpsec.ErrConfig` that
  names both options: with a proof required, every issuing request would carry
  one and be bound to its key, so no certificate binding could be made.

**The library compares thumbprints and nothing else.** It does not check the
certificate's chain, dates, key usage or revocation; that is the TLS server's
job (`tls.Config.ClientAuth` and `ClientCAs` above) or the job of the proxy
that terminates TLS. A server that asks for a certificate without verifying it
still binds soundly, since only the holder of the private key can present the
certificate again, but then any self-signed certificate can sign in.

### Behind a proxy that terminates TLS

The application then never sees the client's TLS connection. Name the header
the proxy forwards the certificate in, on the trusted-proxy configuration:

```go
httpsec.EnableTrustedProxies(httpsec.TrustedProxies{
    Prefixes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
    Headers:  httpsec.XForwarded(httpsec.ForwardedFor),
}, httpsec.WithClientCertificateHeader("X-Client-Cert", nil)) // nil: URL-encoded PEM
```

- The header is read only from a trusted proxy, and only when it is sent once;
  on two lines it is ignored, and the request has no certificate. A peer that
  is not a trusted proxy has its header ignored, and its own TLS connection's
  certificate, if any, is used. A trusted proxy's own connection certificate is
  never taken for the client's.
- The header is removed with the other forwarded headers before the first
  interceptor (unless `KeepForwardedHeaders()`). Its value is kept, from a
  trusted proxy only, and decoded once: `Request.ClientCertificate()` answers
  the forwarded certificate to every interceptor, whether or not certificate
  binding is enabled, so an interceptor of your own that judges the client by
  its certificate sees the same answer the binding does.
- **Whichever proxy you run, it must overwrite or strip the header on every
  request**, a request that arrives without a client certificate included. A
  proxy that sets the header only when it has a certificate passes on a copy
  the client sent itself, and the library cannot tell it from the proxy's own.
  The client could then present anybody's certificate, which is public, as its
  own, and a token bound to that certificate would be accepted from it.
- The default decoder reads URL-encoded PEM, as nginx's
  `$ssl_client_escaped_cert` writes it. The decoded text must be exactly one
  `CERTIFICATE` PEM block, with nothing but whitespace before and after it.
  Several blocks, text before or after the block, or a block that does not
  parse mean the request has no certificate, so a certificate-bound token on
  it is refused. A value that does not decode means the same.
- A proxy that forwards another format needs a decoder of your own, handed the
  header's value as received:

```go
// The proxy forwards the DER certificate, base64-encoded.
decodeDER := func(v string) (*x509.Certificate, error) {
    der, err := base64.StdEncoding.DecodeString(v)
    if err != nil {
        return nil, err
    }
    return x509.ParseCertificate(der)
}

httpsec.WithClientCertificateHeader("X-Client-Cert", decodeDER)
```

#### nginx

```nginx
server {
    listen 443 ssl;
    # ssl_certificate and ssl_certificate_key as usual.

    ssl_client_certificate /etc/nginx/client-ca.pem; # the CAs client certificates are verified against
    ssl_verify_client      optional;                 # or on, to refuse clients without one

    location / {
        proxy_pass http://app:8080;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Client-Cert   $ssl_client_escaped_cert;
    }
}
```

`$ssl_client_escaped_cert` is the client certificate as URL-encoded PEM, which
the default decoder reads. `proxy_set_header` redefines the header, so an
`X-Client-Cert` the client sent itself is not passed on, and a field whose
value is empty is not passed at all; that meets the rule above for requests
with and without a certificate. nginx verifies the certificate against
`ssl_client_certificate`; the outcome is in `$ssl_client_verify`. With
`ssl_verify_client optional_no_ca`, nginx asks for a certificate but does not
require it to be signed by a trusted CA, and verification is left to another
service: the library does none, so choose it only when that service exists.
Do not forward the deprecated `$ssl_client_cert`, whose lines are joined with
tabs; the default decoder does not read it.

Other proxies are not listed here because their forwarded format has not been
checked against their documentation. Write a decoder for the format yours
documents, and test it with a certificate forwarded through your deployment.

### Defaults

| Behaviour | Default | Override |
|---|---|---|
| Certificate binding | off; a certificate-bound token is refused | `EnableCertificateBinding()` |
| Where the certificate comes from | the TLS connection | `WithClientCertificateHeader` behind a trusted proxy |
| Forwarded certificate format | URL-encoded PEM | the decoder given to `WithClientCertificateHeader` |
| Certificate validation | none in the library | the TLS server's `ClientAuth`/`ClientCAs`, or the proxy |
| A sign-in with a DPoP proof and a certificate | bound to the DPoP key | none: a token carries one confirmation |
| `DPoP{Require: true}` beside certificate binding | refused at construction (`ErrConfig`) | none: no certificate binding could be made |
| Forwarded certificate header sent on two lines, or a value that is not exactly one PEM certificate | no certificate | none |

## Security events

`httpsec.EnableSecurityEvents` reports every security outcome the chain decides
to a sink you supply, as an `event.Event` named from the
[OWASP Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html)
where it names the outcome, and under a `scrty_` prefix where it does not. It
is off until you enable it: with no sink, nothing is reported.

```go
logger := slog.Default()

chain, err := httpsec.New(
    httpsec.EnableFormLogin(loginDeps),
    httpsec.EnableSecurityEvents(func(ctx context.Context, e event.Event) {
        logger.LogAttrs(ctx, slog.LevelInfo, "security event",
            slog.String("event", e.Name),
            slog.String("outcome", e.Outcome),
            slog.String("user", string(e.User)),
            slog.String("client_ip", e.ClientIP),
            slog.String("factor", string(e.Factor)),
            slog.String("session", e.Session),
            slog.Time("at", e.At),
        )
    }),
)
```

`go doc github.com/kartaladev/scrty/event` lists every name and when it is
reported; `event.Names()` returns them. Among them: `authn_login_success`,
`authn_login_fail`, `authn_login_fail_max` and `authn_login_lock` (the failure
that locks an identifier, once per lock; under the default escalating wait, a
failure after a wait has run out locks the identifier again, for longer, and
is reported again), `authn_token_created`,
`authn_token_reuse` (a superseded session presented again), `session_created`,
`session_renewed`, `session_logout`, `authz_fail`, `excess_rate_limit_exceeded`,
`malicious_csrf`, and the `scrty_` names for second factors, passkeys,
recovery, re-authentication, session management, host, DPoP, certificate-binding
and automation-challenge refusals, and signing-key rotation.

The lockout observer (`lockout.WithObserver`) and the session-reuse observer
(`session.WithReuseObserver`) keep working; their outcomes also reach the sink,
as `authn_login_lock` and `authn_token_reuse`. A lock is reported by the
lockout policy's view, so give form login and Basic `lockout.Policy.Attempts()`
as their `Attempts`.

A component you also call outside a chain takes a sink of its own, which
defaults to none: `apikey.WithSecurityEvents`, `lockout.WithSecurityEvents`,
`mfa.WithThrottleSecurityEvents`, `mfa.WithResetSecurityEvents`,
`recovery.WithSecurityEvents`, `session.WithSecurityEvents` and
`signingkey.WithSecurityEvents`. On a request a chain reports for, the
component reports through the chain and its own sink is not called, so one
outcome is reported once.

### The sink's contract

- It is called synchronously, on the request that decided the outcome, with a
  context from which the request's cancellation has been removed, so a client
  that hangs up does not cut the delivery short.
- It cannot change the outcome, the status or the error. It returns nothing,
  and a panic in it is recovered and logged without the event's contents.
- **A sink that blocks holds the request, and that is yours to manage.** A
  sink that does slow work, such as a network write, hands the event to its
  own queue and returns. The library keeps no queue: bounding memory or losing
  events is your trade-off to make.
- It should do no work that depends on whether an account exists. A recovery
  start is reported alike for a username that names an account and one that
  names none, so its latency does not tell them apart; a sink that looks the
  user up only when an event names one would tell them apart again.
- It may be called concurrently, from every request at once.

### What an event carries, and what it never does

An event carries its name, its time from the deciding component's clock, its
outcome, the user when one is known, the client address the chain resolved
(through trusted proxies when they are configured), the first factor where one
applies, and `Session`, the SHA-256 digest of the session's identifier, never
the identifier. No event carries a password, token, code, link secret, key,
DPoP proof, certificate, CSRF token or stored hash. Only what happened is
reported: a credential issued and then discarded reports no creation, and a
dependency that failed or a client that hung up before a verdict reports no
failure.

### Stated limits

- A magic-link redemption and an OIDC handoff answer a refusal and an outage
  with one error, by design, so their failures are not reported.
- A second factor's refusal is reported only when the method's error wraps one
  of `mfa`'s refusal sentinels (`ErrInvalidCode`, `ErrVerifyThrottled`,
  `ErrAuthenticatorRefused`, `ErrSameChannel`); any other error is taken for an
  outage and reports nothing.
- `Session` is a digest. To correlate it with a session, digest the identifier
  the same way; the event never names the session itself.
- A lock is reported once within one process. With an attempt store several
  replicas share, failures on different replicas at the same moment may each
  report it. A failure for which the attempt store could not say whether the
  identifier was already locked loses its event, which the lockout policy
  logs; the failure itself is recorded and counts.

### Defaults

| Behaviour | Default | Override |
|---|---|---|
| Security events | off; nothing is reported | `httpsec.EnableSecurityEvents(sink)` |
| A component's own sink, outside a chain | none | the component's `WithSecurityEvents` option |
| A nil sink, or an option given twice | refused at construction | none |
| Delivery | synchronous, on the deciding request | your sink hands events to its own queue |

## Problem details (RFC 9457)

The core answers a refusal with a status and nothing else. The `prblmsec` module answers it as an
[RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem document, through
[prblm](https://github.com/kartaladev/prblm): each refusal becomes a typed problem a client can act on,
its status always equals `httpsec.StatusForError`, and nothing the core withholds from a client is
revealed. It is opt-in: a deployment that never registers it keeps the responses it has today, and the
core module does not import prblm.

Install it at the same version as the other scrty modules:

```sh
go get github.com/kartaladev/scrty/httpsec/prblmsec@v0.7.0
```

### Wiring

On net/http, give the prblm handler's `Write` to the chain and to the guards, so a refusal at either is
answered alike. Mirrors `Example_netHTTP` in `httpsec/prblmsec`:

```go
p, err := prblmsec.New()
if err != nil {
	return err
}
h := prblm.NewHandler(prblm.WithNamespace("/probs"), p.Option())

chain, err := httpsec.New(/* mechanisms */, httpsec.WithErrorHandler(h.Write))
guards, err := httpsec.NewGuards(authorizer, httpsec.WithGuardErrorHandler(h.Write))
```

On gin, register `ginprblm.Middleware` before `ginsec.Middleware(chain)`. No `httpsec.WithErrorHandler` is
set and no option is needed. Mirrors `TestProblemParity` in the `test` module:

```go
engine.Use(ginprblm.Middleware(prblm.WithNamespace("/probs"), p.Option()))
engine.Use(ginsec.Middleware(chain))
```

On fiber, set `fiberprblm.ErrorHandler` in place of `fibersec.ErrorHandler`. Mirrors `TestProblemParity` in
the `test` module:

```go
app := fiber.New(fiber.Config{
	ErrorHandler: fiberprblm.ErrorHandler(prblm.WithNamespace("/probs"), p.Option()),
})
app.Use(fibersec.Middleware(chain))
```

Always give the prblm handler a namespace: without one a relative type is sent as given and prblm reports
`prblm.ErrInvalidType` to its hooks. Register the integration before the application's own mappers, because
prblm runs mappers in registration order. To register it by hand, use `prblm.WithTypes(p.Types()...)` and
`prblm.WithMappers(p.Mapper(), appMapper)`, as `ExampleProblems_Mapper` does.

### A challenged login

A password login that owes a second factor is answered with the `mfa-required` problem, the usable methods,
and the access token to continue with, with `Cache-Control: no-store`. Mirrors `Example_challengedLogin`:

```http
HTTP/1.1 401 Unauthorized
Content-Type: application/problem+json
Cache-Control: no-store

{
  "type": "/probs/security/mfa-required",
  "title": "...",
  "status": 401,
  "detail": "...",
  "challenge": "mfa",
  "methods": [
    {"name": "totp", "channel": "authenticator-app", "begins": false},
    {"name": "passkey", "channel": "public-key", "begins": true}
  ],
  "access_token": "tok-123",
  "token_type": "Bearer"
}
```

The `title` and `detail` are fixed library text, and no error's text appears in any member. The only
extension members are `challenge`, `methods`, `max_age`, `rule`, `scope`, `access_token` and `token_type`.
`challenge` is one of the fixed tokens `mfa`, `password-change`, `mfa-enrolment` or `account-recovery`,
and is absent for a challenge of any other kind and for every other refusal. `max_age` is the required
recency in seconds, on `reauthentication-required` and `insufficient-user-authentication`. `scope` is the
scopes the refusing requirement named, space-separated, on `insufficient-scope`. `rule` is the password policy rule that refused a
candidate, on `password-rejected`; it is your data, passed through unchanged.

### Types

Every type is a sub-type under the prefix (default `security`), resolved against the handler's namespace.
The status of a problem always equals `httpsec.StatusForError` for the error; a recognised status with no
type of its own is answered `about:blank` with no detail, and a recognised 500 always is.

| Sub-type | Status | What it answers |
|---|---|---|
| `authentication-required` | 401 | authentication required, an idle or expired session, a provider's re-authentication refusal |
| `authentication-failed` | 401 | the status default: failed authentication in every form, a concealed lock, an unavailable user store, a throttled source, a refused magic link |
| `second-factor-failed` | 401 | an invalid or throttled second-factor attempt or enrolment, a throttled passkey registration begin |
| `invalid-token` | 401 | an access token a resource server refused |
| `insufficient-user-authentication` | 401 | an access-token caller whose sign-in does not meet the MFA requirement or a recency guard |
| `proof-of-possession-failed` | 401 | a missing or invalid DPoP proof, a DPoP nonce required, a certificate-bound token without its certificate |
| `mfa-required` | 401 | a challenge of the second-factor kind |
| `challenge-required` | 401 | a challenge of any other kind answered 401 |
| `password-change-required` | 403 | a challenge of the password-change kind |
| `mfa-enrolment-required` | 403 | a challenge of the second-factor enrolment kind |
| `account-recovery-required` | 403 | a challenge of the account-recovery kind |
| `reauthentication-required` | 403 | any re-authentication-required refusal |
| `insufficient-scope` | 403 | an access-token caller missing a scope a rule or guard requires |
| `cross-site-request` | 403 | a cross-site request refused by CSRF protection or the signal stream |
| `automation-challenge-required` | 403 | a request refused by the automation-challenge verifier |
| `account-inactive` | 403 | the disclosed inactive account (`httpsec.WithInactiveDisclosure`) |
| `access-denied` | 403 | the status default |
| `invalid-request` | 400 | the status default |
| `not-found` | 404 | the status default |
| `conflict` | 409 | the status default |
| `request-too-large` | 413 | the status default |
| `password-rejected` | 422 | the status default |
| `account-locked` | 429 | the disclosed account lock |
| `limit-reached` | 429 | the status default |

Where the core gives several refusals one status to conceal which occurred, the problem does not tell them
apart: a concealed account lock and an unavailable user store both get the problem a wrong password gets,
byte for byte.

### Customising

The prefix is replaced with `prblmsec.WithTypePrefix("auth")`, which gives `/probs/auth/access-denied`;
discovery follows it, and an invalid prefix fails in `prblmsec.New`. Mirrors `ExampleWithTypePrefix`.

A challenge's token is delivered by default. `prblmsec.WithoutChallengeToken()` withholds `access_token` and
`token_type` and leaves the rest of the problem unchanged: use it for cookie-only deployments, or when you
deliver the token another way. Mirrors `ExampleWithoutChallengeToken`.

A mapper you register ahead of the integration replaces a single problem on purpose; every other refusal
keeps the integration's. Mirrors `Example_override`:

```go
lockPage := prblm.Is(lockout.ErrAccountLocked, func(error) *prblm.Problem {
	return prblm.New(http.StatusTooManyRequests,
		prblm.WithType("app/locked"), prblm.WithHeader("Retry-After", "900"))
})
h := prblm.NewHandler(prblm.WithNamespace("/probs"), prblm.WithMappers(lockPage), p.Option())
```

### Defaults

| What | Default | Replaced by |
|---|---|---|
| Type prefix | `security` | `prblmsec.WithTypePrefix` |
| Challenge token | delivered as `access_token`, with `Cache-Control: no-store` | `prblmsec.WithoutChallengeToken` |
| Problem for a refusal | the integration's, by status and type | a prblm mapper registered ahead of `p.Option()` |
| Title and detail | fixed library text | a prblm mapper ahead of `p.Option()`, or a prblm enricher |
| An error scrty does not recognise | left to your later mappers, then prblm's safe 500 with no detail | your mappers |
| A nil option, an option given twice, an invalid prefix | refused by `prblmsec.New` | none |
| `WWW-Authenticate` | never set by the integration; the chain's own header is kept | none |

### Stated limits

- **Ports must not return a problem.** A user store, verifier or any other port you supply must not
  return a `prblm.Describer` or `*prblm.Problem`, nor wrap one: prblm answers a describer before any
  mapper, so it would replace the integration's problem and could tell apart refusals whose status is
  shared to conceal them. Nor may a port return an error wrapping one of scrty's refusal sentinels, such
  as `authorize.ErrAccessDenied` or `lockout.ErrAccountLocked`, which can steer a refusal's type.
- **prblm's hooks see the token.** A hook (`OnError`, `AddErrorHook`) receives the problem as delivered,
  `access_token` included, so one that logs extension members logs the token. Withhold it with
  `WithoutChallengeToken`, or keep the hook from logging members.
- **A `*Problems` comes only from `prblmsec.New`.** A nil one panics in `Mapper`, `Types` and `Option` at
  wiring time; a zero value maps nothing.
- **gin needs no option, with `ginprblm`.** `ginprblm` defers the response header, so it renders the
  chain's own 404s, such as an unknown MFA method or identity provider that matches no gin route, with or
  without `ginsec.WithRefusalsRendered()`. That option is for your own error middleware that writes the
  response immediately. A gin deployment with no renderer at all answers those 404s with an empty body.
- **A context error scrty does not recognise is prblm's to map.** The integration reports no match for a
  deadline or cancellation it did not raise.
- **A cyclic or panicking error is answered safely, where scrty or prblm walks it.** With prblm v0.3.0
  and later, prblm bounds its own walks, so such an error is answered with the safe 500 before scrty's
  mapper runs, and the mapper walks through the bounded `httpsec.LookupStatus`. Not protected: your own
  calls to the standard library's `errors.Is` or `errors.As` on the error, and gin's `Context.Error`,
  which walks the chain before any renderer runs.

## Administration

The `admin` package offers the administration of users, roles, grants, role assignments, groups and organizations as
services your application calls. scrty serves no administration endpoint without
`httpsec.EnableAdminEndpoints` ([below](#administration-endpoints)): until you enable it, you decide
which of your routes reach a service, and you guard them with the requirements in [Per-route
guards](#per-route-guards).

| Service | What it does | Built from |
|---|---|---|
| `admin.Users` | list, read, create, update, deactivate, reactivate, delete, set a password through the password policy | `admin.NewUsers(store)` |
| `admin.Importer` | write users from another system by identifier, idempotently, with the password hash as given | `admin.NewImporter(store, recogniser)` |
| `admin.Roles` | list, read, create, update, delete roles; a role's name is its immutable key, a "rename" changes its display name | `admin.NewRoles(store)` |
| `admin.Grants` | read a role's grants and replace them per resource, checked against your catalogue | `admin.NewGrants(store, catalogue)` |
| `admin.Assignments` | list a user's role grants, add and remove one, mark one primary; a grant may carry a start and an end | `admin.NewAssignments(store)` |
| `admin.Groups` | list, read, create, update, delete groups, which organizations belong to | `admin.NewGroups(store)` |
| `admin.Organizations` | list, read, create, update, delete organizations, which users belong to and which may belong to a group | `admin.NewOrganizations(store)` |

scrty's identity stores implement the store ports; your own store behind the same ports works too.
The rules a service enforces before the store (input bounds, catalogue, actor, events, audit) stay
with the service, so your store inherits them.

<!-- from admin ExampleUsers -->
```go
users, err := admin.NewUsers(store, admin.WithEventSink(sink))
if err != nil {
	return err
}

ctx := admin.WithSystemActor(ctx, "onboarding")

ada, err := users.Create(ctx, admin.NewUser{Username: "ada", Name: "Ada", Email: "ada@example.com"})
if err != nil {
	return err
}

name := "Ada Lovelace"
ada, err = users.Update(ctx, ada.ID, ada.Version, admin.UserChange{Name: &name})
```

- **A service never decides whether the caller may make the change.** Who may administer whom is your
  application's rule; guard the route that reaches the service.
- **Every write names its actor.** The actor is the authenticated principal in the context, or a
  named system actor from `admin.WithSystemActor` for a job with no principal. A write with neither
  fails with `admin.ErrNoActor` before the store is called.
- **Writes compare a version.** An update names the version the caller read; a stale one is
  refused with `admin.ErrStaleUpdate` and nothing is written. A write to one role or user is
  serialised by the store.
- **Failures are typed.** Every failure you can act on matches exactly one of `ErrNotFound`,
  `ErrAlreadyExists`, `ErrStillAssigned`, `ErrStaleUpdate`, `ErrUnknownPrivilege`, `ErrInvalidInput`
  and `ErrNoActor`. A storage failure matches none. Error text never carries a username, an email,
  an attribute value or a password hash.
- **Importing is idempotent.** A second run with equal values reports `unchanged` and emits nothing.
  A hash the recogniser does not recognise is refused before the store is called.
- **Soft-deleted users are not found**, and a username may not equal another live user's email.
- **A list cursor is opaque, not signed.** `UserPage` hands back a cursor to pass to the next
  `List`. A caller who edits one only moves where a list starts, in a list it may already read in
  full, so a cursor needs no protection; it is not an access token and grants nothing.

### Administration endpoints

`httpsec.EnableAdminEndpoints(httpsec.AdminDeps{Users: users, Roles: roles, Assignments: assignments})`
serves the users, roles and role assignments as REST routes under `/admin` (under the base path), on
the chain it is given to. It is off until you call it.

- **Only super administrators are served.** Installations are run by one governance team, and a
  caller whose active role is not a super role would be refused by the identity store's write guard
  anyway, so no option admits one. `httpsec.WithAdminOperation` narrows who is served and never
  widens it. A later change, `admin-delegation`, will add other administrators.
- **Callers.** A cookie session (on a chain that authenticates by a cookie, CSRF protection and
  framing-forbidding headers are checked at `New`), or an access token from a `FromProvider`
  resource server that covers the admin prefix and carries the scope `scrty:admin`. That token has no switched role. Register the scope on
  first-party administration clients only. Session bearers need `httpsec.WithAdminSessionBearer`.
- **Wiring is checked at `New`.** The three services need the identity store's write guards, `Users`
  needs session revocation (and grant revocation beside the OpenID Provider); an unsafe or
  contradictory configuration is `ErrConfig`.
- **Writes** need a recent sign-in and an `If-Match` carrying the record's `ETag`; every response is
  `Cache-Control: no-store`.
- **Audit.** By default an audit sink failure is logged and the write stands. `httpsec.WithAdminAuditRequired`
  with `admin.WithAuditRequired` on the services makes it fail the write with 500, bounded by
  `admin.WithAuditTimeout`.
- **Isolation.** To keep the routes off the public listener, run them on a second chain with its own
  cookie name, TLS, security headers and its own rate-limiter factory (a factory over shared storage
  would merge the two chains' counters). See `httpsec.ExampleEnableAdminEndpoints_isolated`.

| Behaviour | Default | Override |
|---|---|---|
| Path prefix | `/admin` | `httpsec.WithAdminPrefix` |
| Token scope | `scrty:admin` | `httpsec.WithAdminTokenScope` |
| Recency window for writes | 15 minutes | `httpsec.WithAdminRecency` |
| Request body limit | 64 KiB | `httpsec.WithAdminBodyLimit` |
| List budget | 60 per minute per administrator, per process | `httpsec.WithAdminListLimiter`, `httpsec.WithoutAdminListLimit` |
| Session bearers | refused | `httpsec.WithAdminSessionBearer` |
| Audit failure | logged, the write stands | `httpsec.WithAdminAuditRequired` |
| Audit delivery timeout (with required audit) | 5 s | `admin.WithAuditTimeout` |

### Groups and organizations

A user belongs to at most one organization, and an organization to at most one group
(`admin.UserChange.Organization`, `admin.Organization.Group`). `admin.Groups` and
`admin.Organizations` administer those records over `admin.GroupStore` and `admin.OrganizationStore`,
which scrty's identity stores implement. Both are built from a store alone and take every `admin.Option`,
and `admin.WithPageSize` and `admin.WithIDGenerator` (a `ListOption`). Every record carries
a version, and an update or a delete names the version the caller read.

```go
groups, err := admin.NewGroups(store)
orgs, err := admin.NewOrganizations(store)

ctx := admin.WithSystemActor(ctx, "onboarding")

partners, err := groups.Create(ctx, admin.Group{Name: "Partners"})
acme, err := orgs.Create(ctx, admin.Organization{Name: "Acme", Group: partners.ID})

// Users of one organization, or of every organization of a group:
page, err := users.List(ctx, admin.UserFilter{Organization: acme.ID})
page, err = users.List(ctx, admin.UserFilter{Group: partners.ID})
```

- **There is no forced deletion.** A group an organization names, and an organization a live user
  names, is refused with `admin.ErrStillAssigned`; move or delete the referencing records first. The
  refusal holds against a concurrent administrative write that names the record.
- **The identity port is the exception.** Writes through `identity.UserProvisioner` take no lock and
  check no organization, so a user it writes may name an organization deleted at the same time; that
  reference loads as no organization.
- **A reference must exist when it is written.** An organization naming a group, or an administrative
  user write naming an organization, that does not exist is `admin.ErrInvalidInput`.
- **An identifier may be reused.** The identifier of a deleted group or organization may be given to
  a create again, and the record created is a new one; users that named the old organization name the
  new one.
- **A change is visible from the next identity load.** No session is ended.
- **A `UserStore` of your own must honour the filters.** `ListUsers` and `CountUsers` apply
  `UserQuery.Organization` and `UserQuery.Group`, and a user write naming a missing organization is
  `ErrInvalidInput`; `RunUserSuite` checks both.
- **Lists are paged by cursor, ordered by name.** A cursor from another list is `ErrInvalidInput`.

Events are `scrty_group_created`, `scrty_group_updated`, `scrty_group_deleted` and the same three for
`organization`, each with the actor, the target and the changed field names. Upgrading needs the
`group_organization_versions` identity migration, which builds an index on `scrty_users` and blocks
writes to it meanwhile: apply it in a maintenance window on a large user table.

| Behaviour | Default | Override |
|---|---|---|
| Page size of a group or organization list | `admin.DefaultPageSize` (50), at most `admin.DefaultMaxPageSize` | `admin.WithPageSize` |
| Identifier of a created record | a version 7 UUID | `admin.WithIDGenerator`, or an `ID` on the record |
| Deleting a referenced record | refused | none: move or delete the referencing records |

### Renaming a user and reserving the old username

`Users.Update` with `UserChange.Username` renames a user. Sessions and lockout state stay with the
user identifier, so a rename needs no reset of the old username. A stateless token that carries the
username as its subject (the standalone `authenticate.JWTAuthenticator` in username-subject mode)
keeps naming the old username until it expires, and names whoever takes that username next. The user
identifier as the subject, the default, is the real fix.

For a consumer that keeps the username subject, `admin.WithUsernameReservation(d)` makes a rename
reserve the old username for `d`, in the rename's own transaction. While the reservation is live,
creating a user, renaming onto it, importing it under another identifier and provisioning it
through the default identity store are refused, except by the user who released it. Set `d` to at
least the longest lifetime of any token you issue in username-subject mode; a token that outlives it
is not protected. `admin.WithImportUsernameReservation(d)` does the same for an import that renames.
Give the service and the store one clock, and schedule `admin.UsernameReservationExpiryTask` to
delete ended reservations (an ended one refuses nothing).

| Behaviour | Default | Override |
|---|---|---|
| Reserving a renamed-away username | off: the old username is free at once | `admin.WithUsernameReservation`, `admin.WithImportUsernameReservation` |

### Events and audit

Each committed change is reported to the event sink given with `admin.WithEventSink`, under the
OWASP Logging Vocabulary name where one exists (`user_created`, `user_updated`, `user_archived`,
`user_deleted`, `authn_password_change`, `privilege_permissions_changed`, `authz_change`,
`authz_admin`) and under the `scrty_` prefix otherwise. An event carries the actor, the target and
the names of the fields that changed, never a value. A refused or failed call, and a call that
changed nothing, reports nothing.

`admin.WithAudit` adds an audit sink that receives each committed change as an `admin.Change`
(`Actor`, `Action`, `Target`, `Before`, `After`). The records have no password hash field. With an
audit sink, a service reads the record before writing, one extra read.

| Behaviour | Default | Override |
|---|---|---|
| Events | none, unless the chain reports them | `admin.WithEventSink` |
| Audit | none | `admin.WithAudit` |
| Page size of a user list | `admin.DefaultPageSize` (50) | `admin.WithPageSize` |
| Password encoder and policy for a set password | the password package's defaults | `admin.WithPasswordEncoder`, `admin.WithPasswordPolicy` |
| Clock, logger, id generator | the system clock, `slog.Default()`, the default generator | `admin.WithClock`, `admin.WithLogger`, `admin.WithIDGenerator` |

A failing or panicking audit sink is logged with the action and target only, and the call still
succeeds. Events and audit records are delivered after the commit, so a crash between the two
loses them. If you need them transactionally, put an outbox behind the audit sink.

### Protecting the last holder of a privilege

A deactivated, deleted or reassigned administrator can leave nobody able to manage roles. Tell the
identity store which privileges must always keep a holder, and it refuses the change that would
remove the last one:

```go
store, err := sqlstore.NewIdentityStore(db,
	sqlstore.WithProtectedPrivileges(admin.ProtectedPrivilege{
		Group: "settings", Resource: "roles", Privilege: "update",
	}),
)
```

`pgxstore` and `gormstore` have the same option. Only `NewIdentityStore` honours it.

- **Default:** nothing is protected and no extra statement runs.
- **Who is a holder:** counted as the default authorizer, with stored roles, judges a request at the
  store's clock time (`WithClock`), read once the write holds the protection's locks, so a write
  that waited is judged at the time it commits: an active, not deleted user whose first in-force primary
  assignment has a non-blank role that is a super role or grants the privilege with scope all.
- **Judged writes:** replacing a role's grants, clearing a role's super flag, a forced role delete,
  removing or re-marking an assignment, adding a primary assignment, deactivating or deleting a user,
  import, and an identity-port update that names roles. Other writes never wait.
- **The refusal:** an error matching `admin.ErrLastHolder`, naming the privilege and never a user;
  nothing is written. Map it to 409 Conflict in your administration API:

  ```go
  if errors.Is(err, admin.ErrLastHolder) {
  	http.Error(w, "this would leave nobody holding a protected privilege", http.StatusConflict)
  	return
  }
  ```

- **No holder yet:** an installation with no holder is not blocked. The store logs
  `last-holder: protected privilege has no holder`, so a misspelt privilege is visible. It logs once,
  and again whenever the privilege has had a holder since and loses every one. `WithLogger` replaces where it goes.
- **Limits:**
  - Configure every store instance that writes the identity tables. Writes through an unprotected
    instance, or that bypass the store, are not guarded.
  - Judged writes of one privilege are serialised, and a lock wait is bounded only by the caller's
    context. Run them in their own short transactions. A caller transaction stricter than READ
    COMMITTED is refused with `ErrIsolationTooStrong`; at READ COMMITTED, row locks taken earlier can
    deadlock two judged writes (SQLSTATE `40P01`, a storage error). Bulk imports are slower while
    protection is on.
  - Holders are judged when a change is made. An assignment end date that passes is not refused by
    anything: keep one holder on an assignment with no end date, or on a super role.
  - A consumer privilege-name comparer, a consumer role loader, roles synchronised from claims and
    never stored, and two privilege rows for one resource spelled differently are not mirrored.
  - The identity database must use UTF8 encoding. The holder check trims Unicode whitespace as the
    authorizer does, which PostgreSQL does only in UTF8; in any other encoding every judged write
    fails with a storage error naming the encoding, and nothing is written.

## Resources, privileges and scopes

A grant says which role may do what to which resource, and with which scope.
`identity.ScopeAll` reaches every record; `identity.ScopeOwn` only the caller's own. An empty scope
reads as `all`, so a grant from a loader that knows nothing of scopes keeps its meaning.

### The catalogue

`authorize.NewCatalogue` declares, in code, the resources, privileges and scopes your application
may grant. `admin.NewGrants` requires one and checks every grant against it before writing, so a
typo is refused instead of stored as a privilege nobody checks. The runtime authorizer does not read
the catalogue: a privilege the catalogue no longer lists still loads and is still judged.

<!-- from authorize ExampleNewCatalogue -->
```go
catalogue, err := authorize.NewCatalogue(authorize.CatalogueResource{
	Group: "crm", Name: "lead",
	Privileges: []authorize.CataloguePrivilege{
		{Name: "view"}, // all and own
		{Name: "create", Scopes: []identity.Scope{identity.ScopeAll}},
	},
})
```

Default: a privilege declared without scopes allows `all` and `own`. Override: list the scopes the
privilege allows. `NewCatalogue` refuses blank names, duplicates and an undefined scope.

### Which check reads which scope

| Check | Allows when | Use it for |
|---|---|---|
| `authorize.HasPrivilege` | granted with `all` | route guards; an own-only grant is denied, so a forgotten ownership check fails closed |
| `authorize.HasPrivilegeAnyScope` | granted with `all` or `own` | a list endpoint that narrows to the caller's own records |
| `authorize.HasPrivilegeFor` | `all`, or `own` and your ownership check passes | one record |

For a list, `authorize.CheckAnyScope` reports the strongest scope held (`all` before `own`), and your
handler narrows the query when it is `own`:

<!-- from authorize ExampleCheckAnyScope -->
```go
scope, err := authorize.CheckAnyScope(ctx, "crm", "lead", "update")
if err != nil {
	return err // a denial matches authorize.ErrAccessDenied
}

if scope == identity.ScopeOwn {
	// return only the caller's own leads
}
```

For one record, `HasPrivilegeFor` takes the two functions that say what owning a record means in your
data. With `all`, they are not called.

<!-- from authorize ExampleHasPrivilegeFor -->
```go
owned := authorize.OwnershipAttributes{
	Group: "crm", Resource: "lead",
	ResolveID: func(ctx context.Context) (string, error) { return leadID(ctx), nil },
	OwnedBy: func(ctx context.Context, subject *identity.Principal, id string) (bool, error) {
		return ownerOf(id) == subject.ID, nil
	},
}

err := authorize.HasPrivilegeFor("crm", "lead", owned, "update")(ctx)
```

A record the caller does not own is denied with `authorize.ErrNotOwner`. A failure of either function
is an outage, not a denial. Every denial matches `authorize.ErrAccessDenied` and exactly one reason:
`ErrNoSubject`, `ErrNoActiveRole`, `ErrNotGranted`, `ErrWrongScope` or `ErrNotOwner`, so you can render
a problem type per reason.

Default: `all` only. Override: pick the check above. The meaning of `all` and `own` has no override;
the scope column is open text, so a later release can add scopes without a migration.

## The per-request privilege memo

A request that passes a route guard and then asks for the caller's allowed actions would load the
active role's privileges twice. The chain therefore attaches a memo to every request it runs, before
any interceptor, and each role's privileges load once for that request. The memo belongs to the
request alone: a privilege change between two requests is seen by the second.

| Behaviour | Default | Override |
|---|---|---|
| Memo in the chain | on, one per request | `httpsec.WithoutPrivilegeMemo()` |
| Memo outside the chain (a job, a test) | none: every check loads | `authorize.WithRequestMemo(ctx)` |

<!-- from httpsec ExampleWithoutPrivilegeMemo -->
```go
// Two checks in one request cost one load by default, and two without the memo.
chain, err := httpsec.New(httpsec.WithoutPrivilegeMemo())
```

A successful load and `identity.ErrPrivilegesNotFound` are remembered; any other error is not, so a
later check retries. The memo holds at most 32 roles. It assumes a role's privileges depend only on
the role name: a loader that also reads the context, such as a tenant, must not share one memo
across contexts that differ in it. Keep a memo to one request or one job; a long-lived context with
one serves its first answer for as long as it lives.

### Allowed actions in one call

`authorize.HeldPrivileges` answers several privilege names in one call, with the scope of each,
for the "allowed actions" a response lists beside a record. It loads the active role once, through
the memo.

<!-- from authorize ExampleHeldPrivileges -->
```go
holdings, err := authorize.HeldPrivileges(ctx, "crm", "lead", "view", "update", "delete")
if err != nil {
	return err
}

for _, holding := range holdings {
	fmt.Println(holding.Privilege, holding.Held, holding.Scope)
}

update, ok := holdings.Lookup("update")
```

A caller with no subject or no active role holds nothing, with no error. An authorizer that cannot
report its privileges (one that does not implement `authorize.PrivilegeInspector`) gives
`authorize.ErrInspectionUnsupported`, never a guess made from N checks. Inside `authorize.FirstOf`,
members are asked in order and one that is not an inspector stops the walk with the same error; a
consumer authorizer joins by implementing the inspector, even only to decline.

## Account lockout

The chain wires no lockout by default: with no policy engine, it rests on authentication alone. When
you register a lockout policy, the password logins (form login, HTTP Basic, the password re-proof and
account recovery's password proof) count failures under it:

```go
lockoutPolicy, err := lockout.New()
if err != nil {
    return err
}
engine, err := policy.NewEngine(lockoutPolicy)
if err != nil {
    return err
}
// httpsec.New(..., httpsec.WithPolicyEngine(engine))
```

What a failure is counted against is an attempt key (`policy.AttemptKey`):

- **An account**, `policy.AccountKey(id)`, stored as `user:<id>`, when the identifier typed (a
  username, or an email with login by email) resolves to a user. The key is the user identifier,
  which a rename does not change, so a renamed account keeps its counts and any hold, and whoever
  takes the old username next starts clean.
- **An identifier**, `policy.IdentifierKey(s)`, stored as `name:<s>`, when it resolves to no user.
  An unknown identifier is counted, locked and held exactly as an account is, with the same refusals
  and password work, so the lockout does not tell a client which usernames exist.

Every password login therefore loads the user before the lockout is consulted, once per attempt.
`authenticate.FirstOf` resolves through its first `UsernamePasswordAuthenticator` member when no member
logs in by email, so order the member that decides first, or give your own member no resolver: otherwise
the lockout keys the attempt under scrty's account for that username. An authenticator of your own that exposes no `authenticate.IdentifierResolver` cannot be resolved first
and keeps identifier keys.

To unlock an account, reset its key; for an identifier that names no user, reset the identifier's:

```go
err := lockoutPolicy.Reset(ctx, policy.AccountKey(userID))
```

`RecordFailure` and `Reset` take a key, and the policy's view of the attempt store refuses a string
that is neither kind with `lockout.ErrInvalidAttemptKey`. A raw attempt store is key-agnostic: read
it by the key string (`policy.AccountKey(id).String()`), never by a bare username. An observer's
`lockout.Report` carries the key, so it can tell an account from an unknown identifier: do not expose
reports outside the server. A store you write implements `lockout.Store`, including `RecordFailures`,
and `policy.AttemptPairRecorder` through it; a wrapper that overrides `RecordFailure` overrides
`RecordFailures` too.

## Login by email

`authenticate.WithEmailLogin()` lets a user sign in with their email in place of their username.
It is off by default: username-only login is unchanged, and an email is an unknown username.

<!-- from authenticate ExampleWithEmailLogin -->
```go
auth, err := authenticate.NewUsernamePasswordAuthenticator(users,
	authenticate.WithPasswordEncoder(enc),
	authenticate.WithEmailLogin(),
)
```

- Your user loader must also implement `identity.EmailLoader`, or construction fails.
- Only a **verified** email signs in, matched ignoring case, and only for a live user. The loader's
  answer is checked, not trusted: an unverified user, or one whose email does not match, counts as
  not found, and so does an account with an empty username.
- The username is tried first, so existing logins keep their path and cost. Only an identifier
  containing `@` reaches the email lookup.
- If the identifier is one user's username and also another live user's verified email, the login is
  refused uniformly and `scrty_identifier_conflict` is emitted. scrty's stores make this unreachable
  by refusing a username that is another live user's email.
- The chain's login and basic endpoints resolve the identifier before lockout, with or without email
  login, so lockout counts attempts against the account whichever identifier was typed (see [Account
  lockout](#account-lockout)). `FirstOf` forwards the resolver to its single member with email login
  on, or, when none has it, to its first username-and-password member; more than one with email login
  is a configuration error. A wrapper of your own around the provider must forward
  `ResolveIdentifier` and `EmailLogin`, or lockout keys on the identifier as typed.
- A failed login by email is also recorded under the email as typed, so the automation challenge
  treats a registered email exactly as an unknown one. Lockout reports and events it only once, under
  the account. Your attempt store must match identifiers exactly, without folding case.

## Switching the active role

A user with several roles acts under one, the active role. With `httpsec.WithSwitchableRoles()`,
a caller authenticated through a session-bound authenticator (`EnableBearerToken` or
`EnableSessionBearer`) may switch to another role they hold, and the choice is recorded on their
session.

<!-- from httpsec ExampleWithSwitchableRoles -->
```go
chain, err := httpsec.New(
	httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: users}),
	httpsec.WithSwitchableRoles(),
)
if err != nil {
	return err
}

// A handler behind the chain switches the caller's role.
app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if err := chain.SwitchActiveRole(r.Context(), "audit"); err != nil {
		// httpsec.ErrRoleNotHeld, httpsec.ErrAuthenticationRequired, ...
		w.WriteHeader(http.StatusForbidden)

		return
	}
	w.WriteHeader(http.StatusNoContent)
})

handler := chain.Middleware()(app)
```

`SwitchActiveRole` reloads the user, checks that they hold a grant of that name in force now, writes
only the session's selected role, and emits `scrty_active_role_switched`. The request in progress
keeps its principal; the next request is active as the selected role for as long as the grant stays
held and in force, and as the primary grant otherwise. A selection never adds a role. The empty role
clears the selection.

| Behaviour | Default | Override |
|---|---|---|
| Switching | off: `SwitchActiveRole` returns `httpsec.ErrRoleSwitchingDisabled`, and a stored selection is ignored | `httpsec.WithSwitchableRoles()` |

Refusals: a role not held (or a name no store can hold) is `httpsec.ErrRoleNotHeld`, which matches
`authorize.ErrAccessDenied` and `authorize.ErrNoActiveRole`, and leaves the session unchanged; a
context with no live session the chain resolved is `httpsec.ErrAuthenticationRequired`. The chain
refuses to build when it has no session manager. Recording a selection is `session.Store.SelectRole`,
which every session store implements.

## Database tables and migrations

A durable deployment applies two embedded migration sets, `migrate.SecurityState()` and, when it
uses the identity store, `migrate.Identity()`. Each set is one baseline migration
(`20261201000000_security_state` and `20261201000000_identity`) that creates every table, index and
sequence directly as `scrty_<name>`, so scrty's tables never collide with a table of your own called
`sessions` or `users`. The prefix is fixed: no option changes it, and the stores and limiters always
use it. To keep scrty's tables apart from yours, put them in a PostgreSQL schema and give each
connection a `search_path` that reaches it (`options=-csearch_path=auth`, or `SET search_path` on
connect). Your own tables of the old names can then sit beside scrty's, in the same schema or
another.

| Set | Tables (each prefixed `scrty_`) | Version table |
|---|---|---|
| `migrate.SecurityState()` | `account_recoveries`, `api_keys`, `login_attempts`, `login_failure_streaks`, `mfa_enrolments`, `oidc_flows`, `oidc_handoffs`, `oidc_links`, `one_time_tokens`, `op_access_tokens`, `op_authorization_codes`, `op_browser_sessions`, `op_client_assertions`, `op_clients`, `op_consents`, `op_device_authorizations`, `op_grants`, `op_pending_requests`, `op_refresh_tokens`, `passkey_credentials`, `passkey_user_handles`, `rate_limit_buckets`, `recovery_codes`, `sessions`, `signing_keys` | `scrty_state_migrate` |
| `migrate.Identity()` | `assigned_roles`, `groups`, `organizations`, `password_history`, `resource_privileges`, `roles`, `user_attributes`, `username_reservations`, `users` | `scrty_identity_migrate` |

The default version tables are `migrate.SecurityStateVersionTable` and
`migrate.IdentityVersionTable`; pass `goose.WithTableName` to use another. Each baseline runs in one
transaction, so a failed run leaves none of its relations and no recorded version (goose's own
version table, with its version-0 row, remains), and it can be retried. When several replicas may
start at once, pass `goose.WithSessionLocker`: without it the second replica fails on an existing
relation, with nothing applied, and succeeds on retry.

**Installing.** Apply the security-state set, then the identity set if you use it, then start the
release. A binary against a database that was not migrated is refused when the rate-limiter factory
is verified (`Verify` returns an error wrapping `ratelimit.ErrConfig` that names
`scrty_rate_limit_buckets`), instead of failing at its first request.

**Later migrations.** `migrate.Identity()` is the baseline followed by `20261202000000_group_organization_versions`, which adds a `version` column to `scrty_groups` and `scrty_organizations` and two indexes. The index on `scrty_users` is built inside the migration's transaction and blocks writes to that table while it builds, so apply it in a maintenance window on a large user table.

**Earlier databases are not upgraded.** The baselines do not look for an earlier history. A database
migrated by an earlier release, v0.6.0 included, must be dropped and recreated: against `scrty_` relations
from v0.3.0 to v0.6.0 the first `CREATE TABLE` fails and nothing is applied, and against unprefixed tables from
v0.2.x and earlier the baselines create new, empty `scrty_` tables beside them. The statements that
clear scrty's relations and version tables are in the `Unreleased` entry of
[CHANGELOG.md](CHANGELOG.md).

**Rolling back.** Going back to v0.6.0 or earlier is not supported: its migrations fail on a database
these baselines created. `goose down` on a baseline drops the whole set and its data, with each table
lock waited for at most 5 seconds (`lock_timeout`), so back up first.

## Known limitations

Each limit below holds by default and is stated, not hidden. Where a section above covers it, the
link leads there.

- **Two passkey registrations finishing at once** can leave one response's saved recovery codes
  superseded, because the saved-code set is one per user and the default limit is 25 passkeys per
  user (see [Passkeys](#passkeys)).
- **A magic-link request answers alike for a known and an unknown address**, but the store read
  and the token insert run only for a real account, so a small timing difference remains; a
  consumer who needs the endpoint harder to enumerate can put it behind the
  [automation challenge](#automation-challenge).
- **A back-channel logout token can be replayed** within `oidc.WithLogoutTokenMaxAge`, because the
  check is the token's issued-at time and there is no used-once (`jti`) store; a consumer shortens
  that option (see [Security limits](#security-limits)).
- **`auth_time` and `max_age` are not enforced** on a provider's `amr` and `acr`, so an `mfa` that a
  provider's long-lived session asserted hours ago is accepted; a consumer opts out of trusting a
  provider's assurance (see [Second factor and provider assurance](#second-factor-and-provider-assurance)).
- **The rate limiter can overshoot under a burst, and multiplies across replicas.** Checking and
  recording are separate steps, so a burst of concurrent attempts from one source can pass the check
  together and exceed the limit by the burst's concurrency, and the default in-memory limiter counts
  per process, so N replicas allow N times the limit; a consumer shares one limit across replicas
  with `redisstore`, `sqlstore` or `pgxstore`.
- **The in-memory defaults serve one process.** Stores for recovery records, issued-code and hold
  tokens, passkey credentials, handles and challenges, re-proof challenges, OIDC flows and handoffs,
  and the limiters keep their state in the process that created them and forget it on restart; a
  consumer running more than one replica, or needing state to outlive a restart, supplies durable
  stores (see [Account recovery](#account-recovery) and [Passkeys](#passkeys)).
- **The OpenID Provider's browser session does not see a marker placed on the sign-in afterwards**,
  such as a required password change, so a change that matters must end the sign-in, and removing the
  session with `oidcprovider.WithoutBrowserSessions()` fails the Basic OP conformance plan, because
  `prompt=none` then always answers `login_required` (see [The browser session](#the-browser-session)).
- **A login finished in another browser than the one that started it cannot finish the OpenID
  Provider's request**, so the user restarts it from the relying party, because the flow cookie is
  what stops someone else's browser completing a request (see
  [A login finished in another browser](#a-login-finished-in-another-browser)).

## Development

```sh
make check   # pin check, tools tests, gofmt, go vet, golangci-lint, go test -race, govulncheck, go generate
```

Releasing adds two targets, described in [RELEASING.md](RELEASING.md):

```sh
make release-check VERSION=vX.Y.Z  # the release gate, run on the commit to be tagged (needs jq)
make release-tags VERSION=vX.Y.Z   # print the ten git tag commands for HEAD; creates nothing
```

`make check` is the one local command for the build gates. Each gate also runs on its own and
installs only the tool it needs, so there is no `make tools` to run first:

```sh
make fmt-check       # gofmt
make vet             # go vet
make lint            # golangci-lint
make test            # go test -race
make vuln            # govulncheck
make generate-check  # go generate leaves the tree unchanged
make pincheck        # workflow actions are pinned to a commit SHA
make tools-check     # the tools module's own checks
```

Continuous integration runs each gate as its own job, plus CodeQL and OpenSpec validation, behind a
single `ci-ok` result.

The long-running jobs (`lint`, `test` on both database pairings, and `conformance`) are skipped
while the repository variable `SCRTY_SKIP_LONG_CHECKS` is `true`. `ci-ok` then accepts those three
as skipped, and no other job. A manual run of the `ci` workflow (`gh workflow run ci.yml --ref
<branch>`) still runs every job, and deleting the variable restores full CI. While the variable is
set, run the skipped checks yourself before pushing:

```sh
make pre-pr   # make check, make conformance and make spec-check (needs Docker and Node)
make hooks    # opt-in: a pre-push hook runs make pre-pr (skip once with git push --no-verify)
```

`make pre-pr` tests against the default PostgreSQL image only. For CI's other pairing, run
`SCRTY_TEST_POSTGRES_IMAGE=postgres:15.19-alpine make test`.

`make spec-check` validates the settled specs, the archived changes, and the active changes touched
against `main`, including uncommitted and untracked files. An untracked note inside a change that has
no deltas yet therefore makes that change fail. It needs Node `>=22.12`; with a locally installed
OpenSpec CLI, run `make spec-check OPENSPEC=openspec`. `SPEC_BASE=<ref>` changes what counts as
touched. It is not part of `make check`.

### Supply chain

`make vuln` runs `govulncheck` over every published module with the workspace off, so each module is
scanned against the versions its own `go.mod` requires, as a consumer gets them. `make pincheck`
fails a workflow that references an action by anything but a full commit SHA, and `make sbom` writes
a CycloneDX SBOM per module.

`make release-check` runs `release-gate`: the vulnerability check first, then an SBOM per published
module, each naming the release version. The ten SBOMs are attached to each GitHub release.

`.github/dependabot.yml` configures Dependabot **version** updates for each module. Security updates
are a separate repository setting that no file can enable: the repository requires **Dependabot
security updates** to be enabled (Settings, Advanced Security) so that a published advisory opens a
pull request without waiting for the weekly schedule.

## License

[Apache-2.0](LICENSE).
