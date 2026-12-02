# Design

## Context

See proposal.md for the motivation. The current state:

- **Where a session reference is judged.** `EnableSessionBearer` registers one interceptor at `OrderBearerToken` (500), after the resource server (425). `sessionBearer.Intercept` (`httpsec/session_bearer.go:124-163`) reads only the `Authorization` header:
  - it passes on when the resource server already claimed the request, or when the scheme is not its own;
  - otherwise it resolves the value through the shared session-reference pipeline (source throttle, shape check, session load, user reload, per-request policy);
  - it reads no path.

  The existing test `TestSessionBearer/a_live_reference_authenticates` authenticates a live reference on `GET /orders`.
- **Why a reference reaches every path.** An opaque identifier is neither a JWT nor a provider token. `resourceServer.route` therefore returns no source and no refusal (`resource_server_route.go:149-171`), even inside a resource server's prefix. The introspection guard already keeps references from being sent to third parties (`resource_source_introspect.go:246-263`).
- **The mode's documented use.** `httpsec/doc.go:84-99` says native clients and APIs use the token chain, and browsers the cookie chain. So the default must stay as it is. Confinement is for deployments that hand a reference to page scripts.
- **What lists the chain's own endpoints.**
  - `Chain.Endpoints()` (`httpsec/endpoints.go:372`) is collected before wiring (`options.go:789` vs `:882`).
  - Each `Endpoint` carries `Methods`, `Path` resolved under `WithBasePath`, `Match` (exact, segment, subtree) and `{name}` parameters.
  - Many built-ins pass other methods on to the consumer (`OtherMethodsPassThrough`): login, session management, reauthentication, MFA, password change.
  - Built-ins compare the decoded `Request.Path()` (`session_management.go:288-296`, `signals.go:514`).
- **Matcher type.** `httpsec.RequestMatcher`, `AnyRequest()` and the method `Not()` come from `request-matchers`, which is planned and not yet built.
- **Cookie mode.** It is separate and exclusive with the session bearer (`session_cookie.go:601-609`). The cookie is HttpOnly.

## Goals / Non-Goals

**Goals:**

- A deployment that hands a reference to page scripts can confine it, with one option.
- Under confinement, the chain's own endpoints keep working under any base path, and nothing a consumer serves at a built-in path is reached by method pass-through.
- A confinement refusal costs no store call, reveals nothing about the reference, and is visible in logs.

**Non-Goals:**

- **Changing the default.** It stays as documented for native clients (D1).
- **Confining signed bearer tokens.** They are audience-bound, and DPoP binds them when enabled. A consumer who also hands signed tokens to scripts restricts them with central authorization rules. This is recorded as accepted.
- **Confining the session cookie** (D6).
- **Narrowing the built-in set.** The chain's own endpoints that need a session must accept it (D5).

## Decisions

### D1. Confinement is opt-in, and the default is unchanged

**Choice.** Without `WithSessionBearerRequests`, behaviour is exactly as today.

**Why (decided with the user, 2026-12-02).**
- The mode's documented main use is native clients calling the consumer's API.
- A confining default would break that use in order to protect a deployment the docs steer to the cookie chain.
- The audit showed that the earlier "breaking default" plan would also have flipped about twenty existing tests.

**Library-design rule 1 (safe default).** It is met by documenting in `doc.go` and in the option's godoc that a deployment giving references to page scripts must confine them.

**Alternatives considered:**
- **Confine by default.** Rejected for the reasons above.
- **Confine both bearer modes by default.** Rejected: more breakage, for a threat the docs already steer away from.

### D2. One option: the consumer's further requests, which turns confinement on

**Choice.** `WithSessionBearerRequests(matcher RequestMatcher) SessionBearerOption`.

**Giving it:**
- turns confinement on;
- accepts the chain's own endpoints (D3) plus the requests `matcher` matches.

**Typical matchers:**
- `httpsec.AnyRequest().Not()` gives the built-ins only;
- `httpsec.RequestWithPathPrefix("/api/v1")` gives the built-ins and that API.

**Construction and wiring:**
- a nil matcher fails `New` with `ErrConfig`;
- the last option wins;
- the matcher is never called during construction.

**Why not two options**, such as "confine" plus "also allow". One option names what it governs, and a matcher that matches nothing already says "built-ins only". A second option would be sugar.

```
                     Authorization: Bearer <opaque value>
                                    |
           +------------------------v-------------------------+
           | resource server (425): JWT / provider token?     |
           |   recognised -> accept or refuse                 |
           |   opaque     -> pass on --------------------+    |
           +---------------------------------------------|----+
                                                         |
           +---------------------------------------------v----+
           | session bearer (500)                             |
           |  scheme not ours .............. pass on          |
           |  confinement configured?                         |
           |     no  -----------------------------------+     |
           |     yes: accepted(request)? -- no --> 401  |     |
           |            |                (no lookup,    |     |
           |           yes                not charged,  |     |
           |            |                 sampled log)  |     |
           |            v                               v     |
           |  throttle -> shape -> session -> user -> policy  |
           +--------------------------------------------------+

  accepted(r) = r matches a listed endpoint by path AND method
                 (any method on an OtherMethodsRefused endpoint; HEAD only where listed)
                OR consumer matcher(r)
```

### D3. Built-in endpoints match by path and method

**Choice.** A request counts as one the chain answers when both of these hold:
- **The path.** It equals an endpoint's `Path` as the chain compares it: the decoded `Request.Path()`, exact. `{name}` matches one non-empty segment. `MatchSubtree` matches the path and anything beneath it, by whole segments.
- **The method.** It is in the endpoint's `Methods`. `HEAD` is accepted only where the endpoint
  lists it. On an endpoint that refuses other methods itself (`OtherMethodsRefused`, which answers
  405), every method is accepted, so the built-in's 405 stands instead of a 401.
  - *Amended after review (2026-12-02).* An earlier draft accepted `HEAD` beside every `GET`. Most
    `GET`-only built-ins pass other methods through (`OtherMethodsPassThrough`) and match `GET`
    exactly, so `HEAD /sessions` with a confined reference reached the consumer's handler
    authenticated, which is what D3 exists to prevent.

The predicate is built once, during the chain's wiring, from `Chain.Endpoints()`. Exact paths go in a map keyed by method and path; parameter and subtree endpoints are kept as segment lists. Matching allocates nothing.

**Why the method.** Built-ins pass other methods on to the consumer. Without the method check, `GET /sign-in/password` (the consumer's login page) or `PUT /sessions` would reach consumer handlers authenticated.

**Why the decoded path, as the chain compares it.** Built-ins answer the decoded path, compared exactly. A canonicalised form would accept spellings such as `//sessions` that no built-in answers.

**Alternatives considered:**
- **Path only.** Rejected for the method pass-through reason above.
- **Only endpoints declared as requiring a session.** Rejected: harder to predict from `Chain.Endpoints()`. Listing an endpoint that never reaches the bearer (one answered earlier in the chain) is harmless under the method rule.

### D4. Outside the accepted requests: refused, not looked up, not charged, logged

**Choice.**
- **Sentinel.** `var ErrSessionReferenceNotAccepted = fmt.Errorf("httpsec: session reference not accepted on this request: %w", ErrAuthenticationRequired)`. It maps to 401 on its own, like the `ErrOIDC*` sentinels, and gets an entry in the status table and in `errors_test.go`'s registered list.
- **Placement.** The check runs after the scheme test and before the throttle, the shape check and DPoP.
- **Logging.** The refusal goes to the chain's sampled refusal log as `session-reference-not-accepted`, without the value.
- **Throttling.** It is not charged. The throttling requirement is modified to say so.

**Why 401, not 403.**
- It is a presented credential the endpoint does not accept, and the answer must not depend on whether the reference is live.
- The loop risk (a client that signs out on 401 and signs in again) exists only for a consumer who confined and then calls an unaccepted route. That is their own configuration, and the distinct sentinel lets their error renderer say so.

**Alternatives considered:**
- **Pass on unauthenticated.** Rejected: a public route would treat a request that presented a credential as anonymous, and a misconfiguration would be silent.

### D5. The built-in set cannot be narrowed

**Choice.** The consumer can widen but not remove built-ins.

**Why.** Built-ins that need a session (resume, consents, renewal, signals, session management, reauthentication, passkeys, recovery codes, password change, sign-out, MFA) would break silently if removed. A consumer who does not want one leaves that endpoint disabled.

**Accepted risk.** A stolen, fresh reference still reaches the built-in account endpoints: recovery-code regeneration, passkey registration, ending sign-ins, revoking consents. The mitigation is DPoP-binding the reference (`sender-constrained-tokens`). The option's godoc states this.

### D6. The session cookie is not confined

**Choice.** `EnableSessionCookie` is unchanged. The cookie is HttpOnly, guarded by the chain's cross-site checks, and meant to authenticate the consumer's whole site.

### D7. Where the change lands, and the dependency

**Code:**
- `httpsec/session_bearer.go`: the option, the predicate and the check.
- `httpsec/errors.go`: the sentinel and its status.
- `httpsec/doc.go`: when to confine.

**Order:** the tasks start after `request-matchers` has merged, and follow its landed names.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| No option given | Handled, tested (existing tests) | Unchanged behaviour |
| Live, unknown or malformed reference outside the accepted requests | Handled, tested | Identical 401 (`ErrSessionReferenceNotAccepted`); no store call |
| Many out-of-scope references from one source | Handled, tested | Each refused; never throttled or charged |
| Reference to a built-in path with an unlisted method (consumer handler behind it) | Handled, tested | 401 as out of scope |
| Built-in moved by `WithBasePath`; path parameters; subtree | Handled, tested | Accepted at the resolved path only |
| `HEAD` on a `GET`-only built-in that passes other methods through | Handled, tested (review fix) | Refused with the uncharged 401; the consumer's handler never runs |
| Another method on an `OtherMethodsRefused` built-in | Handled, tested (review fix) | The built-in's 405, not a 401 |
| A consumer forgets to admit a route | Handled (review fix): the sampled refusal log names the route's first path segment, cut at 64 bytes on a character boundary, never the full path or the reference | The operator can tell which route to admit |
| Disabled endpoint | Handled, tested | Not in the set, so refused |
| Nil matcher | Handled, tested | `New` fails with `ErrConfig` |
| Consumer matcher panics on a request | Accepted | Propagates as from any consumer predicate in the chain |
| DPoP-bound reference out of scope | Handled, tested | 401 as out of scope; the proof is not checked |
| Stolen fresh reference used on built-in account endpoints | Accepted, documented | Accepted, as the built-ins need it (D5); mitigation is DPoP |
| `SwitchActiveRole` called from a consumer route that is not admitted | Accepted, documented | 401; the consumer admits that route in the matcher. Construction cannot know which route calls it |
| Client signs out on every 401 and the consumer forgot to admit a route | Accepted, documented | Visible as a distinct sentinel and a sampled log line |
| Cookie chain | Not affected | Unchanged |

## Risks / Trade-offs

- **[A login-page deployment does not know it should confine]** → `doc.go` and the godoc of `EnableSessionBearer` and `WithSessionBearerRequests` say when to.
- **[The consumer widens with `AnyRequest()`]** → that equals the default. The godoc states that confinement is then off in effect.

## Migration Plan

1. Release in the next minor as *Added*, after `request-matchers`.
2. Login-page deployments add `httpsec.WithSessionBearerRequests(httpsec.AnyRequest().Not())`, or a matcher for the routes that need the reference.
3. Rollback: remove the option.

## References

### Researched (accessed 2026-12-02)

- **D1–D4: restricting where a credential is accepted.**
  - [RFC 6750 §5, Bearer Token Usage: Security Considerations](https://www.rfc-editor.org/rfc/rfc6750#section-5): token redirect, and audience restriction "scoping their use to the intended relying party".
  - [RFC 9700 §2.3, OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700#section-2.3): token privileges "SHOULD be restricted to the minimum required".
- **D6: why the cookie mode stays as it is.** [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): session identifiers exchanged through cookies; exposure outside cookies.

### Primary documentation

- **D2, D3: the matcher.** The design of `request-matchers` (`openspec/changes/request-matchers/design.md`): `RequestMatcher`, `AnyRequest()`, `Not()`, `RequestWithPathPrefix`.
- **D1: the mode's documented use.** `httpsec/doc.go`, which steers native clients and APIs to the token chain and browsers to the cookie chain.
