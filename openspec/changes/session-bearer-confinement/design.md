# Design

## Context

See proposal.md for the motivation. The current state:

- **Where a session reference is judged.** `EnableSessionBearer` registers one interceptor at `OrderBearerToken` (500), after the resource server (425). `sessionBearer.Intercept` (`httpsec/session_bearer.go:127-170`) reads only the `Authorization` header:
  - it passes on when the resource server already claimed the request, or when the scheme is not its own;
  - otherwise it resolves the value through the shared session-reference pipeline: source throttle, shape check, session load, user reload, per-request policy;
  - it reads no path.
- **Why a reference reaches every path.** The resource server passes on any value it does not recognise:
  - an opaque session identifier is neither a JWT nor a provider token, so `resourceServer.route` returns no source and no refusal (`resource_server_route.go:149-171`);
  - this holds inside a resource server's prefix too (`resource_server.go:521-567`).
- **What already lists the chain's own endpoints.**
  - `Chain.Endpoints()` (`httpsec/endpoints.go:372`) returns every endpoint the chain answers, at its resolved path under `WithBasePath`, with a `Match` kind (exact, segment, subtree) and `{name}` path parameters.
  - Disabled built-ins are absent. The consumer's own pages and interceptors are never listed.
- **Who needs a session reference.** The endpoints whose `Requires` is a session or an authenticated caller:
  - OIDC resume and consents; session renewal, signals and management;
  - password change; reauthentication; passkeys; recovery codes; sign-out;
  - the MFA pending and enrolment endpoints.

  `Chain.SwitchActiveRole` is a method that a consumer's own handler calls, not an endpoint.
- **The matcher type does not exist yet.**
  - `httpsec.RequestMatcher` is delivered by the `request-matchers` change, which is planned but not built.
  - This change uses its type and built-ins (`AnyRequest`, `RequestWithPathPrefix`, …) and adds none.
- **The cookie mode is separate.**
  - `EnableSessionCookie` and `EnableSessionBearer` cannot both be enabled (`session_cookie.go:601-609`).
  - The cookie is HttpOnly and guarded by the chain's cross-site checks.

## Goals / Non-Goals

**Goals:**

- A session reference given to page scripts cannot be replayed against the consumer's API by default.
- The chain's own endpoints keep working with no configuration, under any base path.
- One override, typed with the shared matcher, that restores the old behaviour in one line.
- A refusal outside the accepted requests costs no store call and reveals nothing about the reference.

**Non-Goals:**

- **Confining signed bearer tokens or provider access tokens.** Their audience and sender binding already restrict them.
- **Confining the session cookie** (D5).
- **Per-endpoint method checks.** The endpoint itself answers a wrong method; confinement is by path (D1).
- **Changing what issuing endpoints return.** Login still returns the reference; where the consumer keeps it is theirs to decide.

## Decisions

### D1. The default is every endpoint the chain lists, by path, for any method

**Choice.** A session reference authenticates on a request whose decoded, canonical path matches the path of an endpoint in `Chain.Endpoints()`, with the endpoint's `Match` kind and `{name}` segments honoured. The method is not compared.

```
                      Authorization: Bearer <opaque value>
                                     |
            +------------------------v-------------------------+
            | resource server (425): JWT / provider token?     |
            |   recognised  -> accept or refuse                |
            |   opaque      -> pass on  ---------------------+ |
            +------------------------------------------------|-+
                                                             |
            +------------------------------------------------v-+
            | session bearer (500)                             |
            |  scheme not ours ............... pass on         |
            |  path in accepted set? ---- no --> 401 refused   |
            |        |                          (no lookup,    |
            |       yes                          not charged)  |
            |        v                                         |
            |  throttle -> shape -> session -> user -> policy  |
            +--------------------------------------------------+

   accepted set  =  Chain.Endpoints() paths   (always, follows base path)
                 OR consumer matcher          (WithSessionBearerRequests, optional)
```

**Why the whole list, not only the endpoints that require a session.**
- Some endpoints declared `RequiresNothing` still read a sign-in when one is present. Examples: the OIDC cancel and end-session endpoints, and logout confirmation.
- The whole list is one rule a consumer can predict from `Chain.Endpoints()`. "Endpoints whose requirement is X" depends on internal declarations that may change.

**Why by path only.** A request with the wrong method on a built-in path is answered by that endpoint (405 or pass-through as today). Comparing methods would add a second source of truth for no gain.

**Alternatives considered:**
- **Only `RequiresSession`/`RequiresAuthentication` endpoints.** Rejected: it would break the optional-sign-in endpoints above.
- **No default, the consumer must list paths.** Rejected: built-in endpoints would break with no configuration, against library-design rule 1.

### D2. The override widens the default and never narrows it

**Choice.** `WithSessionBearerRequests(matcher httpsec.RequestMatcher) SessionBearerOption`. A reference authenticates where the built-in set matches **or** the consumer's matcher matches. A nil matcher, typed nil included, fails `New` with an error matching `ErrConfig`. Giving the option twice keeps the last, as other options do.

**Default:** no consumer matcher, so the chain's own endpoints only.

**Override:**
- `WithSessionBearerRequests(httpsec.RequestWithPathPrefix("/api/v1"))` widens to one API.
- `WithSessionBearerRequests(httpsec.AnyRequest)` restores the previous behaviour.

**Alternatives considered:**
- **A replacing matcher.** Rejected: the consumer cannot easily rebuild the built-in set (resolved paths, match kinds, parameters). A replacement that forgot one endpoint would break it silently.
- **A list of path strings.** Rejected: it duplicates `RequestMatcher`, which already decides prefixes, segments and patterns.

### D3. Outside the accepted requests the reference is refused, before any lookup

**Choice.**
- **The refusal.** The interceptor returns `errors.Join(ErrAuthenticationRequired, ErrSessionReferenceNotAccepted)`, a new exported sentinel, without calling the source guard, the session store or the user store. The response is the chain's usual authentication-required answer.
- **When it runs.** The check comes after the scheme test and before the throttle and the shape check. So an out-of-scope value is refused the same way whether it is live, unknown or malformed.
- **Throttling.** It is not charged: the refusal reflects where the reference was sent, not a guess at a secret.
- **DPoP.** The proof is not checked: the reference is refused anyway.

**Alternatives considered:**
- **Pass on unauthenticated.** Rejected:
  - a public route would then answer a request that presented a credential as if none were sent;
  - a misconfiguration would surface as a confusing 403 or as data served anonymously;
  - refusing fails closed and names the cause.
- **Charge the source.** Rejected: a correctly built page that calls a consumer route by mistake would throttle its own users. Nothing is guessed, so nothing needs throttling.

### D4. The accepted set is built once, after every option has run

**Choice.**
- `New` builds an internal predicate from `Chain.Endpoints()` after the base path and every endpoint option are resolved, then combines it with the consumer's matcher.
- The predicate matches the canonical decoded path, the same form the chain routes by. Exact paths go in a map. Segment and subtree endpoints are kept as segment lists, and parameter segments match any one non-empty segment.
- Matching allocates nothing per request.

**Why.** The endpoint list is fixed once the chain is built. Computing it per request would repeat work and could race with nothing. Computing it before the base path is applied would accept the wrong paths.

**Collision.** None: confinement adds no endpoint, so `Chain.Endpoints()` and the collision check are unchanged.

### D5. The session cookie is not confined

**Choice.** `EnableSessionCookie` is unchanged.
- The cookie is HttpOnly, so page scripts cannot read and replay it.
- Cross-site use is already guarded by the chain's CSRF checks.
- A cookie chain is meant to authenticate the consumer's whole site.

Confining it would break every cookie consumer for no gain against the threat in the proposal.

**Override.** None needed. A consumer who wants a cookie limited to some paths sets the cookie's path, a separate concern.

### D6. Where the change lands, and the dependency

**Code:**
- `httpsec/session_bearer.go` gets the option, the predicate and the check.
- `httpsec/errors.go` gets `ErrSessionReferenceNotAccepted`, with godoc stating that it always comes joined with `ErrAuthenticationRequired`.

**Order:**
- Tasks start only after `request-matchers` has merged to `main`.
- If `request-matchers` changes the matcher's name before landing, this change follows the landed name.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Live reference sent to a consumer route | Handled, tested | 401 authentication required; no store call |
| Unknown or malformed reference sent to a consumer route | Handled, tested | The same 401, indistinguishable from a live one |
| Many out-of-scope references from one source | Handled, tested | Each refused; never throttled, never charged |
| Reference sent to a built-in endpoint moved by `WithBasePath` | Handled, tested | Accepted at the moved path, refused at the old one |
| Reference sent to an endpoint with a path parameter or subtree | Handled, tested | Accepted |
| Endpoint disabled in this chain | Handled, tested | Not in the list, so refused |
| Nil consumer matcher | Handled, tested | `New` fails with `ErrConfig` |
| Consumer matcher panics on a request | Accepted | The panic propagates as from any consumer predicate in the chain (the same rule as authorization rules); the chain's recovery, if any, answers it |
| Consumer relied on the old behaviour (own routes, `SwitchActiveRole` from own handler) | Accepted, documented | 401 on those routes after upgrading; `CHANGELOG.md` and the option godoc give the one-line fix |
| DPoP-bound reference sent out of scope | Handled, tested | 401 as out of scope; the proof is not checked |
| Cookie chain | Not affected | Unchanged behaviour |

## Risks / Trade-offs

- **[Silent break for consumers who used the reference as their API credential]** → the refusal carries `ErrSessionReferenceNotAccepted`, so the cause appears in logs and in error mapping. The changelog entry and the option godoc name the fix.
- **[A consumer widens with `AnyRequest` and keeps the exposure]** → that is their explicit choice. The option godoc states what it gives up, per library-design rule 4.
- **[A future built-in endpoint that is not listed by `Chain.Endpoints()`]** → it would refuse references. This is caught by the existing rule that every endpoint is declared, and by a test that walks every listed endpoint with a reference.

## Migration Plan

1. Land `request-matchers`, then this change, in one release (the next minor). Record it under the release's **BREAKING** notes in `CHANGELOG.md`.
2. Consumers who send session references to their own routes add `httpsec.WithSessionBearerRequests(<matcher for those routes>)` to `EnableSessionBearer`.
3. Rollback: `WithSessionBearerRequests(httpsec.AnyRequest)` restores the old behaviour without downgrading.

## References

### Researched (accessed 2026-12-02)

- **D1–D3: restricting where a credential is accepted.**
  - [RFC 6750 §5, Bearer Token Usage: Security Considerations](https://www.rfc-editor.org/rfc/rfc6750#section-5): token redirect and audience restriction, "scoping their use to the intended relying party".
  - [RFC 9700 §2.3, OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700#section-2.3): the privileges of an access token "SHOULD be restricted to the minimum required", and audience-restricted.
- **D5: why the cookie mode stays as it is.** [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): session identifiers exchanged through cookies; exposure of identifiers outside cookies.

### Primary documentation

- **D1, D4: how the matcher reads the path.** The design of `request-matchers` (`openspec/changes/request-matchers/design.md`): the `RequestMatcher` type, its built-ins, and path matching on the decoded path.
