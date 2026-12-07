# Design

## Context

See proposal.md for the motivation. Current state on main (`dbbf3d5a`), plus the two prerequisites:

- **Built-ins are interceptors in the chain's fold.**
  - Each one declares its `Endpoint`s, with an operation id (`scrty.<feature>.<op>`, `endpoints.go:206`), a path, a match kind, methods, `OtherMethods` and `Requires`.
  - Each one dispatches by comparing method and path.
  - `checkCollisions` and the inventory see them through `collectEndpoints` (`options.go:810`, `:817`).
  - Authorization rules (slot 900, `chain.go:1180`) run after built-ins have answered, so `appRules` never judge a built-in (unreproduced until the test in task 3.3 pins it).
- **Credentials on the chain.**
  - The cookie session.
  - `EnableResourceServer` with `FromProvider(op, ...SourceOption)`. Its tokens are always key-bound: `FromProvider` refuses `WithUnboundTokens()`, which only `FromIssuer` and `FromIntrospection` sources accept (corrected 2026-12-07 from the code).
  - `EnableSessionBearer`, with `WithSessionBearerRequests` confinement. A confined reference outside the accepted set is refused with `ErrSessionReferenceNotAccepted`, 401 (`session_bearer.go:153`).
  - API keys and Basic publish a caller with no session and no marker.
- **Recency.** `Guards.RequireRecentAuthentication` uses the Guards value's window, 15 minutes by default (`guards.go:70`, `:475`). Re-authentication is opt-in at `/reauth/*`.
- **Errors.**
  - `statusTable` (`errors.go:389`) has no admin rows, so every admin error answers 500, `ErrLastHolder` included.
  - There is no 412 or 428 row.
  - `LookupStatus` is exported. `WithErrorHandler` replaces rendering, but there is no row hook.
  - prblmsec renders unknown rows as `about:blank`.
- **Cookie chains.** They must set `EnableSecurityHeaders` with framing forbidden, or explicitly `WithoutSecurityHeaders`. CSRF can be opted out with `WithoutCSRFProtection`.
- **`admin.Users.setActive`** returns early when nothing changed (`admin/users.go:665`), so a second deactivate revokes nothing. The spec pins that ("Repeat deactivation revokes nothing").
- **Paging.** `UserFilter` pages up to the service's maximum, 500 by default; the offset is capped at 10,000 by default; both are `admin.Users` options. A cursor plus an offset is refused.
- **After the prerequisites:**
  - `admin.GuardReport`, `Users.CheckTarget`, `Users.RevokesSessions/RevokesGrants`, `ErrEscalation`, `LastSuperHolderError` (`admin-write-guards`), whose store refuses every write by a non-super actor;
  - `MatchTemplate` (`nested-endpoint-paths`).
- **Who administers** (decided 2026-12-06): only a principal whose active role is a super role. Installations are run by one governance team; organizations separate data logically and are not tenants. Non-super administrators are deferred to `admin-delegation`.
- **The default authorizer** trusts the principal's `SuperRole` flag (`authorize/privilege.go:142-151`). `authorize` has no requirement that checks the super role alone.

## Goals / Non-Goals

**Goals:**

- One opt-in that serves correct, safe administration routes on every adapter, with nothing else to wire beyond the services and a guarded store.
- Only a super administrator is served, checked at the HTTP layer and again inside the store's transaction.
- Every unsafe wiring fails at `New`.
- Every refusal has a defined status.

**Non-Goals:**

- **Groups, organizations, grants and import routes.** The services exist, and those routes can follow with the same pattern.
- **Non-super administrators** (decided 2026-12-06): per-operation privileges, the target rule and organization scope belong to `admin-delegation`.
- **Machine callers** (choice 7).
- **Admin-set passwords** (decided earlier: a trigger only). That needs a must-change state and is a later change if wanted.
- **A listener API** (decided 2026-12-03). The isolation pattern is documentation and an example.
- **An OpenAPI document.** See Open Questions.

## Decisions

### D1. One option, on the chain it is enabled on

**Choice.**
- `EnableAdminEndpoints(deps AdminDeps, opts ...AdminOption) Option`.
- `AdminDeps{Users *admin.Users; Roles *admin.Roles; Assignments *admin.Assignments}`. All three are required (`ErrConfig` otherwise).
- The routes run on whichever chain carries the option, and that chain's credentials decide authentication (D3).
- By default they share the application's chain, frontend and sign-in (decided 2026-12-03). A second chain on an internal listener stays a documented pattern (D12).
- **Slot:** the admin interceptor runs at the session-management slot (`OrderSessionRenewal - 1`), inside the bearer modes and inside every gate: the second-factor gate (600), the password-change gate (650), and the enrolment and recovery gates. A session that still owes a second factor, a password change, an enrolment or a recovery gets that gate's refusal and never reaches an admin route. The authorization stage at slot 900 never runs for admin routes, because built-ins answer before it, so the gates are the only backstop and the slot is pinned by a test.
- **Caching:** every response under the admin prefix, refusals and any consumer route mounted there included, carries `Cache-Control: no-store`, through the same marker session management registers (`session_management.go:38-42`). Admin responses carry personal data.

**Default:** off. Nothing is served.

**Override:** `WithAdminPrefix(p)` (default `/admin`, under the base path, checked by `checkEndpointPath`).

### D2. Routes

Paths are relative to `<base path>/admin`. Every route is a built-in with an operation id `scrty.admin.<resource>.<op>`. Template routes use `MatchTemplate`.

| Method | Path | Operation id | Recent | Answers |
|---|---|---|---|---|
| GET | `users` | `scrty.admin.users.list` | No | 200; 422 page size or offset above the service's maxima, cursor with offset; 429 |
| POST | `users` | `scrty.admin.users.create` | Yes | 201 + `ETag`; 409 taken; 422 field |
| GET | `users/{id}` | `scrty.admin.users.get` | No | 200 + `ETag` |
| PATCH | `users/{id}` | `scrty.admin.users.update` | Yes | 200 + `ETag`; 412; 428; 422; 403 self |
| POST | `users/{id}/deactivate` | `scrty.admin.users.deactivate` | Yes | 200 + `ETag`; 412; 428; 403 self; 409 last holder; 500 sessions not revoked (D10) |
| POST | `users/{id}/reactivate` | `scrty.admin.users.reactivate` | Yes | 200 + `ETag`; 412; 428; 403 self |
| DELETE | `users/{id}` | `scrty.admin.users.delete` | Yes | 204; 412; 428; 403 self; 409 last holder; 500 sessions not revoked, nothing deleted (D10) |
| GET | `roles` | `scrty.admin.roles.list` | No | 200; 429 |
| POST | `roles` | `scrty.admin.roles.create` | Yes | 201 + `ETag`; 409; 422 (a name containing `/`, D6) |
| GET | `roles/{name}` | `scrty.admin.roles.get` | No | 200 + `ETag` |
| PATCH | `roles/{name}` | `scrty.admin.roles.update` | Yes | 200 + `ETag`; 412; 428; 409 last holder |
| DELETE | `roles/{name}` | `scrty.admin.roles.delete` | Yes | 204; 412; 428; `?force=true` deletes an assigned role; 422 any other `force` value; 409 still assigned or last holder |
| GET | `users/{id}/roles` | `scrty.admin.assignments.list` | No | 200 + `ETag` of the user |
| POST | `users/{id}/roles` | `scrty.admin.assignments.add` | Yes | 201 + `ETag` of the user; 412; 428; 403 self |
| DELETE | `users/{id}/roles/{grantID}` | `scrty.admin.assignments.remove` | Yes | 204; 412; 428; 403 self; 409 |
| POST | `users/{id}/roles/{grantID}/primary` | `scrty.admin.assignments.primary` | Yes | 204; 412; 428; 403 self; 409 |

Every route requires a super administrator (D5); a non-super caller gets 403. There is no count route: the list answers carry what a page picker needs, and `Users.Count` stays a service call.

Supporting rules:
- `PATCH` is new to the chain and is used only for partial updates. Actions are a POST to a named sub-path, as elsewhere in the chain.
- `OtherMethods` is `OtherMethodsRefused` on every admin path, so a wrong method answers 405, never the consumer's handler.
- Every path served by more than one method declares a shared path for its methods: `users`, `users/{id}`, `roles`, `roles/{name}` and `users/{id}/roles`. Otherwise the collision check refuses them as told apart only by method.
- Each admin `Endpoint` declares `Requires` as a session or an access token (the value the implementer adds to the enumeration in `endpoints.go:140-175` if none fits, documented with it).
- Page-size and offset maxima are the `admin.Users` service's own, configurable there (`admin/users_options.go:19-23`), 500 and 10,000 by default.

**Override:** `WithAdminOperation(operationID, requirement)` adds a requirement to one operation (D5).

### D3. Authentication per caller

| Caller | Admitted when | Refused with |
|---|---|---|
| Cookie session | the chain has CSRF protection and framing-forbidding headers (checked at `New`); writes need sign-in within the recency window | 401 none; 403 CSRF; 403 `reauthentication-required` when stale (`errors.go:629`) |
| Provider access token: `FromProvider`, credential kind `factor.AccessToken` | the provider source is not `WithUnboundTokens` (checked at `New`); the token carries scope `scrty:admin` (`WithAdminTokenScope`, never empty); writes need an `auth_time` within the window | 401; 403 `insufficient_scope`; 401 `insufficient_user_authentication` with `max_age`, also when `auth_time` is absent |
| External access token: `FromIssuer`, `FromIntrospection`, credential kind `factor.ExternalAccessToken` | **never**. Its principal, the super flag included, is built from the issuer's claims by the consumer's claims mapper (`resource_strategy.go:100`), and the store backstop trusts the role name, so an issuer that can mint a role name could administer | 401 |
| Session-bearer reference (`EnableSessionBearer`) or signed session bearer (`EnableBearerToken`) | **refused** unless `WithAdminSessionBearer()`; then the super check and session recency apply. On a chain that confines session references (`WithSessionBearerRequests`), every reference is refused on admin routes (decision C) | 401 |
| API key, Basic, anything else | never: a session or a provider access token must be in context | 401 |
| Provider SSO cookie | never; it is not a chain credential | 401 |

**Why the scope:** RFC 9700 2.3 says privileges should be restricted to the minimum required, so a token minted for another API cannot administer even when its user is a super administrator.

**Token-path wiring.**
- A provider token reaches admin routes only where a resource server with a `FromProvider` source covers the admin prefix. Elsewhere it is refused as today (`resource_server.go:731-745`). Without such coverage the token path is simply unavailable; the godoc says so.
- The `WithUnboundTokens` refusal for a `FromProvider` source is the resource server's own, existing check; the admin construction test pins it so a change there cannot silently admit unbound provider tokens. A consumer's issuer or introspection sources may stay unbound, since they never reach admin routes.
- Who may obtain `scrty:admin` is the provider's client registration: only a client whose registered scopes include it can request it (`oidcprovider/client.go:183`). The godoc tells consumers to register it on first-party administration clients only. This is not checked at `New`, because consent and registration live outside the chain.
- The token path cannot use a switched role: its principal's active role is the user's primary grant. The godoc says so.

**Recency window:** `WithAdminRecency(d)`. The default is 15 minutes, the same as the Guards default. A duration below one second is `ErrConfig`, because `max_age` is in whole seconds (`guards.go:470-478`).

### D4. Check order

Every request is judged in this order. The body is not read before step 9.
1. the chain's path canonicalisation, including the `%2F` refusal (400, `nested-endpoint-paths`);
2. method (405);
3. authenticate, including the token scope (401, 403 `insufficient_scope`, D3);
4. the chain's gates (D1);
5. super administrator (403, D5);
6. the consumer's added requirement, if any (403, D5);
7. CSRF on cookie writes (403, existing layer);
8. recency on writes (D3);
9. list budget on list routes (429, D9);
10. body: media type (415), size (413), decoding and field allowlist (400, 422, D6);
11. `If-Match`: missing or `*` (428), malformed (400, D7);
12. inside the store's write: `super-actor` again, then `self` (403);
13. inside the store's write: unknown id (404) and version (412);
14. last-holder and last-super protection (409);
15. write.

Where steps are not judged by the admin interceptor itself (1, 3, 4, 7), the order is the chain's; a test pins each adjacent pair the interceptor can observe. The method check (2) is the admin interceptor's own, so in practice the chain's authentication, gates and CSRF answer a wrong-method request first (clarified 2026-12-07); 405 is answered only to a caller those layers admit.

**Departure from the earlier draft's order, recorded.** The draft put `If-Match` (428 and 412) before escalation. Here the 428 presence check stays at the HTTP layer, before any store call, and the stale-version check happens inside the store's write, after the guard's rules. A self-edit with a stale version therefore answers 403, not 412 ("Order", decided 2026-12-06). Moving the version check ahead of the guard would mean a second read outside the transaction.

The add-on routes (`admin-password-reset-trigger`, `admin-session-view`) state their own order after step 9, through `Users.CheckTarget`.

### D5. Only a super administrator is served; consumers can narrow, never widen (decided 2026-12-06)

**Choice.**
- Every administration operation requires the caller's principal to have an active role whose name is not blank after trimming and whose `SuperRole` flag is set. The check is in `httpsec`, unexported, and reads the principal as the default authorizer does (`authorize/privilege.go:134-151`).
- A caller who fails it answers 403 with `admin.EscalationError{Rule: admin.RuleSuperActor}`, the same error the store backstop returns, so both layers give one status, one problem type (`admin-escalation`) and one event (D11).
- `WithAdminOperation(operationID string, requirement authorize.Requirement)` adds a consumer requirement to one operation, judged after the super check, so it can only narrow: for example, a named super role. An unknown operation id or a nil requirement is `ErrConfig`. Given twice for one operation, both must pass.
  - **The authorizer is published first.** The chain publishes its authorizer to the context only at the authorization stage (slot 900, `authorization.go:171-173`), which built-ins never reach. When the chain has `EnableAuthorization`, the admin interceptor therefore puts the chain's authorizer in the request context before judging an added requirement, so `authorize.HasPrivilege` and its kin work (decided 2026-12-06). Without `EnableAuthorization` such a requirement refuses (`authorize/requirements.go:349-353`), the safe outcome; the godoc says so.
  - A requirement's denial (`authorize.ErrAccessDenied`) answers 403 and emits `AdminAccessDenied` with rule `requirement`. `ErrAuthenticationRequired` answers 401. Any other error is an outage: 500, logged, no event.
- The store judges the actor again (`admin-write-guards` D2), against the role's stored super flag inside the write's transaction. A role demoted in flight is refused there with 403.

**Why super-only:** installations are run by one governance team (decided 2026-12-06). The least-privilege model with per-operation privileges is deferred to `admin-delegation`, which will make this requirement replaceable.

**Why no override can widen:** a non-super caller admitted at the HTTP layer would be refused by the store anyway, so a widening override would be a configuration that silently does not work (library-design rule 4).

**Default:** super only. **Override:** narrowing only, through `WithAdminOperation`.

### D6. Request bodies and field allowlists (choice 2, decided 2026-12-03)

| Route | Accepted fields | Never accepted |
|---|---|---|
| POST `users` | `username`, `name`, `email`, `organization`, `attributes` | `email_verified_at`, `password`, `active`, `version`, `id`, anything unknown |
| PATCH `users/{id}` | `username`, `name`, `email`, `organization`, `attributes` | the same |
| POST `roles`, PATCH `roles/{name}` | `name` (create only), `display_name`, `description`, `labels`, `super_role` | `version`, unknown |
| POST `users/{id}/roles` | `role`, `primary`, `start`, `end` | unknown |

- JSON objects only, with `Content-Type: application/json` (parameters such as `charset=utf-8` allowed). Any other media type answers 415.
- Statuses, fixed:
  - a leading UTF-8 byte-order mark, a body that is not a JSON object, or trailing data after it: 400;
  - an unknown or forbidden field, or a key given twice: 422 naming the field, never its value;
  - a value of the wrong type or out of range: 422 naming the field.
- An email change clears verification unless only letter case changed. This is the existing `admin` rule, relied on and not re-implemented.
- **Role names containing `/`** are refused at create with 422 (decided during the audit, 2026-12-06). `nested-endpoint-paths` refuses `%2F` in a template parameter, so such a role could be created over HTTP but never read, updated or deleted there.
- **Body limit:** `WithAdminBodyLimit(n)`, 64 KiB by default. A body over the limit answers 413. A limit of zero or below is `ErrConfig`.

### D7. Conditional writes

**Choice.**
- Reads and successful writes answer `ETag: "<version>"`, a strong tag of the record's version after the call: users on user routes, the role on role routes, the user on assignment routes.
- `PATCH users/{id}`, the activation actions, `DELETE users/{id}`, the assignment writes (with the user's version) and the role writes (with the role's version) need `If-Match`.
- `If-Match` is compared strongly (RFC 9110 13.1.1, 8.8.3.2):
  - missing, or `*`: 428 (RFC 6585 3), because `*` carries no version;
  - a list of tags: matches when any strong tag in it equals the current version;
  - a weak tag (`W/"3"`) never matches: 412;
  - a tag whose content is not a decimal version, or overflows int64: 400.
- A stale tag answers 412 (RFC 9110 15.5.13), mapped from `admin.ErrStaleUpdate`.

**Why `ErrStaleUpdate` gets 412 here while `identity.ErrNotUpdated` keeps 409:** the admin write carries the caller's `If-Match`, and RFC 9110 names 412 for a failed precondition.

**Accepted leak (L2):** the `ETag` reveals how many times a record changed, only to super administrators.

### D8. Status rows and problem types

**Choice.** New rows in `statusTable`, before the generic rows:

| Error | Status | prblmsec type |
|---|---|---|
| `admin.ErrNotFound` | 404 | `admin-not-found` |
| `admin.ErrEscalation` | 403 | `admin-escalation`, with a `rule` member |
| `admin.ErrLastHolder` | 409 | `admin-last-holder` |
| `admin.ErrStillAssigned` | 409 | `admin-still-assigned` |
| `admin.ErrAlreadyExists` | 409 | `admin-conflict` |
| `admin.ErrStaleUpdate` | 412 | `admin-stale` |
| `ErrAdminPreconditionRequired` | 428 | `admin-precondition-required` |
| `admin.ErrInvalidInput` and `ErrAdminFieldRefused` | 422 | `admin-invalid` |
| `ErrAdminMalformed` (BOM, non-object, trailing data, malformed `If-Match`) | 400 | `admin-malformed` |
| `admin.ErrNoActor` | 401 | `admin-no-actor` |
| `admin.ErrSessionsNotRevoked` | 500 | `admin-sessions-not-revoked` |
| `ErrAdminBodyTooLarge` | 413 | `admin-body-too-large` |
| `ErrAdminMediaType` | 415 | `admin-unsupported-media-type` |
| `ErrAdminListThrottled` | 429 with `Retry-After` | `admin-list-limited` |

- The six request errors are exported `httpsec` sentinels (decided 2026-12-07): `prblmsec` lives in its own module and must recognise them, and so must a consumer's error handler.
- `ErrAdminListThrottled` sits before `ratelimit.ErrThrottled`, which maps to 401 (`errors.go:427`), so a spent admin budget never answers 401.
- `admin.ErrUnknownPrivilege` gets no row: it is reachable only through `Grants`, which no admin route uses.
- Types never name a user or a value. httpsec importing admin creates no import cycle (checked during the re-audit).

**Override:** `WithErrorHandler`, as for every refusal.

### D9. List budget

**Choice.**
- The user and role list routes charge a per-admin budget, keyed by the actor's id: `WithAdminListLimiter(charger ratelimit.Charger, window time.Duration)`. The default is an in-memory limiter of 60 per minute.
- The budget uses `Charge`, never `Refund`, so a burst cannot overshoot.
- Spending it answers 429 with `Retry-After` set to the window. `Charge` reports no remaining time, so the window is the safe upper bound.
- A limiter that cannot decide (`Charge` returns an error, with `exceeded=true`) fails closed: 503, logged, no list.
- The in-memory default counts per process; a deployment with several replicas passes a shared charger. The godoc says so.

**Override:** the option. A nil charger or a window below one second is `ErrConfig`. An explicit `WithoutAdminListLimit()` turns it off and is documented as giving up the bound. Giving both is `ErrConfig`.

### D10. Session revocation and its retry (decision B, decision E)

**Choice.**
- `New` refuses `EnableAdminEndpoints` when `Users.RevokesSessions()` is false.
- `New` also refuses it on a chain with `EnableOIDCProvider` when `Users.RevokesGrants()` is false. `EnablePasswordReset` refuses the same gap today.
- Without these, a deactivated user's sessions or refresh grants keep working (ASVS 5.0 7.4.2).
- **Decision E:** `admin.Users.Deactivate` of a user already inactive re-runs the configured revocations and reports their outcome. It still writes nothing and emits no event. The 500 a failed revocation answers then means what it says: repeating the deactivate retries.
- **`DELETE users/{id}` always deactivates first**, with the given `If-Match` version, whether the user is active or not, and then deletes with the version the deactivation returned. An inactive user's deactivation re-runs the revocations (decision E).
  - A failed revocation in the first step answers 500 and deletes nothing. Repeating the DELETE re-runs the revocation, then deletes.
  - A concurrent write between the two steps makes the delete answer 412. The user is then inactive, revoked and not deleted; the client re-reads and repeats the DELETE with the new `ETag`.
  - A revocation failure after the delete itself commits can only repeat what the first step already did, and is answered 500 with "sessions may live".
  - Two events are emitted, user-archived and user-deleted, when the user was active.

### D11. Events and audit (choice 9)

**Choice.**
- **`AdminAccessDenied`** is emitted on every refusal of who may administer: the HTTP super check and the store's `super-actor` (rule `super-actor`), the store's `self` (rule `self`), and a consumer requirement's denial (rule `requirement`). It names:
  - `Actor`: the principal's id;
  - `Target`: the user's id or the role's name when the route names one, else empty;
  - `Cause`: the rule, a fixed word;
  - `Operation`: the operation id, in a new `event.Event` field `Operation string`, empty on every other event.

  Nothing is written, so the endpoint emits it. It never carries a username, email or value.
- A successful admin write emits the service's existing event, unchanged.
- **`WithAdminAuditRequired()`** makes every admin write fail with 500 when the `admin.AuditSink` returns an error, and changes nothing.
  - It needs the service option `admin.WithAuditRequired()` on `admin.Users`, `admin.Roles` and `admin.Assignments`; `New` refuses the endpoint option when any of the three lacks it.
  - The settled requirement "Before and after values go only to an optional audit port", which says an audit failure never undoes the change, is modified: unless the consumer requires audit.
  - **The port.** An optional store port:

    ```go
    type AuditInTx interface {
        // InAuditedTx runs fn inside one READ COMMITTED transaction of the
        // store. Every store call fn makes with the ctx it is given joins that
        // transaction. A non-nil error from fn rolls it back and is returned.
        InAuditedTx(ctx context.Context, fn func(ctx context.Context) error) error
    }
    ```

    Under `WithAuditRequired`, a service runs its before-read, write, after-read and the audit sink inside `fn`; the guards and last-holder protection run inside the same transaction, as they do for a caller's transaction. Events are emitted only after commit. A store without the port makes `admin.WithAuditRequired()` fail construction. The three shipped stores implement it through their existing caller-transaction support.
  - **Bound.** The sink is called while row and advisory locks are held, under a timeout: `admin.WithAuditTimeout(d)`, 5 seconds by default, below one second `ErrConfig`. A request context with no deadline would otherwise hold the locks indefinitely. A timeout is an audit failure: rolled back, 500.
  - The event sink returns nothing, so it cannot fail a write. Only `AuditSink` is covered.

**Default:** events on and audit fail-open. This is the existing rule, logged.

### D12. The isolation pattern (documented, not an API)

**Choice.** The package doc and an `Example` show a second chain carrying `EnableAdminEndpoints`, mounted by the consumer on an internal listener. That chain:
- serves TLS, because the `__Host-` `Secure` cookie is never sent over plain HTTP;
- signs admins in under its own cookie name (`WithSessionCookieName`), because ports do not separate cookies on one host;
- sets framing-forbidding security headers.

Authorization runs either way. There is no trusted-network bypass (ASVS 5.0 8.4.2).

**Accepted, unverified (shared limiter factory):** two chains sharing one rate-limiter factory may merge per-source counters, because the namespaces are fixed. The example therefore gives each chain its own factory until a test settles it. A task here writes that test.

### D13. Construction refusals (`ErrConfig` at `New`)

`New` refuses the chain when any of these holds:
- A cookie chain without CSRF protection or security headers, the explicit `WithoutCSRFProtection` and `WithoutSecurityHeaders` opt-outs included.
- A `WithCSRFExemption` whose method and pattern match any admin operation.
- Any `AdminDeps` service missing.
- `Users` without session revocation, or without grant revocation beside the provider (D10).
- Any of the three services over a store that does not report write guards on (`Guards().Enabled`, `admin-write-guards` D6). `admin.NewUsers` already refuses a guarded store that cannot check a target.
- `WithAdminOperation` naming an unknown operation id, or with a nil requirement (D5).
- A `FromProvider` source covering the admin prefix with `WithUnboundTokens` (D3); already refused by `FromProvider` itself, and pinned here.
- A resource server whose `FromProvider` source covers only part of the admin prefix does not count as an admissible credential (decided 2026-12-07).
- `WithAdminSessionBearer()` without `EnableSessionBearer` or `EnableBearerToken`, or on a chain that confines session references (decision C). A chain cannot carry both bearer modes (the chain refuses `EnableSessionBearer` beside `EnableBearerToken`), so a confining chain never has a signed bearer the opt-in could admit; such a chain uses cookies or provider tokens for administration (corrected 2026-12-07).
- A `WithCSRFExemption` whose path, once percent-decoded segment by segment, meets an admin route: the fixed admin routes match the decoded path (and the router a consumer puts behind the chain may decode as well), so an exemption spelled with escapes (`/admin/%75sers`) is refused like the plain spelling (decided 2026-12-07, after a reproduced bypass).
- A chain with no admissible admin credential: neither a cookie session nor a `FromProvider` resource server covering the prefix, nor an admitted session bearer.
- `WithAdminAuditRequired()` over services built without `admin.WithAuditRequired()`.
- `WithAdminTokenScope("")` or a value that is not a single RFC 6749 scope token, a recency or list window below one second, a non-positive body limit, a nil value given to an option (a nil charger or requirement; a nil `AdminOption` itself is skipped, as every option list of the package does), or both `WithAdminListLimiter` and `WithoutAdminListLimit`.
- An admin path colliding with another of the chain's endpoints. Consumer routes are not seen by this check.

## Decided

Decided 2026-12-06, each as recommended unless stated:
- **Super-only administration** (D5): replaces per-operation privileges. Non-super administrators are deferred to `admin-delegation`.
- **`WithAdminOperation` adds, never replaces** (D5).
- **Choice 6:** provider tokens must be key-bound (a `WithUnboundTokens` source is refused); session bearers need `WithAdminSessionBearer()` (D3).
- **Choice 7:** no machine callers in this change.
- **Choice 8:** the isolation pattern uses its own cookie name and TLS (D12).
- **Choice 9:** `AdminAccessDenied`, and the opt-in `WithAdminAuditRequired()` (D11).
- **Decision B:** grant revocation is required beside the provider (D10).
- **Decision C:** on a chain that confines session references, a reference never reaches an admin route (401). The admin routes are built-ins, so confinement would otherwise admit them automatically, and the consumer cannot remove a built-in from the confined set (`httpsec/session_bearer_confine.go:140-147`): enabling admin endpoints would silently widen every existing confinement.
- **Decision E:** deactivating an inactive user re-runs revocations; DELETE deactivates first (D10).
- **Order:** a self-edit with a stale version answers 403 (D4).
- **Added requirements see the chain's authorizer** (D5).

Decided while folding the adversarial audit (2026-12-06), each the safe default, open to the user's override:
- External access tokens never reach admin routes (D3).
- The signed session bearer is treated as a session bearer: refused unless `WithAdminSessionBearer()` (D3).
- The admin slot is inside every gate (D1); every admin response is `no-store` (D1).
- No count route (D2); role names containing `/` are refused at create (D6).
- A CSRF exemption matching an admin operation is refused (D13).
- The audit sink under `WithAdminAuditRequired` is bounded by a 5 s default timeout (D11).
- `DELETE` always deactivates first (D10).
- A list limiter that cannot decide fails closed with 503 (D9).

Decided during implementation (2026-12-07), each the safe default:
- **The admin request errors are exported** (D8): `ErrAdminPreconditionRequired`, `ErrAdminFieldRefused`, `ErrAdminMalformed`, `ErrAdminBodyTooLarge`, `ErrAdminMediaType` and `ErrAdminListThrottled`, not unexported as first drafted. `prblmsec` is a separate module and must recognise them to pick a problem type. A consumer's `WithErrorHandler` needs `errors.Is` on them too.
- **Audit names** (D11): the option type is `admin.RequiredAuditOption`, the failure is `admin.ErrAuditFailed` (500), and the event name is `scrty_admin_access_denied`.
- **The audit timeout is a hard bound** (D11): the sink runs on its own goroutine and the call stops waiting at the timeout, so a sink that ignores its context cannot hold the transaction's locks. Waiting for it instead would hold the request, its connection and its locks for as long as the sink hangs, which is the outcome D11's bound exists to prevent. The cost is one goroutine per hung delivery (Go's context guidance: a callee that ignores cancellation can only be abandoned, not stopped; [pkg.go.dev/context](https://pkg.go.dev/context)).
- **`AuditInTx` inside a caller's transaction** (D11): the shipped stores join the caller's transaction and run `fn` under a savepoint, as their other writes do, so an audit failure undoes the write while the caller keeps the commit. A store configured with a consumer transaction resolver that reports no transaction refuses with a store error (`sqlstore.ErrNoAuditTransaction` and its pgx and gorm equivalents) and runs nothing: a transaction the store began itself would be invisible to that store's resolver, so the write would run outside it.
- **`admin.ErrAuditFailed` never wraps the sink's error** (D11): the fail-open path already keeps the sink's text out of logs, because it may repeat the change's values.
- **`admin.WithAuditTimeout` without `admin.WithAuditRequired`** is `ErrConfig`, as a meaningless wiring (library-design rule 6). So is giving the timeout twice, or `WithAuditRequired` without an `AuditSink`.

Decided earlier:
- **Decision 2 (2026-12-03):** same chain by default; the isolation pattern stays documented.
- **Choice 2 (2026-12-03):** the allowlist and no `email_verified_at`.
- **Admin sessions are view only (2026-12-03):** this lives in `admin-session-view`.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Unauthenticated, API key or Basic caller | Handled, tested | 401 |
| External access token (`FromIssuer`, `FromIntrospection`), even with a claims-mapped super role | Handled, tested (D3) | 401 |
| Session reference on a confining chain | Handled, tested (decision C) | 401 |
| Session bearer or signed session bearer without the opt-in | Handled, tested | 401 |
| Session owing a second factor, a password change, an enrolment or a recovery | Handled, tested (D1 slot) | The gate's refusal |
| Token without `scrty:admin` | Handled, tested | 403 `insufficient_scope` |
| Stale cookie sign-in on a write | Handled, tested | 403 `reauthentication-required` |
| Stale or missing `auth_time` on a token write | Handled, tested | 401 `insufficient_user_authentication` with `max_age` |
| Caller whose active role is not super, has none, or has a blank name | Handled, tested; `AdminAccessDenied` emitted | 403 `admin-escalation` |
| Consumer's added requirement denies | Handled, tested; `AdminAccessDenied` emitted | 403 |
| Consumer's added requirement returns an outage error | Handled, tested (D5) | 500; logged; no event |
| Added `HasPrivilege` requirement on a chain with `EnableAuthorization` | Handled, tested (authorizer published, D5) | Judged as written |
| Added requirement needing the authorizer on a chain without `EnableAuthorization` | Accepted, documented (D5) | 403: the requirement refuses |
| Role demoted after the HTTP check, before the write | Handled by the store (`admin-write-guards` D2); tested in the route table | 403; nothing written |
| CSRF token missing on a cookie write (POST, PATCH, DELETE) | Handled, tested (existing layer, each method) | 403 |
| An origin the consumer trusts for CSRF (`WithCSRFTrustedOrigins`, or a CORS origin trusted for CSRF by default) sends a cookie write to an admin route | Accepted, documented (decided 2026-12-07): the consumer's trust statement covers every cookie write on the chain, admin included (library-design rule 5); a consumer who wants a narrower admin surface uses the isolation pattern (D12) | Admitted, then judged by every other admin check |
| CSRF exemption covering an admin operation | Handled, tested (D13) | `ErrConfig` at `New` |
| Unknown id | Handled, tested | 404 |
| Super administrator edits themselves | Handled, tested (`self`); `AdminAccessDenied` emitted | 403 |
| `If-Match` missing or `*` | Handled, tested | 428 |
| Stale or weak `If-Match` | Handled, tested | 412; nothing written |
| Malformed or overflowing `If-Match` | Handled, tested | 400 |
| Byte-order mark, non-object body, trailing data | Handled, tested | 400 |
| Unknown, forbidden or duplicated field, wrong type | Handled, tested | 422 naming the field |
| Media type other than JSON | Handled, tested | 415 |
| Body over the limit | Handled, tested | 413 |
| Role name containing `/` at create | Handled, tested (D6) | 422 |
| `force` other than `true` or `false` | Handled, tested | 422 |
| Page size or offset above the service maxima, cursor with offset | Handled, tested | 422 |
| List budget spent | Handled, tested (Charge only) | 429 with `Retry-After` = window |
| List limiter cannot decide | Handled, tested (D9) | 503; logged |
| In-memory list budget across replicas | Accepted, documented (D9) | Budget per process |
| Wrong method on an admin path | Handled, tested (`OtherMethodsRefused`) | 405 |
| Encoded slash inside `{id}` | Handled by `nested-endpoint-paths` | 400 |
| Last holder or last super-role holder removed | Handled (`admin-write-guards` D4) | 409 |
| Revocation fails after deactivate | Handled, tested (decision E) | 500 naming sessions-not-revoked; repeating the deactivate retries |
| Revocation fails in DELETE's deactivate step | Handled, tested (decision E) | 500; nothing deleted; repeating the DELETE retries |
| Concurrent write between DELETE's two steps | Handled, tested (D10) | 412; user inactive, revoked, not deleted; retry with the new `ETag` |
| Revocation fails after the delete commits, although the deactivate step revoked | Accepted, documented | 500; the problem says sessions may live |
| Audit sink fails | Accepted by default (logged); handled under `WithAdminAuditRequired`, inside the transaction | 2xx and a log record; or 500 and nothing written |
| Audit sink slow or hanging under `WithAdminAuditRequired` | Handled, tested: `admin.WithAuditTimeout`, 5 s default (D11) | 500 at the timeout; nothing written |
| Audit sink ignores its context and does not return, under `WithAdminAuditRequired` | Handled, tested (decided 2026-12-07): the sink runs on its own goroutine; at the timeout the call stops waiting, the transaction rolls back and its locks are released. The sink goroutine lives on, with a cancelled context, until it returns; its panic is recovered | 500 at the timeout; nothing written. Accepted: one goroutine per hung delivery while the sink stays hung, and a late sink may record a change that was rolled back |
| A late audit sink that detaches its context (`context.WithoutCancel`) and writes through the store, when the admin call ran inside a caller's transaction | Accepted, documented (`admin.WithAuditRequired` godoc): the store rolled back only the savepoint, and the caller's transaction is still open; a sink that discards the cancellation it was given is outside the bound's guarantee | Its record may commit with the caller's transaction although the change was undone |
| Under required audit: the request context already ended before delivery; a sink that calls `runtime.Goexit`; a log handler that panics or is slow while a sink panic is logged | Handled, tested: the sink is not started on an ended context; a Goexit is answered at once with a fixed cause; the answer is sent before the panic is logged, and a panicking log handler is recovered there (the one deliberate swallow: nobody is left to hand it to) | 500 and nothing written; a handler panic during that log goes unrecorded (accepted). Accepted too: a sink calling `panic(nil)` in a program that sets `GODEBUG=panicnil=1` is reported as having exited, not panicked, and is not logged; the call is still refused |
| Audit sink's error text | Handled, tested (decided 2026-12-07): `admin.ErrAuditFailed` carries a fixed cause (failed, timed out, panicked), never the sink's error text, which may repeat the change's values; a sink error matching another admin sentinel therefore never changes the status | 500 |
| Expensive steps inside the audited transaction (`SetPassword` hashing; a failed after-read on assignments) | Accepted: under the option the whole service call is one transaction, so a connection is held during hashing; a failed after-read inside PostgreSQL usually fails the commit | Slower writes under the option; or 500 and nothing written |
| Rollback of the audited transaction fails after `fn` failed | Accepted, as the stores' other transactions do: the caller gets `fn`'s own error, and the driver discards a connection whose rollback failed, so the server rolls back when it closes | 500 for the original cause; nothing written |
| Event sink panics | Handled (existing recovery) | 2xx; logged |
| Store outage | Handled, tested | 500; nothing written |
| Unsafe or contradictory wiring (D13) | Handled, tested, one case per refusal | `ErrConfig` at `New` |
| Third-party client obtains `scrty:admin` | Accepted, documented (D3): the provider's client registration decides | A super administrator's consent to that client grants it |
| Two chains sharing a rate-limiter factory | Pending test (UNREPRODUCED, task 8.2); the example avoids it | Possibly merged counters |
| Admin route inside a consumer's transaction | Accepted: routes never run inside one | — |
| Authorization rules see a built-in admin path | Handled, tested: rules run after built-ins (pinned here) | Rules never judge admin routes |
| A cached admin response | Handled, tested (`no-store`, D1) | Never stored by a shared cache |
| The same request through gin and fiber | Handled, tested: the integration suite runs the route table on all three adapters | Identical answers |

## Risks / Trade-offs

- **[A versioned REST contract to keep after a tag]** → Operation ids, paths, fields and statuses are pinned by tests. Changes follow the release policy.
- **[Every administrator holds full power]** → Accepted for installations run by one governance team (decided 2026-12-06). Recency on writes, key-bound tokens, refusal events and the opt-in fail-closed audit narrow what a stolen administrator session does unnoticed. `admin-delegation` will offer least privilege.
- **[A large surface in one change]** → Groups, organizations, grants and import routes are left out. The reset trigger and session view are separate changes.
- **[`httpsec` now imports `admin`]** → The import is one way and was checked for cycles. Consumers not using the endpoints pay only the package import.

## Migration Plan

1. Release after both prerequisites, in a minor. The change is opt-in.
2. Adoption:
   - enable the store's write guards, session revocation, and grant revocation when the provider runs;
   - give administrators a super role;
   - call `EnableAdminEndpoints`.
3. Release notes: the spec amendment to "never without `EnableAdminEndpoints`", and the deactivate retry behaviour (decision E).
4. Rollback: remove the option. No stored state changes.

## Open Questions

Deferrable. None of them changes the specs or tasks:
- **OpenAPI.** Should the admin endpoints join the OpenAPI document planned in `ui-react`?
- **Delegated administration.** Non-super administrators with per-operation privileges, the target rule, organization scope and a tenancy hook: `admin-delegation`.

## References

### Researched (accessed 2026-12-02)

- **D3 (browser cookie with CSRF):** [RFC 10017, OAuth 2.0 for Browser-Based Applications](https://www.rfc-editor.org/rfc/rfc10017.html), 6.1.3-6.1.4. [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).
- **D3 (sender-constrained tokens, minimum scope):** [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), 2.2.1 and 2.3.
- **D3 (bearer tokens bounded by scopes):** [Auth0 Management API](https://auth0.com/docs/api/management/v2).
- **D6 (field allowlists):**
  - [OWASP API Security Top 10 2023, API3 BOPLA](https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization);
  - [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html);
  - [OWASP ASVS 5.0 V8](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x17-V8-Authorization.md) 8.2.3.
- **D10 (sessions end when an account is disabled):** [OWASP ASVS 5.0 V7](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x16-V7-Session-Management.md) 7.4.2 (L1) and 7.4.5 (L2).
- **D12 (network location is not enough; how products isolate admin APIs):**
  - [OWASP ASVS 5.0 V8](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x17-V8-Authorization.md) 8.4.2 (L3);
  - [Ory Kratos production guide](https://www.ory.com/docs/kratos/guides/production);
  - [Ory Hydra production guide](https://www.ory.com/docs/hydra/self-hosted/production);
  - [Keycloak management interface](https://www.keycloak.org/server/management-interface);
  - [Keycloak hostname](https://www.keycloak.org/server/hostname).
- **D5 (administrative functions restricted to an administrative role, deny by default):** [OWASP API Security Top 10 2023, API5 Broken Function Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization). Super-only meets it; the least-privilege refinement is deferred to `admin-delegation`.
- **D2 (how products shape admin user, session and password endpoints):** [Keycloak REST API](https://www.keycloak.org/docs-api/latest/rest-api/openapi.json); [Ory Kratos API](https://raw.githubusercontent.com/ory/kratos/master/spec/api.json).

### Researched (accessed 2026-12-07)

- **D11 (the audit timeout as a hard bound):** [Go `context` package](https://pkg.go.dev/context): cancellation is advisory, so a callee that ignores its context can only be stopped waiting for, not stopped.

### Primary documentation

- **D13 (scope token syntax):** [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html) 3.3, `scope-token`.
- **D7:** [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html): ETag 8.8.3, If-Match 13.1.1, 412 at 15.5.13. [RFC 6585](https://www.rfc-editor.org/rfc/rfc6585.html): 428, section 3.
- **D4, D5, D13:** reasoned from scrty's own settled specs (`http-security-chain`, `http-error-propagation`, `authorization`, `resource-server`, `reauthentication`) and the re-audit's code reading. The established design had no admin endpoints, so every decision here is new design, not a departure.
