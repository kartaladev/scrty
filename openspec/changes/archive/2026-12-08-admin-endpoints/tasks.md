# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Doubles come from `use-mockgen`. PostgreSQL comes from `use-testcontainers`. Each task states how completion is verified.

**Prerequisites.**
- `admin-write-guards` and `nested-endpoint-paths` are archived.
- Every decision in design.md is settled (2026-12-06).

**Scoped verification** (`test-scope.md`; dependents found with `go list`):

- root: `go test -race -count=1 ./admin/... ./httpsec/... ./event/... ./store/sqlstore/... ./authenticate/... ./internal/eventsink/... ./internal/pgschema/... ./oidcprovider/... ./policy/... ./recovery/... ./session/... ./token/signingkey/...`
- nested modules:
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module (needs Docker): `(cd test && go test -race -count=1 . ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... ./crossbackend/... ./httpsecconformance/... ./oidc/... ./timing/... ./cmd/conformanceop/... ./internal/...)`
- `go vet` and `gofmt -l` over the touched packages.

## 1. Service and event changes

- [x] 1.1 Decision E: `Users.Deactivate` of an already inactive user re-runs the configured session and grant revocations and returns their outcome. It writes nothing and emits no event.
  - Red: `TestUsers_DeactivateRepeatRevokes` (table): no revoker; a revoker that succeeds; a revoker that fails, then succeeds; a grant revoker only. The existing "Repeat deactivation revokes nothing" case is updated to the no-revoker row.
  - Verified by `go test -run 'TestUsers_Deactivate' ./admin/`.
- [x] 1.2 Add `admin.WithAuditRequired()`, `admin.WithAuditTimeout(d)` (default 5 s; below one second `ErrConfig`) and the optional `AuditInTx` store port with the D11 signature, on `Users`, `Roles` and `Assignments`. Under the option, before-read, write, after-read and the sink run inside `InAuditedTx`; events are emitted after commit only.
  - Red: `TestAuditRequired` (table, per service): no sink; store without the port; sink fails (rolled back, no event); sink exceeds the timeout (rolled back); sink succeeds (committed, event); sink panics (rolled back, logged); option absent keeps the fail-open rule.
  - Verified by `go test -run TestAuditRequired ./admin/`.
- [x] 1.3 Implement `AuditInTx` in sqlstore through its caller-transaction support, so the guards and last-holder protection run inside the same transaction.
  - Red: conformance cases in `test/admin`, "audit failure undoes the write" and "audit timeout undoes the write", for a user, a role and an assignment write, run through `test/sqlstore`.
  - Verified by `(cd test && go test -race -count=1 -run TestAdminConformance ./sqlstore/...)`.
- [x] 1.4 Carry 1.3 over to pgxstore and gormstore. These are two lanes that can run in parallel.
  - Verified by the same run in `./pgxstore/...` and `./gormstore/...`.
- [x] 1.5 Add `event.Event.Operation` (empty on every other event) and the `AdminAccessDenied` name.
  - Red: `TestEventOperationField` and the `Names` listing test updated.
  - Verified by `go test -run 'TestEventOperationField|TestNames' ./event/`.

## 2. Status rows and problem types

- [x] 2.1 Add the D8 rows to `statusTable`, before the generic rows, with `ErrAdminListThrottled` before `ratelimit.ErrThrottled`. Add the exported `ErrAdminPreconditionRequired`, `ErrAdminFieldRefused`, `ErrAdminMalformed`, `ErrAdminBodyTooLarge`, `ErrAdminMediaType` and `ErrAdminListThrottled`.
  - Red: `TestStatusForAdminErrors` (table), one row per error through `LookupStatus`, including the list budget at 429, not 401.
  - Verified by `go test -run TestStatusForAdminErrors ./httpsec/`.
- [x] 2.2 Add the prblmsec sub-types from both problem-details requirements. `admin-escalation` carries a `rule` member. No type carries an identifier or value.
  - Red: `TestAdminProblemTypes` (table), one row per type, including the `rule` member and the not-found problem without the identifier.
  - Verified by `(cd httpsec/prblmsec && go test -run TestAdminProblemTypes ./...)`.

## 3. The option and construction checks

- [x] 3.1 Add the skeleton:
  - `EnableAdminEndpoints`, `AdminDeps`, the option set (`WithAdminPrefix`, `WithAdminOperation(operationID string, requirement authorize.Requirement)`, `WithAdminTokenScope`, `WithAdminRecency`, `WithAdminBodyLimit`, `WithAdminListLimiter`, `WithoutAdminListLimit`, `WithAdminSessionBearer`, `WithAdminAuditRequired`);
  - the `Endpoint` declarations for D2's table with `MatchTemplate`, the `scrty.admin.*` operation ids, shared paths for `users`, `users/{id}`, `roles`, `roles/{name}` and `users/{id}/roles`, and the `Requires` value (D2);
  - the interceptor at the session-management slot (D1), the `no-store` marker, and registration in `collectEndpoints`.
  - Red: `TestAdminEndpointsListed`: `Chain.Endpoints()` holds every operation id at the D2 paths, under a base path and a consumer prefix, and `New` succeeds (no collision among the admin routes).
  - Verified by `go test -run TestAdminEndpointsListed ./httpsec/`.
- [x] 3.2 Add every D13 refusal.
  - Red: `TestAdminEndpointsConstruction` (table), one row per refusal:
    - CSRF off; headers off; a CSRF exemption matching an admin operation;
    - a missing service; each of the three services over an unguarded store;
    - no session revocation; the provider without grant revocation;
    - `WithAdminOperation` with an unknown operation id, and with a nil requirement;
    - a covering `FromProvider` source with `WithUnboundTokens`;
    - `WithAdminSessionBearer()` without a session-bearer mode, and on a confining chain;
    - no admissible credential;
    - `WithAdminAuditRequired()` over services without `admin.WithAuditRequired()`;
    - an empty scope; a recency or list window below one second; a non-positive body limit; a nil value; both `WithAdminListLimiter` and `WithoutAdminListLimit`;
    - a prefix collision.

    Add one valid row per chain kind, including one with no `EnableAuthorization` (not required) and one with an unbound external source on another prefix (not refused).
  - Verified by `go test -run TestAdminEndpointsConstruction ./httpsec/`.
- [x] 3.3 Pin the slot, and that authorization rules never judge a built-in:
  - a consumer authorization rule over `/admin/**` never judges a built-in admin route (rule denies; the route serves);
  - a session owing a second factor, a password change, an enrolment or a recovery gets the gate's refusal on `GET /admin/users`.
  - Red: `TestAdminRoutesBeforeRules` and `TestAdminRoutesInsideGates` (table).
  - Verified by `go test -run 'TestAdminRoutesBeforeRules|TestAdminRoutesInsideGates' ./httpsec/`.

## 4. Authentication, the super check and the check order

- [x] 4.1 Add the caller gate (D3).
  - Red: `TestAdminCallerGate` (table):
    - cookie session served; provider token (`factor.AccessToken`) served;
    - `FromIssuer` token with a claims mapper setting a super role: 401; `FromIntrospection` with linked users: 401;
    - session-bearer reference and signed session bearer without the opt-in: 401; with it: served;
    - a confining chain with the opt-in rejected at `New` (3.2); a reference on a confining chain without the opt-in: 401;
    - API key, Basic, none: 401.
  - Verified by `go test -run TestAdminCallerGate ./httpsec/`.
- [x] 4.2 Add the token scope and the recency checks.
  - Red: `TestAdminTokenScope` and `TestAdminRecency` (tables): stale cookie write gives 403 `reauthentication-required`; stale token write gives 401 with `max_age`; token without `auth_time` on a write gives 401; reads not judged for recency; consumer window honoured.
  - Verified by `go test -run 'TestAdminTokenScope|TestAdminRecency' ./httpsec/`.
- [x] 4.3 Add the super-role check (D5) on every operation, then the consumer's added requirement with the chain's authorizer published to the context first.
  - Red: `TestAdminSuperOnly` (table):
    - for every operation id, a non-super caller, a caller with no active role and one with a blank role name get 403 `admin-escalation` with rule `super-actor` and emit `AdminAccessDenied`;
    - a dormant super role gets 403; a switched super role is served;
    - an added requirement narrows (403, rule `requirement`); two added requirements on one operation must both pass;
    - an added `HasPrivilege` requirement on a chain with `EnableAuthorization` is judged by the chain's authorizer (served for a super role); without `EnableAuthorization` it refuses;
    - an added requirement returning an outage error answers 500 with no event; one returning `ErrAuthenticationRequired` answers 401.
  - Verified by `go test -run TestAdminSuperOnly ./httpsec/`.
- [x] 4.4 Add the shared request helpers:
  - `If-Match` parsing and strong comparison: 428 for missing or `*`; 400 for malformed or overflowing; a list matches any strong tag; a weak tag never matches;
  - the strict JSON decoder: 422 for unknown, forbidden, duplicated or mistyped fields; 400 for a byte-order mark, a non-object or trailing data; 415 for another media type;
  - the body limit: 413;
  - the list budget, Charge only: 429 with `Retry-After` equal to the window; 503 when the charger cannot decide;
  - `OtherMethodsRefused`: 405;
  - the `force` query parameter: `true` or `false`, else 422.
  - Red: `TestAdminRequestHelpers` (table).
  - Verified by `go test -run TestAdminRequestHelpers ./httpsec/`.
- [x] 4.5 Pin the D4 check order.
  - Red: `TestAdminCheckOrder` (table), one row per adjacent pair the interceptor observes. Each row is a request failing both steps; it asserts the earlier step's answer. Include "super role before body" (403, not 413) and "own record before version" (403).
  - Verified by `go test -run TestAdminCheckOrder ./httpsec/`.

## 5. User routes

- [x] 5.1 Add list: filters, paging, the 422 cases against the service maxima, the budget.
  - Red: `TestAdminUsersList`.
  - Verified by `go test -run TestAdminUsersList ./httpsec/`.
- [x] 5.2 Add create (D6 allowlist), get with `ETag`, and update via PATCH (allowlist, `If-Match`, `ETag` on the 200, the email verification cleared by the service).
  - Red: `TestAdminUsersCreate`, `TestAdminUsersGet`, `TestAdminUsersUpdate` (tables), each holding the spec's scenarios.
  - Verified by `go test -run 'TestAdminUsers(Create|Get|Update)' ./httpsec/`.
- [x] 5.3 Add deactivate and reactivate, and delete that always deactivates first (D10). Cover the retry after a failed revocation for both, and a concurrent write between the delete's two steps (412, user inactive and not deleted, retry with the new `ETag` deletes).
  - Red: `TestAdminUsersLifecycle`.
  - Verified by `go test -run TestAdminUsersLifecycle ./httpsec/`.

## 6. Role and assignment routes

- [x] 6.1 Add the role routes: list with user counts and the budget, create (422 for a name containing `/`), get, PATCH (including the super flag, judged by last-super protection), and delete with `If-Match` and `?force=`.
  - Red: `TestAdminRoles` (table).
  - Verified by `go test -run TestAdminRoles ./httpsec/`.
- [x] 6.2 Add the assignment routes: list, add (dates), remove and primary, each conditional on the user's version and answering the user's `ETag`.
  - Red: `TestAdminAssignments` (table).
  - Verified by `go test -run TestAdminAssignments ./httpsec/`.

## 7. Events and audit

- [x] 7.1 Emit `AdminAccessDenied` on every refusal of who may administer: the super check and the store's `super-actor`, the store's `self`, and an added requirement's denial (`requirement`). `Actor`, `Target` when the route names one, `Cause` = rule, `Operation` = operation id; no username or value.
  - Red: `TestAdminAccessDeniedEvent` (table), one row per rule.
  - Verified by `go test -run TestAdminAccessDeniedEvent ./httpsec/`.
- [x] 7.2 Wire `WithAdminAuditRequired()` to `admin.WithAuditRequired()` on the three services.
  - Red: `TestAdminAuditRequired`: audit failure answers 500 and nothing is written.
  - Verified by `go test -run TestAdminAuditRequired ./httpsec/`.

## 8. Integration on real stores and every adapter

- [x] 8.1 Add the route table on three adapters. Every route's success and main refusals run against sqlstore with guards, through net/http, gin and fiber, and each answer (status, headers including `Cache-Control: no-store`, body) is compared with net/http's. Main refusals: non-super 403, self 403, last super 409, a role demoted between the HTTP check and the write (403), store outage (500), CSRF missing on POST, PATCH and DELETE (403).
  - Red: the suite runs before the routes exist.
  - Verified by `(cd test && go test -race -count=1 -run TestAdminEndpointsAdapters .)`.
- [x] 8.2 Settle the shared limiter factory question (UNREPRODUCED): two chains sharing one rate-limiter factory. Write the test that shows whether per-source counters merge. Record the result in design.md. The example follows it.
  - Verified by `go test -run TestTwoChainsShareLimiterFactory ./httpsec/`. The outcome is recorded either way.

## 9. Documentation

- [x] 9.1 Amend the README and the `admin` package doc from "never as endpoints" to "never without `EnableAdminEndpoints`".
  - Say in the `httpsec` and `admin` docs that only super administrators are served, why, and that `admin-delegation` will add others.
  - Add the `httpsec` godoc for every option, naming its default, including: the token path needs a covering `FromProvider` resource server, has no switched role, and `scrty:admin` should be registered only on first-party clients; the in-memory list budget is per process; `admin.WithAuditTimeout`.
  - Add an `Example` for the default single-chain wiring, and an `Example` for the isolation pattern: own cookie name, TLS, headers, its own limiter factory (D12).
  - Verified by `go test -run Example ./httpsec/ ./admin/` and `go vet ./httpsec/... ./admin/...`.

## 10. Integration

- [x] 10.1 Run the scoped verification in full, then `make check` and `make spec-check`. The main session reads the output.
  - Verified by both passing after the last code edit.

## Workflow follow-up

- Whole-branch review against every requirement in `specs/` before archive.
- Archive before `admin-password-reset-trigger` and `admin-session-view` are applied. Both add routes to this surface.
- After archive and a release, refresh `enumeration-timing-equalization` against main.
