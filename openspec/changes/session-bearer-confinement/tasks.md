# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Each task states how completion is verified.

**Prerequisite.** `request-matchers` has merged to `main`: `httpsec.RequestMatcher`, `AnyRequest()`, `Not()` and `RequestWithPathPrefix` exist.

**Reproduction.** The exposure is already pinned. `go test -run 'TestSessionBearer$/a_live_reference_authenticates' ./httpsec/` passes on `main`: a live reference authenticates on the consumer route `GET /orders`. The red steps below are those of the new, opt-in behaviour.

**Scoped verification** (`test-scope.md`). Everything that imports `httpsec`, or `test/httpsecconformance`:

- root:
  - `go test -race -count=1 ./httpsec/... ./authenticate/oidc/... ./authenticate/passkey/... ./oidcprovider/... ./policy/... ./store/sqlstore/...`
- nested modules:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module, which needs Docker:
  - `(cd test && go test -race -count=1 . ./httpsecconformance/... ./cmd/conformanceop/... ./oidc/... ./crossbackend/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`
- `go vet ./httpsec/...` and `test -z "$(gofmt -l httpsec)"`

## 1. The sentinel and the accepted-request predicate

- [x] 1.1 Add `ErrSessionReferenceNotAccepted`, declared as wrapping `ErrAuthenticationRequired` (D4). Add its status entry, and register it in `httpsec/errors_test.go`'s table of exported errors.
  - Red: the registered-errors test fails for the unregistered sentinel, then the status test fails while the entry is missing.
  - Verified by: `go test -run 'TestErr|TestStatusForError' ./httpsec/`.
- [x] 1.2 Build the predicate from `Chain.Endpoints()` during wiring (D3). Its test is `TestSessionBearerAcceptedRequests`, a table in an `_internal_test.go` file because the builder is unexported. Each row gives a method and path and the expected result:
  - `POST /oauth2/authorize/resume` → true;
  - `GET /oauth2/consents` → true;
  - `DELETE /oauth2/consents/web-app` → true;
  - `DELETE /oauth2/consents/` (empty parameter) → false;
  - `DELETE /oauth2/consents/a/b` → false;
  - `POST /session/renewal` → true;
  - `GET /session/signals` → true;
  - `HEAD /session/signals` → true (the stream answers other methods with 405 itself);
  - `HEAD /sessions` → false (session management passes other methods through);
  - `PUT /session/signals` → true (the stream answers 405);
  - `PUT /sessions` → false;
  - `GET /sign-in/password` → false (a pass-through method);
  - `//sessions` → false;
  - `/sessions` with session management disabled → false;
  - `GET /api/v1/auth/sessions` under base path `/api/v1/auth` → true, and `/sessions` there → false;
  - a chain with no session endpoints → false everywhere, and construction succeeds.

  Verified by: the test passing.

## 2. The option and the check

- [x] 2.1 Add `WithSessionBearerRequests(matcher RequestMatcher) SessionBearerOption` (D2). A nil matcher fails `New` with `ErrConfig`, the last option wins, and the matcher is never called during construction. Add the check in `Intercept` after the scheme test and before the throttle (D4). Verified by the table test `TestSessionBearerConfinement`:
  - **no option**, a live reference to `GET /api/v1/vessels`: authenticated (the default is unchanged);
  - **`AnyRequest().Not()`**:
    - a resume is authenticated;
    - a live, an unknown and a malformed reference to `/api/v1/vessels` each get an identical 401 matching `ErrSessionReferenceNotAccepted`, with the session-store and user-store mocks at `Times(0)`;
  - **`RequestWithPathPrefix("/api/v1")`**: `/api/v1/vessels` authenticated, `/internal/jobs` refused;
  - **unaffected requests**: no `Authorization`, and a `Basic` scheme;
  - **a lower-case `bearer`** scheme outside the accepted requests: refused;
  - **a nil matcher**: `ErrConfig`;
  - **a counting matcher**: count 0 after `New`.
- [x] 2.2 Confinement refusals are never charged, and are logged. Verified by `TestSessionBearerConfinement_NotChargedAndLogged`:
  - 500 out-of-scope requests under a limiter mock expecting `RecordFailure` `Times(0)` all get the out-of-scope refusal, none throttled;
  - a captured sampled log records `session-reference-not-accepted` without the reference value.
- [x] 2.3 DPoP and the resource server. Verified by `TestSessionBearerConfinement_DPoPAndResourceServer`:
  - a DPoP-bound reference out of scope is refused, with a proof verifier that fails the test if called;
  - a provider access token under a resource-server prefix is accepted while a reference on the same path is refused.

## 3. The cookie mode stays unconfined

- [x] 3.1 Add `TestSessionCookie_NotConfined`: a live session cookie on `/account` authenticates.
  - Red: inside the test, temporarily run the confinement predicate on the cookie path and confirm the assertion fails, then remove that line. No production file is edited for the red step.
  - Verified by: the test passing.

## 4. Adapters and the conformance scenarios

- [x] 4.1 Add a confined case to `TestSessionReferenceBearer` in `httpsec/ginsec/integration_test.go` and `httpsec/fibersec/integration_test.go`:
  - a consumer route is refused;
  - an admitted route is accepted;
  - a built-in endpoint (session management's `GET /sessions`) is accepted.

  The provider's resume endpoint is covered in `httpsec` (task 2.1), not at the adapter level: the
  adapter suites have no OpenID Provider fixture. Verified by the nested modules' scoped runs.
- [x] 4.2 Add one scenario in `test/httpsecconformance` (`session_bearer_confinement_scenarios.go`): confined to built-ins, under a base path, across adapters. Verified by `(cd test && go test -race -count=1 ./httpsecconformance/...)`.

## 5. Documentation

- [x] 5.1 Update the godoc of `EnableSessionBearer` and `WithSessionBearerRequests`. It must say:
  - when to confine (references handed to page scripts);
  - the accepted set, including path and method;
  - that the refusal is not charged;
  - that built-ins cannot be narrowed;
  - the DPoP mitigation;
  - `SwitchActiveRole` routes.

  Add the confinement paragraph to `httpsec/doc.go` and an `ExampleWithSessionBearerRequests` with `// Output:`. Verified by `go test -run ExampleWithSessionBearerRequests ./httpsec/` and `go vet ./httpsec/...`.
- [x] 5.2 Add an *Added* entry under `## [Unreleased]` in `CHANGELOG.md`, and a README paragraph. Verified by review against D1–D7.

## 6. Integration

- [x] 6.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [x] 6.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement of `specs/http-security-chain/spec.md`.
- Archive the change after review.
