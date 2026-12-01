# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Each task states how completion is verified.

**Prerequisite.** `request-matchers` has merged to `main`: `httpsec.RequestMatcher` and its built-ins exist. Work starts on a branch from that `main`.

**Scoped verification** (`test-scope.md`). The packages that import `httpsec`:

- root module:
  - `go test -race -count=1 ./httpsec/... ./authenticate/oidc/... ./authenticate/passkey/... ./oidcprovider/... ./policy/... ./store/sqlstore/...`
- nested modules:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 . ./httpsecconformance/... ./cmd/conformanceop/... ./oidc/...)`
- `go vet ./httpsec/...` and `test -z "$(gofmt -l httpsec)"`

## 1. Reproduce the exposure

- [ ] 1.1 Add `TestSessionBearer_ReferenceIsNotAcceptedOnConsumerRoutes` in `httpsec/session_bearer_test.go`:
  - set-up: a chain with `EnableSessionBearer` and a consumer handler on `/api/v1/vessels`, called with a live session reference;
  - assert: the handler does not run and the response is 401;
  - red: run it on today's code and record the failing output (the handler ran with a principal). If it passes, stop: the premise is wrong, so report and drop the change;
  - verified by: the recorded red output.

## 2. Default confinement to the chain's own endpoints

- [ ] 2.1 Add `ErrSessionReferenceNotAccepted` to `httpsec/errors.go`, with godoc saying it always comes joined with `ErrAuthenticationRequired`. Red test: a stubbed refusal does not match the new sentinel. Verified by `go test -run TestSessionBearer_ReferenceIsNotAcceptedOnConsumerRoutes` asserting `errors.Is` for both sentinels.
- [ ] 2.2 Build the accepted-path predicate from `Chain.Endpoints()` after the chain's options have run (D4):
  - exact paths in a map;
  - segment and subtree endpoints as segment lists;
  - `{name}` segments matching one non-empty segment.

  Verified by a table test `TestSessionBearerAcceptedPaths`, which covers each case below:
  - resume, renewal, signals, sessions list, `DELETE /oauth2/consents/{client}`, sign-out, the MFA and passkey endpoints;
  - a trailing slash, an extra segment, an empty parameter segment;
  - a disabled endpoint (absent);
  - the endpoint's path in different letter case, which follows the chain's own path rule;
  - `HEAD` on a `GET` endpoint.
- [ ] 2.3 Check confinement in `sessionBearer.Intercept`, after the scheme test and before the throttle and the shape check (D3). Verified by a table test `TestSessionBearerConfinement`, which covers:
  - a live, an unknown and a malformed reference to a consumer route, giving identical responses, with no session-store or user-store call (mocks with `Times(0)`);
  - a live reference to a built-in endpoint, which is accepted;
  - a request with no `Authorization`, and one with another scheme, which are unaffected.
- [ ] 2.4 Out-of-scope refusals are never charged or throttled. Verified by `TestSessionBearerConfinement_NotCharged`: 500 out-of-scope requests from one source under a 100-per-minute limiter all get the out-of-scope refusal, and the limiter records no failure.
- [ ] 2.5 The default follows `WithBasePath`. Verified by `TestSessionBearerConfinement_BasePath`: a reference is accepted at `/api/v1/auth/sessions` and refused at `/sessions`.
- [ ] 2.6 A DPoP-bound reference out of scope is refused without checking the proof. Verified by `TestSessionBearerConfinement_DPoP`, which uses a proof verifier that would fail the test if called.
- [ ] 2.7 Coexistence with a resource server. Verified by `TestSessionBearerConfinement_ResourceServer`:
  - a provider access token on `/api/v1/vessels` under a resource-server prefix is accepted;
  - a session reference on the same path is refused as out of scope.

## 3. The consumer override

- [ ] 3.1 Add `WithSessionBearerRequests(matcher RequestMatcher) SessionBearerOption` (D2), with godoc naming the default it replaces and what `AnyRequest` gives up. Red test: the stub ignores its matcher. Verified by a table test `TestWithSessionBearerRequests`, which covers:
  - a prefix matcher: accepted under the prefix, refused elsewhere;
  - `AnyRequest`: accepted on every path;
  - a matcher matching nothing: built-in endpoints are still accepted;
  - the option given twice: the last one wins.
- [ ] 3.2 Construction refuses a missing matcher. Verified by a test in `TestSessionBearerConstruction`: nil and typed-nil matchers fail `New` with an error matching `ErrConfig`.

## 4. The cookie mode stays unconfined

- [ ] 4.1 Add `TestSessionCookie_NotConfined` in `httpsec/session_cookie_test.go`. A live session cookie on the consumer route `/account` authenticates. Red step: invert the implementation temporarily (apply confinement to the cookie path) and confirm the test fails. Verified by the test passing on the real code.

## 5. Adapters, the test module and the conformance scenarios

- [ ] 5.1 Update `httpsec/ginsec/integration_test.go` and `httpsec/fibersec/integration_test.go` (`TestSessionReferenceBearer`):
  - add a case where a consumer route refuses the reference by default;
  - add a case where `WithSessionBearerRequests` accepts it.

  Verified by the nested modules' scoped runs.
- [ ] 5.2 Update the `test` module:
  - `TestSessionBearerGin`, `TestSessionBearerFiber` and their flooded-source variants;
  - the scenarios in `test/httpsecconformance` that send references to consumer routes (`subject_scenarios.go`, `resource_server_scenarios.go`, `basepath_scenarios.go`), plus `test/cmd/conformanceop/op.go`;
  - each one either adds `WithSessionBearerRequests` or asserts the default refusal.

  Verified by `(cd test && go test -race -count=1 . ./httpsecconformance/... ./cmd/conformanceop/...)`.

## 6. Documentation

- [ ] 6.1 Update the godoc of `EnableSessionBearer` and `SessionBearerDeps` to describe the accepted set, the refusal and the override. Verified by `go doc ./httpsec EnableSessionBearer` showing the new text, and by `go vet ./httpsec/...`.
- [ ] 6.2 Add an `ExampleWithSessionBearerRequests` example test. Verified by `go test -run ExampleWithSessionBearerRequests ./httpsec/`.
- [ ] 6.3 Under `## [Unreleased]` in `CHANGELOG.md`, add a **BREAKING** entry: the default confinement, the sentinel, the one-line migration and `AnyRequest` as rollback. Update the session-bearer section of `README.md`. Verified by review against D2 and D3.

## 7. Integration

- [ ] 7.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [ ] 7.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement of `specs/http-security-chain/spec.md`.
- Archive the change after review, then confirm the main `http-security-chain` spec carries the new requirements.
