# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./httpsec/... ./event/... ./authenticate/... ./session/... ./oidcprovider/... ./recovery/... ./policy/... ./admin/... ./token/... ./seal/... ./internal/... ./store/...`
- nested modules:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
  - `(cd authenticate/passkey/webauthn && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 . ./httpsecconformance/... ./crossbackend/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`
- `go vet ./httpsec/... ./event/...` and `gofmt -l`

## 1. Duplicate refused unjudged

- [x] 1.1 Add `TestSessionCookie_DuplicateKeepsVictimCookie`, a table over `__Host-` default and over `__Secure-` with `WithSessionCookieDomain`. Two live cookies of the session name give:
  - 401 matching `ErrDuplicateSessionCookie` and `ErrAuthenticationRequired`;
  - no `Set-Cookie` for the session name;
  - session-store and user-store mocks called `Times(0)`;
  - a limiter mock with `RecordFailure` called `Times(0)`.

  Further rows:
  - three cookies of the name, same as two;
  - one of the two values empty, still a duplicate;
  - a duplicate beside `Authorization`, refused by the cookie guard with no expiry;
  - a cross-site unsafe duplicate, refused by CSRF with no expiry and no charge;
  - a same-origin unsafe duplicate without a CSRF token, refused as a duplicate (401), with no expiry and no charge;
  - a duplicate beside a caller another authenticator already published, refused by the cookie guard with no expiry (review fix).

  Change the existing tests that pin the old behaviour:
  - remove the duplicate row (`session_cookie_test.go:1040`) from `TestSessionCookie_RefusalExpires`, keeping its single-malformed rows;
  - change the two duplicate rows of `TestSessionCookie_Authenticates` (`:377`, `:384`) from `refusedCharged(false)` to refused, uncharged, with no `Set-Cookie`;
  - rename the row at `:1186` ("a source over its allowance leaves two cookies…"), which now stops before the throttle. Red: the new test fails on today's code (the expiry is emitted), as the audit reproduction showed. Verified by `go test -run 'TestSessionCookie_(Duplicate|RefusalExpires)' -count=1 ./httpsec/`.
- [x] 1.2 Add `ErrDuplicateSessionCookie` (D1), registered in the status table and `errors_test.go`. Verified by `go test -run 'TestStatusForErrorCoversEverySentinel' ./httpsec/`.
- [x] 1.3 Add `TestSessionCookie_DuplicateNotCharged`: 500 duplicate requests from one source are all refused as duplicates and none throttled. Verified by the test.

## 2. The event

- [x] 2.1 Add `event.SessionCookieConflict` and emit it (D2):
  - add it to `event.Names()` and the `event` package doc list;
  - add a row to `TestSecurityEvents_Emitted` in `httpsec/events_emitted_test.go`, where the chain emits it; it is not a `reportedElsewhere` entry.

  Red: `TestSessionCookie_DuplicateReportsEvent` expects one event with `ClientIP` and no cookie value. A row with a failing sink asserts the refusal is unchanged. Verified by `go test -run 'Duplicate|SecurityEvents_' ./httpsec/ ./event/...`.

## 3. Adapters

- [x] 3.1 Add a duplicate scenario to `test/httpsecconformance/session_cookie_scenarios.go`, run across net/http, gin and fiber. Verified by `(cd test && go test -race -count=1 ./httpsecconformance/...)`.

## 4. Documentation

- [x] 4.1 Update:
  - the `EnableSessionCookie` godoc, where a duplicate is now refused unjudged and not expired;
  - the `WithSessionCookieDomain` godoc, naming the event, the lockout a planted twin causes (logout included), and the advice to rename the cookie when changing its domain;
  - the `event` package doc;
  - the `CHANGELOG.md` **Security** entry.

  Verified by review against D1–D2.

## 5. Integration

- [ ] 5.1 Run the scoped verification and read its output.
- [ ] 5.2 Final gate: run `make check` and `make spec-check`, and read their output after the last code edit.

## Workflow follow-up

- Run the whole-branch review against the delta spec, then archive.
