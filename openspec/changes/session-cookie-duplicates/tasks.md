# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./httpsec/... ./event/... ./authenticate/... ./session/... ./oidcprovider/... ./recovery/... ./policy/... ./store/sqlstore/...`
- nested modules:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 . ./httpsecconformance/... ./crossbackend/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`
- `go vet ./httpsec/... ./event/...` and `gofmt -l`

## 1. Duplicate refused unjudged

- [ ] 1.1 Add `TestSessionCookie_DuplicateKeepsVictimCookie`, a table over `__Host-` default and over `__Secure-` with `WithSessionCookieDomain`. Two live cookies of the session name give:
  - 401 matching `ErrDuplicateSessionCookie` and `ErrAuthenticationRequired`;
  - no `Set-Cookie` for the session name;
  - session-store and user-store mocks called `Times(0)`;
  - a limiter mock with `RecordFailure` called `Times(0)`.

  Remove the duplicate row from `TestSessionCookie_RefusalExpires`, keeping its single-malformed rows. Red: the new test fails on today's code (the expiry is emitted), as the audit reproduction showed. Verified by `go test -run 'TestSessionCookie_(Duplicate|RefusalExpires)' -count=1 ./httpsec/`.
- [ ] 1.2 Add `ErrDuplicateSessionCookie` (D1), registered in the status table and `errors_test.go`. Verified by `go test -run 'TestErr|TestStatusForError' ./httpsec/`.
- [ ] 1.3 Add `TestSessionCookie_DuplicateNotCharged`: 500 duplicate requests from one source are all refused as duplicates and none throttled. Verified by the test.

## 2. The event

- [ ] 2.1 Add `event.SessionCookieConflict` and emit it (D2). Add it to `reportedElsewhere`/the emitted list in `httpsec/events_emitted_test.go`. Red: `TestSessionCookie_DuplicateReportsEvent` expects one event with the client address and no cookie value. Verified by `go test -run 'Duplicate|EventsEmitted' ./httpsec/ ./event/...`.

## 3. Adapters

- [ ] 3.1 Add a duplicate scenario to `test/httpsecconformance/session_cookie_scenarios.go`, run across net/http, gin and fiber. Verified by `(cd test && go test -race -count=1 ./httpsecconformance/...)`.

## 4. Documentation

- [ ] 4.1 Update:
  - the `EnableSessionCookie` godoc, where a duplicate is now refused unjudged and not expired;
  - the `WithSessionCookieDomain` godoc, naming the event;
  - the `event` package doc;
  - the `CHANGELOG.md` **Security** entry.

  Verified by review against D1–D2.

## 5. Integration

- [ ] 5.1 Run the scoped verification and read its output.
- [ ] 5.2 Final gate: run `make check` and `make spec-check`, and read their output after the last code edit.

## Workflow follow-up

- Run the whole-branch review against the delta spec, then archive.
