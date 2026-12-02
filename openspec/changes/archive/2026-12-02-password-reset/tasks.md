# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Doubles for `Users`, `SessionEnder`, `GrantRevoker` and `notify.Sender` come from `use-mockgen`. One-time tokens use the in-memory store in unit tests. PostgreSQL comes from `use-testcontainers` in the `test` module. Each task states how completion is verified.

**Scoped verification** (`test-scope.md`). Everything that imports `httpsec`, `test/httpsecconformance` or the new package:

- root: `go test -race -count=1 ./authenticate/passwordreset/... ./httpsec/... ./authenticate/oidc/... ./authenticate/passkey/... ./oidcprovider/... ./policy/... ./store/sqlstore/...`
- nested modules:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module (needs Docker): `(cd test && go test -race -count=1 . ./httpsecconformance/... ./cmd/conformanceop/... ./oidc/... ./crossbackend/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`
- `go vet` and `gofmt -l` over `authenticate/passwordreset` and `httpsec`

## 1. Core construction

- [x] 1.1 Create `authenticate/passwordreset` with:
  - `Deps` and the ports `Users`, `SessionEnder` and `GrantRevoker`, each with a `//go:generate` line;
  - `Check`, `Result`, `ErrInvalidReset` and `ErrInvitationNotAllowed`;
  - the options of D2;
  - `New`, which builds both token managers over `Deps.Tokens`.

  Generate the mocks. Red: `TestNew` (table) expects `ErrConfig` for:
  - each missing dependency;
  - a missing `Sessions` without `WithoutSessionRevocation`;
  - a non-HTTPS origin, or an origin with a path or fragment (loopback `http` is accepted);
  - a blocking sender without `WithSynchronousDelivery`;
  - a non-positive lifetime or limit;
  - a page path that is not absolute.

  A stub accepts every case, so the test fails. Verified by `go test -run TestNew ./authenticate/passwordreset/`.

## 2. Requesting a reset

- [x] 2.1 `Request` (D4). Verified by `TestRequest` (table):
  - an active user: one message whose link is `https://app.example/password-reset/confirm#token=…`, sent to the verified email even when the renderer sets another `To`;
  - unknown, unverified, inactive or deleted, or refused by a consumer check: no message;
  - a loader, token-store or sender failure: logged without the address;
  - the fourth request inside the window: no token;
  - an address in other letter case or with spaces: passed to `LoadByEmail` as given.
- [x] 2.2 Concurrent requests respect the limit. Verified by `TestRequest_ConcurrentIssuanceBounded`: ten goroutines, at most three tokens, run under `-race`.

## 3. Redeeming

- [x] 3.1 `Redeem` in the D3 order. Verified by `TestRedeem` (table):
  - **Success.** A valid reset writes the password conditional on the old hash and returns `Result`.
  - **Refused as `ErrInvalidReset`, token kept, identical errors:**
    - expired, spent, unknown, malformed or magic-link-purpose;
    - a user deactivated after issue;
    - a token older than `PasswordChangedAt`;
    - a token older than `EmailVerifiedAt`;
    - a consumer check refusal.
  - **Policy refusal** (empty password, reused password): `ErrPasswordRejected` with the rule; the same token then redeems.
  - **Dependency failure before the consume** (user-store outage, `ErrHistoryUnavailable` from `Check`): passed through, token kept.
  - **`ErrNotUpdated` from `Update`:** passed through, token spent.
  - **An encoder refusal inside `Change`** (bcrypt with NUL): passed through, token spent.
  - **An ID mismatch after `Update`:** an error and an alert log.
- [x] 3.2 Racing redemptions. Verified by `TestRedeem_RaceOneWinner`: a fake `Users` does a compare-and-swap of the hash; exactly one goroutine wins, and the stored hash matches the winner.
- [x] 3.3 Ending sign-ins and the notice (D5, D8). Verified by `TestRedeem_EndsSignInsAndNotifies` (table):
  - sessions and grants (cause `password_reset`) end on a detached, bounded context;
  - `WithoutSessionRevocation` and `WithoutGrantRevocation` each skip only their own step;
  - a session, grant or notice failure is still a success, logged without identifiers;
  - the default notice has no link and carries the what-to-do text.

## 4. Invitations

- [x] 4.1 `Invite` (D8 of the spec's invitation requirement). Verified by `TestInvite` (table):
  - no password: an invitation with the invitation purpose and a 72 h lifetime;
  - has a password, inactive, no verified email, or refused by a check: `ErrInvitationNotAllowed` with the reason, nothing issued;
  - unknown: `ErrUserNotFound`;
  - a send failure: returned under synchronous delivery, logged otherwise.
- [x] 4.2 Accepting an invitation, and the second invitation. Verified by `TestRedeem_Invitation`:
  - redeeming sets the first password;
  - a second invitation is then `ErrInvalidReset`;
  - a 71-hour-old invitation redeems;
  - a reset token for an invited user also sets the password and closes the invitations.

## 5. Expiry

- [x] 5.1 `ExpiryTasks(r)` returns one task per purpose. Verified by `TestExpiryTasks`: expired tokens are removed and the in-window issuance count is unchanged (fake clock, in-memory store).

## 6. Chain endpoints (`httpsec`)

- [x] 6.1 `EnablePasswordReset` and its options (D8, D6). Verified by `TestEnablePasswordReset_Construction` (table):
  - default and consumer paths, and the base path, in `Chain.Endpoints()`;
  - a collision with form login: `ErrConfig`;
  - enabled twice: `ErrConfig`;
  - an undecided manager on a provider chain: `ErrConfig`;
  - an undecided manager on a chain without the provider: accepted.
- [x] 6.2 The request endpoint. Verified by `TestPasswordReset_RequestEndpoint` (table):
  - known and unknown: an identical 202, empty, with `Cache-Control: no-store`;
  - a form body and a JSON body;
  - a malformed body: 202;
  - above 64 KiB: 413;
  - `GET` passes on;
  - a throttled source: 202 and `Users` not called;
  - a `Host` header of `evil.example` does not change the link;
  - with an automation challenge configured, a failing challenge is refused.
- [x] 6.3 The redeem endpoint. Verified by `TestPasswordReset_RedeemEndpoint` (table):
  - success: 204, no credential, `Referrer-Policy: no-referrer`, the lockout cleared in each attempt store, `AuthnPasswordChange` with `via`, and `credential_changed` raised;
  - an invalid token: 400 `invalid-request`, charged;
  - a token only in the query: 400, unspent;
  - a policy refusal: 422, charged, or not charged when `WithPasswordResetCountRefusals(false)`;
  - a dependency failure: 500, not charged;
  - `ErrNotUpdated`: 409;
  - a throttled source: 400 before any check;
  - form and JSON bodies, where the Content-Type decides which is read;
  - `GET` passes on;
  - a request with no `Authorization` is processed;
  - a sessions-not-ended event on a revocation failure.
- [x] 6.4 Map `ErrInvalidReset` to 400 and `identity.ErrNotUpdated` to 409 in `httpsec/errors.go`, registered in `errors_test.go`. Add password reset to the grant-revoking list in `oidc_provider.go`'s godoc. Verified by `go test -run 'TestErr|TestStatusForError' ./httpsec/`.

## 7. Adapters and end to end

- [x] 7.1 Add ginsec and fibersec parity tests for request and redeem. Verified by the nested modules' scoped runs.
- [x] 7.2 Add `TestPasswordResetEndToEnd` in the `test` module: the sqlstore identity store, the PostgreSQL one-time store, a real `*session.Sessions`, a real provider, a lockout policy and a capturing non-blocking sender. Covered:
  - request, read the link, redeem;
  - the old password refused and the new one accepted;
  - a held account unlocked;
  - the other device's session gone;
  - the refresh token refused;
  - a second redeem refused;
  - the invitation path for a user created without a password.

  Verified by `(cd test && go test -race -count=1 -run PasswordReset .)`.
- [x] 7.3 Add `test/httpsecconformance` scenarios: the uniform request, uniform refusals, the base path. Verified by `(cd test && go test -race -count=1 ./httpsecconformance/...)`.

## 8. Documentation

- [x] 8.1 Write the package godoc for `authenticate/passwordreset`, covering:
  - the flow and its order;
  - the timing residue;
  - the same-policy advice;
  - no auto sign-in;
  - the failures accepted after the consume;
  - the grant decision;
  - the checks hook;
  - the notice residual risk.

  Every option names its default. Add `ExampleNew` and `ExampleResets_Invite`. Verified by `go test -run Example ./authenticate/passwordreset/` and `go vet`.
- [x] 8.2 Write the godoc for `EnablePasswordReset` and its options. Add *Added* entries under `## [Unreleased]` in `CHANGELOG.md`. Add a README section with the page contract: read `#token=`, then POST `token` and `password`. Verified by review against D1–D8.

## 9. Integration

- [x] 9.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [x] 9.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement in both delta specs.
- Archive the change after review.
