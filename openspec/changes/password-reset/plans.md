# Password Reset Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** add password reset and invitations:
- a core manager, `authenticate/passwordreset`;
- two chain endpoints, `httpsec.EnablePasswordReset`.

**Architecture:**
- **The core manager** composes existing parts:
  - two purpose-bound `onetime.Tokens`;
  - the identity loaders and conditional `Update`;
  - `password.Policy`;
  - `notify.Sender`;
  - a session ender and an optional grant revoker.
- **Confirmation order:** check, resolve, refuse, consume, write.
- **The chain layer** owns parsing, the source guards, the status mapping and response headers. It wires the chain's provider as the grant revoker.

**Tech Stack:** Go 1.27, `token/onetime` (in-memory store in unit tests, PostgreSQL in `test`), `notify` (`QueuedSender`), typed mockgen mocks, the `table-test` form, testcontainers in the `test` module.

**Spec:**
- `openspec/changes/password-reset/specs/password-reset/spec.md`
- `openspec/changes/password-reset/specs/http-security-chain/spec.md`
- `openspec/changes/password-reset/design.md`: D1–D10 and the Failure modes table.

## Global Constraints

- **Purposes:**
  - `"password-reset"`, TTL 30 min, issuance 3 per subject per 1 h window;
  - `"password-invitation"`, TTL 72 h, no issuance limit by default.
- **Request guard:** flow `password-reset-request`, 10 per hour per source. **Confirm guard:** flow `password-reset-confirm`, 10 per 15 min per source; it counts `ErrInvalidReset` refusals only.
- **Bodies** are bounded at 64 KiB. The fields are `email`, `token` and `password`, in a form or JSON. The token is never read from the query.
- **Statuses:**
  - request: always 202 with an empty body and `Cache-Control: no-store`;
  - confirm: 204 on success; 400 for `ErrInvalidReset`; 422 for `ErrPasswordRejected`;
  - confirm responses carry `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- **The link** is `ConfirmURL + "#token=" + url.QueryEscape(token)`. `ConfirmURL` is absolute https, http only on loopback, with no fragment.
- **No session is created** on success. Ending sign-ins and sending the notice are detached, bounded, and failures are only logged.
- **Logs** never carry an address, a token, a password or a user ID in a refusal path.
- **Default paths:** `/password-reset` and `/password-reset/confirm`, under the base path, declared `RequiresNothing`.
- **Test-first:** the red step fails on an assertion.
- **Never copy or cite** `.claude/.legacy`.
- **Commits** end with the Co-Authored-By line, and no session link.

## Review Focus

1. **An address submitted with different letter case or surrounding spaces.** Expected: passed to `LoadByEmail` as given, and treated as the store matches. No message for a non-match, and still 202. Covered by a row in Task 2.1.
2. **A password containing NUL, or above the encoder's maximum.** Expected: 422 with the policy's rule, and the token not spent. Covered by a row in Task 3.1.
3. **The same token posted as both a form field and a JSON field.** Expected: the Content-Type decides which is read, and the other is ignored. Covered by a row in Task 6.3.
4. **A reset requested for a user who was invited but never accepted.** Expected: the reset is issued and, once confirmed, sets the password and closes the invitations. Covered by Task 4.2.
5. **A confirm with an empty password.** Expected: 422 (too short), and the token not spent. Covered by a row in Task 3.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 2.1, 2.2, 5.1 | `authenticate/passwordreset/{doc,passwordreset,options,ports,request,expiry}.go`, their tests and mocks | Opus | security-critical verification and refusal logic, written for the first time |
| B (after A) | 3.1–3.3, 4.1, 4.2, 8.1 | `authenticate/passwordreset/{confirm,invite,notify}.go`, their tests and examples | Opus | check-then-consume and race guarantees |
| C (after B) | 6.1–6.4 | `httpsec/password_reset.go`, `httpsec/password_reset_options.go`, `httpsec/password_reset_test.go`, `httpsec/chain.go` (order constant), `httpsec/errors.go`, `httpsec/prblmsec/types.go` | Opus | refusal mapping, guards and endpoint declaration |
| D (after C) | 7.1–7.3, 8.2 | adapter parity tests, `test/password_reset_test.go`, `test/httpsecconformance/password_reset_scenarios.go`, `CHANGELOG.md`, `README.md` | Sonnet | integration tests over a decided API |

Reviewers: Opus for A–C, Sonnet for D. Each dispatch is verified by the main session before the next starts.

---

### Task 1.1: Construction

**Interfaces:**
- Produces:
  - `type Users interface{ identity.UserLoader; identity.EmailLoader; Update(ctx context.Context, username string, opts ...identity.UserOption) (*identity.Details, error) }`
  - `type SessionEnder interface{ DeleteByUser(ctx context.Context, user identity.UserID) error }`
  - `type GrantRevoker interface{ RevokeUserGrants(ctx context.Context, user identity.UserID, cause string) error }`
  - `type Deps struct{ Users Users; Policy *password.Policy; Resets, Invitations *onetime.Tokens; Sender notify.Sender; ConfirmURL string; Sessions SessionEnder }`
  - `func New(deps Deps, opts ...Option) (*Resets, error)`
  - `var ErrInvalidReset = errors.New("passwordreset: invalid or expired reset")`
  - `var ErrInvitationNotAllowed = errors.New("passwordreset: invitation not allowed")`
  - `const PurposeReset = "password-reset"` and `const PurposeInvitation = "password-invitation"`
  - options:
    - `WithSynchronousDelivery()`;
    - `WithoutSignInRevocation()`;
    - `WithGrantRevoker(GrantRevoker)`;
    - `WithIssuanceLimit(n int)`, default 3;
    - `WithInvitationIssuanceLimit(n int)`, default 0, meaning unlimited;
    - `WithResetRenderer(func(link string) notify.Message)`, `WithInvitationRenderer(...)` and `WithChangedNoticeRenderer(func() notify.Message)`;
    - `WithLogger(*slog.Logger)` and `WithClock(clock.Clock)`.
- Requires one read of `token/onetime`: how a manager exposes its purpose. If it does not, `New` checks purpose by issuing nothing and comparing a `Purpose()` accessor added in this task, with its own test.

- [ ] **Step 1: Write `TestNew`** (table), with every row of `tasks.md` 1.1.
- [ ] **Step 2: Run it.** Expected: FAIL (the stub returns a manager for every row).
- [ ] **Step 3: Implement the validation.** Add the `//go:generate mockgen -typed` lines for `Users`, `SessionEnder` and `GrantRevoker`, and generate.
- [ ] **Step 4: Run it.** Expected: PASS.

### Task 2.1: `Request`

**Interfaces:**
- Produces: `func (r *Resets) Request(ctx context.Context, address string)`.

- [ ] **Step 1: Write `TestRequest`** with the rows of `tasks.md` 2.1, plus Review Focus 1. Assert:
  - the message's `To` equals the stored verified email;
  - the body contains `https://app.example/reset-password#token=`;
  - for a non-match, the sender mock sees `Times(0)`;
  - a captured `slog` buffer never contains the submitted address.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement it.** The order is: `LoadByEmail`, then `Active`, then `Resets.IssueWithin(subject = string(details.ID), limit)`, then render, force `To`, then `Sender.Send`.
- [ ] **Step 4: Run it.** Expected: PASS.

### Task 2.2: The issuance bound under concurrency

- [ ] **Step 1: Write `TestRequest_ConcurrentIssuanceBounded`.** Ten goroutines call `Request` for one user. Assert that the in-memory store holds at most 3 unexpired tokens of purpose `password-reset` for that subject.
- [ ] **Step 2: Run** with `-race`. Expected: PASS, since `IssueWithin` is atomic. If not, FAIL, and fix the call.
- [ ] **Step 3: Commit:** `feat(passwordreset): uniform reset requests`.

### Task 3.1: `Confirm`

**Interfaces:**
- Produces: `func (r *Resets) Confirm(ctx context.Context, token, newPassword string) error`.
- Decided here: routing tries `Resets` first. On a purpose or not-found refusal it tries `Invitations`. Both misses give `ErrInvalidReset`. The checks passed to `Redeem` are, in order: load by subject, active, invitation without password, `Policy.Check`. A check's `ErrPasswordRejected` is returned unwrapped; every other check failure becomes `ErrInvalidReset`.

- [ ] **Step 1: Write `TestConfirm`** with the rows of `tasks.md` 3.1, plus Review Focus 2 and 5. Assert:
  - for a refusal before the consume, the same token then succeeds;
  - for a success, the `Users.Update` mock receives `WithUserPasswordIf(oldHash)`, through a matcher over the applied options;
  - `ErrNotUpdated` from `Update`: an error that is not `ErrInvalidReset`, and the token is spent (a second confirm gives `ErrInvalidReset`).
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement it.** After the consume, call `Policy.Change(ctx, details, newPassword, write)`. `write` calls `Users.Update(ctx, details.Username, identity.WithUserPasswordChange(hash, at), identity.WithUserPasswordIf(details.Password))`.
- [ ] **Step 4: Run it.** Expected: PASS.

### Task 3.2: Race

- [ ] **Step 1: Write `TestConfirm_RaceOneWinner`.** Use a fake `Users` with a mutex-guarded compare-and-swap of the hash. Two goroutines call `Confirm` with different passwords. Assert one nil and one `ErrInvalidReset`, and that the stored hash verifies against the winner's password.
- [ ] **Step 2: Run** with `-race`. Expected: PASS.

### Task 3.3: Ending sign-ins and the notice

- [ ] **Step 1: Write `TestConfirm_EndsSignInsAndNotifies`** with the rows of `tasks.md` 3.3. The session and grant mocks assert `ctx.Err() == nil` and that the context has a deadline when the caller's context was cancelled. A captured log asserts that no user ID is logged on failure.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement it** through `internal/detach`, with the same bound as admin revocations.
- [ ] **Step 4: Run it.** Expected: PASS.
- [ ] **Step 5: Commit:** `feat(passwordreset): check-then-consume confirmation`.

### Tasks 4.1–4.2: Invitations

**Interfaces:**
- Produces: `func (r *Resets) Invite(ctx context.Context, user identity.UserID) error`.

- [ ] **Step 1: Write `TestInvite` and `TestConfirm_Invitation`**, with the rows of `tasks.md` 4.1 and 4.2, plus Review Focus 4.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement it.** The steps are:
  - `LoadByUserID`;
  - refuse with `fmt.Errorf("%w: user has a password", ErrInvitationNotAllowed)`, or "inactive", or "no verified email";
  - `Invitations.IssueWithin` (or `Issue` when no limit is set);
  - render, force `To`, send;
  - return the send error only under synchronous delivery.
- [ ] **Step 4: Run them.** Expected: PASS. Then commit.

### Task 5.1: Expiry

**Interfaces:**
- Produces: `func (r *Resets) ExpiryTasks() []expiry.Task`, with the names `password-reset-tokens` and `password-invitation-tokens`.

- [ ] **Step 1: Write `TestExpiryTasks`** (fake clock, in-memory store).
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement it** with `onetime.Tokens.ExpiryTaskNamed`.
- [ ] **Step 4: Run it.** Expected: PASS.

### Tasks 6.1–6.4: Chain endpoints

**Interfaces:**
- Produces:
  - `func EnablePasswordReset(resets *passwordreset.Resets, opts ...PasswordResetOption) Option`;
  - `WithPasswordResetPaths(request, confirm string)`;
  - `WithPasswordResetRequestLimiter(ratelimit.Limiter)` and `WithPasswordResetConfirmLimiter(ratelimit.Limiter)`;
  - `WithPasswordResetBodyLimit(int64)`;
  - `const DefaultPasswordResetRequestPath = "/password-reset"` and `DefaultPasswordResetConfirmPath = "/password-reset/confirm"`;
  - `OrderPasswordReset`, between `OrderMagicLink` (350) and the authenticators.
- Consumes: `declare(...)`, the collision check, `resolveSourceGuard`, `countsAgainstSource`, `recordSourceFailure`, and the chain's OIDC provider, if enabled, through `WithGrantRevoker`.

- [ ] **Step 1: Write the tests** with the rows of `tasks.md` 6.1–6.3, plus Review Focus 3:
  - `TestEnablePasswordReset_Construction`;
  - `TestPasswordReset_RequestEndpoint`;
  - `TestPasswordReset_ConfirmEndpoint`.

  Also add the error-mapping table row `{passwordreset.ErrInvalidReset, 400}`, and a `prblmsec` type test for `invalid-reset`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement the interceptor.** It answers POST on the two paths and passes on everything else. Request: read the body, degrade to empty, consult the guard, call `resets.Request` on a context with cancellation stripped, and write 202. Confirm: consult the guard, parse, call `resets.Confirm`, map the result, and record failures for `ErrInvalidReset` only.
- [ ] **Step 4: Run the root scoped command.** Expected: PASS. Then commit with `feat(httpsec): password reset endpoints`.

### Tasks 7.1–7.3: Adapters, end to end, conformance

- [ ] **Step 1: Write the ginsec and fibersec parity tests**, the `test` module's `TestPasswordResetEndToEnd` (rows from `tasks.md` 7.2), and the conformance scenarios.
- [ ] **Step 2: Run** the nested and test-module scoped commands. Expected: PASS. Fix integration gaps in the files dispatch C owns only through a fresh dispatch C.
- [ ] **Step 3: Commit.**

### Tasks 8.1–8.2: Docs

- [ ] **Step 1: Write the godoc, plus `ExampleNew` and `ExampleResets_Invite`.** Run `go test -run Example ./authenticate/passwordreset/`. Expected: PASS.
- [ ] **Step 2: Update `CHANGELOG.md`** (*Added*) and the README with the confirm-page contract. Commit.

### Task 9: Gate

- [ ] The main session runs every scoped command, then `make check` and `make spec-check`. Expected: exit 0.
- [ ] Whole-branch review (Opus) against both delta specs.
