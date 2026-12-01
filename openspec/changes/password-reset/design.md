# Design

## Context

See proposal.md for the motivation. The building blocks that exist today:

- **`token/onetime`**:
  - one `Tokens` manager per purpose; a token of another purpose is refused (`tokens.go:454`);
  - secrets hashed at rest;
  - `Check` has no side effects;
  - `Redeem(ctx, presented, binding, checks...)` runs the checks and then consumes atomically (one conditional UPDATE);
  - `IssueWithin` bounds issuance per subject atomically;
  - `PurgeExpired` never frees quota inside the window;
  - defaults: TTL 15 minutes, window 1 hour.
- **`authenticate/magiclink`** is the closest precedent:
  - a uniform request, with a decoy result on every branch;
  - a non-blocking sender required unless `WithSynchronousDelivery`;
  - the recipient forced to the looked-up address;
  - redemption ordered check, resolve user, consumer checks, consume last;
  - `httpsec.EnableMagicLink` answers 202 and reads the token only from a form body;
  - per-source guard for redemption, with refused redemptions counted by default (`countsAgainstSource`, `httpsec/redemption.go:356`).
- **`authenticate/password.Policy`**:
  - `Check` is side-effect free;
  - `Change(ctx, details, candidate, write)` checks, encodes, retires the old hash into the history, then calls `write`;
  - refusals match `ErrPasswordRejected`, which the chain maps to 422 (`httpsec/errors.go:464`).
- **`identity.UserProvisioner.Update(ctx, username, opts...)`** with `WithUserPasswordChange(hash, at)` and `WithUserPasswordIf(old)` writes only while the stored hash is still `old`, decided in the write itself, and otherwise returns `ErrNotUpdated` (`identity/ports.go:258-277`). Every shipped identity store honours it.
- **`identity.EmailLoader.LoadByEmail`** matches only verified emails. A miss, an unverified email and a deleted user all return `ErrUserNotFound`.
- **Ending sign-ins:**
  - `session.Sessions.DeleteByUser` removes every session and reports the end to observers;
  - `oidcprovider.Provider.RevokeUserGrants` revokes every grant, offline ones included. `account-recovery` revokes grants by default, and that is the precedent.
- **`notify`**:
  - `Sender`, `NonBlocking`, `QueuedSender`;
  - plain-text `Message`;
  - the recovery and passkey notices are sent through the same port.
- **Paths**:
  - built-ins follow `/sign-in/...` and `/recovery/start|complete|...`;
  - every built-in is declared for `Chain.Endpoints()`, resolved under `WithBasePath` and collision-checked.

## Goals / Non-Goals

**Goals:**

- A reset and an invitation that cannot leak account existence, cannot be replayed, and never put the token where servers log it.
- Every refusal before the consume leaves the token usable. At most one racing confirmation wins.
- The same defaults the rest of scrty uses for one-time credentials, so nothing about reset is a special case.

**Non-Goals:**

- **Signing the user in after a reset.** OWASP advises against it, and the user signs in normally.
- **A must-change-password flag for administrator-typed passwords.** Invitations remove the need for an administrator to know a password. A persisted flag is a separate capability, with its own column and policy, and can be proposed on its own if asked for.
- **Clearing login lockout counters on reset.** Lockout expires on its own window. Tying the two together is a separate decision.
- **Rendering pages.** The confirm page is the consumer's; scrty serves only the two API endpoints.
- **SMS or other channels.** The sending port is email-shaped, as for magic links.

## Decisions

### D1. A core manager and a thin chain layer, as magic links are built

**Choice.**
- **The core package** `authenticate/passwordreset` has `New(deps Deps, opts ...Option) (*Resets, error)` and these methods:
  - `Request(ctx, address)`: uniform, no result;
  - `Confirm(ctx, token, password) error`;
  - `Invite(ctx, user identity.UserID) error`;
  - `ExpiryTasks() []expiry.Task`.
- **The chain layer** is `httpsec.EnablePasswordReset(resets *passwordreset.Resets, opts ...PasswordResetOption) Option`. It owns:
  - HTTP parsing and the body bound;
  - the source guards;
  - the response shape;
  - wiring the chain's OpenID Provider as the grant revoker.

```
     consumer page (fragment #token=...)             administrator code
              |                                              |
   POST /password-reset        POST /password-reset/confirm  | Invite(user)
              |                         |                    |
   +----------v-------------------------v----------+         |
   | httpsec EnablePasswordReset                   |         |
   |  body bound, source guards, 202 / 204 / 4xx   |         |
   +----------+-------------------------+----------+         |
              |                         |                    |
   +----------v-------------------------v--------------------v-----+
   | passwordreset.Resets                                          |
   |  Users (load by email / id, conditional Update)               |
   |  Policy (*password.Policy)      Sender (notify)               |
   |  Resets tokens  (purpose password-reset, 30 min)              |
   |  Invites tokens (purpose password-invitation, 72 h)           |
   |  SignIns: Sessions.DeleteByUser  + Grants (when provider)     |
   +---------------------------------------------------------------+
```

**Why split.** The core is usable without `httpsec`: from a CLI, a job, or another framework. The chain layer stays a translation, as `EnableMagicLink` is.

### D2. Dependencies are existing ports; nothing new to implement

**Choice.**

```go
type Deps struct {
    Users       Users             // identity.UserLoader + identity.EmailLoader + Update (UserProvisioner's)
    Policy      *password.Policy  // the same policy the application changes passwords with
    Resets      *onetime.Tokens   // purpose "password-reset"
    Invitations *onetime.Tokens   // purpose "password-invitation"
    Sender      notify.Sender
    ConfirmURL  string            // absolute https (http on loopback) page that reads the fragment
    Sessions    SessionEnder      // DeleteByUser; *session.Sessions satisfies it
}
```

- `Users` is one interface declared in `passwordreset`, combining the existing identity ports, which the default identity store already satisfies. It is not two parameters.
- **Construction checks:**
  - every field is required;
  - `Resets` and `Invitations` must have the documented purposes and must be different managers;
  - `ConfirmURL` must be absolute https, or http on loopback, with no fragment;
  - a missing `Sessions` is allowed only together with `WithoutSignInRevocation`;
  - any mistake fails with `ErrConfig`.
- **Grants.** An optional `GrantRevoker` (`RevokeUserGrants(ctx, user, cause)`) is set by `WithGrantRevoker`, which the chain layer calls with its provider automatically.

**Why the policy is a dependency and not defaulted.** A default policy different from the one the application's own password changes use would accept passwords elsewhere refused, or the reverse. An explicit dependency makes the mismatch visible at wiring. `password.NewPolicy()` is the documented choice when the application has no other.

**Alternatives considered:**
- **Writing through `admin.Users.SetPassword`.** Rejected:
  - it needs an actor and a version;
  - it ties reset to the default identity store's administration ports;
  - the identity port's conditional update already gives a race-safe write.
- **A new `PasswordSetter` port.** Rejected: the existing `Update` with `WithUserPasswordIf` already is that port.

### D3. Confirmation order: check, resolve, refuse, consume, write

**Choice.** `Confirm` runs these steps:

1. **Read and route.** Read the token, and try the reset manager's `Check`, then the invitation manager's. A token of either purpose is checked only by its own manager, through the stored purpose. Both misses become `ErrInvalidReset`.
2. **Resolve.** Load the user by the token's subject (`LoadByUserID`). Unknown, inactive or a different user is `ErrInvalidReset`.
3. **Invitation only.** The stored hash must be empty, otherwise `ErrInvalidReset`.
4. **Policy.** Run `Policy.Check(details, password)`. A refusal is returned as is (`ErrPasswordRejected`) and the token stays.
5. **Consume.** Consume atomically through the manager's `Redeem` with the checks above as its checks. A lost race is `ErrInvalidReset`.
6. **Write.** Run `Policy.Change(details, password, write)`, where `write` calls `Users.Update(username, WithUserPasswordChange(hash, at), WithUserPasswordIf(details.Password))`. `ErrNotUpdated` (the password changed meanwhile) and any other failure are returned; the token is spent.
7. **End sign-ins** (D5). A failure is logged.
8. **Notify** (D6). A failure is logged.

```
  token --> Check(purpose) --> LoadByUserID --> active? --> invitation: no password?
               |  x                 |  x            | x              |  x
               v                    v               v                v
          ErrInvalidReset (uniform, token NOT spent, charged to the source)

        --> Policy.Check --x--> ErrPasswordRejected (token NOT spent, not charged)
        --> Consume (atomic, conditional) --x--> ErrInvalidReset (lost the race)
        --> Policy.Change --> Update(password IF old hash) --x--> error (token spent)
        --> end sessions + grants (logged on failure)
        --> notify (logged on failure)
        --> nil  => 204
```

**Why the policy is checked before the consume.** The rule is that a refusal never spends a one-time credential. A user who types a weak password must be able to try again with the same link.

**Why the write comes after the consume.** If the write came first, two racing confirmations could both write. The consume decides the one winner. The cost is that a write failure after the consume spends the token. The user requests a new one. That is accepted and documented.

### D4. Requests are uniform and bounded twice

**Choice.**
- **`Request` always returns, with no result.** It is a no-op on a throttled source (chain layer), a lookup miss, an inactive user, the issuance limit, or a store or send failure.
- **Issuance** uses `IssueWithin(subject, limit=3)` inside the reset manager's window (1 hour default, `WithIssuanceLimit`).
- **The chain layer** adds a per-source request guard: flow `password-reset-request`, 10 per hour by default (`WithPasswordResetRequestLimiter`). Unlike the magic-link request endpoint, each request can send mail, so it is bounded per source, as the recovery start endpoint is.
- **The answer** is always 202 with an empty body, plus `Cache-Control: no-store`. The body is read as a form or JSON field `email`, degraded to empty when malformed, bounded at 64 KiB.
- **Sender.** `New` requires a `notify.NonBlocking` sender unless `WithSynchronousDelivery()` is given. That option's godoc states the timing leak. The residual cost of the lookup and token write for real accounts is the same accepted residue documented for magic links.

### D5. Ending sign-ins after a reset

**Choice.** After a successful write, `Sessions.DeleteByUser(user)` runs, then `Grants.RevokeUserGrants(user, "password-reset")` when a grant revoker is set. Both run detached from the caller's cancellation and bounded, as admin revocations are. A failure is logged with no identifiers and does not change the 204: the password change is the security-relevant act, and it has committed.

**Override.** `WithoutSignInRevocation()` skips both. It exists for consumers who end sign-ins themselves.

**Why sessions and grants together.** Recovery's precedent:
- a completed recovery ends other sessions and revokes provider grants by default;
- a reset is the same "the old secret may be compromised" event.

### D6. Messages and notice

**Choice.** Three renderers, each with a neutral English default and an option to replace it:
- `WithResetRenderer(func(link string) notify.Message)`;
- `WithInvitationRenderer(func(link string) notify.Message)`;
- `WithChangedNoticeRenderer(func() notify.Message)`.

The library overwrites `To` with the verified email every time. The changed notice carries no link.

### D7. The link

**Choice.** The link is `ConfirmURL + "#token=" + url.QueryEscape(token)`. `ConfirmURL` is fixed at construction and never derived from a request. The chain layer:
- reads `token` and `password` only from the POST body (form or JSON);
- ignores the query string;
- sets `Referrer-Policy: no-referrer` and `Cache-Control: no-store` on every confirm response.

### D8. Invitations

**Choice.**
- `Invite(ctx, user)` loads the user by ID and refuses with a reason the administrator sees:
  - `ErrUserNotFound` for an unknown or deleted user;
  - `ErrInvitationNotAllowed` wrapping the reason (inactive, has a password, no verified email).
- Otherwise it issues an invitation token (no per-subject limit by default; `WithInvitationIssuanceLimit` sets one) and sends the invitation message.
- With a non-blocking sender, a send failure is only logged, as for requests. With synchronous delivery it is returned to the administrator.
- Earlier invitations stay valid until they expire. The "no password yet" check in D3 refuses every remaining one once a password is set.

**Why not invalidate earlier invitations.** `onetime` has no revoke-by-subject. Adding one to this flow alone would add a store port method for a case the password check already closes.

### D9. Errors and status mapping

**Choice.**
- `passwordreset.ErrInvalidReset` maps to **400**. It is a refusal of a request body, not an authentication failure, because reset authenticates no one; the magic link's `ErrInvalidLink` maps to 401 because it signs in.
- `password.ErrPasswordRejected` stays 422.
- A throttled confirm source is answered as `ErrInvalidReset`.
- Store and dependency failures are 500 by the chain's default.
- `prblmsec` gains the problem type `invalid-reset` (400).

### D10. Placement in the chain

**Choice.**
- The endpoint is registered at `OrderPasswordReset`, after magic links (350) and before the authenticators, and declared `RequiresNothing` for both paths.
- One `EnablePasswordReset` per chain.
- Path options `WithPasswordResetPaths(request, confirm)`, defaulting to `/password-reset` and `/password-reset/confirm` under the base path.
- `session-bearer-confinement` does not affect these endpoints: they take no session.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Unknown, unverified, inactive or deleted address | Handled, tested | 202; no mail |
| Lookup, token store or send failure on request | Handled, tested | 202; logged without the address |
| Issuance limit reached | Handled, tested | 202; no token |
| Source floods requests | Handled, tested | 202; no lookup |
| Concurrent requests for one user | Handled, tested | At most the limit issued (atomic `IssueWithin`) |
| Blocking sender without opt-in | Handled, tested | Construction fails with `ErrConfig` |
| Token expired, spent, unknown, malformed, wrong purpose, or in the query string | Handled, tested | 400 `ErrInvalidReset`; uniform; charged to the source |
| Throttled confirm source | Handled, tested | 400 before any check |
| Policy refuses the password | Handled, tested | 422 with the rule; token still usable; not charged |
| User deactivated or deleted between request and confirm | Handled, tested | 400; token unspent |
| Two confirmations race | Handled, tested | One 204, one 400 |
| Password changed between check and write | Handled, tested | Error returned (`ErrNotUpdated` path); token spent |
| Write fails after the consume | Accepted, documented | Error; token spent; the user requests again |
| Session or grant revocation fails | Handled, tested | 204; logged; password changed |
| Notice send fails | Handled, tested | 204; logged |
| Invitation for a user with a password, inactive, or with no verified email | Handled, tested | `ErrInvitationNotAllowed` to the administrator; nothing issued |
| Second invitation after the first is accepted | Handled, tested | 400 on confirm |
| Renderer returns another recipient | Handled, tested | Sent to the verified email only |
| Response time reveals accounts | Accepted, documented | Only the store read and token write for real accounts remain, as for magic links; delivery time is hidden by the non-blocking sender |
| Request body above 64 KiB | Handled, tested | 413 as the chain answers large bodies |

## Risks / Trade-offs

- **[Two policies drift apart: the reset's and the application's]** → the policy is an explicit dependency. Its godoc says to pass the same `*password.Policy` used for other changes.
- **[Lockout not cleared]** → after a reset the user may still be locked out until the lockout window ends. This is documented, and left for a separate decision.
- **[Mail volume]** → per-user issuance (3 per hour) and per-source requests (10 per hour) bound it.

## Migration Plan

1. Release in the next minor as *Added*. It is off by default, and no schema change is needed: `scrty_one_time_tokens` already holds any purpose.
2. To adopt:
   - build two `onetime.Tokens` with the two purposes;
   - call `passwordreset.New` with the identity store, the password policy and a `QueuedSender`;
   - add `httpsec.EnablePasswordReset(resets)`;
   - register `resets.ExpiryTasks()` with the sweeper;
   - build the confirm page that reads `#token=`.
3. Rollback: remove `EnablePasswordReset`. Tokens already issued expire unused.

## References

### Researched (accessed 2026-12-02)

- **D3–D7: the reset flow as a whole.** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html):
  - a consistent message and consistent response time for existing and non-existing accounts;
  - tokens random, long, single use, expiring, and invalidated after use;
  - HTTPS links not built from the Host header, and `Referrer-Policy: no-referrer`;
  - invalidating existing sessions;
  - "Don't automatically log the user in";
  - per-account rate limiting.
- **D4: generic responses with no discrepancy.** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html): generic responses and equal timing to prevent user enumeration.
- **D5: ending sessions after a password change.** [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): session renewal or invalidation after password changes.
- **Non-goals: why a must-change flag is not needed.** [NIST SP 800-63B (rev. 4)](https://pages.nist.gov/800-63-4/sp800-63b.html): verifiers shall not require periodic password changes, but force a change on evidence of compromise. The section on account recovery was not read in full, so it is cited only for this point.

### Primary documentation

- **D3, D4, D9: the precedents this flow follows.** Reasoned from scrty's own settled specs:
  - `magic-link` (uniform request, check-then-consume, refused redemptions counted, non-blocking sender);
  - `one-time-tokens` (purpose binding, hashing, atomic consume, issuance bounds);
  - `account-recovery` (ending sessions and revoking grants after recovery);
  - `password-policy` (check, encode, retire, write).

  The established design had no password reset or invitation flow.
