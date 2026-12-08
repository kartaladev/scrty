# Design

## Context

See proposal.md for the motivation. Current state on main (`dbbf3d5a`):

- **`passwordreset`.**
  - `Request(ctx, address)` returns nothing on every path (`request.go:41`), runs detached with a 10 s bound, and limits issuance per user to 3 per hour through `IssueWithin` on the reset token store (`request.go:59`, `passwordreset.go:32-37`). That count is per purpose: `password-reset` tokens only.
  - The sender must be non-blocking (`notify.NonBlocking`, `passwordreset.go:291-305`) unless `WithSynchronousDelivery`; the usual one is `notify.NewQueuedSender`. Its `Send` enqueues and returns `notify.ErrQueueFull` when full; a delivery failure after enqueueing is logged by the queue and reported to nobody (`notify/queued.go:258-293`).
  - Redemption tries the reset purpose, then the invitation purpose (`redeem.go:241-245`).
  - `Invite(ctx, user) error` (`invite.go:32`):
    - refuses unknown users (`identity.ErrUserNotFound`), and inactive users, users without a verified email and users with a password (`ErrInvitationNotAllowed` with a reason);
    - refuses a consumer check through `WithChecks`;
    - has no per-user limit;
    - delivers synchronously only under `WithSynchronousDelivery`.
  - `Redeem` ends every session, revokes grants per the `WithGrantRevoker` decision, and can answer `ErrVerificationBusy`. `SpentError` and `Result.SessionsNotEnded` are accepted outcomes of the settled spec.
- **Limits.** `ratelimit.Charger` (`ratelimit/charge.go:39`) has `Charge(ctx, key) (Receipt, exceeded, error)` and `Refund`. `Charge` reports `exceeded=true` with any error, and no remaining time. The chain's reset routes use `SourceGuard` per source.
- **Identity.**
  - `identity.Details` has `Email`, `EmailVerifiedAt` and `PasswordChangedAt`, but no email-change time.
  - The schema (`20261201000000_identity.sql`) has `email_verified_at`, but no `email_changed_at`.
- **Email changes.**
  - `admin.UserChange.Email` clears verification unless the address matches ignoring case (`pgschema` `ColumnEmailVerifiedAtIfSameEmail`). A user whose email an administrator just changed therefore has no verified email until the new address is verified.
  - `Users.Update` reads the record at the caller's version before the write, and the write is conditional on that version (`admin/users.go:410-468`), so the previous address read there is the one the write replaces.
  - No notice is sent to the old address anywhere in the library.
- **After `admin-endpoints`:**
  - `EnableAdminEndpoints` with the admin route machinery, check order, status rows and events;
  - `Users.CheckTarget` from `admin-write-guards`: `super-actor`, existence, `self`.
- **Who administers** (decided 2026-12-06): only super administrators; there is no weaker administrator to stop at the target.

## Goals / Non-Goals

**Goals:**

- An admin can start a user's own reset or invitation by id and learn whether it was queued. They never see the link or choose the password.
- An admin, or a stolen admin session, that edits a user's email cannot use the trigger to take the account over before the owner is told and has had time to react.
- The trigger cannot be used to flood a user, and the public form cannot be used to block it.

**Non-Goals:**

- **An admin-set password** (decided earlier: a trigger only). It needs a must-change state and is deferred.
- **Changing what the public `Request` answers.** It stays silent; only the cool-down (D7) is added to what it refuses.
- **A self-service email-change flow.** scrty has none, and this change adds none.

## Decisions

### D1. `Trigger` is a new method, not a mode of `Invite` or `Request`

**Choice.** `func (r *Resets) Trigger(ctx context.Context, user identity.UserID) (TriggerOutcome, error)`:

1. **Actor.** Read with `admin.ActorFrom(ctx)`. No actor returns `admin.ErrNoActor`, before anything is loaded.
2. **Load** the user by id, with the same sanitising and loader-contract checks as `loadInvitee`. An unknown user returns `identity.ErrUserNotFound`. A loaded user with an empty username is also a loader-contract violation (decided 2026-12-08, while implementing): redemption keys its write on the username, so such a link could never redeem and "queued" would be untrue. `Invite` is unchanged.
3. **Refuse** with `ErrTriggerNotAllowed`, wrapped with a reason constant, judged in this order, first match wins:
   1. `inactive`;
   2. `email-recently-changed` (D3);
   3. `no-verified-email`;
   4. `refused-by-check`.

   The cool-down is judged before verification on purpose: an administrator's email change clears verification, so the other order would hide the reason the owner most needs reported.
4. **Charge** the actor budget, then the target budget (D2). The actor first, so one administrator past their own budget cannot spend other users' target budgets. A spent budget returns `ErrTriggerLimited` carrying the retry time. A charger that cannot decide returns `ErrTriggerUnavailable`; nothing is issued.
5. **Issue.** A user with a password gets a token of the new purpose `password-reset-admin` (D6). A user without one gets an invitation token (`password-invitation`).
6. **Queue** the message through the `Resets` value's own sender, which is non-blocking by construction. If `Send` returns an error (`notify.ErrQueueFull`, or a synchronous sender's failure under `WithSynchronousDelivery`), revoke the issued token and return `ErrTriggerUnavailable` wrapping it. The returned error's text never includes the sender's text, which may quote the address; `errors.Is` still reaches the cause (decided 2026-12-08, from the 3.2 review). A delivery failure after the message is queued is logged by the sender and reported to nobody; the token expires unused (accepted, see failure modes).
7. **Return** `TriggerOutcome{Kind: TriggerReset | TriggerInvitation, ExpiresAt}`.

**Why a new method:**
- `Request` must stay silent and address-keyed, because the public endpoint depends on it.
- `Invite`'s refusal of users with a password is its own spec.
- A third entry point keeps both contracts intact.

**Why queue, not wait** (decided 2026-12-06, revising T4): the sender is non-blocking by construction for the public form's timing guarantee. A blocking sender just for the trigger would mean a second sender, a second timeout and a request held for the mail server. "Queued" is what the admin can be told truthfully; whether the mail arrives was never knowable synchronously anyway.

**Recorded exceptions to the Go skills** (from the Go-skills audit, 2026-12-08):
- `TriggerRefusal` and `TriggerLimited` keep their names rather than the `…Error` suffix: they read as outcomes at the call site (`errors.As(err, &refusal)`), the plan and the route are written against them, and the package already mixes both forms (`SpentError`).
- Where `Trigger` logs a dependency's failure and returns an error, the returned error has fixed text and the log has only the failure's type: logging plus returning is the package's established way to keep an address out of a returned error (`Request`, `Invite`), not a double handling of the same text.

**Default and override:** none to configure beyond D2 and D3. The checks (`WithChecks`), renderers, sender and lifetimes are the `Resets` value's existing options and apply unchanged.

### D2. Separate budgets, charged and never refunded

**Choice.**
- `WithTriggerActorLimit(charger ratelimit.Charger, window time.Duration)` defaults to an in-memory 30 per hour per actor id. `WithTriggerTargetLimit(charger, window)` defaults to an in-memory 3 per hour per target user.
- Keys are prefixed, `admin-trigger-actor:<id>` and `admin-trigger-target:<id>`, so a consumer passing one shared charger for both, or one shared with other budgets, never mixes counts.
- Both use `Charge`. A refusal after a charge is not refunded, so a burst cannot overshoot.
- The retry time is the window: `Charge` reports no remaining time, and the window is the safe upper bound.
- A charger error fails closed: `ErrTriggerUnavailable`, logged, nothing issued. Its text never quotes the charger's error (which may quote the key); `errors.Is` still reaches the cause.
- The in-memory defaults count per process; a deployment with several replicas passes shared chargers. The godoc says so.
- Both budgets are independent of `Request`'s per-user issuance count and of the chain's per-source limits. Separate token purposes (D6) make the independence hold at the token store too.
- Invitations sent through `Trigger` are capped by the target budget. `Invite` itself keeps no per-user limit (T2).

**Override:** each option. A nil charger or a window below one second is `ErrConfig`. A charger that reports its own policy (`Policy() (limit int, window time.Duration)`, as `ratelimit.MemoryLimiter` does) with a window other than the one given is `ErrConfig` too, so `Retry-After` cannot contradict the charger (decided 2026-12-08, from the 3.4 review).

### D3. The email-change cool-down

**Choice.**
- **Column.** A migration adds `scrty_users.email_changed_at timestamptz NULL`.
- **Writes.** The three stores set it to the store clock's now on every user write whose email changes by more than letter case: admin `UpdateUser`, and import when it changes an existing user's email. Adding an email to a user who had none, and removing one, count as changes (compared as `COALESCE(lower(email), '')`), so an edit-then-reset on an account that had no address is held too. A create leaves it null.
- **The identity port** (corrected 2026-12-08, while implementing): the shipped stores never write an email given through the identity port's `Provision` or `Update`, so that path changes no email and records nothing. A consumer store that does write it should record the time; the godoc says so.
- **Reads.** `identity.Details.EmailChangedAt time.Time` carries it, zero when null.
- **The refusal.** `Trigger` refuses with reason `email-recently-changed` when `now - EmailChangedAt < cooldown`.
  - The default is 24 hours, set by `WithEmailChangeCooldown(d)`. A zero or negative `d` is `ErrConfig`.
  - `WithoutEmailChangeCooldown()` turns it off. The godoc says this gives up the protection against an edit-then-reset takeover. Giving both is `ErrConfig`.
- **Unknown changes.** A zero `EmailChangedAt` means no change is recorded. That covers a consumer store that does not record it, and changes made before the migration. It never blocks. The godoc says a consumer store should record it.

**Why 24 hours, recorded with its sources** (decided 2026-12-03):
- No standard sets a delay. NIST SP 800-63B-4 and ASVS 5.0 6.3.7 require notifying the account holder, and OWASP's Forgot Password Cheat Sheet says "do not rely solely on recently added or changed recovery information".
- The length is a product choice. Vendors hold recovery after a change for anywhere from 24 hours to 30 days:
  - 24 h: some exchanges (OKX and Bitvavo, unverified summaries);
  - 7 days: Google, for recovery-info changes;
  - 30 days: Microsoft, for security-info removal.
- 24 hours is the low-friction lower bound, long enough for a notice to reach the old address and be acted on. It is configurable.

**Clock.** The store's clock writes the time and the `Resets` clock (`WithClock`) judges it. Skew between them is bounded by the deployment. A skew longer than the cool-down defeats it, and the godoc says both should read one time source.

### D4. The notice to the old address

**Choice.**
- `admin.WithEmailChangeNotice(n admin.EmailChangeNotifier)`, where `type EmailChangeNotifier func(ctx context.Context, user identity.UserID, previous string, changedAt time.Time) error`.
- After a committed email change through `Users.Update`, the service calls it with the previous address, taken from the record `Update` reads at the caller's version before its conditional write. Letter-case-only changes, and changes from no email, call nothing.
- The call is detached from the caller's cancellation and bounded, as the changed-password notice is (`notify.go:68-78`). A failure, timeout or panic is logged at Error, without the address, and the change stays. The notice is fail-open, like the audit port's default, so no new error reason enters the administration error contract. The cool-down still applies, because the email-change time is recorded by the store, not by the notifier.
- **Order and bound** (decided 2026-12-08, from the 2.1 review): the notice runs after the rename's session revocation, so a slow notice never delays a security action. The bound is the context's: a notifier that ignores its context is not cut, the same accepted limit as the revokers (`Update` godoc).
- **What counts as a change** (revised 2026-12-08 after the security review): any change of the address's bytes other than ASCII letter case. The store's stamp, the notice and the rule that keeps verification across an edit (`ColumnEmailVerifiedAtIfSameEmail`) all use this one ASCII-only fold, in SQL and in Go. Unicode folding (`lower()` under a UTF-8 ctype, or `strings.ToLower`) is not used: it folds `alice@İcorp.example` to `alice@icorp.example`, so such an edit kept verification, recorded no change and sent no notice, while the mail went to a different IDNA domain (REPRODUCED: `TestAdminEmailUpdate_FoldEqualVariantIsStampedOrUnverified`). This departs from the established `lower()` rule for keeping verification; the unique email index keeps `lower()`, which only makes uniqueness stricter.
- **What the notice trusts:** the committed address is the one the store returns from its update, as the `admin` user-store contract requires. A consumer store that returns an email it did not write would send a false notice; the godoc states the contract.
- **Only `Users.Update` notifies.** An email changed through import is stamped by the store, so the cool-down applies, but no notice is sent: import has no `admin.Users` call to hang it on. (The shipped stores write no email through the identity port.) Accepted and documented; a consumer syncing emails from a provider relies on the provider's own notice.
- `passwordreset` gains `Resets.EmailChangeNotifier()`, a ready notifier that renders and sends through the `Resets` value's sender, with a replaceable renderer (`WithEmailChangeNoticeRenderer`). Consumers who use password reset get the notice with no new wiring.

**Default:** none. `admin.Users` sends no notice, as today.

**Enforced where it matters:** `WithAdminPasswordReset` refuses at construction a `Users` without a notifier (`Users.SendsEmailChangeNotice()`, a new accessor). The cool-down only helps if the owner hears of the change.

### D5. The route

**Choice.**
- `WithAdminPasswordReset(resets *passwordreset.Resets)` is an `AdminOption`. It serves `POST <admin>/users/{id}/password-reset` (`MatchTemplate`), operation id `scrty.admin.users.password-reset`.
- It needs a super administrator (`admin-endpoints` D5) and recent authentication.
- It takes no `If-Match`, because no versioned record is written.
- It takes no body. A non-empty body is 422.

**Steps** (after the `admin-endpoints` order up to its step 9):
1. `Users.CheckTarget(ctx, id)`: 403 for `super-actor` (a role demoted since the HTTP check), 404 unknown, 403 `self`. The add-on's own order: super actor, existence, self.
2. `resets.Trigger(ctx, id)`.
3. Answer 202 with `{"queued":"reset"|"invitation","expires_at":…}`. The link never appears.
4. Emit `AdminPasswordResetTriggered` with `Actor`, `Target` (user id), `Factor` naming the kind, and `Outcome` success; or, for a 409, 429 or 503, `Outcome` failure (the event package's refusal outcome) and `Cause` the reason word, `limited` or `unavailable`. `User` is the caller, as on every admin event. 403 refusals emit `AdminAccessDenied` as on every admin route.

**Refusals:**

| Cause | Status |
|---|---|
| unknown | 404 |
| not super, or the caller's own account | 403 |
| inactive, recent email change, no verified email, check refused | 409, naming the reason, never the address |
| a budget spent | 429 with `Retry-After` = the window |
| queue full, sender error, or a budget that cannot decide | 503 |
| other failures | 500 |

**Construction refuses:**
- a nil `Resets`;
- a requirement naming `scrty.admin.users.password-reset` while the route is not served (decided 2026-12-08: a wiring mistake fails at construction). A CSRF exemption for that path is not refused: an unserved path reaches the application, whose business the exemption then is;
- a `Resets` without a decided grant revocation on a provider chain (as `EnablePasswordReset` does);
- a `Users` without an email-change notifier (D4).

### D6. A separate token purpose for triggered resets (decided 2026-12-06)

**Choice.**
- Triggered resets are issued under purpose `password-reset-admin`, with the reset lifetime (`WithResetLifetime`, 30 minutes by default). Redemption accepts it beside `password-reset` and `password-invitation`, with the same checks and outcome.
- The public `Request`'s per-user count (`IssueWithin` over `password-reset`) does not see triggered tokens, so three admin triggers never spend the owner's self-service quota, and the reverse.
- `ExpiryTasks` gains a third task, `password-reset-admin-tokens`.
- This modifies the settled requirement "Reset tokens are single-use, bound to their purpose and short-lived", which names two purposes.

**Why:** with one purpose, an admin trigger would count against the self-service limit and the self-service form against the trigger, coupling the two budgets D2 keeps apart.

### D7. The cool-down holds on every issuing path (decided 2026-12-08)

**Choice.**
- The email-change cool-down of D3 is judged wherever a link is mailed, not only in `Trigger`:
  - **`Request`** (the public form) refuses silently while the cool-down runs, as it answers every refusal. It logs the refusal at Debug as its other refusals do: with neither the address nor the user reference.
  - **`Invite`** refuses with `ErrInvitationNotAllowed`, reason `email-recently-changed`.
  - **`Trigger`** is unchanged (D1, D3).
- One rule for all three: the same `Resets` clock, the same strict `now - EmailChangedAt < cooldown`, a zero time never blocks, a time in the future is refused.
- **Default:** on, 24 hours. **Override:** the same switch for every path, `WithEmailChangeCooldown(d)` or `WithoutEmailChangeCooldown()`; there is no per-path setting.

**Why** (reproduced by the code review: `TestCR_EmailChangeCooldownHoldsOnEveryIssuingPath`): `admin.Users.Update` can change an email and name its verification time in one write. A stolen super session doing so got 409 from `Trigger`, but the public form for the new address mailed a link at once, and so did `Invite` for a user without a password. The cool-down guaranteed nothing while another path issued.

**Rejected:**
- Refusing an email change that also names `EmailVerifiedAt` (alone): two writes, change then verify, still bypass it; with D7 it adds a breaking change and closes nothing more.
- Accepting the gap: it leaves the cool-down's documented guarantee false (`library-design.md`).

**Cost, accepted and documented in the godoc:** a user whose email an administrator just changed cannot reset their password themselves until the cool-down passes, and the public form does not say why.

## Decided

Decided 2026-12-06:
- **T1:** 3 per hour per target, 30 per hour per actor (D2).
- **T2:** `Invite` keeps no cap; only invitations sent through `Trigger` are capped (D2).
- **T3:** the route requires the email-change notifier (D4).
- **T4, revised after the audit:** queue through the existing non-blocking sender and answer 202 `{"queued":…}`. A failure to queue revokes the token and answers 503; a failure after queueing is logged by the sender (D1).
- **A separate token purpose** for triggered resets (D6).
- **The cool-down stays under super-only.** Its first reason, a weaker help-desk administrator taking over a stronger user, is gone. It still stops a stolen super session taking over one account quietly, and the notice tells the owner.

Decided while folding the audit (2026-12-06), each the safe default, open to the user's override:
- The actor budget is charged before the target budget (D1).
- The cool-down reason is judged before the verification reason (D1).
- A budget that cannot decide fails closed with 503 (D2).
- No event for a delivery failure after queueing: the queued sender has no failure hook, and adding one was ruled out with "no new sender" (D1).

Decided earlier:
- **Choice 2 (2026-12-03):** a 24 h cool-down and a notice to the old address.
- **Decision 4:** a trigger only; the admin never sets the password.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Admin edits a user's email, verifies the new address, and triggers at once | Handled, tested (D3) | 409 `email-recently-changed` until 24 h pass; the old address was told |
| Admin changes a user's email and marks it verified in one write, then the public form or `Invite` is used | Handled, tested (D7) | `Request` mails nothing (silent); `Invite` refuses `email-recently-changed` |
| Owner whose email an admin changed tries to reset their own password within the cool-down | Accepted, documented in the godoc (D7) | The public form answers as always and mails nothing until the cool-down passes |
| Clock skew between store and `Resets` on `Request` or `Invite` | Accepted, documented (as D3) | The cool-down is shortened or lengthened by the skew |
| Admin edits a user's email and triggers before verification | Handled, tested (D1 order) | 409 `email-recently-changed` |
| No actor in context | Handled, tested | `admin.ErrNoActor`; the route answers 401 |
| Caller not super, or demoted since the HTTP check | Handled, tested (`admin-endpoints` D5, `CheckTarget`) | 403 |
| Admin triggers for their own account | Handled, tested (`CheckTarget`, `self`) | 403; they use the public reset |
| Unknown user | Handled, tested | 404 |
| User inactive, or without a verified email | Handled, tested | 409 with the reason |
| Consumer check refuses | Handled, tested | 409 `refused-by-check` |
| Admins flood one user | Handled, tested (target budget) | 429 |
| One admin floods many users | Handled, tested (actor budget, charged first) | 429; other users' budgets unspent |
| Public form flooded for the same user | Handled, tested: separate budgets and purposes (D2, D6) | The trigger still works |
| Triggers spend the owner's self-service quota | Handled, tested (D6) | The owner's own request is still issued |
| Burst overshoots a budget | Handled, tested: Charge only | 429 at the limit exactly |
| Budget's store unreachable | Handled, tested (D2) | 503; nothing issued |
| Shared charger for both budgets | Handled, tested (key prefixes) | Counts stay separate |
| In-memory budgets across replicas | Accepted, documented (D2) | Budgets per process, and per `Resets` value within a process |
| Queue or token store down while triggers keep failing | Accepted, documented, tested (D2: never refunded) | Each failed trigger spends the budgets; after three 503s for one user the next answers 429 for the window |
| Default limiter full (its key bound reached) | Handled, tested: fails closed (D2) | 503; nothing issued; logged |
| Caller hangs up before or during the charge | Handled, tested | 503 (`ErrTriggerUnavailable`); logged at Debug, not Error |
| An email change time after the `Resets` clock's now | Handled, tested: refused as recent (D3) | 409 `email-recently-changed` until the cool-down passes |
| Queue full, or a synchronous sender fails | Handled, tested (D1 step 6) | 503; the token revoked; nothing outstanding |
| Token revocation after a failed queue also fails | Accepted, logged | 503; the token expires unused at its lifetime |
| Delivery fails after the message was queued | Accepted, documented: logged by the queued sender; no event | 202 was answered; the token expires unused; the admin can trigger again within the budget |
| Notice to the old address fails, hangs or panics after an email change | Accepted, logged (D4); bounded; the cool-down still applies | The update succeeds; an Error log record names the user id |
| Email-change notifier ignores its context and blocks | Accepted, documented (D4), as for the revokers | `Update` waits for it; the change is already committed and sessions already revoked |
| Email changed through import | Accepted, documented (D4): stamped, not noticed | Cool-down applies; no notice |
| A build with this change deployed before the migration is applied | Accepted, documented (Migration Plan, `store/migrate` godoc) | Every user load fails (`email_changed_at` does not exist) until the migration is applied; apply it first, as for earlier identity migrations |
| Email added to a user who had none | Handled, tested (D3) | Stamped; cool-down applies; no notice (no previous address) |
| Email changed before the migration, or by a store that does not record it | Accepted, documented (D3) | No cool-down for that change |
| Clock skew between store and `Resets` beyond the cool-down | Accepted, documented (D3) | Cool-down shortened by the skew |
| Redeem finds no verification slot | Accepted (settled spec) | The user gets 503 with `Retry-After`; the link stays unspent |
| Sessions not ended or grants not revoked at redeem | Accepted (settled spec), existing behaviour | Reported to the user's redeem, never to the admin |
| Case-only email change (ASCII letters) | Handled, tested | Not recorded; no cool-down; no notice |
| Edit to a Unicode variant that folds to the same text (`İ`, Kelvin sign) | Handled, tested (D4 fold rule) | Recorded; verification cleared; notice sent; cool-down applies |
| A link issued before the user's last email change | Handled, tested | Refused at redeem, as one issued before the last password change is |
| A consumer loader error wrapping a library refusal, limit, unavailable or `ErrNoActor`; a token-store error wrapping any library outcome | Handled, tested: `Trigger` marks loader and token-store failures as dependency failures (fixed text, cause reachable by `errors.Is`) and the route answers them first | 500 and no trigger event. A loader error wrapping `identity.ErrUserNotFound` is a miss under the loader contract and stays 404 |
| A direct caller of `Trigger` walking a dependency failure's chain | Accepted, documented | It can still find a consumer's wrapped library error inside; the route never acts on it |
| A hung loader, charger or synchronous sender during `Trigger` | Accepted | Bounded by the caller's context (the HTTP request); `Trigger` adds no timeout of its own |
| Non-empty body | Handled, tested | 422 |
| User deleted between the target check and the trigger | Handled, tested | 404 |
| 503 cause | Handled, tested: the route answers the bare `ErrTriggerUnavailable` and logs the cause by type, so a consumer error inside it (e.g. one wrapping `ErrAuthenticationFailed`) cannot turn the 503 into a 401 | 503; a consumer error handler cannot reach the underlying cause |
| A budget window above a day | Accepted | `Retry-After` capped at 86400, as on every route |
| A charger outage | Accepted | Logged twice: by `Trigger` at Error and by the route, sampled |

## Risks / Trade-offs

- **[A schema migration in a library]** → One nullable column with no default and no rewrite. Its Down drops it with `IF EXISTS`, as `20261202000000` does.
- **[202 means queued, not delivered]** → The response says `queued`, not `sent`; the godoc says a queued message can still fail and is then only logged.
- **[Consumer stores that never record the email-change time get no cool-down]** → This is documented. The identity-model spec names the field. The store conformance suite checks the shipped stores.

## Migration Plan

1. Release after `admin-endpoints`. Apply the identity migration (`20261205000000_email_changed_at.sql`, after `20261203000000_username_case_insensitive.sql`) before deploying the new build: the stores read the column on every user load.
2. To adopt:
   - give `admin.Users` the notifier from `resets.EmailChangeNotifier()`;
   - add `WithAdminPasswordReset(resets)`.
3. Rollback: remove the option. The column may stay. Its Down migration drops it.

## References

### Researched (accessed 2026-12-04)

- **D3: notification on recovery and account changes.**
  - [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), 4.2 (account recovery always notifies) and 4.6 (notifications to every notification address).
  - The list of events that require notification under 4.6 was not confirmed to include an email change.
- **D3, D4: notifying the user and starting a reset.** [OWASP ASVS 5.0 V6](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x15-V6-Authentication.md): 6.3.7 (L3), notify after authentication-detail updates including an email change; 6.4.6 (L3), administrators start a reset but do not know or set the password.
- **D3: the principle behind the cool-down.** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): "Do not rely solely on recently added or changed recovery information"; notify through all registered addresses.
- **D4: notifying the current address of an email change.** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html): a notification-only message to the current address when the email changes.
- **D3: vendor delays after recovery changes**, product choices:
  - [Google Account Help, recovery options](https://support.google.com/accounts/answer/183723?hl=en): up to 7 days, and codes sent to previous info for 7 days;
  - [Google, email change notification](https://support.google.com/accounts/answer/55393?hl=en): the previous address is told;
  - [Microsoft Support, security info change pending](https://support.microsoft.com/help/4057241): a 30-day wait before a removed method is deleted.
- **D3: 24-hour holds at exchanges.** Unverified: the pages could not be opened, only search summaries were seen.
  - [OKX](https://www.okx.com/en-gb/help/why-cant-i-withdraw): 24 h after changing an authentication method.
  - [Bitvavo](https://support.bitvavo.com/hc/en-us/articles/4405243608337-Why-are-my-crypto-withdrawals-temporarily-blocked): 24 h after an email change.

### Researched (accessed 2026-12-08)

- **D7: the cool-down on every recovery path.**
  - [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), "Account Recovery After Suspected Compromise": "Do not rely solely on recently added or changed recovery information".
  - [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), 4.6 Account Notifications: notify every notification address; met by the old-address notice (D4).
  - No standard mandates a cool-down; its length rests on the 2026-12-03 decision (D3).

### Primary documentation

- **D1, D2, D5, D6:** reasoned from scrty's own settled specs (`password-reset`, `security-administration`, `schema-migrations`). The established design had no administrator-triggered reset, so this is new design, not a departure.
