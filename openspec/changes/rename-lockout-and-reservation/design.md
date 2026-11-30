# Design

## Context

See proposal.md for why. D1 and D9 were decided by the main session and the user on 2026-11-30,
after the pull-request review of `admin-user-rename-and-paging`. The rest were worked out from the
code on the same day.

What the code does today, as far as lockout goes:

- **The key.** `lockout.Policy.Evaluate` keys every read on `policy.Input.Username`. The policy's
  view (`Policy.Attempts`) and the `policy.AttemptStore` / `lockout.Store` ports take a plain
  string. The SQL stores keep it in the `username` column of `scrty_login_attempts` and of
  `scrty_login_failure_streaks` (unique there), with no length limit.
- **Resolution.** `httpsec`'s `resolveIdentifier` runs before the pre-authentication phase, but only
  when `authenticate.ResolverOf` reports a resolver, which it does only with login by email
  (`IdentifierResolver.EmailLogin`). Without it, the identifier as typed is the key and the user is
  first loaded inside `Authenticate`, after the pre-authentication phase. With it, the resolver loads
  the user, the key is the account's username (`ResolvedIdentifier.Key`), and the resolution rides on
  the context, so `Authenticate` does not load again.
- **Two records per failure.** When the key differs from the identifier as typed, form login and
  Basic record the failure under the key (judged and reported) and again under the typed identifier
  through `policy.UnreportedAttemptRecorder`. The automation challenge reads the typed record before
  any resolution. A success clears both.
- **Clearing.** A successful login and Basic clear the key; a password re-proof clears the session
  principal's username; the password-change gate clears the principal's username in every attempt
  store of the chain. `Policy.Reset(ctx, username)` is the administrator's unlock.
- **Unknown identifiers.** They are recorded, locked and held exactly as known ones on purpose
  (`lockout` package documentation, the `security-policy` and `http-security-chain` specs), so the
  lockout cannot reveal which usernames exist.
- **Observers and events.** `lockout.Report.Identifier` is the key as given. The lockout's security
  events name no user.
- **The established design** keyed failed attempts by the submitted username and had no rename, so
  the keying change below departs from it. The departure is required by the rename that the
  previous change settled, which outranks the established design.

What the code does today, as far as reservation goes:

- `admin.UserStore.UpdateUser` renames under the row lock with `pgschema.RenameAdminUser`, after
  `checkIdentifiers` has taken advisory locks on the new username and email and run
  `UsernameTaken` and the cross-checks. `CreateUser` and `ImportUser` run the same checks, and the
  identity port's `Provision` decides a username collision by its insert.
- Every scrty store has its own clock option (`WithClock`) and stamps writes from it.
- The standalone `authenticate.JWTAuthenticator` in username-subject mode never loads a user. Token
  lifetimes are generator configuration (`token.WithTokenLifetime`, 15 minutes by default), which
  `admin` cannot see.

## Goals / Non-Goals

**Goals:**

- A rename moves no lockout state and loses none: the renamed account keeps its counts and holds,
  and the next holder of the old username starts clean.
- Unknown identifiers stay indistinguishable from known ones to a client: same counts, same holds,
  same refusals, same password work.
- No attempt-store port changes its signature.
- A consumer whose stateless username-subject tokens outlive a rename can keep the old username from
  being reused for a period they choose.

**Non-Goals:**

- Carrying lockout state recorded under an existing account's username across the upgrade (D7).
- Case-insensitive usernames or reservations (`username-case-folding`).
- Revoking or checking stateless tokens. The reservation narrows the window; the user-identifier
  subject closes it.
- Lockout for login methods that do not record lockout failures today (passkeys, magic links, OIDC):
  they keep their own rate limits and are not touched.

## Decisions

### D1: Lockout state is keyed by the account, and by the identifier only when it names no user

- **Decision:** when the submitted identifier resolves to a user, the lockout counts, locks, holds
  and clears it under that user's identifier. When it resolves to no user (unknown, an identifier
  that names two users, an account with no username or no identifier), it is keyed by the identifier
  as resolution left it: the identifier as submitted, or a consumer resolver's `Key`.
- **Why:** NIST SP 800-63B-4 rate-limits failed attempts per subscriber account, and the OWASP
  Authentication Cheat Sheet associates the counter with the account. Keycloak's brute-force
  protector keys login failures by user id, and ASP.NET Core Identity keeps the failure count and
  lockout end on the user row. A user identifier is never reassigned, so a rename needs no step.
- **Enumeration resistance is kept:** an unknown identifier is still recorded, locked and held exactly
  as a known one, with the same thresholds, refusals and password work. Only the key differs, and
  the key never reaches the client.
- **Alternatives rejected:**
  - *Document only* (the previous change's D5): leaves a hold that never expires on the next holder.
  - *An admin hook calling `Reset(old)` after a rename:* the renamed account escapes its own lock and
    hold, and the hook cannot share the rename's transaction.
  - *Moving the state from the old name to the new one inside the rename:* the identity and
    security-state groups are separate ports, stores and migration sets with no shared transaction
    (`openspec/config.yaml`), so the move cannot be atomic with the rename.
  - *Keying everything by user identifier:* an unknown identifier has none, so unknown identifiers
    would go uncounted and lockout would reveal which usernames exist.
- **Default / override:** always on; there is no option to key by name. Keying is the guarantee the
  lockout makes about renames, and an option to weaken it would be a second way to do one thing. A
  consumer's own `Authenticator` that exposes no `IdentifierResolver` cannot be resolved before the
  pre-authentication phase, so it keeps identifier keying; the godoc of `httpsec` and of
  `IdentifierResolver` states this line.

### D2: A key is namespaced text in the existing columns

- **Decision:** `policy.AttemptKey` is a small value type with unexported fields, built only by
  `policy.AccountKey(identity.UserID)` and `policy.IdentifierKey(string)`. Its `String()` is
  `user:` followed by the identifier, or `name:` followed by the identifier as given; the prefixes
  are named constants. `policy.ParseAttemptKey(string) (AttemptKey, bool)` reverses it. The zero
  value is no key. `AccountKey("")` is the zero value, because an empty identifier names no account.
- Every store keeps storing and matching the key string byte for byte in its existing `username`
  column. `policy.AttemptStore`, `policy.UnreportedAttemptRecorder` and `lockout.Store` keep their
  signatures; their godoc says the string is an attempt key.
- **Why namespaced:** an identifier is consumer-controlled text and can look like anything. Prefixing
  both kinds keeps `name:user:x` and `user:x` apart, so no identifier can collide with an account.
- **Alternatives rejected:**
  - *A new `kind` or `user_id` column:* every attempt-store method, the memory store and every
    consumer store would change signature, for a distinction the prefix already makes.
  - *Separate tables for accounts and identifiers:* two of every statement, and a purge and a
    streak per table, for the same result.
  - *Renaming the `username` column to `attempt_key`:* clearer, but touches every statement and the
    GORM model for no behaviour. Left as an open question.
- **Default / override:** no override. The key format is a stored-data contract; the godoc names the
  prefixes so a consumer reading their own tables can interpret them.

### D3: Every password login resolves before the pre-authentication phase

- **Decision:** `httpsec` resolves through any `authenticate.IdentifierResolver` the authenticator
  exposes, with or without login by email. `UsernamePasswordAuthenticator` always is one.
  `FirstOf.ResolveIdentifier` forwards to its email-login member as today, and, when it has none, to
  its first `UsernamePasswordAuthenticator` member in the order `Authenticate` offers credentials,
  which is the member that decides a username-and-password credential. `ResolverOf` keeps its
  meaning ("logs in by something other than a username") for `FirstOf`'s construction rule.
- The resolution stays on the context, so the user is still loaded once per attempt (the
  `security-policy` requirement on one load, now for every login).
- The pre-authentication input carries `Account` (the resolved user identifier) beside `Username`
  (the resolved account's username, or the identifier as typed, as today). `Input.AttemptKey()`
  returns `AccountKey(Account)` when `Account` is set, else `IdentifierKey(Username)`. The lockout
  and `httpsec` both call it, so the key a failure is recorded under is the key it is judged under.
- **Cost and timing:** a username-only login now loads the user before the pre-authentication
  phase instead of after it. Known and unknown identifiers both make that one load, then the same
  lockout reads, then either the password check or the decoy, so the order changes and the work does
  not. A locked identifier now costs one load more than before, for known and unknown alike.
- **A load that fails** is refused before the pre-authentication phase without asking the
  authenticator, as login by email already refuses it (`refuseUnresolved`): charged to the source,
  one decoy, nothing recorded against any key. Before, a username-only login reached the lockout
  first and then failed in `Authenticate`; the outcome a client sees is the same unavailable refusal.
- **Default / override:** no option. A consumer who wants no load before the lockout wraps the
  authenticator so it exposes no resolver, and keeps identifier keying (D1's line).

### D4: The lockout's API takes keys, and its view refuses strings of neither kind

- **Decision:**
  - `lockout.Policy.RecordFailure(ctx, key policy.AttemptKey)` and `Reset(ctx, key policy.AttemptKey)`
    replace the username-taking methods. A zero key is refused with `lockout.ErrInvalidAttemptKey`
    and writes nothing.
  - `Evaluate` keys on `in.AttemptKey()`. An empty `Username` with no `Account` is
    `IdentifierKey("")`, which the policy judges like any other identifier, as today.
  - The view `Policy.Attempts()` (a `policy.AttemptStore`) and its unreported methods parse the
    string they are given and refuse one that is neither kind with `ErrInvalidAttemptKey`, before the
    store is called.
- **Why refuse:** a consumer's flow that still records the bare username would otherwise write a
  key the policy never judges, so lockout would silently stop working for that flow. A refusal fails
  loudly, and `RecordFailure`'s contract already says an unrecorded failure is an error the caller
  must see. The raw stores stay key-agnostic: they store any string, so the store suites do not
  change.
- **The administrator's unlock** is `Reset(ctx, policy.AccountKey(id))`, and, for an identifier that
  names no user, `Reset(ctx, policy.IdentifierKey(s))`. `lockout` holds no user loader, so it cannot
  resolve a username itself; the godoc says which key to pass.
- **Alternative rejected:** keeping `Reset(ctx, string)` and accepting either a key string or a bare
  username. A bare username would be ambiguous (account or identifier?) and would make the
  silent-miss above a supported path.
- **Default / override:** none; this is the policy's API shape. **BREAKING** for consumers calling
  either method or recording through the view with bare usernames.

### D5: The identifier as typed keeps its own record, for the automation challenge

- **Decision:** for an identifier that resolves to an account, a refused password is recorded under
  the account's key (judged and reported) and under `IdentifierKey(typed)` through the unreported
  path, as login by email does today. For an identifier that resolves to no user, the two keys are
  the same and one record is written. A success clears both. The automation challenge reads
  `IdentifierKey(typed)`.
- **Why:** the challenge runs before resolution, so that a request it refuses reads nothing about
  any account. Keeping its record under the typed identifier means a registered username raises it
  exactly as an unknown one does.
- **What the old name's typed record does after a rename:** failures recorded under
  `name:<old>` are window failures only (the unreported path advances no streak), so the next holder
  of `<old>`, keyed by their account, never sees them, and while `<old>` names no one they age out of
  the window like any unknown identifier's.
- **One pair write for both keys, so known and unknown cost the same.** Two log writes for a known
  account against one for an unknown identifier would be a timing difference after the password
  check, telling an attacker which usernames exist. `lockout.Store` therefore gains
  `RecordFailures(ctx, key, typed string, at time.Time) error`: one atomic write (one statement in a
  SQL store) that records a failure under `key` and a window-only failure under `typed` in the
  failure log, and records once when the two are equal. Decided by the main session on 2026-11-30,
  from the draft's open question. What it writes when one of the two cannot be stored is D14.
- **The streak stays its own write.** Under a failure-streak cap, the policy advances `key`'s streak
  through `AddStreakFailure` before the pair write, exactly as `RecordFailure` does. The two are kept
  apart on purpose: a failing streak write does not skip the log, so the windowed lock keeps
  counting while the streak store fails. Folding the streak into the pair write would lose that.
- **The guarantee is equal calls, not one call.** A refused password makes the same lockout-store
  calls, in the same order, whether its identifier names an account or not: the streak advance
  under a cap, then the one pair write, then the same reads an observer or event sink needs. No
  call's presence, count or order depends on whether an account was found. This is what the
  enumeration concern requires (OWASP: responses for valid and invalid usernames take the same
  time); a literal single call is neither required by it nor true once an observer reads the
  window. Settled by the main session on 2026-11-30, at the user's direction to choose the correct
  and consistent option on research; it corrects the earlier "exactly one call" wording.
- **How the chain reaches it:** the chain holds a `policy.AttemptStore` (usually the lockout's view),
  not a `lockout.Store`, and already finds the unreported path through an optional interface. The
  pair write follows the same pattern: an optional `policy.AttemptPairRecorder` with
  `RecordFailures(ctx, key, typed string, at time.Time) error`. The lockout's view implements it:
  it parses both keys (refusing text that is no key, as D4), makes the one store call, and reports
  the key's transitions as `RecordFailure` does, never the typed record's. Every scrty attempt store
  implements it through `lockout.Store`. The chain uses it when its store offers it, and otherwise
  writes the two records as today. Decided by the main session on 2026-11-30, filling a gap the plan
  left between the store method and the login path.
- **BREAKING for consumer lockout stores:** the method joins `lockout.Store`, as D15 of
  `admin-user-rename-and-paging` folds every capability all scrty stores have.
- **Default / override:** none; the login path's recording is not configurable.

### D6: Observer reports carry the key; security events stay anonymous

- **Decision:** `lockout.Report.Key policy.AttemptKey` replaces `Report.Identifier`. An observer
  reads `Key.Account()` or `Key.Identifier()`. The lockout's security events
  (`authn_login_fail_max`, `authn_login_lock`) still name no user.
- **Why:** the observer is the consumer's audit hook, and an account lock is worth knowing by
  account. The key now tells an account from an unknown identifier. The godoc says that an
  observer which exposes reports outside the server can reveal which identifiers are accounts; the
  library's own client-facing outcomes do not.
- **Default / override:** no observer by default (unchanged). **BREAKING** for observers reading
  `Report.Identifier`.

### D7: Existing lockout rows move into the identifier namespace at upgrade

- **Decision:** a security-state migration rewrites every key in `scrty_login_attempts` and
  `scrty_login_failure_streaks` to `'name:' || username`, under the `lock_timeout` the other
  migrations use. Down removes `user:` rows and strips the `name:` prefix. Where a bare key written
  by an earlier version during a mixed-version rollout already exists beside its `name:` form in the
  streak table, Down merges the two into the bare row before stripping (the larger failure count,
  the newest failure, and the hold if either row holds), so the rollback cannot fail on the unique
  key and never lifts a hold (code review of the branch, 2026-11-30; task 9.4). The attempts table
  has no unique key and needs no merge.
- **The rewrite is exact in both directions.** An identifier may itself begin with `name:`: a
  pre-upgrade `x` beside a pre-upgrade identifier typed as `name:x` would collide on the streak
  table's unique key if the rows were prefixed in one statement, and the outcome would depend on row
  order. Up therefore prefixes row by row, longest key first, and Down strips row by row, shortest
  key first, so each row's new key is free when it is written. Down merges a `name:x` row only into an
  unprefixed `x`; a row that is itself `name:` prefixed is another identifier's, never a twin. Found
  by the review of group 9 (2026-11-30), both REPRODUCED in a scratch copy (Up failed on the unique
  key; Down after task 9.4 merged `name:name:x` into `x` and lifted its hold); task 9.5. Row by row
  costs one statement per row, which window rows ageing out within a day keep small.
- **Consequence, accepted:** state recorded under an existing account's username becomes identifier
  state that the lockout no longer applies to that account. Window counts would have aged out within
  a day; a hold on an existing account is lifted at upgrade. An unknown identifier's counts and hold
  stay in force.
- **Why not convert to account keys:** the security-state set cannot read the identity tables; they
  may be in another database or belong to the consumer (`openspec/config.yaml`, separate migration
  sets with no cross-group joins). A Go-side upgrade helper would need a store method to list keys,
  growing every attempt store for a one-off step. Holds are opt-in (`WithFailureStreakLimit`), and
  the library is pre-1.0.
- **Why not drop the rows:** that would also lift the holds and counts of unknown identifiers, which
  the conversion keeps.
- **The CHANGELOG** tells an operator who uses holds to list held keys before upgrading (one query is
  given) and to watch those accounts. The in-memory store keeps nothing across the restart an upgrade
  is.
- **Override:** a consumer applies the set with their own tool and may run their own conversion
  instead of this migration's data step; the migration is plain SQL.

### D8: Clearing after a password change and a re-proof uses the account

- **Decision:** the password-change gate clears `AccountKey(principal.ID)` and, unreported,
  `IdentifierKey(principal.Username)`, in every attempt store of the chain. A password re-proof clears
  `AccountKey(session.UserID)` and the typed identifier's record. A successful login and Basic clear
  the keys they recorded under (D5), and also, unreported, `IdentifierKey` of the account's current
  username when it differs from the identifier typed: a success by email otherwise leaves the
  window records of earlier failures typed as the username in place, keeping the automation
  challenge raised for the user's own username until they age out. Before account keying the key
  was the username, so a success cleared it; this keeps that. Clearing happens only after a correct
  password, so it reveals nothing a success does not. Decided by the main session on 2026-11-30,
  from the implementer's report on tasks 2.1–2.4.
- **The key the chain judges is cleared reported.** Of the two keys the gate and the re-proof clear,
  the one the chain judges for the principal is cleared through the reporting `Reset`, so a lifted
  hold or cleared window reaches the observer and the security events; the other is cleared
  unreported. With an authenticator that exposes an `IdentifierResolver`, the judged key is
  `AccountKey(principal.ID)`. With one that exposes none (D1's line: identifier keying), the judged
  key is `IdentifierKey(principal.Username)`, and the account key holds nothing. Clearing that key
  unreported would lift a hold with no `ReportReleased`, so an observer would keep showing the
  account as held. Decided by the main session on 2026-11-30, from the code review of the branch
  (task 9.2).
- **A store shared by a resolving and a non-resolving login** (form login with an
  `IdentifierResolver`, Basic without one, one attempt store) is judged under both keys, so the gate
  clears both reported and the observer gets a report for each. Decided by the main session on
  2026-11-30, from the implementer's report on task 9.2
  (`TestChangePasswordEndpointReportsEachJudgedKeyOfASharedStore`). The password re-proof follows
  the same rule: it clears reported every key its attempt store is judged under by the chain's
  logins, not only form login's. Decided by the user on 2026-11-30, from the review of group 9
  (task 9.6).
- **Why:** these clear an account's state; keyed by a username they would miss it after a rename.
- **Default / override:** unchanged; clearing is the chain's behaviour.

### D9: Reservation of a renamed-away username is opt-in

- **Decision** (the user's, 2026-11-30): `admin.WithUsernameReservation(d time.Duration)` on
  `NewUsers`. Default off: a rename releases the old username at once, as today. With it on, a rename
  that the store reports as `renamed` records the old username as reserved for the renamed user until
  the service clock's now plus `d`.
- **Validation at construction:** `d <= 0` fails `NewUsers` with `ErrConfig`. There is no upper bound:
  the largest `time.Duration` (about 292 years) added to any realistic clock stays representable.
- **Why opt-in:** it costs a consumer the ability to reuse a name at once, and only consumers of the
  stateless username-subject mode need it. The user-identifier subject (the default) needs nothing:
  OpenID Connect Core requires `sub` never to be reassigned, Microsoft Entra warns that a UPN change
  breaks what keys on it, and GitHub releases old names at once because its identity is the numeric
  id.
- **The period is the consumer's number:** `admin` cannot read token lifetimes. The godoc says to set
  it to at least the longest lifetime of any token issued in username-subject mode, and recommends
  the user-identifier subject as the fix.
- **Override:** the option itself; a consumer who wants another rule (for example, never reuse) keeps
  usernames out of reuse in their own application.

### D10: The store records the reservation in the rename's transaction

- **Decision:**
  - `UserStore.UpdateUser(ctx, id, version, change, release UsernameRelease)`, where
    `UsernameRelease{ReservedUntil time.Time}`; zero means record none. The store records
    `(old username, renamed user, ReservedUntil)` only when it reports `renamed`, in the same
    transaction as the rename, replacing any expired reservation of that name.
  - The store reads the old username under the row lock, and takes the identifier lock of the old
    username together with the new username and email, in key order, before any check. A creation
    of the old username, which takes the same lock, therefore runs either before the rename (and
    is refused, the name being taken) or after its commit (and is refused, the name being reserved).
  - `UserStore` gains `PurgeUsernameReservations(ctx, before time.Time) (int, error)`, deleting
    reservations whose `ReservedUntil` is at or before `before`; a zero `before` is refused with
    `ErrInvalidInput`.
- **Why a parameter, not a field of `UserChange`:** `UserChange` is the caller's input; a field the
  service fills would be a field a caller could set. A separate value keeps the reservation the
  service's decision.
- **Why not a second call after the rename:** a creation between the commit and that call would take
  the name. The brief's "inside the rename's transaction" holds only if the store writes both.
- **Compatibility:** under the previous change's D15, a capability every scrty store has joins the
  port; it is not optional. **BREAKING** for consumer `UserStore` implementations: `UpdateUser` gains
  a parameter, and `PurgeUsernameReservations` is new.
- **Default / override:** with the option off the service passes a zero release, and nothing is
  recorded.

### D11: Every scrty username write honours a live reservation

- **Decision:** a reservation is live while its `ReservedUntil` is after the store's own clock. While
  it is live, every scrty store write that sets that username to a user other than the one who
  released it is refused:
  - `UserStore.CreateUser`, `UpdateUser` and `ImportStore.ImportUser`: `AlreadyExistsError` with
    `FieldUsername`, no value in the text;
  - the identity port's `Provision` in the default identity store (used by OIDC just-in-time
    provisioning): `identity.ErrUserExists`, as for any username collision.
- **The releaser may take it back:** a rename of the user who released it onto it succeeds and
  removes the reservation.
- **Comparison is exact**, byte for byte, as usernames are compared (the previous change's D4).
  `Ada` is not blocked by a reservation of `ada`.
- **The check runs whether or not the option is on**, so reservations recorded while it was on stay in
  force after a consumer turns it off, until they expire. With no reservations, the check is one
  indexed lookup that finds nothing.
- **Import honours reservations** whether or not it records them, so that it cannot take a reserved
  name from under a token. Whether an import that renames records one is its own option (below).
- **A live reservation held by another user is kept.** When a rename releases a name that is still
  reserved, live by the store's clock, for a different user (reachable only through a store
  written to around the honour check, or clocks that disagree), the rename commits and the existing
  reservation stands; a reservation the renaming user released earlier, or an expired one, is
  replaced.
- **Override:** none for the check; uniqueness is a guarantee the stores make. A consumer
  `Provisioner` outside scrty's stores enforces reservations only if it implements the check; the
  godoc states this line.
- **Import reserves too, on its own option.** `admin.WithImportUsernameReservation(d)` on
  `NewImporter`, off by default, with the same refusal of a period of zero or less. An import that
  renames then passes the same `UsernameRelease` as `Users.Update`, through
  `ImportStore.ImportUser(ctx, user, release UsernameRelease)`. Without it, the token hazard
  would stay open through import.

### D12: Reservations expire on the store's clock and are swept

- **Decision:** `Users.PurgeExpiredReservations(ctx) (int, error)` calls
  `PurgeUsernameReservations(ctx, now)` with the service clock, and
  `admin.UsernameReservationExpiryTask(users *Users) expiry.Task` names it `username-reservations`
  with no interval, as every built-in task does. An expired reservation is inert whether or not it
  has been purged: the check compares with the store's clock.
- **Why both clocks are named:** the service stamps `ReservedUntil` from its clock (`admin.WithClock`);
  the store judges liveness from its own (`WithClock` on the store). The godoc says to give both the
  same clock; a skew between them lengthens or shortens every reservation by that skew.
- **Default / override:** no sweep runs unless the consumer schedules the task (as for every expiry
  task); the consumer may rename the task or run the purge from their own job.
- **No expiry task deletes an identity record.** The only expiry delete in the identity set is the
  reservations purge; every other built-in task deletes rows of its own security-state table. The
  sweep test runs the reservation task with every built-in task that can be built over the same
  store (sessions, one-time tokens, login attempts, rate-limit buckets); the provider, OIDC, passkey
  and recovery tasks are covered by statement inspection, since each deletes only its own tables.

### D13: Conformance and tests prove both halves on every backend

- `test/httpsecconformance`: rename scenarios (a held account stays held under its new name; the old
  name's next holder starts clean; an unknown identifier is still held), run on every adapter and
  backend the runner already covers.
- `test/admin`: reservation cases in the user store conformance suite, each load-bearing against the
  toy store with a named defect; `test/internal/adminfix`: a barrier race between a rename and a
  creation of the old username.
- The test kit's `admintest.Fixture` gains a **required** `PortsAt(now time.Time) (Ports, error)`
  hook, returning ports whose store clock is fixed at `now`, so the reservation cases hit the expiry
  boundary exactly and parallel cases do not share a clock. Required, not optional: an optional hook
  would let a store skip the reservation cases and still pass. **BREAKING** for consumer fixtures
  that run the kit; the CHANGELOG names it.
- `test`: migration tests for the key rewrite (populated database, up and down) and for the
  reservations table.

### D14: The judged key is always counted; the typed record is best effort

- **Decision:** `lockout.Store.RecordFailures(ctx, key, typed, at)` records the failure under `key`
  whenever `key` can be stored, still in the one store call (D5). The window-only record under
  `typed` is best effort: when it cannot be written (a full in-memory store has room for `key` but
  not for a new `typed`; `typed` is text a store cannot hold), the store writes `key` alone and
  returns `lockout.ErrTypedRecordNotStored`, which wraps the reason. The lockout's view treats that
  error as a recorded failure for `key`: it reports `key`'s transitions as usual and returns the
  error so the chain logs it, at WARN under its own message (the failure was counted under the
  judged key; only the record under the identifier as typed was dropped), not as an unrecorded
  attempt: a store flood must not read as the lockout having stopped counting (decided by the user on
  2026-11-30, from the review of group 9; task 9.7). Whatever shape a store gives the drop (the bare
  sentinel, a wrap with a reason, a type that matches it through `Is` alone), the view wraps it in a
  node of its own, with the sentinel as a direct cause, before joining a failed streak write to it, so
  the chain can always tell the drop from the failure beside it and logs the latter at ERROR (reviews
  of 9.5–9.7, REPRODUCED for the bare sentinel and for an `Is`-only type: the streak failure was
  logged only at WARN). An error a store itself joins to the sentinel cannot be told from the reason
  a store wraps with it, so it is read as part of the drop and logged at WARN (accepted; the
  `RecordFailures` godoc says so). Only when `key` itself cannot be written (a full in-memory store with
  no room for a new `key`, or unstorable `key` text, which for an unknown identifier is also
  `typed`) is nothing written and the error returned, as `RecordFailure` does.
- **Why:** the judged key is the lockout; the typed record only feeds the automation challenge. The
  earlier all-or-nothing pair let an attacker who filled the in-memory store keep an account's
  count from growing by typing a new case variant of its email on every guess: each variant
  resolved to the account, the account's existing entry kept pre-authentication readable, and each
  refused password's pair was refused whole, so the account never locked (code review of the
  branch, 2026-11-30; REPRODUCED by `TestLogin_FullStoreStillLocksTheAccount`, which counted 0 of
  five failures before the fix). Before this change the account's
  own `RecordFailure` succeeded on its existing entry. Counting the judged key matters more than
  keeping the two records atomic.
- **Equal calls are kept:** the login still makes one `RecordFailures` call whether or not an
  account was found (D5); only what the store manages to write inside that call differs, and only
  under store exhaustion or unstorable text.
- **Supersedes** D5's "all or nothing" wording and the accepted full-store row of the failure-modes
  table. Decided by the main session on 2026-11-30.
- **Default / override:** none; the store contract. A consumer store implements the same contract;
  the `RecordFailures` godoc states it.

## Failure modes

### Lockout keyed by account (D1 to D8)

| Failure | State | What the caller sees |
|---|---|---|
| A held account is renamed | Handled, tested | Still held under the new username and by its email; no password is compared |
| The old username is taken by another user | Handled, tested | That user resolves to their own identifier and starts clean |
| The old username names no one after the rename | Handled, tested | Keyed by identifier; counted, locked and held as any unknown identifier |
| Unknown identifier | Handled, tested | Same counts, refusals, status and password work as a known one |
| User lookup fails during resolution | Handled, tested | Unavailable refusal after one decoy, charged to the source, nothing recorded; the lockout is not consulted |
| The request's own context ends during resolution | Handled, tested (existing path) | The uniform failure joined with the context's error; nothing recorded |
| The identifier is one user's username and another user's verified email | Handled, tested (existing conflict) | Keyed by identifier; uniform failure and the conflict event |
| A loader returns an account with an empty username | Handled, tested (existing) | Refused as unknown, keyed by identifier |
| A loader returns an account with an empty user identifier (at any login, Basic included) | Handled, tested; BREAKING, recorded in the CHANGELOG (task 9.3) | Refused as unknown, keyed by identifier, a contract-breach record; never the shared key `user:` |
| A consumer resolver returns `Key` without `Details` | Handled, tested | Keyed by `IdentifierKey(Key)`, as its key is used today |
| A consumer resolver's `Details.ID` names an account other than the one its authenticator authenticates | Accepted | The resolver's documented contract, as today for `Key`; scrty cannot check it |
| A `FirstOf` without an email-login member puts a consumer's password member before scrty's | Accepted (D3), documented | Resolution goes through scrty's member, so the lockout keys the attempt under scrty's account for that username while the consumer's member decides the password; each attempt also costs one scrty user load. Order the members so the deciding one comes first, or expose no resolver; the `NewFirstOf` godoc says so |
| A consumer authenticator exposes no resolver | Accepted (D1 line) | Keyed by the identifier as typed; a rename leaves its state behind as before |
| A rename commits between resolution and the password check | Handled (by design) | The attempt is judged and recorded under the user identifier, which the rename does not change |
| A failure is recorded concurrently with a rename | Handled (by design) | Recorded under the user identifier either way |
| Case variants of a username | Accepted (unchanged) | Usernames are exact: `ADA` is an unknown identifier with its own budget, as today |
| Case variants of an email (login by email) | Handled, tested (existing) | Resolve to the account and share its key |
| An identifier that looks like a key, such as `user:<id>` | Handled, tested | Keyed `name:user:<id>`; it never reaches the account's state |
| `RecordFailure` or `Reset` given the zero key | Handled, tested | `ErrInvalidAttemptKey`, nothing written |
| The view given a bare username or any string of neither kind | Handled, tested | `ErrInvalidAttemptKey`, store not called |
| Consumer code reads a raw attempt store (not the policy's view) by bare username | Accepted (D2, D4) | It finds nothing, without an error: every row the chain and the lockout write is `name:` or `user:` prefixed, and raw stores accept any string. The `AttemptStore` godoc and the CHANGELOG say the string is an attempt key |
| An administrator resets with a bare username, as the old godoc said | Handled (compile time) | The method takes an `AttemptKey`; the code does not compile until it passes one |
| The typed-identifier record fails while the account's succeeds | Handled, tested (D14) | Through `policy.AttemptPairRecorder` (every scrty store) the judged key is written and the typed record dropped, with `lockout.ErrTypedRecordNotStored` logged at WARN under its own message (D14). A consumer store without it gets the two separate writes, each attempted and logged on its own |
| A known account's failure makes two writes, an unknown's one | Handled, tested (D5) | One `RecordFailures` pair write for both, through `policy.AttemptPairRecorder`; the same call sequence for known and unknown |
| A consumer wrapper embeds `lockout.Store` and overrides only `RecordFailure` (metrics, filtering, fault injection) | Accepted (D5), documented | It compiles, and the pair write is promoted from the inner store, skipping the wrapper's override. The `RecordFailures` godoc and the CHANGELOG say an embedding wrapper must override it too |
| The in-memory store is full, holds a known account's key, and its typed identifier is new (an attacker flooding the store, then typing a new case variant per guess) | Handled, tested (D14) | The account's failure is counted under its key; only the typed record is dropped, with `ErrTypedRecordNotStored` logged. The account locks as configured |
| The in-memory store is full and a known account's key is not yet in it | Accepted (existing capacity limit) | Nothing is written and `ErrAttemptStoreFull` is logged, as `RecordFailure` on a full store always did; the capacity flood is the documented limit of the in-memory store, which a durable store does not have |
| A consumer resolver maps text a store cannot hold to an account | Handled, tested (D14) | The account key is written; the unstorable typed record is dropped with `ErrTypedRecordNotStored` |
| The streak write fails and the pair write succeeds (or the reverse) | Handled, tested (existing) | Each is attempted; the errors are joined; the window keeps counting while the streak store fails |
| The chain's attempt store is a consumer's that does not implement `policy.AttemptPairRecorder` | Accepted (D5) | Two writes for a known account against one for an unknown: one extra round trip after equal password work. The godoc tells consumer stores to implement it |
| An observer exposes reports outside the server | Accepted (D6) | The key tells an account from an unknown identifier; the godoc warns |
| A user is soft-deleted with a hold | Accepted | The hold stays under the user identifier, which is never reused; `Reset(AccountKey(id))` removes it. The deleted user's username stays taken, so no one inherits anything |
| Account holds and counts recorded before the upgrade | Accepted (D7) | No longer applied to the account; the CHANGELOG gives the query to list held keys first |
| The key-rewrite migration meets a long transaction on the table | Handled (migration bound) | It fails within `lock_timeout` and leaves nothing changed |
| A rollback (Down) after a mixed-version window, with `x` and `name:x` both in the streak table | Handled, tested (D7) | The two rows merge into `x`: larger count, newest failure, the hold kept; the rollback completes |
| During a mixed rollout, an earlier version records a streak for an identifier typed as `name:x`, then Down runs | Accepted (D7) | The bare `name:x` row cannot be told from the new version's key for `x`: it merges into, or is stripped to, `x`, and its hold moves to `x`. No rule can tell them apart; it gives no power an attacker lacks, who can type `x` on the earlier version directly |
| Pre-upgrade identifiers `x` and `name:x` both have streaks (any client can type both) | Handled, tested (D7, task 9.5) | Up completes in any row order: they become `name:x` and `name:name:x`, and Down restores both, distinct, with their holds |
| The new version runs before the key-rewrite migration, or old and new versions run side by side during a rollout | Accepted (D7, decided by the user 2026-11-30) | The set must be applied before the new version runs. Run first, the new version's keys are prefixed a second time and its account state is orphaned, and a key the new version wrote is prefixed a second time like any other. While old and new versions run together, each writes keys the other never reads, so the window is a lockout gap. The rewrite stays exact (no guard on existing prefixes), because a guard would misread a pre-upgrade identifier typed as `name:x`; the CHANGELOG and the migration's comment state the order |
| The key-rewrite migration meets a large attempt table | Accepted | `lock_timeout` bounds only the wait for the lock; the two table-wide updates then run to completion in one transaction, holding row locks and leaving dead tuples for vacuum. Window rows age out within a day, so the tables stay small in practice |
| A user who failed typing the username signs in by email | Handled, tested (D8) | The success clears the account key, the typed email and the username's identifier record, so the automation challenge is not left raised for the username |
| The attempt store is slow when the password-change gate or a password re-proof clears | Accepted (existing bound) | Each clears two keys in each attempt store, each write under its own detached `detach.WriteTimeout`, so the response can wait up to twice that per store. The re-proof's clearing used the request context before task 9.6 and shares the gate's since: a client that hangs up after a correct password still has its failures cleared, as at the gate |
| A store shared by a login with a resolver and one without: a password change or re-proof clears it | Handled, tested (D8, tasks 9.2 and 9.6) | Every key the store is judged under is cleared reported, one report each |
| A chain whose authenticator exposes no resolver: a password change or re-proof clears a held identifier | Handled, tested (D8) | The identifier key the chain judges is cleared reported: the observer gets `ReportReleased` (or `ReportCleared`) and the security events are emitted |
| The password-change gate's clearing fails | Handled, tested | Logged as one error record per store, joining the account's and the username's failures; the consumer's response stands |

### Username reservation (D9 to D12)

| Failure | State | What the caller sees |
|---|---|---|
| `WithUsernameReservation(0)` or a negative period | Handled, tested | `NewUsers` fails with `ErrConfig` |
| Option off | Handled, tested | No reservation recorded; the old name is free at once |
| Creating a user with a live reserved username | Handled, tested | `AlreadyExistsError{FieldUsername}`, no value in the text, nothing written |
| Renaming another user onto it | Handled, tested | Same refusal; the update writes nothing |
| The releaser renames back onto it | Handled, tested | Succeeds; the reservation is removed |
| Import of another identifier with it | Handled, tested | `AlreadyExistsError{FieldUsername}`, nothing written |
| OIDC just-in-time provisioning with it (default identity store) | Handled, tested | `identity.ErrUserExists`, as a collision |
| A creation races the rename that releases the name | Handled, tested (barrier race) | The creation is refused either way: before the commit the name is taken, after it reserved |
| Two renames release and claim one name at once | Handled, tested | At most one claim succeeds; identifier locks serialise them |
| A rename re-sends the current username | Handled, tested | Not a rename; no reservation recorded |
| A refused or stale rename | Handled, tested | Nothing recorded; the transaction rolls back |
| The rename commits but its reservation insert fails | Not reachable | One transaction: both commit or neither |
| A reservation at exactly its `ReservedUntil` | Handled, tested | Expired: the name is free (live means strictly after now) |
| Store clock and service clock disagree | Accepted (D12) | Each reservation is longer or shorter by the skew; the godoc says to share one clock |
| The purge fails or never runs | Accepted | Expired rows stay but are inert; the task reports the error |
| `PurgeUsernameReservations` with a zero cutoff | Handled, tested | `ErrInvalidInput`, nothing deleted |
| A reserved name differs only in case from the requested one | Accepted (exact usernames) | Not blocked; follow-up `username-case-folding` |
| The option is turned off with live reservations | Accepted, documented | They are honoured until they expire |
| A user releases a name and is then deleted | Accepted | The reservation stands until it expires; no one can take the name meanwhile |
| Import renames a user | Handled, tested (D11) | With `admin.WithImportUsernameReservation(d)` it reserves the old name as an update does; without it the name is free at once, as with the option off on `Users` |
| An identifier, reservation or role-holder check in the GORM store returns no row (a consumer connection wrapper or callback rewrote the result) | Handled, tested | The write is refused with an error naming no identifier, and nothing is written: the check fails closed. On PostgreSQL an `EXISTS` query always returns a row, so this changes nothing there |
| A consumer store written before this change | Accepted (BREAKING) | It fails to compile until it takes the release and purges |
| A consumer store that ignores the release or the check | Handled, tested (conformance) | Its run of the admin suite fails named cases |
| An import whose insert collides with a creation of the same identifier, racing a third write on the created user's username | Accepted | The import's second batch of identifier locks is out of key order, since the colliding row's username is known only after the insert waits; PostgreSQL detects the deadlock (40P01) and aborts one transaction, returned as a database failure; nothing written; a retry succeeds |
| A consumer `Provisioner` outside scrty's stores | Accepted (D11 line) | It honours reservations only if it checks them; documented |
| A token outlives the reservation period | Accepted (D9) | The consumer chose the period; the godoc says to cover the longest username-subject lifetime |

## Security review notes

Recorded on 2026-11-30, after the final gate (8.1) and the whole-branch review (8.2).

- **Focused security review of the branch** (`/security-review`, read-only, the `.go` and `.sql`
  diff against `main`): no vulnerability met the reporting bar (exploitable, confidence 8/10 or
  more). Checked and found sound:
  - lockout bypass: key-prefix confusion (`user:<id>` typed lands under `name:user:<id>`), the empty
    identifier (`AccountKey("")` is the zero key; `ParseAttemptKey("user:")` refuses), the judged
    key equal to the recorded key on every path (form, Basic, re-proof, recovery), a failing lookup
    refused before the authenticator;
  - clearing another user's state: every clearing path clears only the caller's own keys;
  - enumeration: no new difference in status, error or call sequence between known and unknown
    identifiers;
  - reservations: all statements parameterised; `released_by` is `NOT NULL`, so provisioning's
    NULL never matches the releaser exclusion; every write path checks under the username's lock;
  - data exposure: error texts name fields, never values.
  It noted, as operational rather than exploitable, that the key-rewrite migration lifts holds
  recorded under existing accounts' usernames at upgrade (D7, CHANGELOG).
- **Automated security guidance during implementation:** flagged that `Provision` did not yet honour
  reservations (closed by task 4.7) and that stored lockout state would be ignored after the key
  change (closed by the migration, D7, and the migration order recorded in the failure modes).
- **Code review of the branch** (`/code-review high`), four gaps, each UNREPRODUCED until its task's
  red step, planned as group 9:
  - a full in-memory store could keep a known account from locking (D14, task 9.1), the most
    important, since it is a lockout bypass under store exhaustion;
  - without a resolver, a password change or re-proof lifted a hold unreported (D8, task 9.2);
  - the refusal of an account with an empty user identifier was missing from the CHANGELOG and
    contradicted by the Basic godoc (task 9.3);
  - Down could fail on the streak table's unique key after a mixed-version window (D7, task 9.4).

## Risks / Trade-offs

- [Holds on existing accounts are lifted at upgrade] → D7; opt-in feature, pre-1.0, CHANGELOG step
  to list held keys before upgrading.
- [A username-only login now loads the user before the lockout] → Same work, reordered; a locked
  identifier costs one load more, equally for known and unknown.
- [A known account's failure writes two keys] → D5: one atomic pair write, and the same store calls as an unknown identifier's.
- [Every consumer `UserStore`, lockout caller and observer breaks] → The owner waived compatibility
  for the only consumer (previous change D15), and confirmed on 2026-11-30 that breaking changes
  may be delivered to existing features, released ones included; the CHANGELOG names each change.
  A break is therefore not a review finding on its own; an unrecorded one is.
- [Reservations add a lookup to every username write] → One indexed primary-key lookup.

## Migration Plan

1. Before upgrading, an operator who uses failure-streak holds lists held keys:
   `SELECT username, held_at FROM scrty_login_failure_streaks WHERE held_at IS NOT NULL`.
2. Apply the security-state set (the key rewrite) and, for the default identity store, the identity
   set (the reservations table), **before** any instance runs the new version. Each runs in its own
   transaction. Old instances still running after the rewrite record under keys the new version
   never reads, so finish the rollout promptly; the gap closes when the last old instance stops.
3. Replace `Policy.Reset(ctx, username)` with `Reset(ctx, policy.AccountKey(id))`, observers' reads
   of `Report.Identifier` with `Report.Key`, and update consumer `UserStore` implementations.
4. To use reservations, add `WithUsernameReservation` and schedule
   `admin.UsernameReservationExpiryTask`.

Rollback: the down migrations restore the earlier key form (account rows are dropped, since no
username can be recovered from an identifier) and drop the reservations table.

## Open Questions

None. Resolved by the main session on 2026-11-30:

- One pair write records both keys of a refused password (D5), and known and unknown identifiers make
  the same lockout-store calls in the same order.
- Holds on existing accounts lifted at upgrade are accepted (D7): pre-1.0, opt-in holds, and the
  CHANGELOG gives the query to list them first.
- The `username` columns of the attempt and streak tables keep their names: behaviour does not
  change, and renaming them churns three stores and their migrations for no outcome.
- The importer gains its own reservation option (D11), so an import that renames reserves as an
  update does.

## References

**Researched** (accessed 2026-11-30; read through a summarising fetch or search tool):

- D1:
  - [NIST SP 800-63B-4, Authenticators](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/):
    failed authentication attempts are rate-limited per subscriber account.
  - [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html):
    the failed-login counter is associated with the account.
  - [Keycloak `DefaultBruteForceProtector`](https://raw.githubusercontent.com/keycloak/keycloak/main/services/src/main/java/org/keycloak/services/managers/DefaultBruteForceProtector.java):
    login failures are recorded and looked up by user id.
  - [ASP.NET Core `IdentityUser`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.identity.identityuser-1):
    `AccessFailedCount` and `LockoutEnd` are properties of the user record.
- D5 (equal calls, 2026-11-30):
  - [OWASP Authentication Cheat Sheet, Authentication and Error Messages](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages):
    valid and invalid usernames must not be told apart by response or by response time. Primary
    documentation, not re-read on that date.
- D9:
  - [OpenID Connect Core 1.0, §5.7 Claim Stability](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability):
    only `sub` with `iss` is a stable identifier; `sub` is never reassigned.
  - [Microsoft Entra: troubleshoot UPN changes](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/howto-troubleshoot-upn-changes):
    systems keyed on the UPN break when it changes, and should key on a stable identifier.
  - [GitHub: changing your username](https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-user-account-settings/changing-your-github-username):
    an old username becomes available to anyone at once.

D2 to D8 and D10 to D13 are reasoned from scrty's own settled specs (`security-policy`,
`http-security-chain`, `security-administration`, `schema-migrations`, `expiry-sweeping`), the
previous change's D2, D4, D5 and D15, the project's library-design and defensive-coding rules, and
the established design.
