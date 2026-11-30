# Proposal

## Why

`admin.Users.Update` can now rename a user (change `admin-user-rename-and-paging`). Two things a
rename leaves behind were accepted there and documented rather than fixed (its D5 and its token
rows), because fixing them needed decisions of their own:

**Lockout state stays with the old name, not the account.** Failure counts, streaks and holds are
keyed by the identifier string. After a rename the renamed account escapes its own lock and hold,
and whoever later takes the old username inherits them. A hold never expires, so that person is
refused before their password is checked until someone clears it. NIST SP 800-63B-4 and OWASP limit
failed attempts per account, not per name. (UNREPRODUCED as a test: the behaviour follows from the
code and is described in the previous change's D5; the first task of this change reproduces it.)

**A stateless username-subject token outlives the name it carries.** In username-subject mode, the
standalone `authenticate.JWTAuthenticator` builds the principal from the token's subject without
loading a user. A token still valid after a rename keeps authenticating under the old username, and
once another user takes that username it names that user. scrty cannot see token lifetimes from
`admin`, so only an opt-in, consumer-sized reservation of the released name can close the window.
(UNREPRODUCED as a test; the previous change accepted and documented it.)

## Independence and release

This change is independent of `admin-user-rename-and-paging` and targets a later release. That
change ships as it is, with its documented and accepted limits (its D5 and its token rows in the
failure modes, and the `UserChange.Username` godoc that tells administrators to reset the old
username's lockout). Nothing in `admin-user-rename-and-paging` waits for this change, and releasing
the next version does not depend on it. This change is stacked on that branch only because it edits
the godoc and ports that change introduced.

## What Changes

**Lockout follows the account:**

- Every password login (form login, HTTP Basic, the password re-proof, account recovery's password
  proof) resolves the identifier to an account before the pre-authentication phase, with or without
  login by email. Today it resolves only with login by email.
- Lockout state is keyed by the account's user identifier when the identifier resolves to a user,
  and by the identifier as submitted only when it resolves to no user. Unknown identifiers are still
  counted, locked and held exactly as today, so lockout still cannot tell an attacker which
  usernames exist.
- A key is a namespaced text value (`user:<id>` or `name:<identifier>`) stored in the existing
  attempt and streak columns. The `policy.AttemptStore` and `lockout.Store` ports keep their
  signatures.
- **BREAKING:** `policy` gains the `AttemptKey` type with `AccountKey` and `IdentifierKey`, and
  `policy.Input` gains `Account`. `lockout.Policy.RecordFailure` and `Reset` take an `AttemptKey`
  instead of a username. `lockout.Store` gains `RecordFailures`, which records a refused password's
  account key and typed identifier in one write, so known and unknown identifiers make the same store calls. The
  policy's attempt view refuses a key string that is neither kind. The
  observer's `Report` carries the key instead of the raw identifier, so it can now tell an account
  from an unknown identifier.
- A rename needs no lockout step: the state stays with the user identifier, and the old username,
  once another user holds it, resolves to that user and starts clean. The `UserChange.Username`
  godoc stops telling administrators to call `Reset` on the old username.
- Clearing after a password change at the resolve endpoint, and after a password re-proof, uses the
  account's key.
- **BREAKING (data):** a security-state migration moves every existing attempt and streak row into
  the identifier namespace. State recorded under an existing account's username therefore stops
  applying to that account at upgrade: its counts and any hold are no longer enforced.

**Opt-in reservation of renamed-away usernames:**

- `admin.WithUsernameReservation(d time.Duration)` on `NewUsers`, off by default. A period of zero
  or less fails construction with `ErrConfig`.
- With it on, a rename records the old username as reserved for the renamed user until now plus
  `d`, in the rename's own transaction.
- While a reservation is live, every scrty write that sets a username refuses it with the
  already-exists error for the username, with no value in the text: creating a user, renaming onto
  it, importing it under another identifier, and provisioning it in the default identity store.
  The user who released it may take it back.
- `admin.WithImportUsernameReservation(d time.Duration)` on `NewImporter`, off by default, so an
  import that renames reserves the old name as an update does.
- Reservations expire on the store's clock and are purged by a new expiry task,
  `username-reservations`.
- **BREAKING for consumer stores:** `admin.UserStore.UpdateUser` takes the reservation to record,
  and `UserStore` gains `PurgeUsernameReservations`. Under the previous change's D15, a capability
  every scrty store has joins the port; it is not an optional port.
- The godoc tells consumers to set the period to at least the longest token lifetime they issue in
  username-subject mode, and recommends the user-identifier subject (the default) as the real fix.

Not in this change:

- Case-insensitive usernames or reservations. They stay exact, as usernames are everywhere
  (follow-up `username-case-folding`).
- Carrying account holds across the upgrade. No security-state migration can read identity tables.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-policy`: lockout is keyed by the resolved account for every login, not only with login
  by email; one user load serves resolution and authentication; observer reports carry the attempt
  key; a renamed account keeps its lockout state; keys of neither kind are refused.
- `http-security-chain`: a password change clears the account's failures; the password logins keep
  a renamed account's lockout and start the old name clean for its next holder.
- `schema-migrations`: lockout rows written before this change move into the identifier namespace.
- `security-administration`: opt-in reservation of renamed-away usernames, enforced by every user
  store and by import, expiring and purged.
- `default-identity-store`: provisioning refuses a reserved username; the identity set gains the
  reservations table.
- `expiry-sweeping`: an expiry task deletes expired username reservations.

## Impact

- `policy`: `AttemptKey`, `AccountKey`, `IdentifierKey`, `ParseAttemptKey`, `Input.Account`,
  `Input.AttemptKey`; the `AttemptStore` godoc about keys.
- `policy/lockout`: `Evaluate` keys by `Input.AttemptKey`; `RecordFailure` and `Reset` take an
  `AttemptKey`; the view refuses unparseable keys (`ErrInvalidAttemptKey`); `Report.Key` replaces
  `Report.Identifier`; package documentation.
- `authenticate`: `FirstOf` resolves through its first password member when no member logs in by
  email; the `IdentifierResolver` contract says that an account is keyed by `Details.ID`; a resolved
  account with an empty identifier is refused as unknown.
- `httpsec`: `resolveIdentifier` runs for any authenticator that exposes a resolver; the form login,
  Basic, re-proof, recovery password proof and password-change gate record and clear under
  attempt keys; the post-authentication input keeps the username.
- `store/migrate/securitystate`: one migration rewriting existing keys. `store/migrate/identity`: one
  migration creating `scrty_username_reservations`.
- `admin`: `WithUsernameReservation`, `UsernameRelease`, the `UpdateUser` signature,
  `PurgeUsernameReservations`, `Users.PurgeExpiredReservations`, `UsernameReservationExpiryTask`, and
  the `UserChange.Username` godoc.
- `internal/pgschema`, `store/pgxstore`, `store/sqlstore`, `store/gormstore`: reservation
  statements, the reservation check in every username write (admin create, update, import; identity
  `Provision`), the purge.
- `test` module: the lockout conformance scenarios for renames, the admin conformance and race cases
  for reservations, migration tests, regenerated mocks.
- `CHANGELOG.md` and `README.md`: BREAKING entries for the lockout API, the observer report, the
  upgrade's effect on stored lockout state, and the `UserStore` change.
