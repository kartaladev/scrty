# Design

## Context

- **Schema today** (`store/migrate/identity/20261201000000_identity.sql`):
  - `scrty_users.username text NOT NULL UNIQUE` is byte-exact and covers deleted rows. Soft deletion keeps the username (settled requirement "Soft deletion hides the user and keeps the username").
  - A non-unique list index **`scrty_users_username_lower`** on `(lower(username), id)` already exists (line 73), serving paging. Its name is taken.
  - `scrty_username_reservations.username` is the primary key, byte-exact.
- **Queries today** (`internal/pgschema`):
  - `UsernameReserved` (`admin_reservations.go:18`) and `TakeBackUsername` (`:41`) compare `username = $1`.
  - `UsernameTaken` (`admin.go:125`), used by `checkIdentifiers` and `diagnoseCollision` in all three stores, compares exactly.
  - `InsertUser` (provisioning, `identity.go:94`; gorm at `store/gormstore/identity.go:421`) uses `ON CONFLICT (username) DO NOTHING`; `InsertAdminUser` uses `ON CONFLICT DO NOTHING`.
  - `UsernameHeldByLiveUser` (the username-versus-email clash) compares `lower(username) = lower($1)`.
  - `IdentifierLockKeys` takes `hashtextextended(lower(v), 0)`, so writers of case variants already serialise on one advisory lock.
  - Emails are unique on `lower(email)` among live users (settled requirement "Live users' emails are unique, ignoring case").
- **Stores.** `sqlstore`, `pgxstore` and `gormstore` are all PostgreSQL. CI covers 15.19 and 18.6. Migrations are plain goose SQL with no Go step, and a released migration is never edited (settled requirement). A `DO` block needs `-- +goose StatementBegin` / `StatementEnd` (precedent: `store/migrate/securitystate/20261201000000_security_state.sql:11`).
- **No store sees a constraint name.** `isUniqueViolation` checks the SQLSTATE only (`store/sqlstore/admin_users.go:65`, the same in pgxstore and gormstore), and `storekit.Detached` drops the driver text (`internal/storekit/storekit.go:345`). The settled `admin-user-rename-and-paging` design already records that sqlstore cannot read constraint names.
- **The port contract.** `admin.UserStore`'s `CreateUser`, `UpdateUser` and `ImportUser` godoc promise usernames and reservations "compared exactly, byte for byte" (`admin/ports.go:93-96, 111, 113-116, 276`). Uniqueness "belongs to the store" (`admin/doc.go`), so a consumer's own store runs the public conformance suite (`admintest.RunConformanceSuite`), whose case `Users/Reservation/CaseDiffers` (`test/admin/conformance_reservations.go:205-207`) asserts a case variant is created, and whose guard treats folding as a defect (`test/admin/toystore_test.go:146-147, 413`; `conformance_guard_test.go:146`).
- **Admin validation** (`admin/validate.go`, `admin/records.go`): a username must be non-blank, have no edge white space, be valid UTF-8 with no control characters, and stay within `MaxTextBytes`. Invisible format characters such as U+200B, and text that is not NFC, are accepted: the established decision F41 accepted format characters and un-normalised names. This change departs from F41 (D4).
- **Admin error guarantees** (settled): error text never holds a username (`admin/doc.go:99`), and every failure matches exactly one sentinel.
- **Established decision, `security-administration` F71.** Identifiers match exactly by contract. A loader that folds case, beside attempt and lockout records keyed by the typed text, counts each case variant separately, and shows the automation challenge inconsistently. That is a lockout weakening and an enumeration signal.
- **Planned follow-up.** The capability map already names `username-case-folding` (security-administration, default-identity-store), deferred by `admin-user-rename-and-paging` and `rename-lockout-and-reservation`. This change is that follow-up.

## Goals / Non-Goals

**Goals:**
- No two users, deleted ones included, have usernames equal ignoring case.
- Reservations block every case variant of the reserved name.
- New usernames hold no invisible format characters and are NFC, under a policy the consumer can replace.
- One case comparison everywhere the schema folds.
- The guarantee binds every `admin.UserStore`, not only scrty's (owner's decision, 2026-12-02).

**Non-Goals:**
- **A case-insensitive lookup.** It would undo F71. It is unnecessary for the security goal: with folded uniqueness, an exact lookup can only refuse a variant, never resolve the wrong account.
- **PRECIS (RFC 8265) canonical storage.** It destroys the typed case, needs existing rows rewritten, differs from PostgreSQL `lower()` (width mapping, `İ`), and its output moves with Unicode versions.
- **Confusable (lookalike) detection** such as Cyrillic `а` for Latin `a`. UTS #39 warns that its skeletons are unstable across Unicode versions and must not be used as a normal form, and its script checks flag many legitimate names. It is accepted, and left to a consumer policy (D4).
- **Re-checking usernames already stored.** The policy applies to new and changed usernames only.
- **Applying the policy to imports.** Import moves existing accounts from another system and keeps the rules it has today (settled "Import is unchanged by renames"). Uniqueness ignoring case (D1) still applies to it. A consumer who wants the policy on imported names runs `DefaultUsernamePolicy()` on their rows first.
- **Folding beyond `lower()`.** `ß`/`SS`, full-width forms, and anything a C or POSIX ctype leaves unfolded are not folded. Accepted (see Failure modes).

## Decisions

### D1. Unique on `lower(username)`, over all users, in a new migration

- **Mechanism.** A new identity migration, timestamped after `20261202000000`:
  1. `SET LOCAL lock_timeout = '5s'`.
  2. `LOCK TABLE scrty_users IN SHARE MODE;` so no writer can add a case variant between the guard and the build. Writers wait while the migration holds the lock; `lock_timeout` bounds only the migration's wait to acquire it.
  3. Detect collisions, inside `-- +goose StatementBegin` / `StatementEnd`. A `DO` block counts the users whose folded username is shared, and raises, naming at most the first 100 user identifiers in id order and the total count, never a username:

     `scrty: N users have usernames that differ only in letter case; resolve them before this migration: users <id>, ... (first 100)`
  4. `CREATE UNIQUE INDEX scrty_users_username_folded ON scrty_users (lower(username));`
  5. `CREATE INDEX scrty_username_reservations_folded ON scrty_username_reservations (lower(username));`
  6. Down drops the two new indexes, `IF EXISTS`. It never touches the baseline's `scrty_users_username_lower`.
  - **As built.** The reservations index (step 5) is built before the users index (step 4). In this order a writer that slipped in after the guard would be visible, so the tests prove the explicit `LOCK TABLE` is needed; in the listed order the unique build's own lock would hide a missing one. The guard raises SQLSTATE 23505, the code PostgreSQL itself uses for a duplicate key.
- **Why the guard.** Building a unique index over colliding rows fails on its own, but PostgreSQL's message quotes the colliding username (`Key (lower(username))=(…) is duplicated`). The guard fails first, with identifiers only. The `SHARE` lock makes the guard's answer hold for the build.
- **The exact constraint and the list index stay.** Dropping either changes nothing the guarantee needs, and the list index still serves paging.
- **Why `lower()` and not a Go-computed key.**
  - The clash check, the lock keys and the email index already use `lower()`. One comparison within one database is consistent by construction.
  - Migrations are plain SQL, so a key computed in Go could not be back-filled.
  - The cost: `lower()` follows the database's ctype. Under C or POSIX it folds ASCII only, and a dump restored under another locale can change which names collide. Both are accepted in Failure modes.
- **Default:** on. It is a schema guarantee.
- **Override:** none, by design. A consumer wanting a stricter fold (for example PRECIS) canonicalises before calling. A looser one would be the duplicate accounts this change removes. The line is stated in the `LoadByUsername`, `admin` and `admin.UserStore` godoc (`library-design.md` rule 4).

### D1a. Stores detect the collision before the write, and keep the index as the backstop

- **Mechanism.**
  - `UsernameTaken` compares `lower(username) = lower($1)` over all users. `checkIdentifiers` (create and rename) and `diagnoseCollision` (admin create's zero-row insert) therefore report the folded collision as the already-exists error naming `username`, in all three stores.
  - Provisioning (`InsertUser`, sqlstore, pgxstore, gormstore) checks `UsernameTaken` under the identifier lock it already holds, and returns `identity.ErrUserExists` on a folded match.
  - A SQLSTATE 23505 from `InsertUser` that still reaches the store (a race the lock should prevent) maps to `identity.ErrUserExists`, never to a generic failure. The OIDC broker then answers its "provisioning refused" outcome, not a server error.
- **No constraint-name mapping.** The stores cannot see constraint names (Context). The folded pre-check gives the precise error; the index guarantees the outcome.

### D2. Lookup and identifier keys stay exact

- **Mechanism.** No change to `LoadByUsername`, the attempt and lockout keys, or the challenge.
- **Default:** exact.
- **Override:** a consumer that wants case-insensitive sign-in lower-cases usernames before writing and before loading. This is the settled scenario "Consumer normalizes usernames", kept in the modified requirement.

### D3. Reservations are compared ignoring case

- **Mechanism.**
  - `UsernameReserved` compares `lower(username) = lower($1)`, served by the new non-unique index.
  - `TakeBackUsername` compares `lower(username) = lower($1) AND released_by = $2`, so a user who releases `ada` and takes back `Ada` removes the `ada` row too.
  - `ReserveUsername` keeps its exact key. Two rows for `Ada` and `ada` may coexist, and that is harmless, because the check is `EXISTS` over the folded name.
  - The `released_by` exclusion still applies per row, so the user who released `alice` may take `Alice` back within the window, and nobody else may.
  - Rows written before the migration for case variants by two different releasers block each other's releaser until they expire. Accepted (see Failure modes).
- **No unique index on reservations.** Existing case-variant rows would then make the migration fail over short-lived data.
- **Default and override:** follow the reservation requirement already settled. No new knob.

### D4. A replaceable username policy in `admin`

- **Mechanism.**

  ```go
  // UsernamePolicy decides whether a new username is acceptable. It runs
  // after admin's own fixed checks (non-blank, no edge white space, valid
  // UTF-8, no control characters, length).
  type UsernamePolicy interface {
      CheckUsername(username string) error
  }

  // DefaultUsernamePolicy refuses Unicode category Cf anywhere and text that
  // is not NFC.
  func DefaultUsernamePolicy() UsernamePolicy

  func WithUsernamePolicy(p UsernamePolicy) UsersOption // nil or typed nil, or given twice, is ErrConfig
  ```

- **When it runs.**
  - **Create:** always.
  - **Update** with a username: `Users.Update` reads the user with `GetUser`. It skips the policy when the requested username equals the stored one byte for byte (the settled "A re-sent username is not checked again"). Otherwise it runs the policy. The store re-checks the caller's version on write, so a concurrent rename between the read and the write fails with the version conflict, never with an unchecked name.
  - **Import:** not applied (Non-Goals).
- **Refusals keep the settled error guarantees.**
  - A refusal is `ErrInvalidInput`, with fixed text naming the policy, never the consumer error's text: the consumer error may quote the username. The consumer error is kept for `errors.As` only, detached as `porterr` does for other ports.
  - A policy error that matches any `admin` sentinel (`ErrAlreadyExists`, `ErrNotFound`, …) is a consumer defect and is still answered as `ErrInvalidInput`, so every failure keeps exactly one sentinel.
  - A panic in a consumer policy propagates: it is the consumer's defect, as for other consumer ports.
- **The fixed checks stay outside the port,** so a policy cannot readmit control characters or edge white space.
- **Default:** `DefaultUsernamePolicy()`.
  - It uses `unicode.Is(unicode.Cf, r)` from the standard library.
  - It uses `norm.NFC.IsNormalString` from `golang.org/x/text/unicode/norm`. That is a new direct dependency, maintained by the Go project and already in the test, pgxstore and gormstore modules' graphs (v0.44.0). The supply-chain spec has no rule against it, and the supply-chain checks apply.
- **Departure from F41.** The established decision accepted format characters and un-normalised names. scrty now refuses them by default for new names, because invisible characters let two names that look identical coexist after D1. The override restores F41's behaviour.
- **What the default does not catch.** Invisible or blank characters outside Cf, for example U+3164 and the other Hangul fillers, U+034F COMBINING GRAPHEME JOINER, variation selectors, U+2028 and U+2029 or a no-break space inside the name, U+2800 BRAILLE BLANK, private-use characters, and a leading combining mark; and compatibility variants such as fullwidth letters, which NFC (unlike NFKC) leaves distinct and PostgreSQL `lower()` does not fold, so `ａｌｉｃｅ` can sit beside `alice` (see Non-Goals on lookalikes). Accepted, and left to a consumer policy.
- **Override:** `WithUsernamePolicy`, for example to allow U+200D where a script needs it, to restrict to ASCII, or to add a UTS #39 confusables check. A replacement cannot weaken D1.
- **Provisioning.** Just-in-time provisioning through the identity port gets D1, D1a and D3 from the store. The policy is not applied there: the username is whatever the provisioning caller passes, and for scrty's OIDC broker that is the identity provider's email claim, which the broker admits by presence, verification and domain only. A consumer who wants the policy there checks the email with `admin.DefaultUsernamePolicy()` (or its own) in its admission rule or by wrapping the provisioner; the godoc says so. The godoc says so.

### D4a. Uniqueness ignoring case is part of the `admin.UserStore` contract

- **Decision (owner, 2026-12-02).** Every `admin.UserStore` must refuse a username equal to another user's ignoring case, deleted users included, and must compare reservations ignoring case. A guarantee that depended on which store backs `admin` would not be a guarantee.
- **The contract's fold.** "Equal ignoring letter case" means equal under the store's case mapping, at least ASCII; scrty's default stores use PostgreSQL `lower()`. The conformance cases use ASCII letters only (a Latin-1 case would fail a database with C ctype, where `lower()` folds ASCII only), so a store with a narrower or wider Unicode mapping is not failed for it. The default stores' own suites add one case for the database's fold of a non-ASCII name.
- **What changes.**
  - The `admin/ports.go` godoc for `CreateUser`, `UpdateUser`, `ImportUser` and the reservation methods.
  - The public conformance suite: `Users/Reservation/CaseDiffers` is reversed to expect already-exists, new cases cover create, rename and import collisions, and the guard's `defectFoldsReservations` becomes a defect of *not* folding.
  - `test/admin/toystore_test.go`, the suite's reference store, folds.
- **Not part of the identity port.** `identity.Provisioner`'s contract is unchanged, and the public identity suite gains no folding case: scrty's default stores give it through D1a, and a consumer identity store is not bound.
- **Compatibility.** A consumer `admin.UserStore` that compares exactly starts failing the conformance suite. Stated under **BREAKING**.

### D5. Documentation

- **Godoc:**
  - `admin.Users.Create`, `Update` and `Import`: remove "U+200B … is not refused"; state the policy, when it runs, and case-insensitive uniqueness;
  - `admin.UserStore` (`admin/ports.go`): the new contract (D4a);
  - `identity.UserLoader.LoadByUsername` and the default store: lookup is exact, uniqueness ignores case;
  - `admin/doc.go`: reservations and the policy.
- **`store/migrate`:** the migration's refusal, how to resolve collisions (rename by hand), that writes to `scrty_users` wait for the whole build, and the ctype note.
- **The CHANGELOG** gets `### BREAKING` (the migration may refuse; usernames accepted before are refused; consumer `admin.UserStore` implementations must fold; the conformance case reversed) and `### Security` (F9).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| `Alice` created or renamed beside `alice` | Handled, tested (2.1) | Already-exists naming `username`, from the folded `UsernameTaken`, on all three stores |
| `Alice` imported beside `alice` | Handled, tested (2.1) | Already-exists naming `username` |
| `Alice` provisioned (JIT) beside `alice` | Handled, tested (2.2) | `identity.ErrUserExists`; the OIDC broker answers provisioning refused, not a server error |
| The OIDC broker provisions a user whose email claim holds a character the username policy refuses (for example `alice\u200b@corp.example`) | Accepted, documented (D4) | Provisioned: the policy does not run on provisioning. Case folding still applies. The consumer can apply the policy in its admission rule or by wrapping the provisioner |
| A rename that changes only the case of the user's own username, with a release | Handled, tested (2.4) | Nothing is reserved: the store takes the new name back after reserving the old one, so the folded take-back removes the row just written. Otherwise the user would reserve a name she still holds, and that row would outlive her next rename made without a release, blocking every case variant from everyone. The same order applies to an import that renames |
| A 23505 from `InsertUser` that escapes the pre-check | Handled, tested (2.2) | `identity.ErrUserExists`, never a generic failure. The store reads whether the user id is taken before the insert; when it was, a 23505 stays the database failure it was before (a consumer id generator re-issuing an id), since the stores see only the SQLSTATE, not the constraint name, through a driver-neutral interface |
| A consumer id generator re-issues an id concurrently, between that read and the insert | Accepted (D1a) | Answered as `identity.ErrUserExists` instead of a database failure; nothing is written. A generator that repeats ids is the consumer's defect |
| The database's encoding is not UTF-8 (for example LATIN1) | Handled, tested (existing store suites) | The migration is ASCII only, so it applies on any server encoding |
| Case variant of a soft-deleted user's name | Handled, tested (2.1) | Already-exists. Deleted users keep their names |
| Rename `ada` to `Ada` (own case variant) | Handled, tested (2.1) | Allowed; the folded row is the same user's |
| Concurrent `bob`, `Bob`, `BOB` | Handled, tested (2.3) | One user. The rest get already-exists, decided under the folded lock with the index as backstop |
| Existing case collisions at migration time | Handled, tested (1.2) | The migration fails, naming at most 100 user identifiers and the count, no usernames. Nothing changes and no version is recorded |
| A writer adds a case variant during the migration | Handled, tested (1.2) | It waits on the `SHARE` lock and then fails on the new index; the migration's guard result holds |
| 400 000 colliding rows | Handled, tested (1.2) | The error stays short: the first 100 identifiers and the count |
| Migration on a populated database | Handled, tested (1.1) | Applies. Existing users load as before; the baseline's list index is untouched |
| Writes to `scrty_users` during the build | Accepted, documented (D5) | They wait for the whole migration; apply it in a maintenance window, as the previous migration states |
| Database under C or POSIX ctype | Accepted, documented (D5) | `lower()` folds ASCII only: `ÉMILE` and `émile` can coexist |
| `ß`/`SS`, full-width letters | Accepted, documented (D5) | Not folded by `lower()` |
| A database restored under another ctype makes `lower()` disagree with the index | Accepted, documented (D5) | REINDEX fails on a new collision. The operator resolves it as for the migration |
| Case variant of a live reservation | Handled, tested (2.4) | Already-exists, in provisioning and admin |
| Releaser takes back a case variant of their own reservation | Handled, tested (2.4) | Allowed; `TakeBackUsername` removes the folded row |
| Legacy reservation rows `ada` (released by A) and `Ada` (released by B) | Accepted, documented (D3) | Each blocks the other's releaser until it expires |
| U+200B or U+FEFF anywhere, decomposed accents | Handled, tested (3.1) | `ErrInvalidInput`, fixed text without the username |
| NFC text with combining marks that have no precomposed form | Handled, tested (3.1) | Accepted |
| Invisible or blank characters outside Cf and fullwidth variants (for example U+3164, U+034F, variation selectors, U+2028 or a no-break space inside the name, `ａｌｉｃｅ`) | Accepted, documented (D4) | Accepted by the default; a consumer policy can refuse them |
| Stored username that fails the new policy, re-sent unchanged | Handled, tested (3.2) | Accepted. Not re-checked (settled) |
| A concurrent rename between `Update`'s read and write | Handled, tested (3.2) | The version conflict, never an unchecked name |
| Import of a username that fails the policy | Accepted, documented (Non-Goals) | Imported; uniqueness ignoring case still applies |
| A consumer policy error that quotes the username | Handled, tested (3.3) | `ErrInvalidInput` with fixed text; the consumer error is reachable by `errors.As` only |
| A consumer policy error that matches an admin sentinel | Handled, tested (3.3) | `ErrInvalidInput` only |
| A consumer policy accepts everything | Handled, tested (3.3) | Fixed checks and D1 still apply |
| A consumer policy panics | Accepted, documented (D4) | The panic propagates, as for other consumer ports |
| `WithUsernamePolicy(nil)` | Handled, tested (3.3) | `ErrConfig` at construction |
| `WithUsernamePolicy` given to another constructor (`NewGroups`, `NewImporter`) | Handled | It is a `UsersOption`, so the mistake is a compile error rather than a policy silently ignored |
| `WithUsernamePolicy` given twice | Handled, tested (3.3) | `ErrConfig`, as for `WithEventSink` and `WithAudit`: a second policy silently replacing a stricter first one would weaken it |
| A consumer policy refuses with its own error | Handled, tested (3.3) | The caller sees a fixed text ("the username policy refused the username"); `errors.Is` matches `ErrInvalidInput` only; `errors.As` reaches the consumer's error, which is first passed through the project's port-error sanitizer, except as `AlreadyExistsError`, which a policy cannot fake. The default policy's own errors are not redacted: their text is fixed and names the rule |
| A rename's user is changed concurrently before the policy runs | Handled, tested (3.2) | `Update` reads the user when the change names a username; a version other than the caller's is `ErrStaleUpdate` before the policy runs or anything is written, one extra read per rename |
| Invalid UTF-8 reaches the default policy directly (for example a consumer pre-checking rows before import) | Handled, tested (3.1) | Refused as invalid input, so the policy is safe on its own |
| A consumer `admin.UserStore` that compares exactly | Handled (D4a) | Fails the public conformance suite; stated under **BREAKING** |
| Login as `ALICE` for user `alice` | Accepted (D2, F71) | Refused like an unknown user |
| Lookalike across scripts (`аlice`) | Accepted (Non-Goals) | Created. A consumer policy can refuse it |
| A consumer `*gorm.DB` with `TranslateError: true` hides SQLSTATE 23505 | Accepted, documented (existing, more relevant now) | gormstore's mapping cannot see the violation; the pre-check still answers precisely |

## Risks / Trade-offs

- [Upgrades blocked by existing collisions] → The error lists the identifiers. Rename by hand, then re-run. Nothing is renamed silently, as the audit and the defensive rule require.
- [Scripts that need ZWJ or ZWNJ (some Indic and Persian names) are refused by default] → Stated in the policy godoc, with the override example.

## Migration Plan

Apply the new identity migration in a maintenance window. If it refuses, rename the listed users so their usernames no longer collide, then apply again. Rollback drops the two new indexes. A consumer with their own `admin.UserStore` makes it fold usernames and reservations, then re-runs the conformance suite. Upgrade every running instance before applying the migration: an older binary against the migrated schema answers a case variant with a generic failure (provisioning a server error instead of "provisioning refused", admin create the generic conflict) until it is upgraded.

## References

### Researched (accessed 2026-12-02)

- **D1, why to case-map.**
  - [RFC 8265 §3.2–3.3](https://www.rfc-editor.org/rfc/rfc8265.html): case mapping is preferred to avoid false accepts; the UsernameCaseMapped and CasePreserved profiles.
  - [RFC 8265 §3.6](https://www.rfc-editor.org/rfc/rfc8265.html): registration policy is where colliding forms are refused.
- **D1, practice.**
  - [Keycloak JpaUserProvider](https://raw.githubusercontent.com/keycloak/keycloak/main/model/jpa/src/main/java/org/keycloak/models/jpa/JpaUserProvider.java): lower-cases on write and lookup.
  - [ASP.NET Identity UpperInvariantLookupNormalizer](https://raw.githubusercontent.com/dotnet/aspnetcore/main/src/Identity/Extensions.Core/src/UpperInvariantLookupNormalizer.cs): unique on a normalised name, typed case kept.
  - [Django normalize_username](https://raw.githubusercontent.com/django/django/main/django/contrib/auth/base_user.py): NFKC on create.
- **D1, `lower()` and indexes.**
  - [PostgreSQL collation support](https://www.postgresql.org/docs/current/collation.html): `lower()` follows the collation; `pg_c_utf8` exists only from 17.
  - [CREATE INDEX](https://www.postgresql.org/docs/current/sql-createindex.html): unique expression indexes; `CONCURRENTLY` cannot run in a transaction.
  - Probed on PostgreSQL 15.19 and 18 (the CI images): a unique `lower()` index refuses `Alice` after `alice`; a concurrent writer between a read-only guard and the build makes the build fail with a message quoting the username, which the `SHARE` lock prevents; `lower()` under `COLLATE "C"` folds ASCII only.
- **Non-Goals, why downstream keying is out of scope.** [OpenID Connect Core §5.1, §5.7](https://openid.net/specs/openid-connect-core-1_0.html): `preferred_username` must not be relied on as unique. This bounds severity.
- **Non-Goals, why no confusables check.** [Unicode UTS #39](https://www.unicode.org/reports/tr39/): confusable skeletons are unstable across versions and not a normal form (§4, §6.1).
- **D4, the NFC dependency.** [golang.org/x/text](https://github.com/golang/text): about 814 stars, last push 2026-11-17, tag v0.44.0, read 2026-12-02. These live figures drift.
- **Unverified.** OWASP's Authentication Cheat Sheet and ASVS 4.0.3/5.0.0 were read and hold no requirement on username case. NIST SP 800-63B-4 was read in part, and nothing was found.

### Primary documentation

- **D2, why lookup stays exact; D3, reservations; D4, the departure from F41.** Reasoned from scrty's own settled specs (`default-identity-store`, `security-administration`, `schema-migrations`) and the established design (decisions F41 and F71).
- **D1a, why no constraint-name mapping.** Reasoned from the settled `admin-user-rename-and-paging` design.
