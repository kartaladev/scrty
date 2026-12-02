# Design

## Context

- **Schema today** (`store/migrate/identity/20261201000000_identity.sql`):
  - `scrty_users.username text NOT NULL UNIQUE` is byte-exact and covers deleted rows. Soft deletion keeps the username (settled requirement "Soft deletion hides the user and keeps the username").
  - `scrty_username_reservations.username` is the primary key, byte-exact.
- **Queries today** (`internal/pgschema`):
  - `UsernameReserved` compares `username = $1`.
  - `UsernameHeldByLiveUser` (the username-versus-email clash) compares `lower(username) = lower($1)`.
  - `IdentifierLockKeys` takes `hashtextextended(lower(v), 0)`, so writers of case variants already serialise on one advisory lock.
  - Emails are unique on `lower(email)` among live users (settled requirement "Live users' emails are unique, ignoring case").
- **Stores.** `sqlstore`, `pgxstore` and `gormstore` are all PostgreSQL. CI covers 15 and 18. Migrations are plain goose SQL with no Go step, and a released migration is never edited (settled requirement).
- **Admin validation** (`admin/validate.go`, `admin/records.go`): a username must be non-blank, have no edge white space, be valid UTF-8 with no control characters, and stay within `MaxTextBytes`. Invisible format characters such as U+200B, and text that is not NFC, are accepted.
- **Established decision, `security-administration` F71.** Identifiers match exactly by contract. A loader that folds case, beside attempt and lockout records keyed by the typed text, counts each case variant separately, and shows the automation challenge inconsistently. That is a lockout weakening and an enumeration signal.
- **Planned follow-up.** The capability map already names `username-case-folding` (security-administration, default-identity-store), deferred by `admin-user-rename-and-paging` and `rename-lockout-and-reservation`. This change is that follow-up.

## Goals / Non-Goals

**Goals:**
- No two users, deleted ones included, have usernames equal ignoring case.
- Reservations block every case variant of the reserved name.
- New usernames hold no invisible format characters and are NFC, under a policy the consumer can replace.
- One case comparison everywhere the schema folds.

**Non-Goals:**
- **A case-insensitive lookup.** It would undo F71. It is unnecessary for the security goal: with folded uniqueness, an exact lookup can only refuse a variant, never resolve the wrong account.
- **PRECIS (RFC 8265) canonical storage.** It destroys the typed case, needs existing rows rewritten, differs from PostgreSQL `lower()` (width mapping, `İ`), and its output moves with Unicode versions.
- **Confusable (lookalike) detection** such as Cyrillic `а` for Latin `a`. UTS #39 warns that its skeletons are unstable across Unicode versions and must not be used as a normal form, and its script checks flag many legitimate names. It is accepted, and left to a consumer policy (D4).
- **Re-checking usernames already stored.** The policy applies to new and changed usernames only.

## Decisions

### D1. Unique on `lower(username)`, over all users, in a new migration

- **Mechanism.** A new identity migration, timestamped after `20261202000000`:
  1. `SET LOCAL lock_timeout = '5s'`.
  2. Detect collisions:

     ```sql
     DO $$ DECLARE ids text; BEGIN
       SELECT string_agg(id::text, ', ' ORDER BY id) INTO ids
       FROM scrty_users u
       WHERE EXISTS (SELECT 1 FROM scrty_users o
                     WHERE o.id <> u.id AND lower(o.username) = lower(u.username));
       IF ids IS NOT NULL THEN
         RAISE EXCEPTION 'scrty: usernames that differ only in letter case must be resolved before this migration: users %', ids;
       END IF; END $$;
     ```

  3. `CREATE UNIQUE INDEX scrty_users_username_lower ON scrty_users (lower(username));`
  4. `CREATE INDEX scrty_username_reservations_lower ON scrty_username_reservations (lower(username));`
  5. Down drops both, `IF EXISTS`.
- **The exact constraint stays.** Dropping it would only change which constraint name a duplicate hits, and a released schema is never edited.
- **Why `lower()` and not a Go-computed key.**
  - The clash check, the lock keys and the email index already use `lower()`. One comparison within one database is consistent by construction.
  - Migrations are plain SQL, so a key computed in Go could not be back-filled.
  - The cost: `lower()` follows the database's ctype. A dump restored into a database with another locale can change which names collide. That is accepted in Failure modes, and REINDEX surfaces it.
- **Store error mapping.** Each store's unique-violation mapping names `scrty_users_username_lower` as a username collision (the already-exists error naming `username`), beside the exact constraint.
- **Default:** on. It is a schema guarantee.
- **Override:** none, by design. A consumer wanting a stricter fold (for example PRECIS) canonicalises before calling, which the store already allows. A looser one would be the duplicate accounts this change removes. The line is stated in the `LoadByUsername` and `admin` godoc (`library-design.md` rule 4).

### D2. Lookup and identifier keys stay exact

- **Mechanism.** No change to `LoadByUsername`, the attempt and lockout keys, or the challenge.
- **Default:** exact.
- **Override:** a consumer that wants case-insensitive sign-in lower-cases usernames before writing and before loading. This is the settled scenario "Consumer normalizes usernames", kept in the modified requirement.

### D3. Reservations are compared ignoring case

- **Mechanism.**
  - `UsernameReserved` compares `lower(username) = lower($1)`, served by the new non-unique index.
  - `ReserveUsername` keeps its exact key. Two rows for `Ada` and `ada` may coexist, and that is harmless, because the check is `EXISTS` over the folded name.
  - The `released_by` exclusion still applies per row, so the user who released `alice` may take `Alice` back within the window, and nobody else may.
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

  func WithUsernamePolicy(p UsernamePolicy) Option // nil is ErrConfig
  ```

  - It runs on create, on a rename (a username that differs from the stored one), and on an import whose username differs from the stored one.
  - A refusal is `ErrInvalidInput`, wrapping the policy's error. The text never contains the username (settled: error text holds no identifiers).
  - The fixed checks stay outside the port, so a policy cannot readmit control characters or edge white space.
- **Default:** `DefaultUsernamePolicy()`.
  - It uses `unicode.Is(unicode.Cf, r)` from the standard library.
  - It uses `norm.NFC.IsNormalString` from `golang.org/x/text/unicode/norm`. That is a new direct dependency, maintained by the Go project and already in the test module's graph (v0.44.0). The supply-chain checks apply.
- **Override:** `WithUsernamePolicy`, for example to allow U+200D where a script needs it, to restrict to ASCII, or to add a UTS #39 confusables check. A replacement cannot weaken D1.
- **Provisioning.** Just-in-time provisioning through the identity port gets D1 and D3 from the store. The policy is not applied there, because the username comes from the consumer's provisioning hook, which owns it (`library-design.md` rule 5). The godoc says so.

### D5. Documentation

- **Godoc:**
  - `admin.Users.Create`, `Update` and `Import`: remove "U+200B … is not refused"; state the policy and case-insensitive uniqueness;
  - `identity.UserLoader.LoadByUsername` and the default store: lookup is exact, uniqueness ignores case;
  - `admin/doc.go`: reservations and the policy.
- **`store/migrate`:** the migration's refusal, how to resolve collisions (rename by hand), and the index build's write lock.
- **The CHANGELOG** gets **Breaking** (the migration may refuse, and usernames accepted before are refused) and **Security** (F9).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| `Alice` written beside `alice` (create, rename, import, provision) | Handled, tested (2.1, 2.2) | Already-exists error naming `username` |
| Case variant of a soft-deleted user's name | Handled, tested (2.1) | Already-exists. Deleted users keep their names |
| Concurrent `bob`, `Bob`, `BOB` | Handled, tested (2.3) | One user. The rest get already-exists, decided by the index under the folded lock |
| Existing case collisions at migration time | Handled, tested (1.2) | The migration fails, naming user identifiers only. Nothing changes and no version is recorded |
| Migration on a populated database | Handled, tested (1.1) | Applies. Existing users load as before |
| Index build blocks writes to `scrty_users` | Accepted, documented (D5) | Writes wait up to `lock_timeout` 5 s, then the migration fails. Apply it in a maintenance window, as the previous migration states |
| A database restored under another ctype makes `lower()` disagree with the index | Accepted, documented (D5) | REINDEX fails on a new collision. The operator resolves it as for the migration |
| Case variant of a live reservation | Handled, tested (2.4) | Already-exists, in provisioning and admin |
| Releaser takes back a case variant of their own reservation | Handled, tested (2.4) | Allowed, as for the exact name |
| U+200B or U+FEFF anywhere, decomposed accents | Handled, tested (3.1) | `ErrInvalidInput`, text without the username |
| Stored username that fails the new policy, re-sent unchanged | Handled, tested (3.2) | Accepted. Not re-checked (settled) |
| A consumer policy accepts everything | Handled, tested (3.3) | Fixed checks and D1 still apply |
| A consumer policy panics or returns a non-nil error with no reason | Handled (3.3): a panic propagates as the consumer's defect; any error is `ErrInvalidInput` wrapping it | Invalid input |
| `WithUsernamePolicy(nil)` | Handled, tested (3.3) | `ErrConfig` at construction |
| Login as `ALICE` for user `alice` | Accepted (D2, F71) | Refused like an unknown user |
| Lookalike across scripts (`аlice`) | Accepted (Non-Goals) | Created. A consumer policy can refuse it |
| Unique-violation mapped as a generic store error by one store | Handled, tested (2.1 runs on all three stores) | Already-exists on every store |

## Risks / Trade-offs

- [Upgrades blocked by existing collisions] → The error lists the identifiers. Rename by hand, then re-run. Nothing is renamed silently, as the audit and the defensive rule require.
- [Scripts that need ZWJ or ZWNJ (some Indic and Persian names) are refused by default] → Stated in the policy godoc, with the override example.

## Migration Plan

Apply the new identity migration. If it refuses, rename the listed users so their usernames no longer collide, then apply again. Rollback drops the two indexes.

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
  - Probed on PostgreSQL 17.12: a unique `lower()` index refuses `Alice` after `alice`.
- **Non-Goals, why downstream keying is out of scope.** [OpenID Connect Core §5.1, §5.7](https://openid.net/specs/openid-connect-core-1_0.html): `preferred_username` must not be relied on as unique. This bounds severity.
- **Non-Goals, why no confusables check.** [Unicode UTS #39](https://www.unicode.org/reports/tr39/): confusable skeletons are unstable across versions and not a normal form (§4, §6.1).
- **D4, the NFC dependency.** [golang.org/x/text](https://github.com/golang/text): about 814 stars, last push 2026-11-17, tag v0.44.0, read 2026-12-02. These live figures drift.
- **Unverified.** OWASP's Authentication Cheat Sheet and ASVS 4.0.3/5.0.0 were read and hold no requirement on username case. NIST SP 800-63B-4 was read in part, and nothing was found.

### Primary documentation

- **D2, why lookup stays exact; D3, reservations.** Reasoned from scrty's own settled specs (`default-identity-store`, `security-administration`, `schema-migrations`) and the established design (decision F71).
