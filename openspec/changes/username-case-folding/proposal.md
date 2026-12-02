# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F9) found that two usernames differing only in letter case are two distinct accounts. Status: **UNREPRODUCED**; the first task is the failing test.

- The `scrty_users.username` constraint and the reservation key are byte-exact.
- The username-versus-email clash check and the identifier lock keys already fold case with `lower()`. The schema therefore disagrees with itself.
- `admin` refuses control characters, but not invisible format characters such as U+200B, and not text that is not in NFC.

The consequences:

- `admin` and `Admin` can both exist.
- After `alice` is renamed away, `Alice` can be created, even while the reservation of `alice` lasts.
- `alice` followed by U+200B, or `alice` with a decomposed accent, looks the same to a person but is a different account.
- Every flow built on `admin.Users.Create` inherits this, including consumers' sign-up pages.

**Severity: Low to Medium.** Inside scrty an exact lookup never resolves the wrong account. The harm is to people and to downstream systems that fold case, though OIDC Core §5.7 forbids relying parties from keying on `preferred_username`.

This change **reverses the settled requirement** "Usernames are matched exactly as given" (`default-identity-store`) for uniqueness, and keeps it for lookup:

- RFC 8265 §3.2 prefers case mapping, because comparing without it "can lead to false accepts".
- CWE-178 asks for one canonical form before a decision.
- Keycloak and ASP.NET Identity both keep usernames unique on a folded form.

## What Changes

- **Usernames are unique ignoring case, deleted users included.** A new identity migration adds a unique index on `lower(username)` over all users. The existing byte-exact constraint stays. Creating, renaming, importing or provisioning `Alice` beside a user named `alice` fails with the already-exists error naming the username.
- **The migration refuses existing collisions.** Before building the index, it looks for users whose usernames collide ignoring case. If it finds any, it fails, names the colliding user identifiers, and changes nothing. It never renames a user.
- **Reservations are compared ignoring case.** A reservation of `alice` also blocks `ALICE`, both in provisioning and in an administrative create or rename.
- **Lookup stays exact.** `identity.UserLoader.LoadByUsername` matches as given. Lockout and attempt keys stay exact, as the established design requires. A login as `ALICE` for the user `alice` is refused like an unknown user.
- **A default username policy, replaceable.** `admin` refuses a new username:
  - holding a Unicode format character (category Cf, such as U+200B, U+200D or U+FEFF) anywhere;
  - not in Unicode Normalization Form C.

  This comes on top of today's rules: no blank, no edge white space, valid UTF-8, no control characters, length limit. The checks run behind a new port, `admin.UsernamePolicy`, set with `admin.WithUsernamePolicy`, so a consumer can allow ZWJ for a script that needs it, restrict usernames to ASCII, or add a confusables check. A re-sent unchanged username is not checked again, as today.
- **A new dependency:** `golang.org/x/text/unicode/norm`, for the NFC check. It is maintained by the Go project.
- **Documentation:**
  - godoc for `admin.Users.Create`, `Update` (rename) and `Import` (remove the U+200B sentence);
  - godoc for `identity.UserLoader.LoadByUsername` (uniqueness ignores case, lookup is exact);
  - `admin/doc.go` (reservations, policy);
  - `store/migrate` docs (the new migration, its refusal and lock);
  - `CHANGELOG.md`, under **Breaking** and **Security**.
- **BREAKING (0.x):**
  - the migration refuses a database holding case-colliding usernames;
  - new usernames that were accepted before (`Alice` beside `alice`, U+200B, non-NFC) are refused.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `default-identity-store`:
  - "Usernames are matched exactly as given" becomes lookup-exact and unique ignoring case (renamed);
  - "Provisioning refuses a reserved username" also covers case variants.
- `security-administration`:
  - "Creating a user generates its identifier and refuses a taken name or email" compares usernames ignoring case;
  - a new requirement covers the default username policy and its override.
- `schema-migrations`: a new requirement, usernames are unique ignoring case, and the migration refuses existing collisions.

## Impact

- **Code:**
  - `store/migrate/identity/` (a new migration);
  - `internal/pgschema` (reservation queries on `lower()`, constraint-name mapping);
  - `store/sqlstore`, `store/pgxstore` and `store/gormstore` (unique-violation mapping for the new index);
  - `admin` (policy port, option, validation);
  - `go.mod` (`golang.org/x/text`).
- **Tests:**
  - `test/storetest` and `test/admin` conformance;
  - `admin` unit tables;
  - the migration test against PostgreSQL 15 and 18.
- **API:** new `admin.UsernamePolicy`, `admin.WithUsernamePolicy` and `admin.DefaultUsernamePolicy`, and no signature changes.
