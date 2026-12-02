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

- **Usernames are unique ignoring case, deleted users included.** A new identity migration adds a unique index, `scrty_users_username_folded`, on `lower(username)` over all users. The existing byte-exact constraint and the baseline's list index stay.
- **Stores detect the collision before the write.** `UsernameTaken` folds case, so creating, renaming or importing `Alice` beside `alice` fails with the already-exists error naming the username. Provisioning checks the folded name under its identifier lock and returns `ErrUserExists`, so OIDC sign-up answers "provisioning refused", not a server error. The index is the backstop.
- **The migration refuses existing collisions.** It locks the users table against writes, then looks for users whose usernames collide ignoring case. If it finds any, it fails, naming at most the first 100 user identifiers and the count, never a username, and changes nothing. It never renames a user.
- **Reservations are compared ignoring case.** A reservation of `alice` also blocks `ALICE`, and its releaser can take it back in any case.
- **Every `admin.UserStore` must fold.** Uniqueness ignoring case becomes part of the store port's contract, and the public conformance suite checks it.
- **Lookup stays exact.** `identity.UserLoader.LoadByUsername` matches as given. Lockout and attempt keys stay exact, as the established design requires. A login as `ALICE` for the user `alice` is refused like an unknown user.
- **A default username policy, replaceable.** `admin` refuses a new username on create or rename:
  - holding a Unicode format character (category Cf, such as U+200B, U+200D or U+FEFF) anywhere;
  - not in Unicode Normalization Form C.

  This comes on top of today's rules: no blank, no edge white space, valid UTF-8, no control characters, length limit. The checks run behind a new port, `admin.UsernamePolicy`, set with `admin.WithUsernamePolicy`, so a consumer can allow ZWJ for a script that needs it, restrict usernames to ASCII, or add a confusables check. A re-sent unchanged username is not checked again, and import does not apply the policy. A refusal never quotes the username, even when a consumer policy's error does.
- **A new dependency:** `golang.org/x/text/unicode/norm`, for the NFC check. It is maintained by the Go project.
- **Documentation:**
  - godoc for `admin.Users.Create`, `Update` (rename) and `Import` (remove the U+200B sentence);
  - godoc for `admin.UserStore` (the new contract);
  - godoc for `identity.UserLoader.LoadByUsername` (uniqueness ignores case, lookup is exact);
  - `admin/doc.go` (reservations, policy);
  - `store/migrate` docs (the new migration, its refusal and lock);
  - `CHANGELOG.md`, under `### BREAKING` and `### Security`.
- **BREAKING (0.x):**
  - the migration refuses a database holding case-colliding usernames;
  - new usernames that were accepted before (`Alice` beside `alice`, U+200B, non-NFC) are refused;
  - a consumer `admin.UserStore` that compares exactly fails the conformance suite, whose `Users/Reservation/CaseDiffers` case is reversed.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `default-identity-store`:
  - "Usernames are matched exactly as given" becomes lookup-exact and unique ignoring case (renamed);
  - "Provisioning refuses a reserved username" also covers case variants.
- `security-administration`:
  - "Creating a user generates its identifier and refuses a taken name or email" compares usernames ignoring case;
  - "An update may change the username under the rules of creation" compares ignoring case;
  - "A reserved username is refused to every other user until it expires" compares ignoring case, and its "Case differs" scenario is reversed;
  - new requirements: the default username policy and its override; every user store compares usernames ignoring case.
- `schema-migrations`: a new requirement, usernames are unique ignoring case, and the migration refuses existing collisions.

## Impact

- **Code:**
  - `store/migrate/identity/` (a new migration);
  - `internal/pgschema` (`UsernameTaken`, `UsernameReserved`, `TakeBackUsername` on `lower()`; provisioning's folded pre-check);
  - `store/sqlstore`, `store/pgxstore` and `store/gormstore` (provisioning's 23505 mapped to `ErrUserExists`);
  - `admin` (policy port, option, validation, `ports.go` godoc);
  - `go.mod` (`golang.org/x/text`).
- **Tests:**
  - `test/admin` conformance (reversed and new cases), its guard and reference store;
  - `test/internal/adminfix` and the per-store suites `test/{sqlstore,pgxstore,gormstore}`;
  - `admin` unit tables;
  - the migration and schema-inventory tests against PostgreSQL 15 and 18.
- **API:** new `admin.UsernamePolicy`, `admin.WithUsernamePolicy` and `admin.DefaultUsernamePolicy`, and no signature changes. The `admin.UserStore` contract tightens.
