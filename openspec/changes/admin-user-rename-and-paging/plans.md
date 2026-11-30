# Admin User Rename, Paging and Port Fold Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** finish the change with one shape for every contract:
- `admin.UserStore` renames through `UpdateUser`, which reports `renamed`; it pages through
  `ListUsers` with `UserQuery.Offset` and counts through `CountUsers`;
- every compatibility-only optional port in the library is folded into its base interface (D15).

**Architecture:**
- **Admin fold:** the optional `UsernameUpdater` and `UserPager` ports already built on this branch
  move into `UserStore`. The SQL stores keep their shared helpers and serve both listing modes from
  one statement.
- **Library fold:** each folded port's methods join the base interface. The type assertions,
  fallbacks, refusals, variant wrappers and conformance skips that existed for the absent case are
  deleted.
- **Lanes:** areas are independent. They run in their own git worktrees and are integrated one by
  one.

**Tech Stack:** Go 1.27, testify, mockgen (`use-mockgen`), testcontainers PostgreSQL 18 and 15
(`use-testcontainers`).

**Spec:** `openspec/changes/admin-user-rename-and-paging/{proposal.md,design.md,specs/**,tasks.md}`.
Every plan task names the `tasks.md` numbers it carries out. This plan adds no scope beyond
`tasks.md`.

## Done before the revision (record)

| tasks.md | Commit | What |
|---|---|---|
| 1.1–1.5 | `04415fe2` | Service rename, routing, events, opt-in revocation and godoc, behind `UsernameUpdater`. |
| 2.1–2.7, 4.1 | `0e8d9fba`, `8c235de8` | Stores apply renames, plus the collision, the race, library stores, load-bearing cases and import after a rename. |
| 3.1 | `3b8874b8` | Opted-in revocation over the real `sqlstore`. |
| 5.1–5.4 | `808724b5` | Service offset, `Count` and godoc, behind `UserPager`. |
| (6.x, before the revision) | `8445f0dd` | The stores' offset and count behind `UserPager`, the shared filter fragment, and the gated cases and defects. |
| 7.1 | `9c74355a` | The changelog `Added` entry. Task 7.2 rewrites it. |

## Global Constraints

- **Test-first** (`golang-tdd.md`):
  - The red step is a behavioural failure seen in a focused run. A compile error is never a red step;
    add a stub so the test compiles first.
  - A fold with no behaviour change, for any implementation that compiles both before and after, is a
    mechanical change that existing tests cover. Its proof is the existing suite staying green, plus
    deleting the tests of the "absent" path. The spec scenario it rewrites is **pinned** by a test
    written with the fold, never presented as a red step: such a test passes on today's code,
    because today's code already honours an implementation that has the method.
  - A red step is claimed only where behaviour really changes: the session wrappers (Task 3), the
    reset's re-read (Task 9), `Wrap.Policy` (Task 7), and the admin tasks.
- **No compatibility shims.** A folded port gets no type alias, no deprecated wrapper and no
  kept-but-unused method (D15).
- **These stay optional; do not touch them:** every port design D15 lists as kept optional, among
  them `DecoyVerifier`, `IdentifierResolver`, `InputLimiter`, `mfa.Enroller`, `SupportsEnrolmentPath`,
  `mfa.ChallengeMethod`, `oidc.UpstreamBroker`, `authorize.PrivilegeInspector`,
  `UnreportedAttemptRecorder`, the policy marker interfaces, `AttemptReaper`, `onetime.Reaper`,
  `identity.EmailLoader`, `logsample.Flusher`, `signingkey.LifetimeReporter`,
  `token.ConfirmingGenerator`, `notify.NonBlocking` and `clock.Timed`.
- **Mocks:** regenerate with each `//go:generate` the lane touches. Delete the mock file of an
  interface that no longer exists (`use-mockgen`).
- **The toy store** needs `-tags admin_stub`. Its load-bearing run is
  `(cd test && go test -race -count=1 -tags admin_stub -run '^(TestAdminSuiteIsLoadBearing|TestBrokenAdminStore)$' ./admin/)`.
- **Agents:**
  - never edit `openspec/`;
  - never run `git checkout --`, `restore`, `reset --hard`, `stash` or `clean`;
  - never read or cite `.claude/.legacy/`;
  - commit only in their own worktree, and only when the dispatch says to.
- **Error text** never contains a username, email, attribute value or password hash.

## Review Focus

1. **Wrappers that embed or wrap a folded interface now forward the folded methods, and must keep
   their own treatment.** The encrypted session store's `ListByFamily` reads no sealed field and returns no envelope, and its
   `SelectRole` keeps its fixed error text and sanitised cause (`session/store_encrypted.go:177-180`
   today). The sealed MFA store seals the emailed code a device proof records
   (`store/seal/mfa.go:282-300` today). `oidcprovider`'s embedding session wrappers answer a family
   read through the inner store's `ListByFamily`. Tasks 3 and 5 test all of these.
2. **One listing statement for both modes must leave cursor paging exactly as it was, and the store
   still refuses what the old offset method refused.** Task 2 pins:
   - cursor pages unchanged;
   - offset 0 with a cursor equals the cursor page;
   - a negative offset, and an offset with a cursor, sent directly to a store are `ErrInvalidInput`,
     never a database error.
3. **An MFA method that reports a removal it did not make must not let a recovery reset succeed.**
   Task 9 tests it, with a no-op remover.
4. **`unavailable.Wrap` answers `Policy()` while its backend is down.** It answers the configured
   limit and window, never an error or zero. Task 7 tests it.
5. **Lockout keeps calling the streak methods only when a cap is set.** Task 8 guards it with a mock
   store holding no streak expectations, and runs the streak suite on the memory store and the three
   SQL stores, on PostgreSQL 18 and 15.
6. **A failed operator reset must not leave a session running.** Task 14 tests every removal failure
   with sessions and grants ended, and the one opt-out that keeps sessions.

---

## Lanes, waves and models

| Lane | Plan task (tasks.md) | Owns | Model (reason) |
|---|---|---|---|
| G1 | 1 (6.1) | `admin/**`; `store/{sqlstore,pgxstore,gormstore}/admin_users.go`; `test/admin/**`; `test/internal/adminfix/**`; `test/gormstore/admin_store_test.go`; `test/sqlstore/rename_sessions_test.go` | Opus: it changes an interface that three modules compile against. |
| G2 | 2 (6.2, 6.3) | the G1 files; `internal/pgschema/admin*.go`; `test/sqlstore/admin_test.go` | Opus: it merges two SQL statements and must keep cursor paging's behaviour. |
| H1 | 3 (8.1) | see Task 3 Files | Opus: wrappers, and an encrypted store whose forwarding must read no sealed field and sanitise errors. |
| H2 | 4 (8.2) | see Task 4 Files | Sonnet: the refusal it removes is already decided. |
| H3 | 5 (8.3) | see Task 5 Files | Opus: several packages, the test module's public API, sealing, and an interface other code compiles against. |
| H5 | 7 (8.5) | see Task 7 Files | Opus: wrapper typing across modules, and refusal paths in the chain. |
| H6 | 8 (8.7) | see Task 8 Files | Opus: a new store type taken by a constructor that several modules call. |
| H4 | 6 (8.6) | see Task 6 Files | Sonnet: mechanical embedding plus one pinned scenario. |
| H7 | 9 (8.4, 8.9) | see Task 9 Files | Opus: the reset's re-read is security-relevant refusal logic written for the first time. |
| H8 | 10 (8.8) | see Task 10 Files | Sonnet: mechanical. |
| F | 11 (7.2) | `CHANGELOG.md`, `README.md` | Sonnet: documentation text. |
| R1 | 14 (10.1) | `authenticate/mfa/reset.go`, `authenticate/mfa/reset_*_test.go` | Opus: security-relevant refusal logic changes order: a failed reset must still end access. |
| R2 | 15 (10.2) | `test/mfamethodtest/**` (new), `authenticate/mfa/mfa.go` (godoc only), `CHANGELOG.md` | Sonnet: a conformance suite in the pattern of `test/ratelimittest`, plus godoc and changelog text. |
| R3 | 16 (10.3) | `internal/pgschema/admin.go`, `store/{sqlstore,pgxstore,gormstore}/admin_users.go`, `test/admin/toystore_test.go`, `test/internal/adminfix/userstore.go` | Sonnet: one stated rule applied in four stores, red first through a conformance case. |
| R4 | 17 (10.4) | `admin/users.go`, `admin/events_test.go` | Sonnet: one function's input, one pinned scenario. |
| S1 | 19 (11.1, 11.2) | `admin/users.go`, `admin/users_options.go` (godoc of `WithSessionRevocation`), `admin/importer.go` (godoc of `Import`), `admin/rename_test.go`, `test/sqlstore/rename_sessions_test.go` | Sonnet: it copies the detached, bounded revocation the MFA reset already uses (`authenticate/mfa/reset.go:381`); the import part is a pinned test and godoc. |
| S2 | 20 (11.3) | `admin/doc.go`, `admin/events_test.go` | Sonnet: documentation text and one pinned scenario. |
| S3 | 21 (11.4) | godoc only: `ratelimit/limiter.go`, `policy/lockout/attempts.go` (the `Store` streak methods), `oidcprovider/store.go`, `authenticate/mfa/store.go`, `session/store.go` | Sonnet: godoc text against rows the design already states. |

**Waves.**
- G lanes run in the main tree. Each H lane runs in its own git worktree, branched from the tip of
  `feat/admin-user-rename-and-paging` only after the previous wave has merged.
- The main session merges a wave's lanes one at a time and runs each lane's verification after its
  merge.

1. G1 (main tree); H1 and H2 (worktrees).
2. G2 (main tree); H3, H5 and H6 (worktrees).
3. H4, H7 and H8 (worktrees). H4 waits for G2 because it edits `admin/importer.go` and regenerates
   `admin/limitedencoder_mock_test.go` and the `Recognizer` mock from `admin/ports.go:195`.
4. Task 12 (8.10 sweep) in the main session, then F, then Task 13 (9.1 and 9.2).
5. R1, R2, R3 and R4 (worktrees, branched from the tip after Task 13), then Task 18 (10.5). They own
   disjoint files: R2 edits only the godoc of `mfa.Method` in `authenticate/mfa/mfa.go`, which R1
   does not touch.
6. S1, S2 and S3 in the main tree, launched together: their files are disjoint (S1 alone owns
   `admin/users_options.go` and `admin/users.go`; S2 owns `admin/doc.go`). Then Task 22 (11.5–11.6).
   No lane touches `ImportStore`, `UserStore`, `admin/records.go` (`UserChange.Username`) or a
   `lockout` signature: the change `rename-lockout-and-reservation` (PR #169) edits those.

**Files two lanes of one wave edit.** Rule 4 of `subagent-delegation.md` applies: separate
worktrees, integrated by the main session. Each lane edits only its named hunks:
- `test/storetest/memory_test.go`: H3 owns the device-proof suite wiring (around line 154); H6 owns
  the streak and isolation wiring (around lines 130–135).
- `httpsec/helpers_test.go`: H3 owns `enrollableLookup` (around line 477); H5 owns the limiter mock
  expectations; H7 (wave 3) owns `challengeStub` (around line 1784).
- Regenerated mocks shared by lanes: re-run `go generate` after the merge, never hand-merge.

**Reviewers:** Opus for G1, G2, H1, H3, H5, H6, H7 and R1; Sonnet for H2, H4, H8, F, R2, R3, R4, S1, S2 and S3.

### Scoped verification

The workspace modules are `.`, `authenticate/passkey/webauthn`, `expiry/sweep`, `httpsec/fibersec`,
`httpsec/ginsec`, `httpsec/prblmsec`, `ratelimit/redisstore`, `store/gormstore`, `store/pgxstore` and
`test`. Every lane runs:

```sh
MODS=". authenticate/passkey/webauthn expiry/sweep httpsec/fibersec httpsec/ginsec httpsec/prblmsec ratelimit/redisstore store/gormstore store/pgxstore test"
# 1. every module builds and vets (a folded interface breaks implementers anywhere)
for m in $MODS; do (cd $m && go build ./... && go vet ./... && go vet -tags admin_stub ./... ) || echo "FAIL $m"; done
# 2. the lane's changed packages ($PKGS, the import paths its Task lists) and every package, in every
#    module, that imports one of them directly or transitively, under -race
for m in $MODS; do (cd $m && go list -deps -test -f '{{if not .Standard}}{{.ImportPath}} {{join .Deps " "}}{{end}}' ./...   | awk -v pk="$PKGS" 'BEGIN{n=split(pk,a," ")} {for(i=1;i<=n;i++) if(index(" "$0" "," "a[i]" ")){print $1; break}}'   | grep -v '\.test$' | sed 's/_test$//' | sort -u | xargs -r go test -race -count=1 -p 2); done
# 3. the database-backed packages of the test module that step 2 selected, again on PostgreSQL 15
(cd test && SCRTY_TEST_POSTGRES_IMAGE=postgres:15.19-alpine go test -race -count=1 -p 2 <the test-module packages from step 2>)
# 4. formatting
gofmt -l $(git diff --name-only --diff-filter=AM | grep '\.go$')
```

The toy store's load-bearing run (Global Constraints) is added for G1 and G2.

---

### Task 1 (tasks 6.1): Renames fold into `UserStore.UpdateUser`

**Files:**
- Modify:
  - `admin/ports.go`: change `UserStore.UpdateUser`; delete `UsernameUpdater` and its `//go:generate`.
  - `admin/users.go`: `NewUsers` and `Update`.
  - `admin/users_options.go`, `admin/errors.go`, `admin/records.go`: godoc.
  - `admin/example_test.go`.
  - `store/{sqlstore,pgxstore,gormstore}/admin_users.go`.
  - `test/admin/{toystore_test.go,conformance_users.go,conformance_import.go,conformance_guard_test.go}`.
  - `test/internal/adminfix/{userstore.go,races.go,ambient.go}`, `test/admin/conformance_roles.go`.
  - `test/gormstore/admin_store_test.go` (four `UpdateUser` calls).
  - `admin/{users_test,audit_test,audit_stale_test,events_test,rename_test}.go` (mocked `UpdateUser`
    returns three values).
- Delete: `admin/usernameupdater_mock_test.go`.
- Test: `admin/rename_test.go` and the `test/admin` conformance cases.

**Interfaces:**
- Produces:

  ```go
  // in admin.UserStore, replacing UpdateUser and UsernameUpdater.UpdateUserRenaming:
  UpdateUser(ctx context.Context, id identity.UserID, version int64, change UserChange) (updated User, renamed bool, err error)
  ```

- `Users.Update` keeps this order:
  1. actor;
  2. id and version;
  3. validation;
  4. the audit "before" record;
  5. `UpdateUser`;
  6. the event and audit;
  7. revocation, only when `change.Username != nil && renamed`.

  It still returns `(User, error)` to its callers.
- `NewUsers` no longer type-asserts the store. `WithSessionRevocation` refuses only a nil or typed-nil
  revoker.

- [ ] **Step 1: Write the failing tests.**
  - In `test/admin/conformance_users.go`, add the case "No username in the update". A change naming
    only `Name` returns `renamed == false` and leaves the username unchanged.
  - In `admin/rename_test.go`, `TestUpdate_RenameRouting` becomes "a rename calls `UpdateUser` once
    with `change.Username` set". Delete the cases that expected `ErrConfig`, and the cases that
    expected `UpdateUser` never to see a username.
  - `TestNewUsers_SessionRevocationWiring` loses its "store that cannot rename" case.
  - In `test/admin/toystore_test.go`, add the defect `renamed-true`: the toy's `UpdateUser` always
    reports `renamed=true`. In `conformance_guard_test.go`, add its guard row expecting
    `Users/Rename/No_username_in_the_update` and `Users/Rename/Same_username_again` to fail.
  - In `TestUpdate_SessionRevocation` (`admin/rename_test.go`), add the case "store reports a rename
    for a change naming no username": the mocked `UpdateUser` returns `renamed=true` for a change
    with `Username == nil`; assert the revoker mock gets no `DeleteByUser` call and `Update`
    returns no error.
- [ ] **Step 2: Run** the toy's conforming case, with the toy's `UpdateUser` stubbed to always report
  `renamed=true`.
  - Expected: FAIL in "No username in the update", on the `renamed` assertion.
  - Then the new `TestUpdate_SessionRevocation` case against `Update` still gating on `renamed`
    alone. Expected: FAIL, with an unexpected call to the revoker.
  - The `renamed-true` guard row passes once the defect exists, since the cases already assert
    `renamed == false`. Show it can fail by removing the defect from the toy for one run.
- [ ] **Step 3: Implement.**
  - Move each store's `UpdateUserRenaming` body into `UpdateUser`. When `change.Username == nil`, skip
    the username's identifier lock and the `RenameAdminUser` statement, and report `renamed=false`.
  - Steps 2, 5 and 6 go through the existing shared helpers. Delete the old `UpdateUser`.
  - Remove `renameSkip`, `variantNoUsernameUpdater` and its guard case, and the `renamer` helpers.
  - Regenerate the `admin` mocks.
- [ ] **Step 4: Run** the service scope, then the store scope on PostgreSQL 18 and 15, then the toy
  load-bearing run.
  - Expected: PASS, and a verbose run shows no "rename cases skipped".
- [ ] **Step 5:** `rg -n 'UsernameUpdater|UpdateUserRenaming' --glob '!openspec/**' --glob '!.claude/**'` prints nothing.
- [ ] **Step 6: Commit** as `refactor(admin)!: UserStore.UpdateUser renames and reports the change`.

### Task 2 (tasks 6.2, 6.3): Offset and count fold into `UserStore`

**Files:**
- Modify:
  - `admin/ports.go`: `UserStore` gains `CountUsers`; delete `UserPager` and its `//go:generate`.
  - `admin/records.go`: `UserQuery.Offset`.
  - `admin/users.go`: `NewUsers`, `List` and `Count`.
  - `admin/users_options.go`.
  - `internal/pgschema/admin.go` and `internal/pgschema/admin_test.go`.
  - `store/{sqlstore,pgxstore,gormstore}/admin_users.go`.
  - `test/admin/{toystore_test.go,conformance_users.go,conformance_guard_test.go}`.
  - `test/sqlstore/admin_test.go`.
  - `admin/example_test.go`.
- Delete: `admin/userpager_mock_test.go`.

**Interfaces:**
- Consumes: Task 1's `UserStore`.
- Produces:

  ```go
  // admin.UserQuery gains:
  Offset int // users to skip in list order; non-zero only when AfterUsername and AfterID are empty
  // admin.UserStore gains (ListUsersFrom is deleted):
  CountUsers(ctx context.Context, query UserQuery) (int64, error)
  // pgschema: ListAdminUsers binds its existing $1-$8 plus $9 = OFFSET; ListAdminUsersFrom is deleted;
  // CountAdminUsers is unchanged.
  ```

- `List` sends `UserQuery{..., Offset: filter.Offset}` to `ListUsers` for any offset. It truncates the
  result to `Limit`, and sets `Next` only when `Offset == 0`.
- `Count` calls `CountUsers`. `WithMaxListOffset` refuses only `n < 0`; delete `usersConfig.offsetGiven`.
- Each store's `ListUsers` (and the toy's) refuses `query.Offset < 0`, and `query.Offset != 0` with a
  non-empty `AfterUsername` or `AfterID`, with an error matching `ErrInvalidInput`, before querying.

- [ ] **Step 1: Write the failing tests.**
  - `admin/offset_test.go`:
    - "jump to a page" expects `ListUsers` with `Offset: 100`, `Limit: 50` and empty After fields;
    - delete the `ErrConfig`, plain-store and `storeFor` cases;
    - keep the validation, truncation and store-error cases.
  - `test/admin/conformance_users.go`: add "Offset zero with a cursor equals the cursor page" (Review
    Focus 2).
  - `internal/pgschema/admin_test.go`: rename `TestListAdminUsersUnchanged` to
    `TestListAdminUsersBindsCursorAndOffset` and assert the cursor comparison on `$1`–`$8` and
    `OFFSET $9`. Drop `ListAdminUsersFrom` from `TestAdminUserListingStatements`.
  - `test/admin/conformance_users.go`: "Store asked for a negative offset", which calls the store
    directly with `Offset: -1` and with `Offset: 5` plus a cursor, and expects `ErrInvalidInput` both
    times.
  - `admin/count_test.go`: drop `pagerStore` and `storeFor`.
- [ ] **Step 2: Run** the failing tests.
  - First, `go test -race -run 'TestList_Offset' -count=1 ./admin/` against `List` still calling a
    stub `ListUsersFrom`. Expected: FAIL, because `ListUsers` was not called with the offset.
  - Then the toy's conforming case, with a toy `ListUsers` that ignores `Offset`. Expected: FAIL in
    "Jump to a page".
- [ ] **Step 3: Implement.**
  - Build `ListAdminUsers` from the filter fragment, with `OFFSET $9`, and delete
    `ListAdminUsersFrom`.
  - In each store, bind `query.Offset` as `$9` in its `listAdminUsers` helper, delete
    `ListUsersFrom`, and keep `CountUsers`.
  - Delete `pagerSkip`, `variantNoUserPager`, `toyUsersWithoutPager` and its guard case. Keep the
    offset-twice, count-deleted and offset-order defects.
  - Regenerate the mocks.
- [ ] **Step 4: Run** the service scope, the store scope on PostgreSQL 18 and 15, and the toy
  load-bearing run.
  - Expected: PASS, with every existing listing case green and no "offset and count cases skipped".
- [ ] **Step 5:** `rg -n 'UserPager|ListUsersFrom|ListAdminUsersFrom|pagerSkip' --glob '!openspec/**' --glob '!.claude/**'` prints nothing.
- [ ] **Step 6: Commit** as `refactor(admin)!: UserStore lists from an offset and counts`.

### Task 3 (tasks 8.1): Sessions fold `FamilyReader` and `RoleSelector`

**Files:**
- Modify:
  - `session/{store.go,family_reader.go,role_selector.go,store_encrypted.go,sign_in_state.go,reuse.go}`.
  - `httpsec/options.go`, around line 448.
  - `oidcprovider/{lineage,exchange,refresh}.go`: comments only, if no code is needed.
  - `store/{sqlstore,pgxstore,gormstore}/session.go`: assertions.
  - `session/store_memory.go` (assertions at 804, 833).
  - `test/storetest/{session_family_read_suite.go,session_suite.go,broken_session_test.go,memory_test.go}`.
  - `test/{sqlstore,pgxstore,gormstore}/session_test.go` (42–44).
  - `httpsec/session_cookie_rotation_test.go` (1092).
  - `session/{role_selector,sign_in_state,signins_porterr,store_encrypted,store_encrypted_porterr}_test.go`.
- Regenerate: `session/store.go:204`, `session/store_encrypted.go:51`, `oidcprovider/exchange.go:26`,
  `httpsec/complete.go:24`, `test/httpsecconformance/internal/mocks/doc.go:10`. Delete the mocks
  generated from `family_reader.go:37` and `role_selector.go:17`.
- Delete or rewrite the listing-only and selector-hiding tests the survey named:
  - `session/store_family_read_test.go:270`;
  - `test/storetest/session_family_read_suite.go:251`;
  - `test/storetest/memory_test.go:100`;
  - `test/storetest/broken_test.go:200`;
  - `session/reuse_test.go` (`hidesSelector`);
  - `httpsec/role_switch_test.go` (`noSelectorStore`).

**Interfaces:**
- Produces:

  ```go
  // session.Store gains:
  ListByFamily(ctx context.Context, user identity.UserID, family id.ID, now time.Time) ([]*Session, error)
  SelectRole(ctx context.Context, id string, role string) error
  // deleted: FamilyReader, RoleSelector, (*Sessions).SelectsRoles, roleSelectingEncryptedStore, readFamily's fallback
  ```

- [ ] **Step 1: Write the failing tests.**
  - `TestStore_EncryptedListByFamilyOverMemory`: a family read through `NewEncryptedStore` over a
    memory store returns the saved sessions with their sealed tokens cleared, and calls no cipher
    (Review Focus 1; the family read reads no sealed field).
  - `TestLineageWrappersReadOneFamily`, in `oidcprovider`: each embedding wrapper answers a family
    read through the inner store's `ListByFamily`. The inner store holds an undecodable row for
    another family of the same user, which must not cause an error. This is the spec scenario "A
    store that can only list".
- [ ] **Step 2: Run** both, focused.
  - Expected: the wrapper test FAILS on the current code, which falls back to `ListByUser`.
  - The encrypted-store test may already pass. If it does, invert the open step once to show it can
    fail.
- [ ] **Step 3: Implement** the fold.
  - The encrypted store's `SelectRole` forwards the role unchanged, because it is not sealed, but keeps
    today's fixed error text and sanitised cause. A test asserts the text on an inner failure.
  - Delete every refusal that consulted `SelectsRoles`.
- [ ] **Step 4: Run** the scoped verification for `session`, `oidcprovider`, `httpsec` and the session
  store suites, on PostgreSQL 18 and 15.
  - Expected: PASS, with the `storetest` family-read and role cases running on every store.
- [ ] **Step 5: Commit** in the worktree as `refactor(session)!: every session store reads one family and records a role`.

### Task 4 (tasks 8.2): OIDC links fold `LinkLister` and `LinkRemover`

**Files:**
- Modify:
  - `authenticate/oidc/{ports.go,broker_hook.go,link.go}`.
  - `store/{sqlstore,pgxstore,gormstore}/oidc_link.go`: assertions.
  - `test/oidc/linkstore_suite.go`.
  - The `LinkStore` test doubles: `broker_hook_*_test.go`, `httpsec/resource_server_dependency_test.go`
    and `test/oidc/linkstore_guard_test.go`.
- Regenerate: `authenticate/oidc/ports.go:11` and `httpsec/oidc_backchannel.go:17`.

**Interfaces:**
- Produces: `oidc.LinkStore` gains:
  - `ListByUser(ctx, user identity.UserID) ([]Link, error)`
  - `DeleteLink(ctx, link Link) (bool, error)`
- Deleted: `LinkLister`, `LinkRemover`, `canRecheckFresh`, `errNoLinkLister`, `errNoLinkRemover` and
  the `checkSignInHooks` refusal.

- [ ] **Step 1: Pin the scenario** with `TestNewBroker_HookOverConsumerLinkStore`.
  - A sign-in hook over a consumer `LinkStore` double, with several links per user not allowed,
    builds, and its one-link rule calls the double's `ListByUser`. This is the spec scenario "Link
    store that cannot list".
  - This is a mechanical fold (Global Constraints): the test passes on today's code too.
- [ ] **Step 2: Run** it, and the link store suite. Expected: PASS before the fold.
- [ ] **Step 3: Implement** the fold. In `linkstore_suite.go`, remove the four port skips and keep the
  zero-ID skip.
- [ ] **Step 4: Run** the scoped verification for `authenticate/oidc`, `httpsec` and `test/oidc`, on
  PostgreSQL 18 and 15. Expected: PASS.
- [ ] **Step 5: Commit** in the worktree as `refactor(oidc)!: every link store lists and removes one link`.

### Task 5 (tasks 8.3): MFA enrolment stores record device proofs

**Files:**
- Modify:
  - `authenticate/mfa/{store.go,totp.go,enroller.go,doc.go}`.
  - `store/seal/mfa.go`: fold `provingEnrolmentStore` into `enrolmentStore`.
  - `store/{sqlstore,pgxstore,gormstore}/mfa.go`.
  - `httpsec/{mfa_enrol.go,mfa_enrol_options.go}`.
  - `policy/mfa_requirement_enrolment.go`.
  - `authenticate/passkey/mfa_method.go`.
  - `test/storetest/{mfa_suite.go,deviceproof_suite.go}`.
  - `test/{sqlstore,pgxstore,gormstore}/mfa_test.go`, `test/gormstore/statements_test.go`.
  - `test/internal/storefix/{races.go,sealed.go}`, `test/storetest/{race.go,broken_race_test.go,broken_mfa_test.go,memory_test.go}` (its hunk only),
    `test/crossbackend/crossbackend_test.go`.
  - `httpsec/{helpers_test.go,passkey_test.go}` (their hunks only), `policy/{helpers_test.go,mfa_requirement_test.go}`,
    `authenticate/mfa/store_memory.go`.
- Regenerate:
  - `authenticate/mfa/store.go:3`;
  - `store/seal/mfa.go:32-33`, now one generation;
  - `httpsec/mfa_verify.go:47`, `httpsec/mfa_enrol.go:29`, `store/seal/mfa.go:31`.

**Interfaces:**
- Produces: `mfa.EnrolmentStore` gains:
  - `ProveDevice(ctx, user identity.UserID, gen id.ID, step int64, code []byte, codeUntil, at time.Time) (bool, error)`
  - `Complete(ctx, user identity.UserID, gen id.ID, at time.Time) (bool, error)`
  - `ChargeEmailCode(ctx, user identity.UserID, gen id.ID, at time.Time) (int, bool, error)`
- `SupportsEnrolmentPath` stays on `mfa.Enroller` and on the passkey MFA method, because `policy` matches
  it structurally (D15). TOTP's no longer consults a proof store.
- Deleted: `DeviceProofStore`, `errNoDeviceProofStore` and `provingEnrolmentStore`.
- The test module's `storetest.RequireDeviceProof`, `RunDeviceProofSuite` and
  `DeviceProofEnrolmentStore` are deleted. Their proof cases move into the MFA store suite and always
  run.

- [ ] **Step 1: Pin the scenario and the sealing.**
  - `TestEnrolmentPath_OverSealedConsumerStore` in `httpsec`: the enrolment interceptor, over TOTP with
    a `seal.NewEnrolmentStore` wrapping a consumer double, assembles and completes one enrolment
    through the path. This is the spec scenario "Store that cannot record a device proof".
  - `TestSealedEnrolmentStore_SealsEmailedCode` in `store/seal`: the emailed code a device proof
    records reaches the inner store sealed, and reads back opened.
  - Both pass on today's code (mechanical fold, Global Constraints).
- [ ] **Step 2: Implement** the fold.
- [ ] **Step 3: Run** both tests again. Expected: PASS.
- [ ] **Step 4: Run** the scoped verification for `authenticate/mfa`, `store/seal`, `httpsec`, `policy`,
  `authenticate/passkey` and the MFA store suites, on PostgreSQL 18 and 15.
  - Expected: PASS, with the proof cases running on every store.
- [ ] **Step 5: Commit** in the worktree as `refactor(mfa)!: every enrolment store records device proofs`.

### Task 6 (tasks 8.6): Password encoders always recognise and report upgrades

**Files:**
- Modify:
  - `authenticate/password/encoder.go`, `authenticate/password.go` and
    `authenticate/password_upgrade.go`.
  - The encoder test doubles the survey named.
  - `admin/importer.go`: godoc only; the parameter stays `password.Recognizer`.
- Regenerate:
  - `authenticate/password.go:23`;
  - `httpsec/login.go:32`;
  - `authenticate/oidc/integration_test.go:3`;
  - `admin/limitedencoder_test.go:5`;
  - `admin/ports.go:195`.

**Interfaces:**
- Produces:

  ```go
  type Encoder interface {
      Encode(input string) ([]byte, error) // unchanged
      Match(input string, encoded []byte) bool // unchanged
      Recognizer // Recognizes(encoded []byte) bool
      Upgrader   // NeedsUpgrade(encoded []byte) bool
  }
  ```

- Deleted: `usableHash`'s fallback for an encoder that cannot recognise, and the "never upgrades"
  fallback for an encoder that cannot report upgrades.

- [ ] **Step 1: Pin the scenario** with `TestPassword_ConsumerEncoderThatRecognisesNothing`.
  - The provider is built with a consumer encoder double whose `Recognizes` returns false, and which
    counts calls to `Match`.
  - A known user with a stored hash logs in with the right password.
  - Assert that the login fails, and that `Match` ran exactly once, against the reference hash. This
    is the spec scenario "Consumer encoder that does not recognise a hash".
- [ ] **Step 2: Run** it. Expected: PASS on today's code (mechanical fold).
- [ ] **Step 3: Implement** the embedding. Delete both fallbacks, and the encoders' redundant
  `var _ Recognizer` and `var _ Upgrader` lines.
- [ ] **Step 4: Run** the scoped verification for `authenticate/password`, `authenticate`, `httpsec`
  and `admin`. Expected: PASS.
- [ ] **Step 5: Commit** in the worktree as `refactor(password)!: every encoder recognises hashes and reports upgrades`.

### Task 7 (tasks 8.5): Limiters always report recent failures and their policy

**Files:**
- Modify:
  - `ratelimit/{limiter.go,guard.go,memory.go}` and `ratelimit/redisstore/limiter.go`.
  - `internal/unavailable/wrap.go` and `internal/pglimiter/runner.go`.
  - `store/{sqlstore,pgxstore}/limiter.go`.
  - `httpsec/{throttle.go,oidc_client_auth.go}`.
  - The limiter test doubles: `test/ratelimittest/doubles_test.go`, `test/pg_ratelimit_fault_test.go`,
    `ratelimit/{recent_test,guard_porterr_test}.go`, `internal/unavailable/recent_test.go`,
    `httpsec/{challenge_test,throttle_test,oidc_client_throttle_test}.go` and `httpsec/helpers_test.go`
    (its hunk only).
  - The godoc that names `ratelimit.PolicyReporter`: `httpsec/{apikey.go,basic.go,doc.go,login_options.go,magiclink_options.go,oidc_options.go,oidc_provider_options.go,passkey_login.go,recovery_options.go,session_bearer.go,options.go,challenge.go}`.
  - `test/ratelimittest/` suite: new `Policy` and `HasRecentFailures` cases on every limiter.
  - Every OIDC client-auth test whose gomock limiter now receives a `Policy()` call from
    `limiterWindow`.
- Regenerate:
  - `ratelimit/limiter.go:12`;
  - `internal/unavailable/wrap.go:15`;
  - the reflect-mode `Limiter` mocks in `oidcprovider`, `recovery`, `httpsec`, `authenticate/mfa` and
    `authenticate/passkey`.

**Interfaces:**
- Produces: `ratelimit.Limiter` gains:
  - `Policy() (limit int, window time.Duration)`
  - `HasRecentFailures(ctx context.Context, key string) (bool, error)`
- `unavailable.Wrap` gains `limit int` and `window time.Duration` fields on its `limiter` struct
  (`internal/unavailable/wrap.go:216-231` today holds neither). It returns a `ratelimit.Limiter` whose
  `Policy()` answers them. Its backend parameter is an internal interface without `Policy`.
- The guard keeps reporting "has recent failures" when `HasRecentFailures` returns an error.
- Deleted:
  - `PolicyReporter`, `RecentFailureReporter` and `errNoReport`;
  - the chain's warning and refusal for a limiter that reports no policy;
  - `limiterWindow`'s zero fallback.

- [ ] **Step 1: Write the failing test** `TestWrap_PolicyWhileBackendDown`.
  - `Policy()` returns the configured limit and window while the backend errors (Review Focus 4; spec
    scenario "Shared limiter with its backend down").
  - Add `Policy()` to the wrapper as a stub returning zeros, so the test compiles.
- [ ] **Step 2: Run** it. Expected: FAIL with `0` and `0s`.
- [ ] **Step 2b: Pin, with the fold,** these:
  - `TestChain_ExplicitAggregateOverConsumerLimiter`: an explicit /48 aggregate with a multiplier of
    2, over a consumer limiter reporting 50 per minute, asks for 100 per minute.
  - `TestChain_DefaultAggregateOverConsumerLimiter`: spec scenario "Consumer limiter that reports no
    policy".
  - `TestGuard_RecentFailuresErrorCountsAsSuspicious`: spec scenario "Limiter whose answer fails".
  - The `ratelimittest` cases.
- [ ] **Step 3: Implement** the fold.
- [ ] **Step 4: Run** the scoped verification for `ratelimit`, `ratelimit/redisstore`,
  `internal/unavailable`, `internal/pglimiter`, the limiter stores, `httpsec` and
  `test/ratelimittest`, on PostgreSQL 18 and 15. Expected: PASS.
- [ ] **Step 5: Commit** in the worktree as `refactor(ratelimit)!: every limiter reports recent failures and its policy`.

### Task 8 (tasks 8.7): Lockout's store keeps failure streaks

**Files:**
- Modify:
  - `policy/lockout/{attempts.go,lockout.go,lockout_observer.go,lockout_events.go,lockout_options.go}`.
  - `store/{sqlstore,pgxstore,gormstore}/attempts.go` (assertions).
  - `test/storetest/{streak_suite.go,isolation_suite.go,memory_test.go}` (its hunk only).
  - `test/internal/storefix/ambients.go`, `test/crossbackend/streak_test.go`, `test/expirytasks_test.go`.
  - `test/{sqlstore,pgxstore,gormstore}/{attempts,isolation}_test.go`, `test/pgxstore/isolation_broken_test.go`.
  - Every caller of `lockout.New`, and the attempt-store doubles passed to it, in `policy/lockout`,
    `httpsec`, `httpsec/ginsec` and `httpsec/fibersec`.
- Regenerate: `policy/lockout/attempts.go:59-60`.

**Interfaces:**
- Produces:

  ```go
  // package lockout
  type Store interface {
      policy.AttemptStore
      AddStreakFailure(ctx context.Context, username string, at, since time.Time, limit int) (streak FailureStreak, setHold bool, err error)
      FailureStreak(ctx context.Context, username string, since time.Time) (FailureStreak, error)
      DeleteStreaksBefore(ctx context.Context, retainSince time.Time) (int, error)
  }
  func New(opts ...Option) (*Policy, error) // unchanged; the in-memory default store implements Store
  func WithAttemptStore(store Store) Option // the parameter's type changes from policy.AttemptStore
  ```

- Unchanged: `policy.AttemptStore`, the `Policy.Attempts()` view, `lockout.FailureStreak` and
  `AttemptReaper`.
- Deleted: `FailureStreakStore`, the `streaks` field and the cap's store refusal.
- Every streak call is gated on the cap being set (`capLimit > 0`), never on the store's type.

- [ ] **Step 1: Write the regression guard** `TestLockout_NoCapCallsNoStreakMethod`. A policy with no
  cap, over a `MockStore` with no streak expectations, records failures, checks and resets. Expected:
  PASS on today's code. It guards Step 3.
- [ ] **Step 2: Pin the scenario** with `TestLockout_CapOverConsumerStore`. A cap of 10, over a
  consumer double whose streak methods report a held streak, builds and refuses the next attempt as
  held. This is the spec scenario "Store without consecutive counts". Expected: PASS on today's code
  (mechanical fold).
- [ ] **Step 3: Implement** the new type and the fold. Replace `p.streaks != nil` with the cap gate at
  every site (`lockout.go:363,510,693`, `lockout_observer.go:349,471`, `lockout_events.go:85`).
- [ ] **Step 4: Run** the scoped verification for `policy/lockout`, `httpsec`, `httpsec/ginsec` and
  `httpsec/fibersec`, and the attempt, streak and isolation suites on the memory store and the three
  SQL stores, on PostgreSQL 18 and 15 (Review Focus 5). Expected: PASS.
- [ ] **Step 5: Commit** in the worktree as `refactor(lockout)!: lockout's store keeps failure streaks`.

### Task 9 (tasks 8.4, 8.9): MFA methods remove enrolments; recovery kinds list usable authenticators

**Files:**
- Modify:
  - `authenticate/mfa/{mfa.go,reset.go}`.
  - `recovery/{mfa_kind.go,reset.go,wayback.go}`.
  - `authenticate/passkey/{mfa_method.go,recovery_kind.go}`.
  - The `Method` and `AuthenticatorKind` stubs: `authenticate/mfa/mfa_test.go`, `httpsec/helpers_test.go`
    (its hunk only), `httpsec/{resource_server_assurance_test,passkey_test}.go`,
    `recovery/{helpers_test,mfa_kind_test,wayback_test,sanitize_logroute_test,mfa_wayback_porterr_test}.go`,
    `authenticate/passkey/recovery_kind_test.go`, `httpsec/events_emitted_test.go:351` (builds
    `[]mfa.EnrolmentRemover`).
- Regenerate:
  - `authenticate/mfa/reset.go:3`, `recovery/mfa_kind.go:3` (drop `EnrolmentRemover`) and `recovery/reset.go:3`;
  - the `Method`, `ChallengeMethod` and `Enroller` mocks in `httpsec` and `recovery`;
  - `httpsec/signals_sources_test.go:3`.

**Interfaces:**
- Produces:
  - `mfa.Method` gains `RemoveEnrolment(ctx context.Context, user identity.UserID) error`.
  - `mfa.ResetDeps.Enrolments` becomes `[]mfa.Method`.
  - `recovery.AuthenticatorKind` gains `Usable(ctx context.Context, user identity.UserID) ([]AuthenticatorRef, error)`.
- Deleted: `EnrolmentRemover`, `UsableLister`, the kind's `removers` map and its refusal, and
  `wayback.go`'s `usable` fallback.
- After `RemoveEnrolment` succeeds, the MFA kind reads the user's enrolments again. When the method
  still holds one, the reset fails with an error that names the method kind, never the user.

- [ ] **Step 1: Write the failing test** `TestMFAKind_ResetFailsWhenMethodDoesNotRemove`.
  - A consumer method double's `RemoveEnrolment` returns nil but the enrolment lookup still reports
    `u-1` enrolled. The reset returns an error. This is the spec scenario "Method that does not
    remove".
- [ ] **Step 1b: Write the failing test** `TestMFAKind_ResetFailsWhenReReadFails`.
  - The method double's `RemoveEnrolment` returns nil; the enrolment lookup succeeds before the
    removal and returns an error after it.
  - Assert that the reset returns an error matching that lookup error (`errors.Is`), whose text names
    the method kind and not `u-1`. This is design.md's failure-mode row "The kind's re-read after a
    removal fails".
- [ ] **Step 2: Run** both. Expected: FAIL, because the reset succeeds (no re-read exists yet).
- [ ] **Step 2b: Pin, with the fold,** these:
  - `TestMFAKind_ResetsThroughConsumerMethod`: spec scenario "Method without a remover".
  - `TestAnotherWayBack_ConsumerKindWithOnlySuspended`: spec scenario "Consumer kind reports only usable
    authenticators".

  Both pass on today's code with doubles that have the methods.
- [ ] **Step 3: Implement** both folds.
- [ ] **Step 4: Run** the scoped verification for `authenticate/mfa`, `authenticate/passkey`,
  `recovery` and `httpsec`. Expected: PASS.
- [ ] **Step 5: Commit** in the worktree as `refactor(recovery)!: MFA methods remove enrolments and kinds list usable authenticators`.

**Follow-up dispatch (after review; decided with the user on 2026-11-29).** The operator reset
re-reads too, and both resets share one sentinel.
- Produces: `var ErrEnrolmentNotRemoved = errors.New(...)` in `authenticate/mfa`. The recovery
  kind's still-enrolled error and the operator reset's both match it with `errors.Is`, and still
  name the method, never the user.
- [ ] **Step 6: Write the failing test** `TestResetEnrolment_FailsWhenMethodDoesNotRemove`
  (`authenticate/mfa`), table-driven per `table-test`:
  - "still enrolled": `RemoveEnrolment` returns nil and `Enrolled` reports `u-1` enrolled. The
    reset returns an error matching `mfa.ErrEnrolmentNotRemoved`.
  - "re-read fails": `Enrolled` errors after the removal. The reset returns an error matching that
    lookup error.
  - In both: no session is deleted, no `MFARemoved` event is emitted, no notification is sent, and
    the error text holds neither `u-1` nor the dependency's text. This is the spec scenario
    "Method that does not remove" under the operator-reset requirement.
- [ ] **Step 7: Extend** `TestMFAKind_ResetFailsWhenMethodDoesNotRemove` to assert
  `errors.Is(err, mfa.ErrEnrolmentNotRemoved)`.
- [ ] **Step 8: Run** both. Expected: FAIL. The operator reset succeeds, and the kind's error does
  not match the sentinel; a compile stub for the sentinel comes first.
- [ ] **Step 9: Implement.** `ResetEnrolment` re-reads after each `RemoveEnrolment`, through the
  same sanitising as the removal, before any session deletion, event or notice. The kind returns
  the sentinel. Fix the godoc at `recovery/mfa_kind.go:44-46`: inside a recovery the proofs are
  already spent, so a failed reset means the user starts a new recovery; only a direct caller of
  `Remove` can retry.
- [ ] **Step 10: Run** the Step 4 verification again, and commit as
  `fix(mfa)!: the operator reset confirms each removal`.

### Task 10 (tasks 8.8): Pending-request stores count live requests

**Files:**
- Modify:
  - `oidcprovider/{store.go,store_memory.go,pending.go,options.go}`.
  - `store/{sqlstore,pgxstore,gormstore}/oidcprovider_stores.go`.
  - `test/storetest/oidcprovider_pending_suite.go`.
  - The pending-store doubles the survey listed.
- Regenerate: `oidcprovider/pending.go:19` (drop the counter) and `httpsec/oidc_cancel.go:7`.

**Interfaces:**
- Produces: `oidcprovider.PendingRequestStore` gains `CountLive(ctx context.Context, now time.Time) (int, error)`.
- Deleted: `PendingRequestCounter`, `errNoCounter` and the ceiling's store refusal.

- [ ] **Step 1: Pin the scenario** with `TestPendingCeiling_OverConsumerStore`.
  - A provider with a ceiling of 1, over a consumer double whose `CountLive` reports 1, builds.
  - It answers the next request to be parked with `temporarily_unavailable`.
  - This is the spec scenario "Store cannot count". Expected: PASS on today's code (mechanical fold).
- [ ] **Step 2: Run** it, and the pending suite.
- [ ] **Step 3: Implement** the fold.
- [ ] **Step 4: Run** the scoped verification for `oidcprovider`, `httpsec` and the pending suite, on
  PostgreSQL 18 and 15. Expected: PASS.
- [ ] **Step 5: Commit** in the worktree as `refactor(oidcprovider)!: every pending-request store counts live requests`.

### Task 11 (tasks 7.2): Changelog and README

**Files:**
- Modify:
  - `CHANGELOG.md`, under `## [Unreleased]`: rewrite the 7.1 entry and add `### BREAKING`.
  - `README.md`.

- [ ] **Step 1: Rewrite the 7.1 entry** as `tasks.md` 7.2 describes.
  - Add one BREAKING bullet per D15 fold. Each names the base interface, the methods to add, and the
    removed API.
  - Follow the file's existing style.
- [ ] **Step 2: Verify** with `rg -n 'UsernameUpdater|UserPager|FamilyReader|RoleSelector|LinkLister|LinkRemover|DeviceProofStore|EnrolmentRemover|RecentFailureReporter|PolicyReporter|FailureStreakStore|PendingRequestCounter|UsableLister|SelectsRoles|RequireDeviceProof' README.md`.
  - It prints only text that describes a removal.
  - Every one of those names appears in the BREAKING section.
- [ ] **Step 3: Commit** as `docs: changelog and README for the admin additions and the folded ports`.

### Task 12 (tasks 8.10): Sweep (main session)

- [ ] **Step 1:** Run Task 11's pattern over `*.go`, excluding `openspec/` and `.claude/`.
  - Expected: no type assertion, interface or skip message for a folded port.
- [ ] **Step 2:** Run `go generate` over every package Tasks 1–10 touched.
  - Expected: `git status --short` shows no diff.
- [ ] **Step 3:** Run the build-and-vet loop from "Scoped verification" over every module.
  - Expected: clean.
- [ ] **Step 4:** Tick 8.10.

### Task 13 (tasks 9.1, 9.2): Final gate (main session only)

- [ ] **Step 1:** Run `make check` and `make spec-check` after the last code edit.
  - The main session reads the output and records it in the PR.
  - Expected: both green.
- [ ] **Step 2:** Dispatch a whole-branch Opus reviewer.
  - It first enumerates how the change fails.
  - Then it checks every requirement in every spec delta and every failure-mode row in `design.md`.
  - It marks each claimed defect REPRODUCED or UNREPRODUCED.
  - Findings go to a fresh dispatch of their lane, followed by Step 1 again.
- [ ] **Step 3:** Tick 9.1 and 9.2, commit, and push.

### Task 14 (tasks 10.1): A failed operator reset still ends the user's access

**Files:**
- Modify: `authenticate/mfa/reset.go` (`ResetEnrolment` from the removal loop on, and its godoc)
- Test: `authenticate/mfa/reset_confirm_test.go`, `authenticate/mfa/reset_test.go`, `authenticate/mfa/reset_grants_test.go`

**Interfaces:**
- Consumes: `ResetEnrolment(ctx, user, deps ResetDeps, opts ...ResetOption) error`, `removeConfirmed`, `ErrEnrolmentNotRemoved` (all existing).
- Produces: no new names. The returned error is `errors.Join(removalErr, sessionErr, grantErr)` over whichever failed, so `errors.Is` matches each.

- [ ] **Step 1: Write the failing test.** In `TestResetEnrolment_FailsWhenMethodDoesNotRemove`, change the row's
  assertions to the spec scenario "Method that does not remove" (operator reset): the error matches
  `ErrEnrolmentNotRemoved`; **neither of `u-1`'s two session handles loads**; no `MFARemoved` event; no notice queued.
- [ ] **Step 2: Run it and see it fail** because the sessions still load:
  `go test -run '^TestResetEnrolment_FailsWhenMethodDoesNotRemove$' -count=1 ./authenticate/mfa/`.
- [ ] **Step 3: Implement.** On the first removal failure, stop removing; then run the session deletion
  (when on) and the grant revocation (when deps.Grants is set and not kept), each on the same bounded
  path as today; skip the `MFARemoved` event and the notice; return the joined error. The success
  path is unchanged.
- [ ] **Step 4: Add the rest as rows** of the existing tables (table-test form), each seen red against
  the old order where it differs from it:
  - "A removal fails": second of two methods fails; first enrolment removed; neither session loads; no event, no notice.
  - "Enrolment confirmed during the reset": a method double whose `RemoveEnrolment` deletes the
    enrolment and then confirms a new one for `u-1` on the same memory store before returning nil;
    error matches `ErrEnrolmentNotRemoved`; no session of `u-1` loads.
  - "Removal fails with session deletion off" (`WithoutResetSessionRevocation`): error returned; both sessions still load.
  - Grants: a removal failure with a grant revoker set calls `RevokeUserGrants` once; with grants kept, not at all.
  - Joined failure: removal fails and `DeleteByUser` fails; the error matches both the removal cause and the session-store cause.
- [ ] **Step 5: Godoc.** `ResetEnrolment` states: a removal failure stops further removals, the
  sessions and grants are still ended as configured, no event or notice, and the failures are joined.
- [ ] **Step 6: Verify.** Scoped run (`PKGS=github.com/kartaladev/scrty/authenticate/mfa`), `gofmt -l`.
- [ ] **Step 7: Commit** in the worktree: `fix(mfa): a failed operator reset still ends the user's sessions and grants`.

**Follow-up dispatch (after the 10.1 review), on the same worktree:**

- [ ] **Step 8: Write the failing test.** Rows in `TestResetEnrolment` (table form, `ctx` modifier):
  - "a removal cancelled mid-reset still ends the sessions": the method's `RemoveEnrolment` cancels
    the caller's context and returns `ctx.Err()`; the session revoker mock returns `ctx.Err()` of
    the context it receives. Assert: the error matches `context.Canceled`; `DeleteByUser` received a
    context whose `Err()` is nil and which has a deadline no later than `detach.RevocationTimeout`
    from now; the grant revoker likewise.
  - "a successful reset whose caller hangs up after the removals still ends the sessions": the
    context is cancelled by the last `Enrolled`; same assertions on the revokers.
  - "a failing session deleter on the success path still revokes the grants": both errors joined.
  Replace the existing row "a cancelled context is passed through to every step, the session
  deletion included" with the first row above.
- [ ] **Step 9: Run and see them fail** because the revokers receive the cancelled context:
  `go test -run '^(TestResetEnrolment|TestResetEnrolment_RevokesGrants)$' -count=1 ./authenticate/mfa/`.
- [ ] **Step 10: Implement.** One helper `endAccess(ctx, user) []error` in `reset.go` used by both
  paths: `bc, cancel := detach.Bounded(ctx, detach.RevocationTimeout)` (which detaches from the
  caller's cancellation), then `DeleteByUser` (when on) and `RevokeUserGrants` (when set and not
  kept), each attempted, each sanitised and wrapped as today. The removals stay on the caller's
  context. The success path then reports `MFARemoved` and notifies only when `endAccess` returned
  no error, as today. Update the godoc.
- [ ] **Step 11: Verify** as Step 6; **commit**
  `fix(mfa): an operator reset ends access even when its caller hangs up`.

### Task 15 (tasks 10.2): A public suite for MFA methods

**Files:**
- Create: `test/mfamethodtest/doc.go`, `harness.go`, `suite.go`, `suite_test.go` (TOTP over the memory store), `broken_test.go` (guard)
- Modify: `authenticate/mfa/mfa.go` (godoc of `Method.RemoveEnrolment` only), `CHANGELOG.md`

**Interfaces:**
- Produces:
  ```go
  package mfamethodtest
  type Harness struct {
      // New returns the method under test, fresh for each case.
      New func(t *testing.T) mfa.Method
      // Enrol leaves user with a confirmed enrolment on m.
      Enrol func(t *testing.T, m mfa.Method, user identity.UserID)
  }
  func Run(t *testing.T, h Harness)
  ```
  Case names: `RemoveLeavesNotEnrolled`, `RemoveWhenNotEnrolled`, `RemoveLeavesOthersEnrolled`.

- [ ] **Step 1: Write the guard first** (`broken_test.go`, `TestBrokenMethods`): three doubles, one per
  defect (removal returns nil but `Enrolled` stays true; removal of an unenrolled user errors; removal
  deletes every user's enrolment). Each is a `storefix.BrokenVariant` naming the case it
  must fail (as `test/ratelimittest/broken_test.go` does) and asserts its named case failed.
- [ ] **Step 2: Run it and see it fail** because `Run` does not exist yet, then with an empty `Run`
  because no case fails: `(cd test && go test -run '^TestBrokenMethods$' -count=1 ./mfamethodtest/)`.
- [ ] **Step 3: Implement `Run`** with the three cases; each uses `t.Context()` and fresh `identity.UserID`s.
- [ ] **Step 4: Load-bearing run** (`suite_test.go`, `TestTOTPMethod`): TOTP over `mfa.NewMemoryEnrolmentStore`,
  `Enrol` drives begin + confirm with a real code. Expected: every case passes; guard passes.
- [ ] **Step 5: Godoc and changelog.** `RemoveEnrolment` states that `Enrolled` must report false once it
  returns nil, that a method which keeps the enrolment fails every recovery after its proofs are
  spent (each attempt costs the saved codes it spent), and points to `mfamethodtest`. CHANGELOG
  Unreleased: Added `test/mfamethodtest`; BREAKING (Task 14) "an operator MFA reset that fails at a
  removal now still ends the user's sessions and revokes their grants, and returns the failures joined".
- [ ] **Step 6: Verify.** Scoped run (`PKGS=github.com/kartaladev/scrty/test/mfamethodtest github.com/kartaladev/scrty/authenticate/mfa`), `gofmt -l`.
- [ ] **Step 7: Commit:** `test(mfa): a public suite checks that a method removes what it reports enrolled`.

### Task 16 (tasks 10.3): A re-sent username is not checked again

**Files:**
- Modify: `internal/pgschema/admin.go` (`LockAdminUser` also selects `username`, after `active`), `store/sqlstore/admin_users.go`, `store/pgxstore/admin_users.go`, `store/gormstore/admin_users.go` (`lockedUser` gains `username string`, scanned in each `lockAdminUser`), `test/admin/toystore_test.go`
- Test: `test/internal/adminfix/userstore.go` (new case), `test/admin/toystore_test.go`

**Interfaces:**
- Produces: conformance case `Rename/ResentUsernameOverClashingData` (`runRenameResentOverClashingData(t, h Harness)`).

- [ ] **Step 1: Write the failing case.** Seed `ada` (username `ada@example.com`) and live `bob`; then,
  through `h.DB`, set `bob`'s email to `ADA@example.com` (data from before the rule). Update `ada` at
  her version with `Username: &"ada@example.com"`, `Name: &"Ada Lovelace"`. Assert: no error,
  `renamed == false`, the loaded user has the new name and the same username.
- [ ] **Step 2: Run it and see it fail** with `AlreadyExistsError{FieldUsername}` on each SQL store:
  `(cd test && go test -run 'TestAdminUserStore/Rename/ResentUsernameOverClashingData' -count=1 ./pgxstore/ ./sqlstore/ ./gormstore/)`.
- [ ] **Step 3: Implement.** In each store's `UpdateUser`, pass the username to `checkIdentifiers` only
  when `*change.Username != cur.username` (byte compare); the email part is unchanged. The rename
  statement still runs (it reports `renamed` from its own `username <> $2`).
- [ ] **Step 4: Toy store.** Same rule in `toyStore.UpdateUser`, with a test that seeds the clash in its
  map directly; the load-bearing guard run stays green (`-tags admin_stub`).
- [ ] **Step 5: Verify.** Scoped run (`PKGS` = the three store packages, `internal/pgschema`, `test/internal/adminfix`), on PostgreSQL 18 and 15, plus the toy store's load-bearing run, `gofmt -l`.
- [ ] **Step 6: Commit:** `fix(admin): a re-sent username is not checked for clashes again`.

### Task 17 (tasks 10.4): The event lists `username` only for a real rename

**Files:**
- Modify: `admin/users.go` (`changedUserFields(c UserChange, renamed bool, updated User) []string` and its one caller at the update path)
- Test: `admin/events_test.go`

- [ ] **Step 1: Write the failing test.** A row in `TestEvents_OneAfterCommit`: the store mock returns
  `renamed=false` for a change naming the current username and a new name; the event's changed
  fields are exactly `["name"]`.
- [ ] **Step 2: Run it and see it fail** with `["username","name"]`:
  `go test -run '^TestEvents_OneAfterCommit$' -count=1 ./admin/`.
- [ ] **Step 3: Implement**: list `username` only when `renamed`. A real rename still lists it first.
- [ ] **Step 4: Verify.** Scoped run (`PKGS=github.com/kartaladev/scrty/admin`), plus the toy store's load-bearing run, `gofmt -l`.
- [ ] **Step 5: Commit:** `fix(admin): the update event names the username only when it changed`.

### Task 18 (tasks 10.5): Gate and review of section 10 (main session)

- [ ] **Step 1:** Per lane: verify, review (Opus for R1, Sonnet for R2–R4), fold findings in a fresh
  dispatch, cherry-pick into the branch one lane at a time, scoped run on the merged tree.
- [ ] **Step 2:** `make check` and `make spec-check` after the last merge; read the output. Expected: both green.
- [ ] **Step 3:** Tick 10.1–10.5, commit, push, and update the PR checklist.

### Task 19 (tasks 11.1, 11.2): A rename's revocation outlives its caller; an import revokes nothing

**Files:**
- Modify: `admin/users.go` (the revocation block of `Update`, around line 395), `admin/users_options.go` (godoc of `WithSessionRevocation`), `admin/importer.go` (godoc of `Import`)
- Test: `admin/rename_test.go` (new `TestUpdate_SessionRevocationDetached`), `test/sqlstore/rename_sessions_test.go` (new `TestImport_RenameEndsNoSession`)

**Interfaces:**
- Consumes: `detach.Bounded(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)` and `detach.RevocationTimeout` from `internal/detach`.
- Produces: no new API. `Update`'s results and errors are unchanged.

- [ ] **Step 1: Write the failing test** `TestUpdate_SessionRevocationDetached`, a table (`table-test`) over a mocked `UserStore` and a mocked `SessionRevoker`, each row with an `assert` closure:
  - "caller hangs up after the commit": the call's context is a `context.WithCancel(t.Context())`; the `UpdateUser` mock's `DoAndReturn` calls `cancel()` and then returns the renamed user with `renamed=true`. The revoker mock records its context and returns `ctx.Err()`. Assert: `err` is nil; the recorded context's `Err()` is nil; it has a deadline no later than `time.Now().Add(detach.RevocationTimeout)`.
  - "revoker never returns": the revoker records its context, asserts it carries a deadline, and returns `context.DeadlineExceeded`. Assert: the user comes back as `ada.lovelace`; `errors.Is(err, admin.ErrSessionsNotRevoked)` and `errors.Is(err, context.DeadlineExceeded)`; one user-updated event was emitted.
- [ ] **Step 2: Run it and see it fail** on the first row with `context.Canceled` wrapped in `ErrSessionsNotRevoked`: `go test -run '^TestUpdate_SessionRevocationDetached$' -count=1 ./admin/`.
- [ ] **Step 3: Implement.** In `Update`, call the revoker on `bc, cancel := detach.Bounded(ctx, detach.RevocationTimeout)`, with `defer cancel()` scoped to that block; the error wrapping is unchanged. State the detached, bounded context in the godoc of `Update` and `WithSessionRevocation`, as `authenticate/mfa` does for its revoker ports.
- [ ] **Step 4: Run it and see it pass,** together with `TestUpdate_SessionRevocation` and `TestNewUsers_SessionRevocationWiring`.
- [ ] **Step 5: Write the pinning test** `TestImport_RenameEndsNoSession` beside `TestRename_RevokesSessionsWhenOptedIn`, reusing its setup: `ada` has a live session; a `Users` built with `WithSessionRevocation(sessions)` exists over the same store; an `Importer` over the same store imports `ada`'s identifier with username `ada.lovelace` and her other values. Assert: the outcome is `admin.ImportUpdated` and the session still loads.
- [ ] **Step 6: Show it notices.** It passes at once. Temporarily insert `sessions.DeleteByUser(ctx, ada.ID)` before the session check, see it fail, then remove the line. Report the failing output.
- [ ] **Step 7: Godoc.** `Importer.Import` and `WithSessionRevocation` say that an import never revokes sessions, and that a consumer who wants it revokes after an import that changes a username. Do not edit `ImportStore` or `UserChange.Username`.
- [ ] **Step 8: Verify.** Scoped run (`PKGS=github.com/kartaladev/scrty/admin`), on PostgreSQL 18 and 15 for the `test/` packages; `gofmt -l`.
- [ ] **Step 9: Commit:** `fix(admin): a rename's session revocation outlives a caller that hangs up`.

### Task 20 (tasks 11.3): The package documentation matches the event rule

**Files:**
- Modify: `admin/doc.go` (the "Events and audit" section, around line 49)
- Test: `admin/events_test.go`

- [ ] **Step 1: Write the test.** Add a row to `TestEvents_OneAfterCommit`: a change naming only the current username; the store mock returns `renamed=false` and the user at version+1. Assert one user-updated event whose changed fields are empty (`[]string{}` or nil, whichever `changedUserFields` returns, pinned with `assert.Empty`).
- [ ] **Step 2: Show it notices.** It passes at once (D3 accepts this behaviour). Temporarily make `Update` skip `u.cfg.report` when the change list is empty, see the row fail, then revert that edit by hand. Report the failing output.
- [ ] **Step 3: Docs.** Replace "and a call that changed nothing, reports nothing" with: a call that wrote nothing reports nothing, and an update naming only the current username is still a write, reported with no changed field.
- [ ] **Step 4: Verify.** `go test -count=1 ./admin/`, `go vet ./admin/`, `gofmt -l admin`.
- [ ] **Step 5: Commit:** `docs(admin): an update naming only the current username is reported with no field`.

### Task 21 (tasks 11.4): Folded methods a guard trusts name their unsafe answer

**Files (godoc only):**
- Modify: `ratelimit/limiter.go` (`HasRecentFailures`), the `lockout.Store` streak methods in `policy/lockout/attempts.go`, `oidcprovider/store.go` (`PendingRequestStore.CountLive`), `authenticate/mfa/store.go` (`ChargeEmailCode`, `ProveDevice`, `Complete`), `session/store.go` (`SelectRole`).

- [ ] **Step 1:** For each method, read its godoc (`go doc`). Where it does not already say so, add one or two sentences naming the answer that turns the guard off and the public suite that catches it:
  - `HasRecentFailures`: `false` for a source with failures means the automation challenge is never asked (`test/ratelimittest`).
  - Streak methods: an empty streak means a failure-streak cap never holds (the streak suite in `test/storetest`).
  - `CountLive`: an under-count lifts the pending-request ceiling (`test/storetest` pending suite).
  - `ChargeEmailCode`, `ProveDevice`, `Complete`: reporting success without charging or checking lifts the emailed-code guess cap or the device proof; reporting false fails safe (the MFA store suite).
  - `SelectRole`: success without a change keeps the old role while the switch is reported (the session suite's role cases).

  Change no method set or signature. Lockout signature lines are left as they are, because #169 changes them.
- [ ] **Step 2: Verify.** `go doc` on each method, then `go build ./... && go vet ./...` in the root module and `gofmt -l` on the touched files.
- [ ] **Step 3: Commit:** `docs: folded methods a guard trusts name the answer that turns it off`.

### Task 22 (tasks 11.5, 11.6): Gate and review of section 11 (main session)

- [ ] **Step 1:** For each lane: verify, then a Sonnet review against the spec requirement "A rename's session revocation outlives its caller", the scenarios "Import that changes the username ends no session" and "Only the current username re-sent", and the failure-mode rows that cite section 11. Fold findings back in a fresh dispatch.
- [ ] **Step 2:** `make check` and `make spec-check` after the last edit; read the output. Expected: both green.
- [ ] **Step 3:** Tick 11.1–11.6, commit, push, and update the PR checklist.

## Workflow follow-up

- `/opsx:archive admin-user-rename-and-paging`. Then check two things:
  - `security-administration` carries twelve added and three modified requirements;
  - `multi-factor-auth` carries the added suite requirement;
  - each of the other thirteen capabilities carries its modified requirements.
- Propose `username-case-folding`.
- Propose a new change for what a rename leaves behind: lockout state under the old username
  (research gathered 2026-11-30), and the opt-in reservation of renamed-away usernames.
- Propose a follow-up on whether a recovery whose reset fails at a removal still ends the sessions.
- `/opsx:explore` sharing the three SQL stores' duplicated logic.
- After `rename-lockout-and-reservation` lands, decide whether an import that renames should end sessions under its own option.
