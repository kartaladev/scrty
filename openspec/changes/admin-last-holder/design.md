# Design

## Context

See proposal.md for the motivation. The current state:

- **How the default authorizer judges a request.** It looks only at `subject.ActiveRole` (`authorize/privilege.go:128`): the first primary grant kept by `PrincipalFromDetailsAt`, which keeps only grants with `ValidAt(at)`.
  - The window is inclusive at the start and exclusive at the end, and a non-primary grant is never promoted.
  - A blank role name is refused, even for a super role.
  - A super role passes every privilege with scope all.
  - `entryFor` takes the first entry whose group and resource match.
  - Names are compared by `ascii.EqualFold(ascii.TrimSpace(...))`, which trims ASCII whitespace and folds ASCII letters only.
  - A scope counts when it is empty or exactly `all`.
  - A consumer can replace the comparer (`WithPrivilegeNameComparer`) and the role loader. Broker role sync builds roles from claims that are never stored.
- **SQL that already folds like the authorizer.** `internal/pgschema/admin_roles.go:120-141`: `asciiSpace`, `asciiUpper`, `asciiLower`, and `asciiFoldResourceGroup`/`asciiFoldResource` built from `translate(btrim(x, asciiSpace), …)`. The comment there warns that `lower()` folds beyond ASCII.
- **Admin writes** run in READ COMMITTED transactions, or under a savepoint inside a caller's transaction. They lock role and user rows `FOR UPDATE` with a version check.
- **Advisory locks today:**
  - the import lock comes first, before every other lock (`LockImportIdentifier`, a two-integer class form, `pgschema/admin.go:162`);
  - the identifier locks (`LockIdentifierKey`, a single 64-bit key from `hashtextextended(lower(value),0)`) come after the user row in `UpdateUser`.
- **Clock.** The stores already take `WithClock` for the decisions they judge themselves, such as username reservations. The conformance fixture has `PortsAt` for fixed-time cases.
- **Store options.** `sqlstore.Option` is shared by every store. Option kinds restrict which constructor honours an option (`options.go`, `applies()`).
- **Conformance.**
  - Optional capabilities use optional interfaces.
  - A missing hook fails before any case (`ErrHookUnsupported`), and cases are never skipped.
  - Cases run in parallel on one database.
  - The toy stub (`admin_stub`) and `TestAdminSuiteIsLoadBearing` prove the cases can fail.

## Goals / Non-Goals

**Goals:**

- Through a store that enforces the protection, no sequence of administrative calls, concurrent or not, can take a protected privilege from some holders to none.
- One configuration point, honoured by every write path through the identity store.
- Holders counted as the **default** authorizer, with stored roles, would judge them at the store's clock time.

**Non-Goals:**

- **Preventing expiry over time** (D6).
- **Mirroring a consumer's own comparer or role loader, or claim-based role sync** (D2, accepted).
- **Guarding writes that bypass the store.**
- **An in-memory implementation.**

## Decisions

### D1. Configured once, on the identity store

**Choice.**
- Each shipped store module gets `WithProtectedPrivileges(privileges ...admin.ProtectedPrivilege) Option`, of an option kind that only `NewIdentityStore` honours. Any other store constructor refuses it with the configuration error.
- `admin.ProtectedPrivilege{Group, Resource, Privilege string}` and `admin.ErrLastHolder` live in `admin`.
- A blank field fails construction. Entries equal under ASCII trim and fold collapse into one.

**Default:** none.

**Why the store and not the services.**
- Five services and the identity ports can each remove a holder.
- A per-service option forgotten on one service would degrade the guarantee silently (library-design rule 4).
- The check must run inside the store's transaction anyway.

**Departure, recorded.** The consumer suggested `admin.WithLastHolder` on the services. Its precedent is `admin.WithUsernameReservation`, a service option. This design departs from both for the reason above, decided with the user (2026-12-02).

**Accepted.** Several store instances over the same tables, configured differently, guard only the writes made through the protected instance. The godoc says to configure every instance that writes identities.

### D2. Holders are counted by one statement that mirrors the default authorizer

**Choice.** `pgschema.ProtectedHoldersExist(at, group, resource, privilege)` is an `EXISTS`, not a count. The judged condition is "at least one holder", so existence answers it at lower cost. It runs in three steps:

1. **Resolve the granting roles.** Find the `role_name` values from `scrty_resource_privileges` where:
   - `granted`;
   - `scope IN ('', 'all')`, exactly;
   - group and resource match through the existing `asciiFold*` expressions;
   - the privilege matches through the same `translate(btrim(...))` fold.
2. **Add the super roles.** Super roles come from `scrty_assigned_roles.super_role`.
3. **Check for a live holder whose active grant is one of those roles.** For each active, non-deleted user, take the **first in-force primary** assignment, `DISTINCT ON (user_id) … ORDER BY user_id, position, id`, filtered by:
   - `is_primary`;
   - `role_name <> ''` after trim;
   - `start_date IS NULL OR start_date <= $at`;
   - `valid_until IS NULL OR valid_until > $at`.

   Return true when that assignment is super, or its `role_name` (compared exactly) is a granting role.

`$at` is `storekit.Time(s.c.clock.Now())`, taken once per write and passed to both checks.

```
  holder(P, at) :=  user active AND not deleted
               AND  a := first primary assignment in force at `at` (order: position, id)
               AND  a.role non-blank
               AND  ( a.super  OR  a.role IN granting(P) )

  granting(P)   :=  roles with a row: granted, scope in ('', 'all'),
                    asciiFold(group, resource, privilege) = asciiFold(P)

  examples at `at`               holder?
  root  primary admin, no dates    yes
  ops   primary ops (P scope own)  no   (own scope)
  eve   non-primary admin          no   (not primary)
  bob   primary admin, ends = at   no   (end is exclusive)
  new   primary admin, starts = at yes  (start is inclusive)
  sys   primary super role         yes
  "Update\t" row  -> folds to update -> counts
  "Ｕpdate" row    -> not ASCII     -> does not count
```

**Accepted mismatches, documented in the godoc and the failure table:**
- a consumer comparer or role loader;
- broker role sync from claims;
- two privilege rows for one resource that differ only in spelling, where `entryFor` takes the first.

### D3. One serialisation point per protected privilege, taken first

**Choice.** With protection configured, a judged write does these steps:

1. **Lock.** As the first statement of its transaction, or of its savepoint inside a caller's transaction, take `pg_advisory_xact_lock(<lastHolderLockClass>, hashtext(<folded group/resource/privilege>))` for every protected privilege, in sorted order. `lastHolderLockClass` is a new constant, distinct from the import class, so identifier and import keys can never collide with it.
2. **Check before:** `exists`.
3. **Write:** its own locks and writes, as today.
4. **Check after:** `exists`.
5. **Decide:** if any privilege went from true to false, return `admin.LastHolderError(p)` and roll back.

Writes that cannot reduce holders take no lock and never wait.

```
  T1: Users.Deactivate(root)              T2: Assignments.Remove(ops, admin)
  advisory(P)            (granted)
  before = true
                                          advisory(P) ... waits on T1
  lock root, set inactive
  after  = true (ops) -> COMMIT  -------> (granted)
                                          before = true (ops)
                                          lock ops, delete grant
                                          after  = false -> ErrLastHolder, ROLLBACK
```

**Lock order, rewritten in the `pgschema` comment:**
1. protected-privilege locks;
2. the import lock;
3. group, then organization, then role rows;
4. user rows, in id order;
5. identifier locks.

The comment also corrects "advisory locks last", which import already contradicted.

**Isolation.** With protection configured, judged writes call `requireReadCommitted`, and refuse a stricter caller isolation with `ErrIsolationTooStrong`.

**Accepted, inside a caller's transaction:**
- Statements the caller ran earlier may already hold row locks, so a judged write can deadlock with another judged write. PostgreSQL detects this and aborts one transaction with SQLSTATE `40P01`, which the caller sees as a storage error.
- The lock is held until the caller commits, so every judged write of that privilege waits that long.
- The godoc tells consumers to run judged writes in their own short transactions.

**Wait bound.** Only the caller's context bounds the wait. This is documented.

### D4. Which writes are judged

| Port / path | Judged when |
|---|---|
| `ReplaceGrants` | always |
| `UpdateRole` | `change.SuperRole != nil && !*change.SuperRole`, known before any lock |
| `DeleteRole` | `force` |
| `RemoveAssignment`, `SetPrimary` | always |
| `AddAssignment` | `as.Primary` |
| `SetActive` | `active == false` |
| `DeleteUser`, import | always |
| Identity-port `Update` | it names roles |
| Everything else | never |

### D5. An empty holder set does not block, and is visible

**Choice.**
- A write is refused only when the check goes from true before to false after.
- When the before check is false, the store logs `last-holder: protected privilege has no holder`, naming the privilege and no user, sampled once per privilege per process.
- A misspelt protected privilege therefore shows up in logs instead of silently protecting nothing.

### D6. Expiry is accepted

**Choice.** Holders are judged at each change. An end date that passes is not refused by anything. The godoc says to keep one holder on an assignment with no end date, or on a super role.

### D7. The error

**Choice.**
- `ErrLastHolder = errors.New("admin: the change would leave no holder of a protected privilege")`.
- `LastHolderError(p)` wraps it with `group/resource/privilege` and no user.
- The services pass it through unchanged.
- The error-reasons requirement is modified to list it.

**Archive order.** `account-state-enforcement` modifies the same requirement block. Whichever change archives second rebases its block onto the other's archived text, so both reasons stay listed.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A judged write waits on the protection lock past a grant's end date | Handled, tested (review fix): the store's clock is read after the locks are held, so both checks judge holders at the time the write commits | The write that would leave no holder is refused |
| The identity database's encoding is not UTF8 | Accepted, documented (review): the holder check trims Unicode whitespace as the authorizer does, which needs UTF8; scrty's schema already assumes it (as the rate limiter documents) | Every judged write fails with a storage error naming the encoding |
| A protected privilege regains a holder and later loses every holder again | Handled, tested (review fix): the no-holder line is re-armed whenever a check finds a holder | The second loss is logged too |
| Change removes the last holder | Handled, tested | `ErrLastHolder`; nothing changed |
| Two concurrent changes remove the last two holders | Handled, tested (race suite, barrier) | One succeeds; one gets `ErrLastHolder` |
| Non-primary, out-of-window, own-scope, blank-role or second-primary grants | Handled, tested | Not counted, as the default authorizer would not |
| Names with ASCII whitespace or case differences; non-ASCII look-alikes | Handled, tested | Folded as the authorizer folds |
| No holder yet, or a misspelt protected privilege | Handled, tested | Not blocked; a sampled log line names the privilege |
| Blank protected privilege, or option given to another store | Handled, tested | Construction fails with the configuration error |
| Judged write in a caller's REPEATABLE READ transaction | Handled, tested | `ErrIsolationTooStrong` |
| Judged write in a caller's READ COMMITTED transaction holding earlier row locks | Accepted, documented | Possible `40P01` deadlock as a storage error; the lock is held to the caller's commit |
| Consumer comparer, consumer role loader, broker role sync, duplicate resource spellings | Accepted, documented | The holder judgement may differ from the request-time one |
| Several store instances, configured differently | Accepted, documented | Only writes through the protected instance are guarded |
| Assignment end date passes | Accepted, documented | No refusal; holders can drop to zero over time |
| Writes bypassing the store | Accepted, documented | Not guarded |
| Lock wait | Accepted, documented | Bounded by the caller's context only |

## Risks / Trade-offs

- **[Two `EXISTS` checks per judged write, under one shared lock]** → the granting roles are resolved first through the `role_name` index, so each check is small. Judged writes are rare administrative calls.
- **[Imports serialise behind the lock when protection is on]** → bulk imports are slower, which is documented.

## Migration Plan

1. Release in the next minor, after `admin-groups-organizations`. It is opt-in.
2. To adopt:
   - pass `WithProtectedPrivileges(...)` to every identity store that writes;
   - map `admin.ErrLastHolder` to 409;
   - watch for the no-holder log line.
3. Rollback: remove the option.

## References

### Researched (accessed 2026-12-02)

- **D1, D7: precedent for refusing to remove the last member.**
  - [FreeIPA issue 9489](https://pagure.io/freeipa/issue/9489): a `LastMemberError`.
  - [MarkLogic SEC-LASTADMIN](https://docs.marklogic.com/messages/SEC-en/SEC-LASTADMIN): refusal to remove the last administrator.
  - No official Keycloak or Auth0 guard was found; community reports of lockouts motivate making the protection explicit.
- **D3: advisory transaction locks and deadlock detection.** [PostgreSQL 18 documentation, Explicit Locking: Advisory Locks and Deadlocks](https://www.postgresql.org/docs/18/explicit-locking.html#ADVISORY-LOCKS). Read Committed statements see rows committed before each statement began.

### Primary documentation

- **D2: who counts as a holder.** Reasoned from scrty's own settled specs, `authorization` (active role, primary grant, validity window, super role, scope, name comparison), and from the existing ASCII-fold SQL in `internal/pgschema`. The established design had no last-holder protection.

## Implementation decisions (2026-12-02)

Made while implementing tasks 1.1–2.2, within the decisions above:

- **`WithLogger` (sqlstore, pgxstore, gormstore; identity stores only; default `ctxlog.Routing()`; nil refused).** The no-holder log needs an override point (`library-design.md`, rule 2), and the conformance suite must capture it without the process-global `slog.SetDefault`, which parallel cases cannot share.
- **A blank role is judged after `DISTINCT ON`, with Unicode trimming.** The authorizer takes a user's first in-force primary assignment and denies a blank one; it never skips to a later primary. Filtering blank roles before `DISTINCT ON` would count a holder the authorizer would deny.
- **Lock order, as the code takes it:** the protected-privilege advisory locks first (sorted by folded key), then the import lock, then row locks in the order the existing comment states, where an organization a user write names comes after the user row. D3's "group, then organization, then role rows" is read as that order.
- **Further construction refusals:** `WithProtectedPrivileges()` with no privileges, and a field PostgreSQL text cannot hold (NUL, invalid UTF-8), are configuration errors.
- **The no-holder line** is sampled once per privilege per store instance, at Warn, naming the folded privilege; `LastHolderError` names the folded form (`settings/roles/update`).
- **The last-holder suite runs on a database of its own** (`TestAdminLastHolderConformance` per harness), outside `RunConformanceSuite`. An active super-role holder anywhere holds every privilege, and the shared suite's role cases leave such holders behind, so on a shared database nothing would ever be refused. The super-role case runs alone before the parallel cases and removes its holder.
- **Conformance hooks:** `ProtectionFixture.WithProtection` returns a `ProtectedFixture`, which adds `HoldProtection` (takes the protection lock and reports when writes wait on it, the race barrier) and `ProtectionLog` (what the protected store logged, captured through `WithLogger`).

