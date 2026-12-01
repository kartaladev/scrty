# Design

## Context

See proposal.md for the motivation. The current state:

- **How a request is judged.**
  - The privilege authorizer looks only at `subject.ActiveRole` (`authorize/privilege.go:121`), the first primary grant kept by `PrincipalFromDetailsAt`, which keeps only grants with `ValidAt(now)`. A non-primary grant gives nothing.
  - A super role passes every privilege with scope all (`privilege.go:~147`).
  - A grant counts when it is granted and its effective scope is accepted. Empty means all (`authorize/scope.go:59-90`).
  - Names are compared after ASCII trim and case fold (`equalNamesFolded`).
- **Admin writes** run in READ COMMITTED transactions, or under a savepoint in a caller's transaction. The SQL is shared in `internal/pgschema`, and each write locks its role or user row `FOR UPDATE` with a version check. The lock order (D11, `internal/pgschema/admin_roles.go:9-22`) is: role rows, user rows in id order, advisory locks last. `admin-groups-organizations` adds group and organization rows ahead of users.
- **Reducing writes per store port:**
  - `ReplaceGrants`;
  - `UpdateRole` when the super flag changes (`copySuperRole`);
  - `DeleteRole` with force;
  - `RemoveAssignment`, `SetPrimary`, and `AddAssignment` with primary;
  - `SetActive(false)`;
  - `DeleteUser`;
  - import;
  - the identity port's update that rebuilds grants ("Naming roles rebuilds grants", `default-identity-store`).
- **No in-memory admin store exists.** Durable stores are PostgreSQL only.
- **Existing serialisation precedents:** `pg_advisory_xact_lock(hashtextextended(...))` keyed per subject (`OneTimeLockSubject`, `LockImportIdentifier`), and `requireReadCommitted` (`store/sqlstore/tx.go:171`), which refuses a stricter caller isolation with `ErrIsolationTooStrong`.

## Goals / Non-Goals

**Goals:**

- No sequence of administrative calls, concurrent or not, through a store that enforces the protection can take a protected privilege from some holders to none.
- One configuration point, so no reducing path can be left unguarded by a forgotten option.
- Holders counted exactly as the authorizer would judge them at the moment of the change.

**Non-Goals:**

- **Preventing expiry over time** (D6).
- **Guarding writes that bypass the store** (raw SQL, another application).
- **An in-memory implementation.** None exists for these ports.
- **Choosing which privileges matter.** The consumer names them.

## Decisions

### D1. Configured once, on the identity store

**Choice.** Each shipped identity store gains `WithProtectedPrivileges(privileges ...admin.ProtectedPrivilege) Option`. `admin.ProtectedPrivilege{Group, Resource, Privilege string}` lives in `admin` beside `ErrLastHolder`.

**Default:** none, so nothing is protected.

**Validation at construction:**
- a blank field fails with the store's configuration error;
- entries equal under trim and ASCII fold collapse into one.

**Why the store and not the services.** Five services and the identity ports can each remove a holder.
- A per-service option would guard only the services it was given to, and forgetting one would degrade the guarantee silently (library-design rule 4).
- The store is the one object every one of those writes passes through, and the check must run inside its transaction anyway.

**Alternatives considered:**
- **`admin.WithLastHolder` on each service, as the consumer asked.** Rejected for the silent-gap reason above. It would also add a parameter to every write port method.
- **A port method `CountHolders` called by services before writing.** Rejected: it is not race-safe without a lock held across the write, which a port call cannot hold.

### D2. Holders are counted by one statement mirroring the authorizer

**Choice.** `pgschema.CountProtectedHolders` counts distinct users `u` joined to `scrty_assigned_roles a` where all of these hold:
- `u.active` and `u.deleted_at IS NULL`;
- `a.is_primary`;
- `(a.start_date IS NULL OR a.start_date <= now())` and `(a.valid_until IS NULL OR a.valid_until > now())`;
- either `a.super_role`, or `EXISTS` a row in `scrty_resource_privileges` for `a.role_name` that is granted, has scope `all` or empty, and whose group, resource and privilege equal the protected ones after `lower(btrim(...))`.

`now()` is the database transaction's clock. The services' clock does not reach the stores. The conformance cases use dates far from today, so the two clocks cannot disagree in a test.

```
  holder(P)  :=  user active, not deleted
             AND primary assignment in force now
             AND ( role.super  OR  role grants P with scope all )

                                          counted?
  root   [primary, admin, no dates]       yes
  ops    [primary, ops-role: P scope own]  no  (own scope)
  eve    [non-primary, admin]              no  (not primary)
  bob    [primary, admin, ended 2025]      no  (not in force)
  sys    [primary, super role]            yes
```

### D3. One serialisation point per protected privilege, taken first

**Choice.** A reducing write with protection configured does these steps in order:

1. As the first statement of its transaction or savepoint, take `pg_advisory_xact_lock(hashtextextended('scrty:last-holder:' || folded group/resource/privilege, 0))` for every protected privilege, in sorted key order.
2. Count the holders of each (the "before" count).
3. Perform its own locks and writes as today.
4. Count again (the "after" count).
5. If any privilege went from at least one to zero, roll back and return `ErrLastHolder`.

Writes that cannot reduce holders take no lock.

```
  T1: Users.Deactivate(root)              T2: Assignments.Remove(ops, admin)
  ---------------------------             ----------------------------------
  advisory lock P        (granted)
  before = 2
                                          advisory lock P  ... waits on T1
  lock root, set inactive
  after  = 1  -> ok, COMMIT  ------------> (granted)
                                          before = 1
                                          lock ops, delete grant
                                          after = 0  -> ErrLastHolder, ROLLBACK
```

**Why first, not last.** The before count must see the state the write starts from. Taken last, as D11 places advisory locks today, two writers could each read before = 2 without the lock.

**Why no deadlock is added:**
- Every holder of P's lock takes it before any row lock.
- Writes that do not take it never wait for it.
- Locks on several privileges are taken in one sorted order.

The D11 comment is updated to: protected-privilege advisory locks first, then group, organization, role and user rows, then the other advisory locks.

**Why before and after, not only after.** It lets an installation with no holder be administered (D5), and it refuses only the change that does the removing.

**Isolation.** Under a caller's REPEATABLE READ transaction, the before count would read the snapshot taken before the lock was granted. Reducing writes therefore call `requireReadCommitted` when protection is configured, and refuse a stricter isolation with `ErrIsolationTooStrong`.

**Alternatives considered:**
- **Lock every current holder's user row.** Rejected: the holder set changes as other transactions write, so the lock set itself races.
- **SERIALIZABLE transactions.** Rejected: the repository never uses them, the stores run READ COMMITTED by contract, and callers would have to retry serialisation failures.

### D4. Which writes are judged

| Port / path | Judged when |
|---|---|
| `ReplaceGrants` | always (it can remove a grant or downgrade a scope) |
| `UpdateRole` | the super flag changes |
| `DeleteRole` | with force (without force, an assigned role is refused anyway) |
| `RemoveAssignment` | always |
| `AddAssignment` | primary is true |
| `SetPrimary` | always |
| `SetActive` | to inactive |
| `DeleteUser` | always |
| Import | always (it may write inactive or replace grants) |
| Identity-port update | it names roles (rebuilds grants) |
| Every other write | never |

### D5. An empty holder set does not block

**Choice.** A write is refused only when before ≥ 1 and after = 0. A fresh installation, or one already locked out, can be administered back into a protected state.

### D6. Expiry is accepted, not prevented

**Choice.** Holders are counted at the time of each change. An assignment that later stops being in force, because its `valid_until` passes, is not something any write can refuse. The godoc of `WithProtectedPrivileges` says to keep at least one holder through an assignment with no end date, or through a super role. The consumer's own screen may warn about end dates.

### D7. The error

**Choice.** `ErrLastHolder = errors.New("admin: the change would leave no holder of a protected privilege")`. The store wraps it with the privilege's group, resource and privilege names, never a user. The admin services pass it through unchanged, and it matches no other administration reason.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Change removes the last holder | Handled, tested | `ErrLastHolder`; nothing changed, version unchanged |
| Two concurrent changes each remove one of the last two holders | Handled, tested (race suite) | One succeeds; the other gets `ErrLastHolder` |
| Holder judged by a non-primary or expired assignment, or own scope | Handled, tested | Not counted, as the authorizer would not |
| No holder yet | Handled, tested | Not blocked |
| Blank protected privilege | Handled, tested | Store construction fails with a configuration error |
| Reducing write in a caller's REPEATABLE READ transaction | Handled, tested | `ErrIsolationTooStrong` |
| Assignment end date passes | Accepted, documented | No refusal; the holder count can reach zero over time |
| Writes bypassing the store | Accepted, documented | Not guarded |
| Consumer's own store without the protection | Accepted, documented | Not guarded; the conformance cases show whether a store claims it correctly |
| Lock wait under load | Accepted | Reducing writes of one protected privilege run one at a time; they are rare administrative writes |

## Risks / Trade-offs

- **[Database clock vs service clock]** → windows are judged with `now()`. The conformance cases avoid boundary dates, and the godoc states the clock used.
- **[Serialising all reducing writes behind one lock]** → acceptable for administrative traffic. Only configured privileges take a lock.
- **[Departure from the consumer's suggested API]** → recorded in D1 with the reason.

## Migration Plan

1. Release in the next minor, after `admin-groups-organizations`. It is opt-in, so no consumer is affected until they configure it.
2. To adopt: pass `WithProtectedPrivileges(admin.ProtectedPrivilege{...})` to the identity store and map `admin.ErrLastHolder` to a 409 in error rendering.
3. Rollback: remove the option.

## References

### Researched (accessed 2026-12-02)

- **D1, D7: precedent for refusing to remove the last member.**
  - [FreeIPA issue 9489](https://pagure.io/freeipa/issue/9489): a `LastMemberError` refusing to remove the last member of a protected group.
  - [MarkLogic SEC-LASTADMIN](https://docs.marklogic.com/messages/SEC-en/SEC-LASTADMIN): a refusal to remove the last administrator.
  - No official Keycloak or Auth0 guard was found; community reports of lockouts after removing the last tenant owner motivate the default being explicit.
- **D3: the advisory transaction lock, and what Read Committed sees.** [PostgreSQL 18 documentation, Explicit Locking: Advisory Locks](https://www.postgresql.org/docs/18/explicit-locking.html#ADVISORY-LOCKS). Read Committed statements see rows committed before each statement began.

### Primary documentation

- **D2: who counts as a holder.** Reasoned from scrty's own settled specs, `authorization` (active role, primary grant, validity window, super role, scope), and from the established design, which had no last-holder protection to depart from.
