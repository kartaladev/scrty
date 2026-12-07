package admintest

import (
	"context"
	"log/slog"
)

// GuardFixture is the optional part of a Fixture that builds a store
// enforcing the write guards, over the same records as the fixture's own
// ports. RunWriteGuardSuite requires it, and fails before any case, naming it
// and ErrHookUnsupported, when the fixture does not implement it, WithGuards
// returns ErrHookUnsupported, or the fixture it returns is no GuardedFixture.
// RunConformanceSuite and the other entry points never use it.
//
// The suite seeds every case through the fixture's own ports, which must not
// enforce the guards, and makes the change under test through the fixture
// WithGuards returns.
type GuardFixture interface {
	// WithGuards returns a fixture whose ports enforce the write guards (the
	// shipped stores' WithWriteGuards), over the same records as this
	// fixture's. The suite calls it once per case, and expects a fresh store
	// each time: GuardedFixture.GuardLog must hold only what that store
	// logged.
	WithGuards() (Fixture, error)
}

// RoleLockMode is the mode GuardedFixture.HoldRole locks a role in, as a
// guarded write locks a role row.
type RoleLockMode int

const (
	// RoleLockUpdate locks the role as a write that changes or deletes it
	// does (FOR UPDATE): every other write locking the role waits.
	RoleLockUpdate RoleLockMode = iota
	// RoleLockShare locks the role as a write that only reads it does (FOR
	// SHARE), such as the read of the actor's own role: a write changing the
	// role waits, one only reading it does not.
	RoleLockShare
)

// GuardedFixture is what the fixture GuardFixture.WithGuards returns must also
// offer: the hooks the write-guard part observes the guards through. Its
// Users port must also implement admin.GuardReporter, reporting the guards
// on, and admin.TargetChecker. When the base fixture is a GroupFixture, the
// guarded one must be too.
type GuardedFixture interface {
	Fixture

	// HoldRole locks the stored role with the name, in mode, as a guarded
	// write locks a role row, and holds the lock until the returned hold is
	// released. The suite holds it to make sure concurrent guarded writes are
	// all in flight before any of them locks the role, to check that a write
	// locks the actor's role at all, and to queue writes on the role in a
	// known order. A SQL fixture opens a transaction of its own and selects
	// the role's row FOR UPDATE or FOR SHARE.
	//
	// The hold's Waiting MUST count every call queued for that row, whether
	// it waits for the hold directly or behind another waiting call: the
	// suite starts writes one by one and waits for the count to reach 1, then
	// 2, so a count of the direct waiters only never moves past the first.
	// On PostgreSQL only the first session waiting for a row lock is blocked
	// by the holder; a later one waits on the tuple lock the first holds, and
	// pg_blocking_pids names the earlier waiter, not the holder. Count the
	// transitive closure instead: every pid whose pg_blocking_pids reaches the
	// holder's pid (pg_backend_pid() of the hold's own connection), directly
	// or through another such pid, for example with a recursive CTE seeded
	// with the holder's pid and joined on the pids each blocker blocks.
	//
	// Row locks are granted in the order the waiters queued: once the hold is
	// released, the first queued write takes the row before a later one,
	// whatever modes they asked for. The suite relies on it to make one write
	// commit before another is judged.
	HoldRole(ctx context.Context, name string, mode RoleLockMode) (ProtectionHold, error)

	// HoldLastSuper takes the serialisation point a guarded write that can
	// remove a super-role holder takes, as such a write would, and holds it
	// until the returned hold is released. The suite holds it to make sure two
	// such writes are both in flight before either commits, to check that
	// every write that can remove a holder waits on it, and to check that a
	// write that cannot remove a holder never waits on it. A SQL fixture
	// opens a transaction of its own and takes the last-super advisory lock.
	//
	// Waiting has HoldRole's transitive contract: it counts every call queued
	// for the point, directly or behind another waiting call. A session
	// waiting for an advisory lock reports in pg_blocking_pids the sessions
	// queued ahead of it as well as the holder, so the same closure over
	// pg_blocking_pids, seeded with the holder's pid, counts them all.
	HoldLastSuper(ctx context.Context) (ProtectionHold, error)

	// GuardLog returns every record the guarded store has logged so far,
	// oldest first. The suite reads it to check that a judged write finding
	// no super-role holder is reported: some record's message or attributes
	// contain the word "super", in any letter case, and no record names a
	// user. It also checks that a judged write finding a holder logs no
	// record containing that word, so a store must not log it otherwise. A
	// SQL fixture builds its guarded store with a logger of its own (the
	// shipped stores' WithLogger) and keeps what it receives; it must never
	// replace the process-wide default logger.
	GuardLog() []slog.Record
}

// RoleReadFaulter is an optional hook of a GuardedFixture. When the guarded
// fixture implements it, the write-guard part checks that a storage failure
// while the actor's role is read fails the write with that failure, matching
// no administration reason, and writes nothing. Without it, or when it
// returns ErrHookUnsupported, that one case is skipped, saying why; every
// other case still runs.
type RoleReadFaulter interface {
	// FailActorRoleRead makes every later read of the actor's role named role
	// by a guarded write fail as a storage failure would. No *testing.T is
	// passed, so the fixture cannot tie the fault to the case: it may outlive
	// the case, for as long as the fixture lives. The suite therefore names a
	// role unique to each case, and no later case reads that role.
	FailActorRoleRead(ctx context.Context, role string) error
}
