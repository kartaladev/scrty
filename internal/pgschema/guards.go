package pgschema

// Statements of the write guards: who the acting user is allowed to be, and
// whether the installation still has a super-role holder. A guarded identity
// store judges a write with them inside the write's own transaction, after
// the advisory locks of the lock order stated in admin_roles.go.

// LockMode is the row lock ActorRoleSuper takes.
type LockMode int

const (
	// LockUpdate locks the row FOR UPDATE. It is the zero value, and what an
	// unknown mode means: the strongest lock is the safe one.
	LockUpdate LockMode = iota
	// LockShare locks the row FOR SHARE.
	LockShare
)

// ActorRoleSuper returns the statement that reads the super flag of the role
// whose stored name equals $1, locking its row in mode until the transaction
// ends. It returns one bool row, or none when no stored role has that name:
// the caller treats no row as not super, and decides what to do about it.
//
// The name is compared exactly, as every role statement does. Nothing is
// folded or trimmed, so a role named "OPS", " ops " or one spelled with a
// look-alike character never reads as the super role "ops". Whether the name
// is blank, or can be bound at all (a NUL byte, invalid UTF-8), is the
// caller's to judge before binding it.
func ActorRoleSuper(mode LockMode) string {
	lock := "FOR UPDATE"
	if mode == LockShare {
		lock = "FOR SHARE"
	}

	return actorRoleSuperRead + ` ` + lock
}

// actorRoleSuperRead is the read ActorRoleSuper locks and
// ActorRoleSuperUnlocked does not.
const actorRoleSuperRead = `SELECT super_role FROM scrty_roles WHERE name = $1::text`

// SuperHoldersExist reports, as one bool row, whether at least one user is a
// super-role holder at the time $1: an active, not soft-deleted user whose
// first primary assignment in force at $1 has a role name that is not blank
// after trimming Unicode whitespace and carries the assignment's own
// super_role flag. The assignment order and the validity window are those of
// ProtectedHoldersExist (activeGrantsCTE), so the two agree on who a user's
// active grant is.
//
// The statement takes no excluded user: a judged write compares the answer
// before and after the write, and needs no holder skipped.
func SuperHoldersExist() string { return superHoldersExist }

const superHoldersExist = `WITH candidates AS (
  SELECT DISTINCT user_id FROM scrty_assigned_roles WHERE is_primary AND super_role
), ` + activeGrantsCTE + `
SELECT EXISTS (SELECT 1 FROM active_grants WHERE ` + roleNameNotBlank + ` AND super_role)`

// LastSuperLockClass is the first key of LockLastSuper's two-key advisory
// lock: the ASCII bytes "scrs" read as an int4. It differs from
// lastHolderLockClass ("scrh") and ImportLockClass ("scrt"), and the second
// key is a constant, not a hash, so no protected-privilege lock and no import
// lock can equal it: a two-key advisory lock is identified by both keys, and
// every other two-key lock here has another first key. The single-key
// (bigint) identifier locks are in another lock space altogether.
const LastSuperLockClass int32 = 0x73637273

// lastSuperLockClassSQL is LastSuperLockClass as SQL text.
const lastSuperLockClassSQL = "1935897203::int4"

// LockLastSuper takes the transaction-scoped advisory lock that serialises
// every write that can remove a super-role holder, in the whole installation.
// A write takes it after the protected-privilege locks (LockProtectedPrivilege,
// in ProtectedKey order) and before every other lock, and only when it can
// remove a holder, so a write that cannot waits for nothing. It is reentrant
// within the transaction and held until the transaction ends.
const LockLastSuper = `SELECT pg_advisory_xact_lock(` + lastSuperLockClassSQL + `, 0)`

// ActorRoleSuperUnlocked returns ActorRoleSuper's read without a row lock: the
// super flag of the role whose stored name equals $1 exactly, one bool row or
// none. The target checks (admin.TargetChecker), which write nothing, read the
// actor's role with it; it reads the flag alone, never the role's holders.
func ActorRoleSuperUnlocked() string { return actorRoleSuperRead }
