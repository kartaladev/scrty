package gormstore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"gorm.io/gorm"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
)

// noSuperHolderMessage is the record a write judged by the last-super rule
// logs when the installation has no super-role holder before it: the first
// time, and again after any check has found a holder.
const noSuperHolderMessage = "last-super: the installation has no super-role holder"

// WithWriteGuards turns on the write guards: the identity store judges every
// write of the administration ports (admin.UserStore, ImportStore,
// RoleStore, GrantStore, AssignmentStore, GroupStore and OrganizationStore),
// except PurgeUsernameReservations, inside the write's own transaction, and
// refuses one that the actor may not make, changing nothing. The default is
// off: no write is judged and no extra statement runs. Only NewIdentityStore
// honours it; any other store refuses it as a configuration error. No rule
// can be switched off on its own: a consumer who wants fewer rules leaves the
// guards off, and an application that also makes its own non-administrative
// writes through package admin builds those over a second identity store
// without the option.
//
// # The actor
//
// The actor is decided from the context as admin.ActorFrom decides it. A
// principal with an identifier is judged by the rules below. A system actor
// (admin.WithSystemActor) is trusted in-process automation: only the
// last-super rule applies to it. A write with neither is refused with
// admin.ErrNoActor before any statement runs.
//
// # Rules
//
//   - super-actor: the principal's active role must name, exactly (nothing
//     folded or trimmed), a stored role whose super-role flag is set at the
//     time of the write. The flag is read inside the write's transaction
//     under a row lock, so a concurrent clearing of it commits before the
//     write or is seen by it. No active role, a name blank after trimming, a
//     name PostgreSQL text cannot hold (a NUL byte, invalid UTF-8), no stored
//     role of that name, or one without the flag is refused with
//     admin.EscalationError naming admin.RuleSuperActor. Any other failure
//     reading it fails the write with that storage error, unjudged.
//   - self: UpdateUser, SetActive, DeleteUser, SetPassword, the assignment
//     writes and ImportUser (whose target is the payload's identifier) aimed
//     at the actor's own user are refused with admin.EscalationError naming
//     admin.RuleSelf. Identifiers compare byte for byte, the only spelling of
//     a user reference the store accepts. Role writes are never self.
//   - last super: a write that can remove a super-role holder (clearing a
//     role's super flag, a forced role deletion, removing or re-marking an
//     assignment, adding a primary one, deactivating or deleting a user, an
//     import, and an identity-port Update naming roles), whoever makes it,
//     is refused with admin.LastSuperHolderError when the installation had a
//     super-role holder before it and has none after it. A holder is an
//     active, not deleted user whose first primary grant in force at the
//     store's clock time has a non-blank role carrying the grant's copy of
//     the super flag. An installation with no holder is not blocked: the
//     store logs "last-super: the installation has no super-role holder"
//     once, and again after a check has found a holder.
//
// super-actor is judged first, then self, both before the write's own
// existence and version checks and before its input is refused, so an actor
// who is not super learns only that. Identifiers the write mints (a role's,
// a grant's) are minted after judging, so a failing generator reaches only an
// actor the guards let write.
//
// The identity port's writes (Provision, Update and the credential, MFA and
// lockout writes) are sign-in and self-service: they are not judged by
// super-actor or self, and need no actor. The last-super rule still applies
// to an Update that names roles.
//
// # Locks
//
// A write that can remove a super-role holder first takes a
// transaction-scoped advisory lock of its own, after the protected-privilege
// locks of WithProtectedPrivileges; a write that cannot takes none, and never
// waits on it. Every role row a judged write locks, the actor's role
// included, is locked once, in byte order of the stored name, in the
// strongest mode the write needs on it, so two administrators updating each
// other's roles, or one role together, never deadlock. Every statement is the
// store's own raw SQL, run with gorm's hooks skipped, so no model hook runs.
// Callbacks the consumer registers on the *gorm.DB (db.Callback().Raw(),
// db.Callback().Query()) still run on every statement the store issues.
//
// # Limits
//
//   - Inside a caller's transaction a guarded write refuses an isolation
//     stronger than READ COMMITTED with ErrIsolationTooStrong, as a write
//     judged by WithProtectedPrivileges does, and the same limits on locks
//     held by the caller apply.
//   - Only writes through a store configured with the option are guarded;
//     configure every identity store that administration writes through.
//   - A consumer type embedding the store and overriding writes inherits
//     WriteGuards, and must not report the guards on for writes it does not
//     judge.
//   - With the guards on and no super-role holder, no principal can
//     administer: restore one under admin.WithSystemActor.
func WithWriteGuards() Option {
	return func(c *config) {
		if !c.applies(optWriteGuards, "WithWriteGuards") {
			return
		}
		c.guards = true
	}
}

var (
	_ admin.GuardReporter = (*IdentityStore)(nil)
	_ admin.TargetChecker = (*IdentityStore)(nil)
)

// writeGuards is the write guards of an identity store: where it logs, and
// whether it already logged having no super-role holder.
type writeGuards struct {
	logger *slog.Logger
	// reported is set once the lack of a super-role holder is logged, so the
	// record is written once per loss; a check finding a holder clears it.
	reported atomic.Bool
}

// WriteGuards implements admin.GuardReporter: Enabled is whether the store
// was built with WithWriteGuards, and Protected the privileges
// WithProtectedPrivileges protects, as the store protects them (folded,
// collapsed and in key order), in a slice of the caller's own.
func (s *IdentityStore) WriteGuards() admin.GuardReport {
	report := admin.GuardReport{Enabled: s.guards != nil}
	if s.protection != nil {
		report.Protected = make([]admin.ProtectedPrivilege, len(s.protection.privileges))
		for i, pp := range s.protection.privileges {
			report.Protected[i] = pp.Privilege
		}
	}

	return report
}

// roleLock is a row lock a write takes on a role, weakest first, so the
// stronger of two is their max.
type roleLock int

const (
	// roleKeyShare is FOR KEY SHARE: a write granting the role.
	roleKeyShare roleLock = iota + 1
	// roleShare is FOR SHARE: the actor's role, read for its flag.
	roleShare
	// roleUpdate is FOR UPDATE: a write changing or deleting the role.
	roleUpdate
)

// lockedRole is a role row a write locks, and how.
type lockedRole struct {
	name string
	lock roleLock
}

// judgedWrite is how the judged-write path treats one write, decided from the
// call's arguments alone, before any lock.
type judgedWrite struct {
	op string
	// administrative is set for a write of an administration port, judged
	// by super-actor and self under the guards; unset for the identity port.
	administrative bool
	// holder is set when the write can remove a holder of a protected
	// privilege: last-holder protection judges it.
	holder bool
	// super is set when the write can remove a super-role holder: the
	// guards' last-super rule judges it.
	super bool
	// target is the user the self rule compares with the actor; empty for a
	// write that has none.
	target identity.UserID
	// importID is set for an import: its advisory lock comes before the role
	// rows, so the guard takes it before locking them.
	importID string
	// roles are the role rows the write itself locks, and how.
	roles []lockedRole
	// presence records which of roles the guard's ordered pass found absent.
	// A write naming roles must set it, and treat a role it reports missing
	// as not found instead of locking it: a role created after the ordered
	// pass would otherwise be locked out of name order.
	presence *rolePresence
}

// rolePresence is what the guard's ordered role-lock pass found: the role
// rows it could not lock because no stored role had the name. Only the
// goroutine running the write uses it. The zero value is an empty record, and a
// nil one reports nothing missing.
type rolePresence struct {
	absent map[string]bool
}

// markAbsent records that the ordered pass found no role named name.
func (p *rolePresence) markAbsent(name string) {
	if p.absent == nil {
		p.absent = map[string]bool{}
	}
	p.absent[name] = true
}

// missing reports whether the ordered pass found any of names absent. The
// write treats such a role as not found, as if it ran before the role was
// created.
func (p *rolePresence) missing(names ...string) bool {
	if p == nil {
		return false
	}
	for _, n := range names {
		if p.absent[n] {
			return true
		}
	}

	return false
}

// judged runs fn as one unit, as atomically does, judged as w describes.
// Without the guards, or for an identity-port write that cannot remove a
// super-role holder, it is atomicallyJudged with w.holder, unchanged.
//
// With the guards it decides the actor first, refusing none with
// admin.ErrNoActor before any statement runs, then refuses a caller's
// isolation stronger than READ COMMITTED, then runs guard around fn inside
// the transaction or savepoint.
func (s *IdentityStore) judged(ctx context.Context, w judgedWrite, fn func(q *gorm.DB) error) error {
	if s.guards == nil || (!w.administrative && !w.super) {
		return s.atomicallyJudged(ctx, w.op, w.holder, fn)
	}

	actor, err := actorOf(ctx, w)
	if err != nil {
		return failed(w.op, err)
	}
	if err := s.requireReadCommittedAmbient(ctx, w.op); err != nil {
		return err
	}

	return s.atomically(ctx, w.op, func(q *gorm.DB) error {
		return s.guard(ctx, q, w, actor, func() error { return fn(q) })
	})
}

// refuse returns err, the refusal of an administrative write's input found
// before any statement. Without the guards it returns it at once, as the
// store always has. With them the actor is judged first, as for the write
// itself: an actor who may not make the write gets that refusal instead, and
// learns nothing of the input or the target. target is the write's self
// target, empty for none.
func (s *IdentityStore) refuse(ctx context.Context, op string, target identity.UserID, err error) error {
	if s.guards == nil {
		return err
	}

	w := judgedWrite{op: op, administrative: true, target: target}

	return s.judged(ctx, w, func(*gorm.DB) error { return err })
}

// refuseInput is refuse for an input refused as admin.ErrInvalidInput: reason
// says what is wrong with the input.
func (s *IdentityStore) refuseInput(ctx context.Context, op string, target identity.UserID, reason string) error {
	return s.refuse(ctx, op, target, invalidInput(op, reason))
}

// actorOf is the actor of w's call: nil for a system actor, or for an
// identity-port write, which is not judged by super-actor or self; the
// principal otherwise. A call with neither a valid principal nor a valid
// system actor is admin.ErrNoActor.
func actorOf(ctx context.Context, w judgedWrite) (*identity.Principal, error) {
	if !w.administrative {
		return nil, nil
	}
	if _, err := admin.ActorFrom(ctx); err != nil {
		return nil, err
	}
	if admin.IsSystemActor(ctx) {
		return nil, nil
	}
	p, ok := identity.PrincipalFromContext(ctx)
	if !ok || p == nil || p.ID == "" {
		// ActorFrom found an actor that is neither: unreachable unless the
		// two disagree, and then no actor is the safe answer.
		return nil, admin.ErrNoActor
	}

	return p, nil
}

// guard runs write on q, a transaction or savepoint of the caller's
// atomically, as a guarded write:
//
//  1. the protected-privilege advisory locks, when w can remove such a
//     holder, then the last-super lock, when w can remove a super-role
//     holder;
//  2. for a principal: the import lock of an import, then every role row,
//     the actor's included, once each in name order and the strongest mode;
//     then super-actor and self;
//  3. read the store's clock, and check for holders;
//  4. write;
//  5. check again, and refuse a loss.
//
// A refusal or any failure is returned to atomically, which rolls back.
func (s *IdentityStore) guard(
	ctx context.Context, q *gorm.DB, w judgedWrite, actor *identity.Principal, write func() error,
) error {
	op := w.op
	protect := s.protection != nil && w.holder

	if protect {
		if err := s.protection.lock(q, op); err != nil {
			return err
		}
	}
	if w.super {
		if err := q.Exec(pgschema.LockLastSuper).Error; err != nil {
			return dbFailed(op, err)
		}
	}

	if actor != nil {
		if w.importID != "" {
			if err := q.Exec(pgschema.LockImportIdentifier, w.importID).Error; err != nil {
				return dbFailed(op, err)
			}
		}
		if err := judgeActor(q, w, actor); err != nil {
			return err
		}
	}

	at := storekit.Time(s.c.clock.Now())

	var held []bool
	if protect {
		var err error
		if held, err = s.protection.before(ctx, q, op, at); err != nil {
			return err
		}
	}
	var superHeld bool
	if w.super {
		var err error
		if superHeld, err = s.guards.before(ctx, q, op, at); err != nil {
			return err
		}
	}

	if err := write(); err != nil {
		return err
	}

	if protect {
		if err := s.protection.after(q, op, at, held); err != nil {
			return err
		}
	}
	if superHeld {
		return s.guards.after(q, op, at)
	}

	return nil
}

// errNoPresence is a write naming role rows without a presence record: a
// wiring mistake inside the store, refused before any statement.
var errNoPresence = errors.New("internal: a write naming roles records no presence")

// judgeActor locks every role row w locks, and the actor's, once each in
// byte order of the name, in the strongest mode needed on it, reading the
// actor's role's super flag under its lock; then judges super-actor and self.
// A name PostgreSQL text cannot hold names no stored role, and is not locked.
func judgeActor(q *gorm.DB, w judgedWrite, actor *identity.Principal) error {
	op := w.op

	name, ok := activeRoleName(actor)
	if !ok {
		return failed(op, admin.EscalationError{Rule: admin.RuleSuperActor})
	}

	if len(w.roles) > 0 && w.presence == nil {
		// The write could not learn which roles the pass found absent.
		// Refuse rather than risk an out-of-order lock.
		return failed(op, errNoPresence)
	}

	locks := make(map[string]roleLock, len(w.roles)+1)
	for _, r := range w.roles {
		if storekit.Storable(r.name) {
			locks[r.name] = max(locks[r.name], r.lock)
		}
	}
	locks[name] = max(locks[name], roleShare)

	for _, n := range slices.Sorted(maps.Keys(locks)) {
		if n == name {
			mode := pgschema.LockShare
			if locks[n] == roleUpdate {
				mode = pgschema.LockUpdate
			}
			var super bool
			found, err := queryRow(q, op, pgschema.ActorRoleSuper(mode), []any{n}, &super)
			if err != nil {
				return err
			}
			if !found || !super {
				return failed(op, admin.EscalationError{Rule: admin.RuleSuperActor})
			}

			continue
		}
		found, err := lockGuardedRole(q, op, n, locks[n])
		if err != nil {
			return err
		}
		if !found {
			w.presence.markAbsent(n)
		}
	}

	if w.target != "" && w.target == actor.ID {
		return failed(op, admin.EscalationError{Rule: admin.RuleSelf})
	}

	return nil
}

// activeRoleName is the name of actor's active role, and false when there is
// none, it is blank after trimming as the default authorizer judges it, or
// PostgreSQL text cannot hold it, so no stored role can have it.
func activeRoleName(actor *identity.Principal) (string, bool) {
	if actor.ActiveRole == nil {
		return "", false
	}
	name := actor.ActiveRole.Name
	if strings.TrimSpace(name) == "" || !storekit.Storable(name) {
		return "", false
	}

	return name, true
}

// lockGuardedRole locks the role named name in mode, FOR UPDATE or FOR KEY
// SHARE, as the write that needs it would, and reports whether a stored role
// had the name. A role that does not exist locks nothing; the guard records
// it absent and the write refuses it as not found.
func lockGuardedRole(q *gorm.DB, op, name string, mode roleLock) (bool, error) {
	switch mode {
	case roleUpdate:
		var version int64

		return queryRow(q, op, pgschema.LockAdminRole, []any{name}, &version)
	case roleKeyShare:
		var super bool

		return queryRow(q, op, pgschema.ShareAdminRole, []any{name}, &super)
	default:
		return false, failed(op, fmt.Errorf("internal: unknown role lock mode %d", mode))
	}
}

// before checks for a super-role holder at at, logging none.
func (g *writeGuards) before(ctx context.Context, q *gorm.DB, op string, at time.Time) (bool, error) {
	ok, err := superHoldersExist(q, op, at)
	if err != nil {
		return false, err
	}
	if ok {
		g.reported.Store(false)
	} else if g.reported.CompareAndSwap(false, true) {
		g.logger.LogAttrs(ctx, slog.LevelWarn, noSuperHolderMessage)
	}

	return ok, nil
}

// after checks again, once before found a holder, and refuses with
// admin.LastSuperHolderError when the write left none.
func (g *writeGuards) after(q *gorm.DB, op string, at time.Time) error {
	ok, err := superHoldersExist(q, op, at)
	if err != nil {
		return err
	}
	if !ok {
		return failed(op, admin.LastSuperHolderError())
	}

	return nil
}

// superHoldersExist runs pgschema.SuperHoldersExist at at. Its EXISTS query
// always returns a row; none means the handle is not running the store's
// statement, refused rather than read as "no holder".
func superHoldersExist(q *gorm.DB, op string, at time.Time) (bool, error) {
	var ok bool
	found, err := queryRow(q, op, pgschema.SuperHoldersExist(), []any{at}, &ok)
	if err != nil {
		return false, err
	}
	if !found {
		return false, failed(op, errHolderCheckNoRow)
	}

	return ok, nil
}

// CheckTarget implements admin.TargetChecker. Without the guards it returns
// nil. With them it decides the actor as a guarded write does (none is
// admin.ErrNoActor), then, in a short read transaction (a savepoint inside a
// caller's), for a principal judges super-actor, reading the role's flag
// alone without a row lock, then whether the user exists,
// then self; for a system actor, only whether the user exists. A user that is
// unknown, soft-deleted or named in any form but the store's canonical one is
// admin.ErrNotFound. It writes nothing.
func (s *IdentityStore) CheckTarget(ctx context.Context, user identity.UserID) error {
	const op = "check target"

	if s.guards == nil {
		return nil
	}
	actor, err := actorOf(ctx, judgedWrite{op: op, administrative: true})
	if err != nil {
		return failed(op, err)
	}

	return s.atomically(ctx, op, func(q *gorm.DB) error {
		if actor != nil {
			if err := checkSuperActor(q, op, actor); err != nil {
				return err
			}
		}

		uid, ok := storekit.ParseUserID(user)
		if !ok {
			return notFound(op)
		}
		var row adminUserRow
		found, err := queryRow(q, op, pgschema.AdminUserByID, []any{uid}, row.dest()...)
		if err != nil {
			return err
		}
		if !found {
			return notFound(op)
		}

		if actor != nil && user == actor.ID {
			return failed(op, admin.EscalationError{Rule: admin.RuleSelf})
		}

		return nil
	})
}

// CheckActor implements admin.TargetChecker: the actor part of CheckTarget
// alone. Without the guards it returns nil. With them a context with no actor
// is admin.ErrNoActor and a system actor passes, both without a statement; a
// principal is judged by super-actor in a short read
// transaction, a savepoint inside a caller's. It writes nothing.
func (s *IdentityStore) CheckActor(ctx context.Context) error {
	const op = "check actor"

	if s.guards == nil {
		return nil
	}
	actor, err := actorOf(ctx, judgedWrite{op: op, administrative: true})
	if err != nil {
		return failed(op, err)
	}
	if actor == nil {
		return nil
	}

	return s.atomically(ctx, op, func(q *gorm.DB) error { return checkSuperActor(q, op, actor) })
}

// checkSuperActor judges super-actor for the target checks: it reads the
// super flag of the role named exactly by actor's active role, without a row
// lock and without the role's holder count. No active role, a name blank
// after trimming or one PostgreSQL text cannot hold (not bound at all), no
// stored role of that name, or one without the flag is the escalation; any
// other failure of the read is that storage error.
func checkSuperActor(q *gorm.DB, op string, actor *identity.Principal) error {
	name, ok := activeRoleName(actor)
	if !ok {
		return failed(op, admin.EscalationError{Rule: admin.RuleSuperActor})
	}

	var super bool
	found, err := queryRow(q, op, pgschema.ActorRoleSuperUnlocked(), []any{name}, &super)
	if err != nil {
		return err
	}
	if !found || !super {
		return failed(op, admin.EscalationError{Rule: admin.RuleSuperActor})
	}

	return nil
}

// grantedRoles is roles as the role rows a write granting them locks: FOR KEY
// SHARE each.
func grantedRoles(roles []string) []lockedRole {
	out := make([]lockedRole, len(roles))
	for i, r := range roles {
		out[i] = lockedRole{name: r, lock: roleKeyShare}
	}

	return out
}
