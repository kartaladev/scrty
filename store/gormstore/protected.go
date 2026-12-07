package gormstore

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"gorm.io/gorm"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
)

// noHolderMessage is the record a judged write logs when a protected
// privilege has no holder before it: the first time, and again after any
// check has found the privilege a holder.
const noHolderMessage = "last-holder: protected privilege has no holder"

// WithProtectedPrivileges turns on last-holder protection for privileges: the
// identity store refuses, with an error wrapping admin.ErrLastHolder and
// naming the privilege (never a user), any write that would take one of them
// from at least one holder to none, and changes nothing. The default protects
// nothing, and then no extra statement runs. Given more than once, the sets
// add up. Only NewIdentityStore honours it; any other store refuses it as a
// configuration error, as it does an empty call, a blank group, resource or
// privilege, and a name PostgreSQL text cannot hold. Names equal under the
// default authorizer's comparison (ASCII whitespace trimmed, ASCII case
// folded, nothing wider) are one privilege.
//
// # Holders
//
// A holder is counted as the default privilege authorizer, loading the stored
// roles, would judge a request at the store's clock time (WithClock), read
// once the write holds the protection's locks, so a write that waited for
// them is judged at the time it commits: an
// active, not deleted user whose first primary grant in force at that time
// (start inclusive, end exclusive, by grant position) has a non-blank role
// that is a super role or grants the privilege with scope all ("" or exactly
// "all"). A consumer privilege-name comparer or role loader, roles
// synchronised from claims and never stored, and two privilege rows for one
// resource spelled differently (the authorizer takes the first) are not
// mirrored: there the judgement may differ from the request-time one.
//
// # Judged writes
//
// ReplaceGrants; UpdateRole clearing the super-role flag; DeleteRole with
// force; RemoveAssignment; SetPrimary; AddAssignment of a primary grant;
// SetActive deactivating; DeleteUser; ImportUser; and Update naming roles.
// Every other write is not judged and never waits on the protection.
//
// A judged write first takes a transaction-scoped advisory lock per protected
// privilege, before any other lock, then checks for a holder, writes, and
// checks again; it is refused only when a holder existed before and none
// does after. So concurrent judged writes of one privilege are judged one
// after another, and an installation with no holder yet is never blocked:
// the store logs noHolderMessage, naming the privilege, once; a check that
// finds a holder again re-arms it, so a later loss of every holder is logged
// too.
// The wait for the lock is bounded only by the caller's context. Imports
// serialise behind it too.
//
// # Limits
//
//   - Inside a caller's transaction a judged write refuses an isolation
//     stronger than READ COMMITTED with ErrIsolationTooStrong. At READ
//     COMMITTED, its lock is held until the caller commits, so every judged
//     write of the privilege waits that long; and row locks the caller took
//     earlier can make two judged writes deadlock, which PostgreSQL ends by
//     aborting one (SQLSTATE 40P01, a storage error). Run judged writes in
//     their own short transactions.
//   - Holders are judged at each change. A grant whose end date passes is
//     not prevented: keep one holder on a grant with no end date, or on a
//     super role.
//   - Only writes through a store configured with the option are guarded.
//     Configure every identity store that writes the same tables; writes
//     that bypass the store are not guarded.
//   - The identity database must use UTF8 encoding. The holder check trims
//     Unicode whitespace as the authorizer does, which PostgreSQL can do only
//     in UTF8; in any other encoding every judged write fails with a storage
//     error naming the encoding, and changes nothing.
func WithProtectedPrivileges(privileges ...admin.ProtectedPrivilege) Option {
	return func(c *config) {
		if !c.applies(optProtectedPrivileges, "WithProtectedPrivileges") {
			return
		}
		if _, err := pgschema.NormalizeProtected(privileges); err != nil {
			c.refuse(protectedProblem(err))
			return
		}
		c.protected = append(c.protected, privileges...)
	}
}

// WithLogger replaces where the identity store writes its records: the
// last-holder protection's note that a protected privilege has no holder,
// and the write guards' note that the installation has no super-role holder
// (WithWriteGuards).
// The default is the logger of the chain handling the request, else
// slog.Default() when the record is written. Only NewIdentityStore honours
// it; any other store refuses it as a configuration error. A nil logger is a
// configuration error: leaving the option out already routes the records.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) {
		if !c.applies(optLogger, "WithLogger") {
			return
		}
		if logger == nil {
			c.refuse("the logger is nil")
			return
		}
		c.logger = logger
	}
}

// protectedProblem is the fixed text of err, a pgschema.ProtectedProblem.
func protectedProblem(err error) string {
	var p pgschema.ProtectedProblem
	if errors.As(err, &p) {
		return string(p)
	}

	return "the protected privileges are invalid"
}

// protection is the last-holder protection of an identity store: the
// protected privileges, normalized, and which of them already logged having
// no holder. A nil protection protects nothing.
type protection struct {
	privileges []pgschema.Protected
	// reported[i] is set once privileges[i] has been logged as having no
	// holder, so the record is written once per loss; a check finding a
	// holder clears it.
	reported []atomic.Bool
	logger   *slog.Logger
}

// newProtection is the protection of the privileges the options gave, or nil
// for none. The options already validated each privilege.
func newProtection(given []admin.ProtectedPrivilege, logger *slog.Logger) (*protection, error) {
	if len(given) == 0 {
		return nil, nil
	}
	set, err := pgschema.NormalizeProtected(given)
	if err != nil {
		return nil, err
	}

	return &protection{privileges: set, reported: make([]atomic.Bool, len(set)), logger: logger}, nil
}

// atomicallyJudged runs fn as atomically does; it is the judged-write path
// without the write guards (see IdentityStore.judged). When judged is true and
// protection is configured, fn is a judged write: inside a caller's
// transaction it first refuses an isolation stronger than READ COMMITTED,
// then, inside the transaction or savepoint, judge runs around fn. judged
// must be decided before any lock, from the call's arguments alone.
func (s *IdentityStore) atomicallyJudged(ctx context.Context, op string, judged bool, fn func(q *gorm.DB) error) error {
	if !judged || s.protection == nil {
		return s.atomically(ctx, op, fn)
	}
	if err := s.requireReadCommittedAmbient(ctx, op); err != nil {
		return err
	}

	return s.atomically(ctx, op, func(q *gorm.DB) error {
		return s.protection.judge(ctx, q, op, s.c.clock.Now, func() error { return fn(q) })
	})
}

// judge runs write on q, a transaction or savepoint of the caller's
// atomically, as a judged write at the time now gives once the locks are
// held, so a write that waited for them is judged at the time it commits:
//
//  1. lock every protected privilege, in key order, before write's locks;
//  2. read now, then check each privilege for a holder;
//  3. write;
//  4. check again each that had one, and refuse with admin.LastHolderError
//     naming the first, in key order, that has none any more.
//
// A refusal or any failure is returned to atomically, which rolls write back.
func (p *protection) judge(ctx context.Context, q *gorm.DB, op string, now func() time.Time, write func() error) error {
	if err := p.lock(q, op); err != nil {
		return err
	}

	at := storekit.Time(now())

	held, err := p.before(ctx, q, op, at)
	if err != nil {
		return err
	}

	if err := write(); err != nil {
		return err
	}

	return p.after(q, op, at, held)
}

// lock takes every protected privilege's advisory lock, in key order.
func (p *protection) lock(q *gorm.DB, op string) error {
	for _, pp := range p.privileges {
		if err := q.Exec(pgschema.LockProtectedPrivilege, pp.Key).Error; err != nil {
			return dbFailed(op, err)
		}
	}

	return nil
}

// before checks each privilege for a holder at at, logging one that has
// none, and reports which had one.
func (p *protection) before(ctx context.Context, q *gorm.DB, op string, at time.Time) ([]bool, error) {
	held := make([]bool, len(p.privileges))
	for i, pp := range p.privileges {
		ok, err := holdersExist(q, op, at, pp)
		if err != nil {
			return nil, err
		}
		held[i] = ok
		if ok {
			p.reported[i].Store(false)
		} else {
			p.reportNoHolder(ctx, i)
		}
	}

	return held, nil
}

// after checks again each privilege that held[i] says had a holder, and
// refuses with admin.LastHolderError naming the first, in key order, that
// has none any more.
func (p *protection) after(q *gorm.DB, op string, at time.Time, held []bool) error {
	for i, pp := range p.privileges {
		if !held[i] {
			continue
		}
		ok, err := holdersExist(q, op, at, pp)
		if err != nil {
			return err
		}
		if !ok {
			return failed(op, admin.LastHolderError(pp.Privilege))
		}
	}

	return nil
}

// errHolderCheckNoRow is a holder check that returned no row, which its
// EXISTS query always does: the handle is not running the store's statement.
var errHolderCheckNoRow = errors.New("the holder check returned no row")

// holdersExist runs pgschema.ProtectedHoldersExist for pp at at.
func holdersExist(q *gorm.DB, op string, at time.Time, pp pgschema.Protected) (bool, error) {
	var ok bool
	found, err := queryRow(q, op, pgschema.ProtectedHoldersExist,
		[]any{at, pp.Privilege.Group, pp.Privilege.Resource, pp.Privilege.Privilege}, &ok)
	if err != nil {
		return false, err
	}
	if !found {
		return false, failed(op, errHolderCheckNoRow)
	}

	return ok, nil
}

// reportNoHolder logs that privileges[i] has no holder, unless it already
// did since a check last found one. It names the privilege and no user.
func (p *protection) reportNoHolder(ctx context.Context, i int) {
	if !p.reported[i].CompareAndSwap(false, true) {
		return
	}
	p.logger.LogAttrs(ctx, slog.LevelWarn, noHolderMessage, slog.String("privilege", p.privileges[i].Key))
}
