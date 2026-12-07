package admin

import (
	"context"
	"errors"
	"fmt"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/nilcheck"
)

// The field names an assignment event's Changed lists.
const (
	assignmentFieldRoles   = "roles"
	assignmentFieldPrimary = "primary"
)

// AssignmentsOption configures NewAssignments. Every Option, such as
// WithEventSink, is one.
type AssignmentsOption interface {
	applyAssignments(c *common) error
}

// Assignments administers users' role grants: it lists them, adds and removes
// one, and marks one primary, each conditional on the user's version.
//
// Assignments does not authorize. The application guards the routes that reach
// it. Every write requires an actor (ActorFrom) and is refused with ErrNoActor
// without one, before the store is called. Each committed write is reported as
// event.AuthzChange, with Changed "roles" for an addition or a removal and
// "primary" for a new primary grant. An Assignments is safe for concurrent use
// when its store is.
type Assignments struct {
	store AssignmentStore
	cfg   common
	// tx carries a required audit delivery; nil unless WithAuditRequired.
	tx AuditInTx
}

// NewAssignments returns an Assignments over store. With only a store it
// works: no event sink, no audit sink, the system clock and the routing
// logger; each option replaces one of those. A nil store, or an option that
// cannot work, fails with an error matching ErrConfig. A nil option is
// ignored.
//
// A store that reports its write guards on (GuardReporter) without
// implementing TargetChecker fails with ErrConfig too.
func NewAssignments(store AssignmentStore, opts ...AssignmentsOption) (*Assignments, error) {
	if nilcheck.IsNil(store) {
		return nil, fmt.Errorf("%w: assignment store is nil", ErrConfig)
	}

	var cfg common

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		if err := opt.applyAssignments(&cfg); err != nil {
			return nil, err
		}
	}

	if err := cfg.finish(); err != nil {
		return nil, err
	}

	if err := requireTargetChecker(store); err != nil {
		return nil, err
	}

	tx, err := cfg.auditTx(store)
	if err != nil {
		return nil, err
	}

	return &Assignments{store: store, cfg: cfg, tx: tx}, nil
}

// List returns the user's role grants, with their dates and primary mark, and
// the user's version, which the writes name. An unknown or deleted user is
// ErrNotFound.
func (a *Assignments) List(ctx context.Context, userID identity.UserID) ([]*identity.AssignedRole, int64, error) {
	if err := userIDValid(userID); err != nil {
		return nil, 0, err
	}

	roles, version, err := a.store.ListAssignments(ctx, userID)
	if err != nil {
		return nil, 0, fmt.Errorf("admin: list assignments: %w", err)
	}

	return roles, version, nil
}

// Add grants the role to the user and returns the user's new version. A zero
// Start or End leaves that side unbounded; an End not after Start, when both
// are set, is ErrInvalidInput. A role the store does not hold is ErrNotFound.
func (a *Assignments) Add(ctx context.Context, userID identity.UserID, version int64, as Assignment) (int64, error) {
	if _, err := ActorFrom(ctx); err != nil {
		return 0, err
	}

	if err := roleName(as.Role); err != nil {
		return 0, err
	}

	if !as.Start.IsZero() && !as.End.IsZero() && !as.End.After(as.Start) {
		return 0, invalid("the end of an assignment must be after its start")
	}

	return a.write(ctx, userID, version, assignmentFieldRoles, func(ctx context.Context) (int64, error) {
		return a.store.AddAssignment(ctx, userID, version, as)
	})
}

// Remove removes the grant with the identifier (identity.AssignedRole.ID) and
// returns the user's new version. When it was primary, another remaining
// grant becomes primary.
func (a *Assignments) Remove(ctx context.Context, userID identity.UserID, version int64, grantID string) (int64, error) {
	if _, err := ActorFrom(ctx); err != nil {
		return 0, err
	}

	if err := nonBlank("grant identifier", grantID, MaxTextBytes); err != nil {
		return 0, err
	}

	return a.write(ctx, userID, version, assignmentFieldRoles, func(ctx context.Context) (int64, error) {
		return a.store.RemoveAssignment(ctx, userID, version, grantID)
	})
}

// SetPrimary makes the grant with the identifier the user's only primary grant
// and returns the user's new version.
func (a *Assignments) SetPrimary(ctx context.Context, userID identity.UserID, version int64, grantID string) (int64, error) {
	if _, err := ActorFrom(ctx); err != nil {
		return 0, err
	}

	if err := nonBlank("grant identifier", grantID, MaxTextBytes); err != nil {
		return 0, err
	}

	return a.write(ctx, userID, version, assignmentFieldPrimary, func(ctx context.Context) (int64, error) {
		return a.store.SetPrimary(ctx, userID, version, grantID)
	})
}

// write checks the actor and the version, reads the before record when an
// audit sink will receive it, makes the change and reports it. A before
// record at a version other than the one named is ErrStaleUpdate, and nothing
// is written.
func (a *Assignments) write(ctx context.Context, userID identity.UserID, version int64, field string,
	change func(ctx context.Context) (int64, error),
) (int64, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return 0, err
	}

	if err := userWrite(userID, version); err != nil {
		return 0, err
	}

	var next int64

	if err := a.cfg.commit(ctx, a.tx, func(ctx context.Context) (changeReport, bool, error) {
		r, err := a.change(ctx, actor, userID, version, field, change)
		if err != nil {
			return changeReport{}, false, err
		}

		next = r.version

		return r.report, true, nil
	}); err != nil {
		return 0, err
	}

	return next, nil
}

// assignmentChange is a committed assignment write: the user's new version
// and the change to report.
type assignmentChange struct {
	version int64
	report  changeReport
}

// change reads the before record when an audit sink will receive it, makes
// the change and reads the after record, every store call with ctx. A before
// record at a version other than the one named is ErrStaleUpdate, and nothing
// is written. Under WithAuditRequired an after-read that fails, or answers a
// version other than the one written, is returned as the error, so the
// audited transaction rolls back before the sink is called; fail-open, the
// change is reported without its after record and the miss is logged.
func (a *Assignments) change(ctx context.Context, actor string, userID identity.UserID, version int64, field string,
	change func(ctx context.Context) (int64, error),
) (assignmentChange, error) {
	var before []identity.AssignedRole

	if a.cfg.auditing() {
		// Under the write guards the store judges the actor and the target
		// before the read, which would otherwise answer not-found or
		// stale-update first.
		if err := checkTargetFirst(ctx, a.store, userID); err != nil {
			return assignmentChange{}, fmt.Errorf("admin: assignment: %w", err)
		}

		roles, v, err := a.store.ListAssignments(ctx, userID)
		if err != nil {
			return assignmentChange{}, fmt.Errorf("admin: assignment: %w", err)
		}

		if v != version {
			return assignmentChange{}, fmt.Errorf("admin: assignment: %w", ErrStaleUpdate)
		}

		before = assignedValues(roles)
	}

	next, err := change(ctx)
	if err != nil {
		return assignmentChange{}, fmt.Errorf("admin: assignment: %w", err)
	}

	report := changeReport{
		actor: actor, name: event.AuthzChange, user: userID, target: string(userID), changed: []string{field},
	}

	if a.cfg.auditing() {
		report.before = before

		// A version other than the one written means another write landed
		// in between: that record is not this change's after.
		roles, v, err := a.store.ListAssignments(ctx, userID)

		switch {
		case a.cfg.auditRequired && err != nil:
			// Inside the audited transaction: failing here rolls the write
			// back before the sink is called. Delivering instead would hand
			// the sink a change whose commit then fails, as PostgreSQL fails
			// the commit of a transaction one of whose statements failed.
			return assignmentChange{}, fmt.Errorf("admin: assignment: read the record after the change: %w", err)
		case a.cfg.auditRequired && v != next:
			return assignmentChange{}, fmt.Errorf("admin: assignment: %w (wrote %d, read %d)", errAfterVersion, next, v)
		case err != nil || v != next:
			a.cfg.afterUnread(ctx, report)
		default:
			report.after = assignedValues(roles)
		}
	}

	return assignmentChange{version: next, report: report}, nil
}

// errAfterVersion refuses a write under required audit whose record, read
// again inside the write's own transaction, is at a version other than the
// one the write returned. The transaction holds the record, so this is a
// store breaking its contract, not a concurrent write: the change is rolled
// back rather than delivered without its after record. It is not
// ErrStaleUpdate, since the caller's version was the current one.
var errAfterVersion = errors.New("the record after the change was read at a version other than the one written")

// assignedValues copies role grants into values an audit sink may keep.
func assignedValues(roles []*identity.AssignedRole) []identity.AssignedRole {
	out := make([]identity.AssignedRole, 0, len(roles))

	for _, r := range roles {
		if r != nil {
			out = append(out, *r)
		}
	}

	return out
}

// Guards reports whether the store behind Assignments judges writes by the write guards, and
// which privileges it protects (GuardReport). It reports the zero value, guards
// off, when the store does not implement GuardReporter, which is the default.
// Protected is a copy: changing it changes nothing.
func (a *Assignments) Guards() GuardReport { return reportGuards(a.store) }

// AuditRequired reports whether WithAuditRequired was given: every write then
// delivers its audit record inside its own transaction and fails when the
// delivery fails. Default: false, audit is fail-open.
func (a *Assignments) AuditRequired() bool { return a.cfg.auditRequired }

// CanOpenAuditedTx reports whether the store behind Assignments opens a transaction
// of its own for a write under WithAuditRequired when the caller has none
// (AuditTxOpener). A store that finds its transactions only through a
// consumer's transaction manager cannot, and every such write would fail.
// Default: true, for a store that does not implement AuditTxOpener.
func (a *Assignments) CanOpenAuditedTx() bool { return opensAuditedTx(a.store) }
