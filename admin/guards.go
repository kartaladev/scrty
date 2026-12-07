package admin

import (
	"context"
	"fmt"
	"slices"

	"github.com/kartaladev/scrty/identity"
)

//go:generate mockgen -destination=guardreporter_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin GuardReporter
//go:generate mockgen -destination=targetchecker_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin TargetChecker

// GuardReport says whether an identity store judges administrative writes by
// the write guards, and which privileges its last-holder protection covers.
// The zero value is guards off, which is what a store without the guards
// reports.
type GuardReport struct {
	// Enabled is true when the store refuses an administrative write that
	// exceeds what the actor may do (ErrEscalation) and one that would remove
	// the last super-role holder (LastSuperHolderError).
	Enabled bool

	// Protected lists the privileges the store's last-holder protection
	// covers (ProtectedPrivilege); the services hand out a copy.
	Protected []ProtectedPrivilege
}

// GuardReporter is the optional port an identity store implements to report
// its write guards. The services ask it through their Guards methods.
//
// Default: a store that does not implement it reports the zero GuardReport,
// guards off. A wrapper type that embeds a guarded store inherits WriteGuards
// and must report what it really does. If it overrides a write and does not
// judge it, it must override WriteGuards too and must not report Enabled: the
// library trusts the report and cannot see the wrapper's writes. A wrapper
// that reports Enabled while its overridden writes are unjudged leaves those
// writes unguarded with nothing to show it.
type GuardReporter interface {
	// WriteGuards returns the store's report. It must be cheap and safe for
	// concurrent use, and may share Protected with the store: the services
	// copy it.
	WriteGuards() GuardReport
}

// TargetChecker is the optional port an identity store implements to judge an
// action without writing the identity store: it applies the same rules as a
// judged write, in a short read transaction, and writes nothing. The services
// also ask it, under the guards, before a call reads its target ahead of the
// write (a rename, or any call with an audit sink), so the read never answers
// before the rules do.
//
// A store that reports its guards on (GuardReporter) must implement it: every
// service constructor (NewUsers, NewImporter, NewRoles, NewGrants,
// NewAssignments, NewGroups, NewOrganizations) fails with an error matching
// ErrConfig otherwise, because the checks would otherwise answer nil and skip
// every rule.
type TargetChecker interface {
	// CheckTarget returns nil when the actor in ctx may act on the user, and
	// the error a judged write would return otherwise: ErrNoActor when ctx has
	// neither a principal nor a system actor, an EscalationError, or
	// ErrNotFound for a user that is unknown or deleted. A storage error is
	// returned as it is. The user's identifier is judged as the store
	// identifies users; the library passes it unchanged.
	CheckTarget(ctx context.Context, user identity.UserID) error

	// CheckActor applies only the actor part of CheckTarget: it returns
	// ErrNoActor when ctx has neither a principal nor a system actor, nil for
	// a system actor, and for a principal an EscalationError naming
	// RuleSuperActor unless the stored role named exactly by the principal's
	// active role carries the super-role flag. It reads the flag without a
	// row lock, and reads nothing else. A storage error is returned as it is.
	// The services ask it before reading a role, its grants, a group or an
	// organization ahead of a write.
	CheckActor(ctx context.Context) error
}

// reportGuards asks store for its report, or returns the zero report when it
// does not implement GuardReporter. Protected is copied, so neither the
// caller's changes nor the store's later ones reach the other.
func reportGuards(store any) GuardReport {
	reporter, ok := store.(GuardReporter)
	if !ok {
		return GuardReport{}
	}

	report := reporter.WriteGuards()
	report.Protected = slices.Clone(report.Protected)

	return report
}

// guardsEnabled reports whether store reports its write guards on, without
// copying Protected as reportGuards does.
func guardsEnabled(store any) bool {
	reporter, ok := store.(GuardReporter)

	return ok && reporter.WriteGuards().Enabled
}

// errNoTargetChecker is the wiring error for a store whose guards are on but
// which cannot judge an action that writes nothing.
func errNoTargetChecker() error {
	return fmt.Errorf("%w: the store reports its write guards on but does not implement "+
		"admin.TargetChecker", ErrConfig)
}

// requireTargetChecker is every service constructor's wiring check: a store
// that reports its guards on must implement TargetChecker, or the checks the
// service asks before a pre-read would answer nil and skip every rule.
func requireTargetChecker(store any) error {
	if !guardsEnabled(store) {
		return nil
	}
	if _, ok := store.(TargetChecker); !ok {
		return errNoTargetChecker()
	}

	return nil
}

// targetChecker returns store's TargetChecker when its guards are on, and nil
// when they are off: nothing is to be checked. A store reporting its guards on
// without the port, which the constructors refuse, is ErrConfig: its report
// changed since, and is refused rather than read as allowing.
func targetChecker(store any) (TargetChecker, error) {
	if !guardsEnabled(store) {
		return nil, nil //nolint:nilnil // guards off: no checker and no error
	}
	checker, ok := store.(TargetChecker)
	if !ok {
		return nil, errNoTargetChecker()
	}

	return checker, nil
}

// checkTargetFirst is what a service call on a user runs, under the guards,
// before it reads the user ahead of its write: the store's CheckTarget, whose
// error comes back unchanged. Without the guards it does nothing.
func checkTargetFirst(ctx context.Context, store any, user identity.UserID) error {
	checker, err := targetChecker(store)
	if checker == nil {
		return err
	}

	return checker.CheckTarget(ctx, user)
}

// checkActorFirst is what a service call on a role, its grants, a group or an
// organization runs, under the guards, before it reads its target ahead of
// its write: the store's CheckActor, whose error comes back unchanged.
// Without the guards it does nothing.
func checkActorFirst(ctx context.Context, store any) error {
	checker, err := targetChecker(store)
	if checker == nil {
		return err
	}

	return checker.CheckActor(ctx)
}
