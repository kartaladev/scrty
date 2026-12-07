package admin

import (
	"context"
	"fmt"
	"slices"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/internal/nilcheck"
)

// Bounds the role service enforces before the store is called.
const (
	// MaxDescriptionBytes bounds a role's description.
	MaxDescriptionBytes = 1024
	// MaxLabels bounds the labels of one role.
	MaxLabels = 64
)

// The field names a role event's Changed lists.
const (
	roleFieldName        = "name"
	roleFieldDisplayName = "display_name"
	roleFieldDescription = "description"
	roleFieldLabels      = "labels"
	roleFieldSuperRole   = "super_role"
)

// RolesOption configures NewRoles. Every Option, such as WithEventSink, is one.
type RolesOption interface {
	applyRoles(c *common) error
}

// Roles administers roles: it lists, reads, creates, updates and deletes them.
// A role's name is the immutable key of its grants and assignments; a
// "rename" changes its display name.
//
// Roles does not authorize. The application guards the routes that reach it.
// Every write requires an actor (ActorFrom) and is refused with ErrNoActor
// without one, before the store is called. Each committed write is reported as
// event.AuthzAdmin. A Roles is safe for concurrent use when its store is.
type Roles struct {
	store RoleStore
	cfg   common
	// tx carries a required audit delivery; nil unless WithAuditRequired.
	tx AuditInTx
}

// NewRoles returns a Roles over store. With only a store it works: no event
// sink, no audit sink, the system clock and the routing logger; each option
// replaces one of those. A nil store, or an option that cannot work, fails
// with an error matching ErrConfig. A nil option is ignored.
//
// A store that reports its write guards on (GuardReporter) without
// implementing TargetChecker fails with ErrConfig too.
func NewRoles(store RoleStore, opts ...RolesOption) (*Roles, error) {
	if nilcheck.IsNil(store) {
		return nil, fmt.Errorf("%w: role store is nil", ErrConfig)
	}

	var cfg common

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		if err := opt.applyRoles(&cfg); err != nil {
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

	return &Roles{store: store, cfg: cfg, tx: tx}, nil
}

// List returns every role, with the number of live users assigned to each,
// or only the roles carrying label when it is not empty. A label beyond
// MaxTextBytes is ErrInvalidInput.
func (r *Roles) List(ctx context.Context, label string) ([]Role, error) {
	if err := text("label filter", label, MaxTextBytes); err != nil {
		return nil, err
	}

	roles, err := r.store.ListRoles(ctx, label)
	if err != nil {
		return nil, fmt.Errorf("admin: list roles: %w", err)
	}

	return roles, nil
}

// Get returns the role with the name. An unknown role is ErrNotFound.
func (r *Roles) Get(ctx context.Context, name string) (Role, error) {
	if err := roleName(name); err != nil {
		return Role{}, err
	}

	got, err := r.store.GetRole(ctx, name)
	if err != nil {
		return Role{}, fmt.Errorf("admin: get role: %w", err)
	}

	return got, nil
}

// Create creates the role at version one. A taken name is an error matching
// ErrAlreadyExists with the field FieldRole. Version and Assigned are ignored.
// The event's Changed lists "name" and each other field set.
func (r *Roles) Create(ctx context.Context, role Role) (Role, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return Role{}, err
	}

	role.Labels = slices.Clone(role.Labels)
	role.Version, role.Assigned = 0, 0

	if err := validateRole(role); err != nil {
		return Role{}, err
	}

	var created Role

	if err := r.cfg.commit(ctx, r.tx, func(ctx context.Context) (changeReport, bool, error) {
		got, err := r.store.CreateRole(ctx, role)
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: create role: %w", err)
		}

		created = got

		report := changeReport{actor: actor, name: event.AuthzAdmin, target: role.Name, changed: createdRoleFields(role)}
		if r.cfg.auditing() {
			report.after = cloneRole(got)
		}

		return report, true, nil
	}); err != nil {
		return Role{}, err
	}

	return created, nil
}

// Update changes the fields the change names, conditional on version. The
// name never changes. An empty change, or a version below one, is
// ErrInvalidInput; a version that differs from the stored one is
// ErrStaleUpdate and changes nothing.
func (r *Roles) Update(ctx context.Context, name string, version int64, change RoleChange) (Role, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return Role{}, err
	}

	if err := roleWrite(name, version); err != nil {
		return Role{}, err
	}

	if change.Labels != nil {
		labels := slices.Clone(*change.Labels)
		change.Labels = &labels
	}

	changed, err := validateRoleChange(change)
	if err != nil {
		return Role{}, err
	}

	var updated Role

	if err := r.cfg.commit(ctx, r.tx, func(ctx context.Context) (changeReport, bool, error) {
		before, err := r.auditBefore(ctx, name, version)
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: update role: %w", err)
		}

		got, err := r.store.UpdateRole(ctx, name, version, change)
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: update role: %w", err)
		}

		updated = got

		report := changeReport{actor: actor, name: event.AuthzAdmin, target: name, changed: changed}
		if before != nil {
			report.before, report.after = cloneRole(*before), cloneRole(got)
		}

		return report, true, nil
	}); err != nil {
		return Role{}, err
	}

	return updated, nil
}

// Delete removes the role, conditional on version. Without force, a role
// assigned to a live user is ErrStillAssigned and nothing changes; with force,
// its grants and assignments go with it in one transaction, and a user whose
// primary grant it was gets another remaining grant as primary.
func (r *Roles) Delete(ctx context.Context, name string, version int64, force bool) error {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return err
	}

	if err := roleWrite(name, version); err != nil {
		return err
	}

	err = r.cfg.commit(ctx, r.tx, func(ctx context.Context) (changeReport, bool, error) {
		before, err := r.auditBefore(ctx, name, version)
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: delete role: %w", err)
		}

		if err := r.store.DeleteRole(ctx, name, version, force); err != nil {
			return changeReport{}, false, fmt.Errorf("admin: delete role: %w", err)
		}

		report := changeReport{actor: actor, name: event.AuthzAdmin, target: name}
		if before != nil {
			report.before = cloneRole(*before)
		}

		return report, true, nil
	})

	return err
}

// auditBefore reads the role before a write when an audit sink will receive
// the change, and nothing otherwise. A role at a version other than the one
// named is ErrStaleUpdate, before anything is written. Under the write guards
// the store judges the actor before the read, which would otherwise answer
// not-found or stale-update first.
func (r *Roles) auditBefore(ctx context.Context, name string, version int64) (*Role, error) {
	if !r.cfg.auditing() {
		return nil, nil //nolint:nilnil // no audit sink: no before record and no error
	}

	if err := checkActorFirst(ctx, r.store); err != nil {
		return nil, err
	}

	got, err := r.store.GetRole(ctx, name)
	if err != nil {
		return nil, err
	}

	if got.Version != version {
		return nil, ErrStaleUpdate
	}

	return &got, nil
}

// roleName checks a role name: a store matches it exactly, so it has no
// surrounding white space.
func roleName(name string) error { return exactName("role name", name, MaxTextBytes) }

func roleWrite(name string, version int64) error {
	if err := roleName(name); err != nil {
		return err
	}

	if version < 1 {
		return invalid("version must be at least 1")
	}

	return nil
}

func validateRole(role Role) error {
	if err := roleName(role.Name); err != nil {
		return err
	}

	if err := text("display name", role.DisplayName, MaxTextBytes); err != nil {
		return err
	}

	if err := noNUL("description", role.Description, MaxDescriptionBytes); err != nil {
		return err
	}

	return labelsValid(role.Labels)
}

func labelsValid(labels []string) error {
	if len(labels) > MaxLabels {
		return invalid("more than %d labels", MaxLabels)
	}

	for _, l := range labels {
		if err := exactName("label", l, MaxTextBytes); err != nil {
			return err
		}
	}

	return nil
}

// validateRoleChange checks a change and returns the names of its fields.
func validateRoleChange(c RoleChange) ([]string, error) {
	var changed []string

	if c.DisplayName != nil {
		if err := text("display name", *c.DisplayName, MaxTextBytes); err != nil {
			return nil, err
		}

		changed = append(changed, roleFieldDisplayName)
	}

	if c.Description != nil {
		if err := noNUL("description", *c.Description, MaxDescriptionBytes); err != nil {
			return nil, err
		}

		changed = append(changed, roleFieldDescription)
	}

	if c.Labels != nil {
		if err := labelsValid(*c.Labels); err != nil {
			return nil, err
		}

		changed = append(changed, roleFieldLabels)
	}

	if c.SuperRole != nil {
		changed = append(changed, roleFieldSuperRole)
	}

	if len(changed) == 0 {
		return nil, invalid("the change names no field")
	}

	return changed, nil
}

func createdRoleFields(role Role) []string {
	changed := []string{roleFieldName}

	if role.DisplayName != "" {
		changed = append(changed, roleFieldDisplayName)
	}

	if role.Description != "" {
		changed = append(changed, roleFieldDescription)
	}

	if len(role.Labels) > 0 {
		changed = append(changed, roleFieldLabels)
	}

	if role.SuperRole {
		changed = append(changed, roleFieldSuperRole)
	}

	return changed
}

func cloneRole(r Role) Role {
	r.Labels = slices.Clone(r.Labels)

	return r
}

// Guards reports whether the store behind Roles judges writes by the write guards, and
// which privileges it protects (GuardReport). It reports the zero value, guards
// off, when the store does not implement GuardReporter, which is the default.
// Protected is a copy: changing it changes nothing.
func (r *Roles) Guards() GuardReport { return reportGuards(r.store) }

// AuditRequired reports whether WithAuditRequired was given: every write then
// delivers its audit record inside its own transaction and fails when the
// delivery fails. Default: false, audit is fail-open.
func (r *Roles) AuditRequired() bool { return r.cfg.auditRequired }

// CanOpenAuditedTx reports whether the store behind Roles opens a transaction
// of its own for a write under WithAuditRequired when the caller has none
// (AuditTxOpener). A store that finds its transactions only through a
// consumer's transaction manager cannot, and every such write would fail.
// Default: true, for a store that does not implement AuditTxOpener.
func (r *Roles) CanOpenAuditedTx() bool { return opensAuditedTx(r.store) }
