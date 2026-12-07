package admin

import (
	"context"
	"fmt"
	"time"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/internal/nilcheck"
)

// Organizations administers organizations: it lists, reads, creates, updates
// and deletes them. A user belongs to at most one organization (UserChange.
// Organization), and an organization to at most one group.
//
// Organizations does not authorize. The application guards the routes that
// reach it. Every write requires an actor (ActorFrom) and is refused with
// ErrNoActor without one, before the store is called. Each committed write is
// reported as event.OrganizationCreated, event.OrganizationUpdated or
// event.OrganizationDeleted, and delivered to the audit sink when one is given
// (WithAudit). A change reaches a signed-in user from the next load of her
// identity; no session is ended.
//
// An organization a live user names cannot be deleted: there is no forced
// deletion, and the identity port's writes are outside that guarantee
// (Organizations.Delete). The identifier of a deleted organization may be given
// to Organizations.Create again. An Organizations is safe for concurrent use
// when its store is.
type Organizations struct {
	store OrganizationStore
	cfg   recordsConfig
}

// NewOrganizations returns an Organizations over store, with the defaults
// NewGroups has; each option replaces one of them. A nil store, typed nil
// included, or an option that cannot work, fails with an error matching
// ErrConfig. A nil option is ignored.
//
// A store that reports its write guards on (GuardReporter) without
// implementing TargetChecker fails with ErrConfig too.
func NewOrganizations(store OrganizationStore, opts ...OrganizationsOption) (*Organizations, error) {
	if nilcheck.IsNil(store) {
		return nil, fmt.Errorf("%w: organization store is nil", ErrConfig)
	}

	cfg := recordsConfig{listConfig: defaultListConfig()}

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		if err := opt.applyOrganizations(&cfg); err != nil {
			return nil, err
		}
	}

	if err := cfg.finish(); err != nil {
		return nil, err
	}

	cfg.fillDefaults()

	if err := requireTargetChecker(store); err != nil {
		return nil, err
	}

	return &Organizations{store: store, cfg: cfg}, nil
}

// List returns a page of organizations matching the filter, ordered by
// (lower(name), id), validated as Groups.List validates a group filter. A
// filter's Group keeps the organizations of that group: one beyond
// MaxTextBytes or holding a NUL byte is ErrInvalidInput before the store is
// called, one the store cannot represent is ErrInvalidInput from the store,
// and one no group has lists nothing. A cursor of another list is
// ErrInvalidInput. A name over the cursor bound (1024 bytes) written outside the services makes a
// page ending on it answer a cursor error.
func (o *Organizations) List(ctx context.Context, filter OrganizationFilter) (OrganizationPage, error) {
	limit, err := pageLimit(filter.PageSize, o.cfg.pageDefault, o.cfg.pageMax)
	if err != nil {
		return OrganizationPage{}, err
	}

	if err := noNUL("search", filter.Search, MaxSearchBytes); err != nil {
		return OrganizationPage{}, err
	}

	if err := recordRef("group filter", filter.Group); err != nil {
		return OrganizationPage{}, err
	}

	q := OrganizationQuery{Search: filter.Search, Group: filter.Group, Limit: limit}

	if filter.Cursor != "" {
		q.AfterName, q.AfterID, err = decodeKeyed(cursorOrg, filter.Cursor, true)
		if err != nil {
			return OrganizationPage{}, invalid("cursor does not decode")
		}
	}

	orgs, err := o.store.ListOrganizations(ctx, q)
	if err != nil {
		return OrganizationPage{}, fmt.Errorf("admin: list organizations: %w", err)
	}

	orgs, next, err := trimPage(orgs, limit, cursorOrg, func(r Organization) (string, string) { return r.Name, r.ID })
	if err != nil {
		return OrganizationPage{}, err
	}

	return OrganizationPage{Organizations: orgs, Next: next}, nil
}

// Get returns the organization with the identifier, checked as Groups.Get
// checks a group's. An unknown organization is ErrNotFound.
func (o *Organizations) Get(ctx context.Context, id string) (Organization, error) {
	if err := recordID("organization identifier", id); err != nil {
		return Organization{}, err
	}

	got, err := o.store.GetOrganization(ctx, id)
	if err != nil {
		return Organization{}, fmt.Errorf("admin: get organization: %w", err)
	}

	return got, nil
}

// Create creates the organization at version one, with the identifier and
// name rules of Groups.Create. A non-empty Group must name an existing group
// when the store writes, or the call is ErrInvalidInput and nothing is
// written; an empty Group is none. The identifier of a deleted organization
// may be given again, and then soft-deleted users that named the old one, and
// any reference the identity port left behind, name the new one. The event's
// Changed lists "name", and "group" when it names one.
func (o *Organizations) Create(ctx context.Context, org Organization) (Organization, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return Organization{}, err
	}

	org.Version, org.CreatedAt, org.UpdatedAt = 0, time.Time{}, time.Time{}

	if err := recordName("organization name", org.Name); err != nil {
		return Organization{}, err
	}

	if err := recordRef("group identifier", org.Group); err != nil {
		return Organization{}, err
	}

	org.ID, err = o.cfg.createID(org.ID, "organization")
	if err != nil {
		return Organization{}, err
	}

	created, err := o.store.CreateOrganization(ctx, org)
	if err != nil {
		return Organization{}, fmt.Errorf("admin: create organization: %w", err)
	}

	changed := []string{recordFieldName}
	if org.Group != "" {
		changed = append(changed, recordFieldGroup)
	}

	report := changeReport{actor: actor, name: event.OrganizationCreated, target: org.ID, changed: changed}
	if o.cfg.auditing() {
		report.after = created
	}

	o.cfg.report(ctx, report)

	return created, nil
}

// Update changes the fields the change names, conditional on version, under
// the rules of Groups.Update. A change naming a non-empty group must name an
// existing group, or the call is ErrInvalidInput and nothing changes; a
// pointer to the empty string leaves the organization in no group. Re-sending
// the current name and group is a write whose event names no field.
func (o *Organizations) Update(ctx context.Context, id string, version int64, change OrganizationChange) (Organization, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return Organization{}, err
	}

	if err := recordWrite("organization identifier", id, version); err != nil {
		return Organization{}, err
	}

	if err := validateOrganizationChange(change); err != nil {
		return Organization{}, err
	}

	updated, previous, err := o.store.UpdateOrganization(ctx, id, version, change)
	if err != nil {
		return Organization{}, fmt.Errorf("admin: update organization: %w", err)
	}

	report := changeReport{
		actor: actor, name: event.OrganizationUpdated, target: id,
		changed: changedOrganizationFields(change, previous, updated),
	}
	if o.cfg.auditing() {
		report.before, report.after = previous, updated
	}

	o.cfg.report(ctx, report)

	return updated, nil
}

// Delete removes the organization, conditional on version. An organization a
// live user names is ErrStillAssigned and nothing changes: move or delete
// those users first (Users.Update, Users.Delete), since there is no forced
// deletion. A soft-deleted user is not a reference, so an organization whose
// only users are deleted can be deleted.
//
// The refusal holds against a concurrent administrative user write naming the
// organization (see OrganizationStore.DeleteOrganization). It does not hold
// against the identity port (identity.UserProvisioner), whose writes take no
// lock and check no organization: a user it writes may name an organization
// deleted at the same time, and that reference loads as no organization.
func (o *Organizations) Delete(ctx context.Context, id string, version int64) error {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return err
	}

	if err := recordWrite("organization identifier", id, version); err != nil {
		return err
	}

	before, err := auditBefore(
		ctx, &o.cfg.common, o.store, version,
		func(ctx context.Context) (Organization, int64, error) {
			got, err := o.store.GetOrganization(ctx, id)

			return got, got.Version, err
		},
	)
	if err != nil {
		return fmt.Errorf("admin: delete organization: %w", err)
	}

	if err := o.store.DeleteOrganization(ctx, id, version); err != nil {
		return fmt.Errorf("admin: delete organization: %w", err)
	}

	report := changeReport{actor: actor, name: event.OrganizationDeleted, target: id}
	if before != nil {
		report.before = *before
	}

	o.cfg.report(ctx, report)

	return nil
}

func validateOrganizationChange(c OrganizationChange) error {
	if c.Name == nil && c.Group == nil {
		return invalid("the change names no field")
	}

	if c.Name != nil {
		if err := recordName("organization name", *c.Name); err != nil {
			return err
		}
	}

	if c.Group != nil {
		return recordRef("group identifier", *c.Group)
	}

	return nil
}

// changedOrganizationFields names the fields the change names whose stored
// value changed, never their values.
func changedOrganizationFields(c OrganizationChange, previous, updated Organization) []string {
	var changed []string

	if c.Name != nil && previous.Name != updated.Name {
		changed = append(changed, recordFieldName)
	}

	if c.Group != nil && previous.Group != updated.Group {
		changed = append(changed, recordFieldGroup)
	}

	return changed
}

// Guards reports whether the store behind Organizations judges writes by the write guards, and
// which privileges it protects (GuardReport). It reports the zero value, guards
// off, when the store does not implement GuardReporter, which is the default.
// Protected is a copy: changing it changes nothing.
func (s *Organizations) Guards() GuardReport { return reportGuards(s.store) }
