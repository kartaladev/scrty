package admin

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/internal/nilcheck"
)

// The field names a group or organization event's Changed lists.
const (
	recordFieldName     = "name"
	recordFieldInternal = "internal"
	recordFieldGroup    = "group"
)

// Groups administers groups: it lists, reads, creates, updates and deletes
// them. A group is what organizations belong to; a user reaches it through her
// organization, and a principal carries it as identity.Group.
//
// Groups does not authorize. The application guards the routes that reach it.
// Every write requires an actor (ActorFrom) and is refused with ErrNoActor
// without one, before the store is called. Each committed write is reported as
// event.GroupCreated, event.GroupUpdated or event.GroupDeleted, and delivered
// to the audit sink when one is given (WithAudit). A change reaches a signed-in
// user from the next load of her identity; no session is ended.
//
// A group an organization names cannot be deleted: there is no forced
// deletion (Groups.Delete). The identifier of a deleted group may be given to
// Groups.Create again. A Groups is safe for concurrent use when its store is.
type Groups struct {
	store GroupStore
	cfg   recordsConfig
}

// NewGroups returns a Groups over store. With only a store it works: pages of
// DefaultPageSize up to DefaultMaxPageSize, version 7 identifiers, the system
// clock, no event sink, no audit sink and the routing logger; each option
// replaces one of those (WithPageSize, WithIDGenerator, WithClock,
// WithEventSink, WithAudit, WithLogger).
//
// A nil store, typed nil included, or an option that cannot work, fails with
// an error matching ErrConfig. A nil option is ignored.
//
// A store that reports its write guards on (GuardReporter) without
// implementing TargetChecker fails with ErrConfig too.
func NewGroups(store GroupStore, opts ...GroupsOption) (*Groups, error) {
	if nilcheck.IsNil(store) {
		return nil, fmt.Errorf("%w: group store is nil", ErrConfig)
	}

	cfg := recordsConfig{listConfig: defaultListConfig()}

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		if err := opt.applyGroups(&cfg); err != nil {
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

	return &Groups{store: store, cfg: cfg}, nil
}

// List returns a page of groups matching the filter, ordered by (lower(name),
// id). A page size of zero is the default; one above the maximum, or below
// zero, is ErrInvalidInput, as is a search beyond MaxSearchBytes or holding a
// NUL byte, and a cursor that does not decode or comes from another list.
// Next is set when the page is full and continues the list. A name over the cursor bound (1024 bytes) written outside the services makes a
// page ending on it answer a cursor error.
func (g *Groups) List(ctx context.Context, filter GroupFilter) (GroupPage, error) {
	limit, err := pageLimit(filter.PageSize, g.cfg.pageDefault, g.cfg.pageMax)
	if err != nil {
		return GroupPage{}, err
	}

	if err := noNUL("search", filter.Search, MaxSearchBytes); err != nil {
		return GroupPage{}, err
	}

	q := GroupQuery{Search: filter.Search, Limit: limit}

	if filter.Cursor != "" {
		q.AfterName, q.AfterID, err = decodeKeyed(cursorGroup, filter.Cursor, true)
		if err != nil {
			return GroupPage{}, invalid("cursor does not decode")
		}
	}

	groups, err := g.store.ListGroups(ctx, q)
	if err != nil {
		return GroupPage{}, fmt.Errorf("admin: list groups: %w", err)
	}

	groups, next, err := trimPage(groups, limit, cursorGroup, func(r Group) (string, string) { return r.Name, r.ID })
	if err != nil {
		return GroupPage{}, err
	}

	return GroupPage{Groups: groups, Next: next}, nil
}

// Get returns the group with the identifier. An empty identifier, one beyond
// MaxTextBytes or one holding a NUL byte is ErrInvalidInput before the store
// is called; one the store cannot represent is ErrInvalidInput from the store;
// an unknown group is ErrNotFound.
func (g *Groups) Get(ctx context.Context, id string) (Group, error) {
	if err := recordID("group identifier", id); err != nil {
		return Group{}, err
	}

	got, err := g.store.GetGroup(ctx, id)
	if err != nil {
		return Group{}, fmt.Errorf("admin: get group: %w", err)
	}

	return got, nil
}

// Create creates the group at version one. An empty ID is generated
// (WithIDGenerator); a given one is kept, bounded as Get bounds it, and an
// identifier another group holds is an error matching ErrAlreadyExists with
// the field FieldID. The identifier of a deleted group may be given again: the
// group created under it is a new one. A blank name, one beyond MaxTextBytes
// or one holding a control character is ErrInvalidInput; names are not
// unique. Version, CreatedAt and UpdatedAt are ignored. The event's Changed
// lists "name", and "internal" for an internal group.
func (g *Groups) Create(ctx context.Context, group Group) (Group, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return Group{}, err
	}

	group.Version, group.CreatedAt, group.UpdatedAt = 0, time.Time{}, time.Time{}

	if err := recordName("group name", group.Name); err != nil {
		return Group{}, err
	}

	group.ID, err = g.cfg.createID(group.ID, "group")
	if err != nil {
		return Group{}, err
	}

	created, err := g.store.CreateGroup(ctx, group)
	if err != nil {
		return Group{}, fmt.Errorf("admin: create group: %w", err)
	}

	changed := []string{recordFieldName}
	if group.Internal {
		changed = append(changed, recordFieldInternal)
	}

	report := changeReport{actor: actor, name: event.GroupCreated, target: group.ID, changed: changed}
	if g.cfg.auditing() {
		report.after = created
	}

	g.cfg.report(ctx, report)

	return created, nil
}

// Update changes the fields the change names, conditional on version. An
// empty change, a version below one, or a field that fails Create's checks, is
// ErrInvalidInput before the store is called; a version that differs from the
// stored one is ErrStaleUpdate and changes nothing. A field named with its
// stored value is still written: the version increases, and the event lists
// only the fields whose stored value changed, which may be none. The store
// decides that under its row lock (GroupStore.UpdateGroup); the service never
// compares against an earlier read.
func (g *Groups) Update(ctx context.Context, id string, version int64, change GroupChange) (Group, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return Group{}, err
	}

	if err := recordWrite("group identifier", id, version); err != nil {
		return Group{}, err
	}

	if err := validateGroupChange(change); err != nil {
		return Group{}, err
	}

	updated, previous, err := g.store.UpdateGroup(ctx, id, version, change)
	if err != nil {
		return Group{}, fmt.Errorf("admin: update group: %w", err)
	}

	report := changeReport{
		actor: actor, name: event.GroupUpdated, target: id, changed: changedGroupFields(change, previous, updated),
	}
	if g.cfg.auditing() {
		report.before, report.after = previous, updated
	}

	g.cfg.report(ctx, report)

	return updated, nil
}

// Delete removes the group, conditional on version. A group any organization
// names is ErrStillAssigned and nothing changes: move or delete those
// organizations first, since there is no forced deletion. The refusal holds
// against a concurrent organization write naming the group (see
// GroupStore.DeleteGroup). A deleted group is gone; its identifier may be
// given to Create again.
func (g *Groups) Delete(ctx context.Context, id string, version int64) error {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return err
	}

	if err := recordWrite("group identifier", id, version); err != nil {
		return err
	}

	before, err := auditBefore(
		ctx, &g.cfg.common, g.store, version,
		func(ctx context.Context) (Group, int64, error) {
			got, err := g.store.GetGroup(ctx, id)

			return got, got.Version, err
		},
	)
	if err != nil {
		return fmt.Errorf("admin: delete group: %w", err)
	}

	if err := g.store.DeleteGroup(ctx, id, version); err != nil {
		return fmt.Errorf("admin: delete group: %w", err)
	}

	report := changeReport{actor: actor, name: event.GroupDeleted, target: id}
	if before != nil {
		report.before = *before
	}

	g.cfg.report(ctx, report)

	return nil
}

func validateGroupChange(c GroupChange) error {
	if c.Name == nil && c.Internal == nil {
		return invalid("the change names no field")
	}

	if c.Name != nil {
		return recordName("group name", *c.Name)
	}

	return nil
}

// changedGroupFields names the fields the change names whose stored value
// changed, never their values.
func changedGroupFields(c GroupChange, previous, updated Group) []string {
	var changed []string

	if c.Name != nil && previous.Name != updated.Name {
		changed = append(changed, recordFieldName)
	}

	if c.Internal != nil && previous.Internal != updated.Internal {
		changed = append(changed, recordFieldInternal)
	}

	return changed
}

// recordName checks the name of a group or an organization: not blank, within
// MaxTextBytes, valid UTF-8 and free of control characters, NUL included.
func recordName(what, name string) error { return nonBlank(what, name, MaxTextBytes) }

// createID returns the identifier a group or an organization is created
// under: given, checked as recordID checks it, or generated when empty.
func (c *recordsConfig) createID(given, what string) (string, error) {
	if given != "" {
		return given, recordID(what+" identifier", given)
	}

	uid, err := c.ids.NewID()
	if err != nil {
		return "", fmt.Errorf("admin: generate %s identifier: %w", what, err)
	}

	if uid.IsZero() {
		return "", errors.New("admin: the identifier generator returned the zero identifier")
	}

	return uid.String(), nil
}

// trimPage cuts rows to limit and returns the cursor that continues the list
// when the page is full, or "" when it is not. key yields a row's name and
// identifier.
func trimPage[R any](rows []R, limit int, lead byte, key func(R) (name, id string)) ([]R, string, error) {
	if len(rows) > limit {
		rows = rows[:limit]
	}

	if len(rows) < limit {
		return rows, "", nil
	}

	name, id := key(rows[len(rows)-1])

	next, err := encodeKeyed(lead, name, id, true)
	if err != nil {
		return nil, "", err
	}

	return rows, next, nil
}

// auditBefore reads the record before a Delete when an audit sink will receive
// the change, and nothing otherwise, since the store returns no record for a
// delete (Update takes its before record from the store's previous): the read is
// not locked with the write, so a record at a version other than the caller's
// is ErrStaleUpdate before anything is written, and a before record is only
// ever delivered for the version the write replaces.
//
// Under the write guards the store's TargetChecker judges the actor
// (CheckActor) before the read, which would otherwise answer not-found or
// stale-update before the rules do; store is the service's store.
func auditBefore[R any](
	ctx context.Context, c *common, store any, version int64, read func(context.Context) (R, int64, error),
) (*R, error) {
	if !c.auditing() {
		return nil, nil //nolint:nilnil // no audit sink: no before record and no error
	}

	if err := checkActorFirst(ctx, store); err != nil {
		return nil, err
	}

	got, at, err := read(ctx)
	if err != nil {
		return nil, err
	}

	if at != version {
		return nil, ErrStaleUpdate
	}

	return &got, nil
}

// Guards reports whether the store behind Groups judges writes by the write guards, and
// which privileges it protects (GuardReport). It reports the zero value, guards
// off, when the store does not implement GuardReporter, which is the default.
// Protected is a copy: changing it changes nothing.
func (g *Groups) Guards() GuardReport { return reportGuards(g.store) }
