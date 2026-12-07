//go:build admin_stub

package admintest_test

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kartaladev/scrty/admin"
	admintest "github.com/kartaladev/scrty/test/admin"
)

// The toy store's group and organization defects.
const (
	// The fixture is no admintest.GroupFixture.
	variantNoGroupFixture defect = "no-group-fixture"

	// ListUsers and CountUsers ignore the organization filter, or the group
	// filter, or keep a user either filter matches rather than both.
	defectIgnoresOrganizationFilter defect = "ignores-organization-filter"
	defectIgnoresGroupFilter        defect = "ignores-group-filter"
	defectEitherFilterMatches       defect = "either-filter-matches"

	// An organization is deleted whatever users name it.
	defectDeleteIgnoresUsers defect = "delete-ignores-users"
	// A group is deleted whatever organizations name it.
	defectDeleteIgnoresOrganizations defect = "delete-ignores-organizations"
	// A soft-deleted user counts as a reference to her organization.
	defectDeletedUsersAreReferences defect = "deleted-users-are-references"
	// An organization's deletion is refused only when no deleted user names
	// it, as a check reading one user, the wrong one, would.
	defectLiveBesideDeletedIgnored defect = "live-beside-deleted-ignored"
	// An organization may name a group that does not exist.
	defectAcceptsUnknownGroup defect = "accepts-unknown-group"

	// A deletion checks its references, then releases the lock and waits for
	// a concurrent write naming the record before it deletes, and that write
	// waits for the check before its own: the pause hook between check and
	// write, which makes both succeed in every round.
	defectUnlockedOrganizationDelete defect = "unlocked-organization-delete"
	defectUnlockedGroupDelete        defect = "unlocked-group-delete"
)

// meetWait bounds how long one side of a paused defect waits for the other,
// so a call with no counterpart is slowed, never hung.
const meetWait = 5 * time.Second

type toyGroup struct {
	id       string
	name     string
	internal bool
	version  int64
	created  time.Time
	updated  time.Time
}

type toyOrg struct {
	id      string
	name    string
	group   string
	version int64
	created time.Time
	updated time.Time
}

// toyMeeting is where a paused deletion of one record and a write naming it
// meet: the deletion closes checked once its reference check passed, and the
// write closes written once it has written.
type toyMeeting struct {
	checked, written       chan struct{}
	checkOnce, writtenOnce sync.Once
}

// toyMeetings holds the meetings by the identifier of the record deleted.
type toyMeetings struct {
	mu    sync.Mutex
	byRef map[string]*toyMeeting
}

func (m *toyMeetings) at(ref string) *toyMeeting {
	m.mu.Lock()
	defer m.mu.Unlock()

	mt, ok := m.byRef[ref]
	if !ok {
		mt = &toyMeeting{checked: make(chan struct{}), written: make(chan struct{})}
		m.byRef[ref] = mt
	}

	return mt
}

func awaitMeeting(ch <-chan struct{}) {
	timer := time.NewTimer(meetWait)
	defer timer.Stop()

	select {
	case <-ch:
	case <-timer.C:
	}
}

// awaitCheck, under d, makes a write naming ref wait, holding no lock, until
// a deletion of ref has checked its references. Call it before taking s.mu.
func (s *toyStore) awaitCheck(d defect, ref string) {
	if s.d == d && ref != "" {
		awaitMeeting(s.meet.at(ref).checked)
	}
}

// signalWritten, under d, tells a paused deletion of ref that the write
// naming it has written.
func (s *toyStore) signalWritten(d defect, ref string) {
	if s.d == d && ref != "" {
		mt := s.meet.at(ref)
		mt.writtenOnce.Do(func() { close(mt.written) })
	}
}

// pauseAfterCheck, under d, tells a waiting write that the deletion of ref
// has checked, and releases s.mu until that write has written. Call it
// holding s.mu.
func (s *toyStore) pauseAfterCheck(d defect, ref string) {
	if s.d != d {
		return
	}

	mt := s.meet.at(ref)
	mt.checkOnce.Do(func() { close(mt.checked) })

	s.mu.Unlock()
	awaitMeeting(mt.written)
	s.mu.Lock()
}

var (
	_ admintest.GroupFixture  = toyFixture{}
	_ admin.GroupStore        = (*toyStore)(nil)
	_ admin.OrganizationStore = (*toyStore)(nil)
)

func (f toyFixture) Groups() admin.GroupStore { return f.s }

func (f toyFixture) Organizations() admin.OrganizationStore { return f.s }

// plainFixture hides every method of a fixture but admintest.Fixture's, so it
// is no admintest.GroupFixture.
type plainFixture struct{ admintest.Fixture }

// orgKnown reports whether a user write may name the organization: none, or
// one that exists. Call it holding s.mu.
func (s *toyStore) orgKnown(id string) bool {
	if id == "" {
		return true
	}

	_, ok := s.orgs[id]

	return ok
}

// filtersMatch reports whether the user's organization meets q's
// organization and group filters. Call it holding s.mu.
func (s *toyStore) filtersMatch(u *toyUser, q admin.UserQuery) bool {
	inOrg := u.org == q.Organization
	inGroup := false
	if o, ok := s.orgs[u.org]; ok && o.group != "" {
		inGroup = o.group == q.Group
	}

	if s.d == defectEitherFilterMatches && q.Organization != "" && q.Group != "" {
		return inOrg || inGroup
	}

	orgOK := q.Organization == "" || s.d == defectIgnoresOrganizationFilter || inOrg
	groupOK := q.Group == "" || s.d == defectIgnoresGroupFilter || inGroup

	return orgOK && groupOK
}

func (g *toyGroup) record() admin.Group {
	return admin.Group{
		ID: g.id, Name: g.name, Internal: g.internal, Version: g.version, CreatedAt: g.created, UpdatedAt: g.updated,
	}
}

func (o *toyOrg) record() admin.Organization {
	return admin.Organization{
		ID: o.id, Name: o.name, Group: o.group, Version: o.version, CreatedAt: o.created, UpdatedAt: o.updated,
	}
}

// pageByName returns up to limit of items, those whose name contains search
// ignoring case, ordered by (lower(name), id), after (lower(afterName),
// afterID) when afterID is not empty.
func pageByName[T any](items []T, key func(T) (name, id string), search, afterName, afterID string, limit int) []T {
	var picked []T

	for _, it := range items {
		name, id := key(it)
		if search != "" && !strings.Contains(fold(name), fold(search)) {
			continue
		}

		if afterID != "" && cmp.Or(strings.Compare(fold(name), fold(afterName)), strings.Compare(id, afterID)) <= 0 {
			continue
		}

		picked = append(picked, it)
	}

	slices.SortFunc(picked, func(a, b T) int {
		an, aid := key(a)
		bn, bid := key(b)

		return cmp.Or(strings.Compare(fold(an), fold(bn)), strings.Compare(aid, bid))
	})

	return picked[:min(limit, len(picked))]
}

func (s *toyStore) ListGroups(_ context.Context, q admin.GroupQuery) ([]admin.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if q.Limit < 1 {
		return nil, admin.ErrInvalidInput
	}

	all := make([]*toyGroup, 0, len(s.grps))
	for _, g := range s.grps {
		all = append(all, g)
	}

	page := pageByName(all, func(g *toyGroup) (string, string) { return g.name, g.id }, q.Search, q.AfterName, q.AfterID, q.Limit)

	out := make([]admin.Group, 0, len(page))
	for _, g := range page {
		out = append(out, g.record())
	}

	return out, nil
}

func (s *toyStore) GetGroup(_ context.Context, id string) (admin.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.grps[id]
	if !ok {
		return admin.Group{}, admin.ErrNotFound
	}

	return g.record(), nil
}

func (s *toyStore) CreateGroup(ctx context.Context, in admin.Group) (admin.Group, error) {
	if s.guards != nil {
		var g admin.Group
		err := s.guard(ctx, guardSpec{op: "CreateGroup"}, func(view *toyStore) (err error) {
			g, err = view.CreateGroup(ctx, in)
			return err
		})

		return g, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.grps[in.ID]; ok {
		return admin.Group{}, admin.AlreadyExistsError{Field: admin.FieldID}
	}

	t := now()
	g := &toyGroup{id: in.ID, name: in.Name, internal: in.Internal, version: 1, created: t, updated: t}
	s.grps[in.ID] = g

	return g.record(), nil
}

func (s *toyStore) UpdateGroup(
	ctx context.Context,
	id string,
	version int64,
	c admin.GroupChange,
) (admin.Group, admin.Group, error) {
	if s.guards != nil {
		var updated, previous admin.Group
		err := s.guard(ctx, guardSpec{op: "UpdateGroup"}, func(view *toyStore) (err error) {
			updated, previous, err = view.UpdateGroup(ctx, id, version, c)
			return err
		})

		return updated, previous, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.grps[id]
	switch {
	case !ok:
		return admin.Group{}, admin.Group{}, admin.ErrNotFound
	case g.version != version:
		return admin.Group{}, admin.Group{}, admin.ErrStaleUpdate
	}

	previous := g.record()

	if c.Name != nil {
		g.name = *c.Name
	}

	if c.Internal != nil {
		g.internal = *c.Internal
	}

	g.version++
	g.updated = now()

	return g.record(), previous, nil
}

func (s *toyStore) DeleteGroup(ctx context.Context, id string, version int64) error {
	if s.guards != nil {
		return s.guard(ctx, guardSpec{op: "DeleteGroup"}, func(view *toyStore) error {
			return view.DeleteGroup(ctx, id, version)
		})
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.grps[id]
	switch {
	case !ok:
		return admin.ErrNotFound
	case g.version != version:
		return admin.ErrStaleUpdate
	}

	if s.d != defectDeleteIgnoresOrganizations {
		for _, o := range s.orgs {
			if o.group == id {
				return admin.ErrStillAssigned
			}
		}
	}

	s.pauseAfterCheck(defectUnlockedGroupDelete, id)

	delete(s.grps, id)

	return nil
}

func (s *toyStore) ListOrganizations(_ context.Context, q admin.OrganizationQuery) ([]admin.Organization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if q.Limit < 1 {
		return nil, admin.ErrInvalidInput
	}

	all := make([]*toyOrg, 0, len(s.orgs))
	for _, o := range s.orgs {
		if q.Group == "" || o.group == q.Group {
			all = append(all, o)
		}
	}

	page := pageByName(all, func(o *toyOrg) (string, string) { return o.name, o.id }, q.Search, q.AfterName, q.AfterID, q.Limit)

	out := make([]admin.Organization, 0, len(page))
	for _, o := range page {
		out = append(out, o.record())
	}

	return out, nil
}

func (s *toyStore) GetOrganization(_ context.Context, id string) (admin.Organization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	o, ok := s.orgs[id]
	if !ok {
		return admin.Organization{}, admin.ErrNotFound
	}

	return o.record(), nil
}

// groupKnown reports whether an organization may name the group: none, or
// one that exists. Call it holding s.mu.
func (s *toyStore) groupKnown(id string) bool {
	if id == "" || s.d == defectAcceptsUnknownGroup {
		return true
	}

	_, ok := s.grps[id]

	return ok
}

func (s *toyStore) CreateOrganization(ctx context.Context, in admin.Organization) (admin.Organization, error) {
	if s.guards != nil {
		var o admin.Organization
		err := s.guard(ctx, guardSpec{op: "CreateOrganization"}, func(view *toyStore) (err error) {
			o, err = view.CreateOrganization(ctx, in)
			return err
		})

		return o, err
	}

	s.awaitCheck(defectUnlockedGroupDelete, in.Group)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.orgs[in.ID]; ok {
		return admin.Organization{}, admin.AlreadyExistsError{Field: admin.FieldID}
	}

	if !s.groupKnown(in.Group) {
		return admin.Organization{}, admin.ErrInvalidInput
	}

	t := now()
	o := &toyOrg{id: in.ID, name: in.Name, group: in.Group, version: 1, created: t, updated: t}
	s.orgs[in.ID] = o

	s.signalWritten(defectUnlockedGroupDelete, in.Group)

	return o.record(), nil
}

func (s *toyStore) UpdateOrganization(
	ctx context.Context, id string, version int64, c admin.OrganizationChange,
) (admin.Organization, admin.Organization, error) {
	if s.guards != nil {
		var updated, previous admin.Organization
		err := s.guard(ctx, guardSpec{op: "UpdateOrganization"}, func(view *toyStore) (err error) {
			updated, previous, err = view.UpdateOrganization(ctx, id, version, c)
			return err
		})

		return updated, previous, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	o, ok := s.orgs[id]
	switch {
	case !ok:
		return admin.Organization{}, admin.Organization{}, admin.ErrNotFound
	case o.version != version:
		return admin.Organization{}, admin.Organization{}, admin.ErrStaleUpdate
	case c.Group != nil && !s.groupKnown(*c.Group):
		return admin.Organization{}, admin.Organization{}, admin.ErrInvalidInput
	}

	previous := o.record()

	if c.Name != nil {
		o.name = *c.Name
	}

	if c.Group != nil {
		o.group = *c.Group
	}

	o.version++
	o.updated = now()

	return o.record(), previous, nil
}

func (s *toyStore) DeleteOrganization(ctx context.Context, id string, version int64) error {
	if s.guards != nil {
		return s.guard(ctx, guardSpec{op: "DeleteOrganization"}, func(view *toyStore) error {
			return view.DeleteOrganization(ctx, id, version)
		})
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	o, ok := s.orgs[id]
	switch {
	case !ok:
		return admin.ErrNotFound
	case o.version != version:
		return admin.ErrStaleUpdate
	}

	if s.orgReferenced(id) {
		return admin.ErrStillAssigned
	}

	s.pauseAfterCheck(defectUnlockedOrganizationDelete, id)

	delete(s.orgs, id)

	return nil
}

// orgReferenced reports whether a live user names the organization. Call it
// holding s.mu.
func (s *toyStore) orgReferenced(id string) bool {
	if s.d == defectDeleteIgnoresUsers {
		return false
	}

	live, deleted := false, false

	for _, u := range s.users {
		if u.org != id {
			continue
		}

		if u.deleted {
			deleted = true
		} else {
			live = true
		}
	}

	switch s.d {
	case defectDeletedUsersAreReferences:
		return live || deleted
	case defectLiveBesideDeletedIgnored:
		return live && !deleted
	default:
		return live
	}
}
