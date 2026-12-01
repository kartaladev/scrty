package admin_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kartaladev/scrty/admin"
)

// exampleRecordStore keeps groups and organizations in memory. A real store
// is the application's, or one of scrty's identity stores: it also holds the
// referenced group while an organization is written, and serialises a
// deletion against a concurrent referencing write.
type exampleRecordStore struct {
	groups map[string]admin.Group
	orgs   map[string]admin.Organization
}

func newExampleRecordStore() *exampleRecordStore {
	return &exampleRecordStore{groups: map[string]admin.Group{}, orgs: map[string]admin.Organization{}}
}

func (s *exampleRecordStore) ListGroups(_ context.Context, q admin.GroupQuery) ([]admin.Group, error) {
	var out []admin.Group

	for _, g := range s.groups {
		if strings.Contains(strings.ToLower(g.Name), strings.ToLower(q.Search)) {
			out = append(out, g)
		}
	}

	slices.SortFunc(out, func(a, b admin.Group) int { return strings.Compare(a.Name, b.Name) })

	return out[:min(len(out), q.Limit)], nil
}

func (s *exampleRecordStore) GetGroup(_ context.Context, id string) (admin.Group, error) {
	g, ok := s.groups[id]
	if !ok {
		return admin.Group{}, admin.ErrNotFound
	}

	return g, nil
}

func (s *exampleRecordStore) CreateGroup(_ context.Context, g admin.Group) (admin.Group, error) {
	g.Version = 1
	s.groups[g.ID] = g

	return g, nil
}

func (s *exampleRecordStore) UpdateGroup(
	_ context.Context, id string, version int64, c admin.GroupChange,
) (admin.Group, admin.Group, error) {
	prev, ok := s.groups[id]
	if !ok {
		return admin.Group{}, admin.Group{}, admin.ErrNotFound
	}

	if prev.Version != version {
		return admin.Group{}, admin.Group{}, admin.ErrStaleUpdate
	}

	next := prev
	next.Version++

	if c.Name != nil {
		next.Name = *c.Name
	}

	if c.Internal != nil {
		next.Internal = *c.Internal
	}

	s.groups[id] = next

	return next, prev, nil
}

func (s *exampleRecordStore) DeleteGroup(_ context.Context, id string, version int64) error {
	g, ok := s.groups[id]
	if !ok {
		return admin.ErrNotFound
	}

	if g.Version != version {
		return admin.ErrStaleUpdate
	}

	for _, o := range s.orgs {
		if o.Group == id {
			return admin.ErrStillAssigned
		}
	}

	delete(s.groups, id)

	return nil
}

func (s *exampleRecordStore) ListOrganizations(_ context.Context, q admin.OrganizationQuery) ([]admin.Organization, error) {
	var out []admin.Organization

	for _, o := range s.orgs {
		if q.Group == "" || o.Group == q.Group {
			out = append(out, o)
		}
	}

	slices.SortFunc(out, func(a, b admin.Organization) int { return strings.Compare(a.Name, b.Name) })

	return out[:min(len(out), q.Limit)], nil
}

func (s *exampleRecordStore) GetOrganization(_ context.Context, id string) (admin.Organization, error) {
	o, ok := s.orgs[id]
	if !ok {
		return admin.Organization{}, admin.ErrNotFound
	}

	return o, nil
}

func (s *exampleRecordStore) CreateOrganization(_ context.Context, o admin.Organization) (admin.Organization, error) {
	if _, ok := s.groups[o.Group]; o.Group != "" && !ok {
		return admin.Organization{}, fmt.Errorf("%w: no such group", admin.ErrInvalidInput)
	}

	o.Version = 1
	s.orgs[o.ID] = o

	return o, nil
}

func (s *exampleRecordStore) UpdateOrganization(
	_ context.Context, id string, version int64, c admin.OrganizationChange,
) (admin.Organization, admin.Organization, error) {
	prev, ok := s.orgs[id]
	if !ok {
		return admin.Organization{}, admin.Organization{}, admin.ErrNotFound
	}

	if prev.Version != version {
		return admin.Organization{}, admin.Organization{}, admin.ErrStaleUpdate
	}

	next := prev
	next.Version++

	if c.Name != nil {
		next.Name = *c.Name
	}

	if c.Group != nil {
		next.Group = *c.Group
	}

	s.orgs[id] = next

	return next, prev, nil
}

func (s *exampleRecordStore) DeleteOrganization(_ context.Context, id string, version int64) error {
	o, ok := s.orgs[id]
	if !ok {
		return admin.ErrNotFound
	}

	if o.Version != version {
		return admin.ErrStaleUpdate
	}

	delete(s.orgs, id)

	return nil
}

// ExampleNewOrganizations creates a group and an organization in it. The group
// cannot be deleted while the organization names it: there is no forced
// deletion, so the organization is moved out first. The group's identifier is
// then free to use again.
func ExampleNewOrganizations() {
	store := newExampleRecordStore()

	groups, err := admin.NewGroups(store)
	if err != nil {
		panic(err)
	}

	orgs, err := admin.NewOrganizations(store)
	if err != nil {
		panic(err)
	}

	ctx := admin.WithSystemActor(context.Background(), "onboarding")

	group, err := groups.Create(ctx, admin.Group{Name: "Partners"})
	if err != nil {
		panic(err)
	}

	acme, err := orgs.Create(ctx, admin.Organization{Name: "Acme", Group: group.ID})
	if err != nil {
		panic(err)
	}

	err = groups.Delete(ctx, group.ID, group.Version)
	fmt.Println("delete while referenced:", errors.Is(err, admin.ErrStillAssigned))

	none := ""

	acme, err = orgs.Update(ctx, acme.ID, acme.Version, admin.OrganizationChange{Group: &none})
	if err != nil {
		panic(err)
	}

	fmt.Println("group after move:", acme.Group == "", "version:", acme.Version)

	err = groups.Delete(ctx, group.ID, group.Version)
	fmt.Println("delete after move:", err)

	_, err = groups.Create(ctx, admin.Group{ID: group.ID, Name: "Partners again"})
	fmt.Println("reuse identifier:", err)

	// Output:
	// delete while referenced: true
	// group after move: true version: 2
	// delete after move: <nil>
	// reuse identifier: <nil>
}
