package admintest

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// suiteActor is the system actor the cases that go through a service write as.
const suiteActor = "admintest"

// runGroupSuite runs the group part: the record rules both kinds share, the
// internal flag, the references organizations hold on a group, a change
// reaching the next user load, and a deletion racing an organization naming
// the group.
func runGroupSuite(t *testing.T, newFixture Factory) {
	t.Helper()

	t.Run("Records", func(t *testing.T) { runRecordCases(t, newFixture, groupKind, organizationKind) })
	t.Run("Internal", func(t *testing.T) { runGroupInternalCase(t, newFixture) })
	t.Run("StillReferenced", func(t *testing.T) { runGroupReferenceCases(t, newFixture) })
	t.Run("ChangeVisibleOnLoad", func(t *testing.T) { runGroupVisibleOnLoadCase(t, newFixture) })
	t.Run("DeleteRace", func(t *testing.T) { runGroupDeleteRaceCase(t, newFixture) })
}

// runOrganizationSuite runs the organization part: the record rules both
// kinds share, the group an organization names, the group filter, the
// references live users hold on an organization, a change reaching the next
// user load, and a deletion racing a user assigned to the organization.
func runOrganizationSuite(t *testing.T, newFixture Factory) {
	t.Helper()

	t.Run("Records", func(t *testing.T) { runRecordCases(t, newFixture, organizationKind, groupKind) })
	t.Run("UnknownGroup", func(t *testing.T) { runUnknownGroupCases(t, newFixture) })
	t.Run("GroupFilter", func(t *testing.T) { runOrganizationGroupFilterCase(t, newFixture) })
	t.Run("StillReferenced", func(t *testing.T) { runOrganizationReferenceCases(t, newFixture) })
	t.Run("ChangeVisibleOnLoad", func(t *testing.T) { runOrganizationVisibleOnLoadCase(t, newFixture) })
	t.Run("DeleteRace", func(t *testing.T) { runOrganizationDeleteRaceCase(t, newFixture) })
}

// groupPorts returns the fixture's group and organization ports. The part's
// preflight has already required them.
func groupPorts(t *testing.T, f Fixture) GroupFixture {
	t.Helper()

	gf, ok := f.(GroupFixture)
	require.True(t, ok, "the fixture passed the preflight as a GroupFixture, and is none now")

	return gf
}

// newRef returns a fresh identifier for a group or organization: a canonical
// lower-case UUID, which every store the suite knows can represent.
func newRef(t *testing.T) string {
	t.Helper()

	return string(newUserID(t))
}

// mustCreateGroup creates a group under a fresh identifier through the port
// under test.
func mustCreateGroup(ctx context.Context, t *testing.T, gf GroupFixture, name string) admin.Group {
	t.Helper()

	g, err := gf.Groups().CreateGroup(ctx, admin.Group{ID: newRef(t), Name: name})
	require.NoError(t, err, "the case could not create the group it needs (reason matched: %s)", reasonOf(err))

	return g
}

// mustCreateOrganization creates an organization in group, none when empty,
// under a fresh identifier through the port under test.
func mustCreateOrganization(ctx context.Context, t *testing.T, gf GroupFixture, name, group string) admin.Organization {
	t.Helper()

	o, err := gf.Organizations().CreateOrganization(ctx, admin.Organization{ID: newRef(t), Name: name, Group: group})
	require.NoError(t, err, "the case could not create the organization it needs (reason matched: %s)", reasonOf(err))

	return o
}

// mustCreateMember creates the case's i-th user in the organization.
func mustCreateMember(ctx context.Context, t *testing.T, f Fixture, i int, org string) admin.User {
	t.Helper()

	return mustCreateUser(ctx, t, f, admin.NewUser{
		Username: username(t, i), Organization: &identity.Organization{ID: org},
	})
}

// record is what the cases both kinds share read of a group or an
// organization.
type record struct {
	ID   string
	Name string
	// Detail is the kind's other field, spelled out: a group's Internal flag,
	// an organization's group.
	Detail    string
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// recordKind is one of the two kinds of record, groups or organizations, seen
// through the calls the shared cases make: the port's, and the service's over
// it where the rule is the service's (a generated identifier, an empty change,
// a cursor's kind).
type recordKind struct {
	create func(ctx context.Context, id, name string) (record, error)
	get    func(ctx context.Context, id string) (record, error)
	rename func(ctx context.Context, id string, version int64, name string) (updated, previous record, err error)
	// resend updates r naming every field with its stored value.
	resend func(ctx context.Context, r record) (updated, previous record, err error)
	remove func(ctx context.Context, id string, version int64) error
	list   func(ctx context.Context, search, afterName, afterID string, limit int) ([]record, error)

	serviceCreate      func(ctx context.Context, name string) (record, error)
	serviceEmptyUpdate func(ctx context.Context, id string, version int64) error
	// serviceCursor lists the records matching search one at a time through
	// the service and returns the first page's Next.
	serviceCursor func(ctx context.Context, search string) (string, error)
	serviceList   func(ctx context.Context, cursor string) error
}

func fromGroup(g admin.Group) record {
	return record{
		ID: g.ID, Name: g.Name, Detail: "internal=" + strconv.FormatBool(g.Internal), Version: g.Version,
		CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt,
	}
}

func fromOrganization(o admin.Organization) record {
	return record{
		ID: o.ID, Name: o.Name, Detail: "group=" + o.Group, Version: o.Version,
		CreatedAt: o.CreatedAt, UpdatedAt: o.UpdatedAt,
	}
}

// groupKind is the group port, and the Groups service over it.
func groupKind(t *testing.T, gf GroupFixture) recordKind {
	t.Helper()

	s := gf.Groups()
	svc, err := admin.NewGroups(s)
	require.NoError(t, err, "the service must accept the fixture's group store")

	return recordKind{
		create: func(ctx context.Context, id, name string) (record, error) {
			g, err := s.CreateGroup(ctx, admin.Group{ID: id, Name: name})
			return fromGroup(g), err
		},
		get: func(ctx context.Context, id string) (record, error) {
			g, err := s.GetGroup(ctx, id)
			return fromGroup(g), err
		},
		rename: func(ctx context.Context, id string, version int64, name string) (record, record, error) {
			u, p, err := s.UpdateGroup(ctx, id, version, admin.GroupChange{Name: &name})
			return fromGroup(u), fromGroup(p), err
		},
		resend: func(ctx context.Context, r record) (record, record, error) {
			g, err := s.GetGroup(ctx, r.ID)
			if err != nil {
				return record{}, record{}, err
			}

			u, p, err := s.UpdateGroup(ctx, r.ID, r.Version, admin.GroupChange{Name: &g.Name, Internal: &g.Internal})

			return fromGroup(u), fromGroup(p), err
		},
		remove: s.DeleteGroup,
		list: func(ctx context.Context, search, afterName, afterID string, limit int) ([]record, error) {
			gs, err := s.ListGroups(ctx, admin.GroupQuery{Search: search, AfterName: afterName, AfterID: afterID, Limit: limit})

			out := make([]record, 0, len(gs))
			for _, g := range gs {
				out = append(out, fromGroup(g))
			}

			return out, err
		},
		serviceCreate: func(ctx context.Context, name string) (record, error) {
			g, err := svc.Create(ctx, admin.Group{Name: name})
			return fromGroup(g), err
		},
		serviceEmptyUpdate: func(ctx context.Context, id string, version int64) error {
			_, err := svc.Update(ctx, id, version, admin.GroupChange{})
			return err
		},
		serviceCursor: func(ctx context.Context, search string) (string, error) {
			p, err := svc.List(ctx, admin.GroupFilter{Search: search, PageSize: 1})
			return p.Next, err
		},
		serviceList: func(ctx context.Context, cursor string) error {
			_, err := svc.List(ctx, admin.GroupFilter{Cursor: cursor})
			return err
		},
	}
}

// organizationKind is the organization port, and the Organizations service
// over it.
func organizationKind(t *testing.T, gf GroupFixture) recordKind {
	t.Helper()

	s := gf.Organizations()
	svc, err := admin.NewOrganizations(s)
	require.NoError(t, err, "the service must accept the fixture's organization store")

	return recordKind{
		create: func(ctx context.Context, id, name string) (record, error) {
			o, err := s.CreateOrganization(ctx, admin.Organization{ID: id, Name: name})
			return fromOrganization(o), err
		},
		get: func(ctx context.Context, id string) (record, error) {
			o, err := s.GetOrganization(ctx, id)
			return fromOrganization(o), err
		},
		rename: func(ctx context.Context, id string, version int64, name string) (record, record, error) {
			u, p, err := s.UpdateOrganization(ctx, id, version, admin.OrganizationChange{Name: &name})
			return fromOrganization(u), fromOrganization(p), err
		},
		resend: func(ctx context.Context, r record) (record, record, error) {
			o, err := s.GetOrganization(ctx, r.ID)
			if err != nil {
				return record{}, record{}, err
			}

			u, p, err := s.UpdateOrganization(ctx, r.ID, r.Version, admin.OrganizationChange{Name: &o.Name, Group: &o.Group})

			return fromOrganization(u), fromOrganization(p), err
		},
		remove: s.DeleteOrganization,
		list: func(ctx context.Context, search, afterName, afterID string, limit int) ([]record, error) {
			orgs, err := s.ListOrganizations(ctx, admin.OrganizationQuery{
				Search: search, AfterName: afterName, AfterID: afterID, Limit: limit,
			})

			out := make([]record, 0, len(orgs))
			for _, o := range orgs {
				out = append(out, fromOrganization(o))
			}

			return out, err
		},
		serviceCreate: func(ctx context.Context, name string) (record, error) {
			o, err := svc.Create(ctx, admin.Organization{Name: name})
			return fromOrganization(o), err
		},
		serviceEmptyUpdate: func(ctx context.Context, id string, version int64) error {
			_, err := svc.Update(ctx, id, version, admin.OrganizationChange{})
			return err
		},
		serviceCursor: func(ctx context.Context, search string) (string, error) {
			p, err := svc.List(ctx, admin.OrganizationFilter{Search: search, PageSize: 1})
			return p.Next, err
		},
		serviceList: func(ctx context.Context, cursor string) error {
			_, err := svc.List(ctx, admin.OrganizationFilter{Cursor: cursor})
			return err
		},
	}
}

// mustCreateRecord creates a record of kind k under a fresh identifier.
func mustCreateRecord(ctx context.Context, t *testing.T, k recordKind, name string) record {
	t.Helper()

	r, err := k.create(ctx, newRef(t), name)
	require.NoError(t, err, "the case could not create the record it needs (reason matched: %s)", reasonOf(err))

	return r
}

func recordIDs(rs []record) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.ID)
	}

	return out
}

// runRecordCases checks the rules groups and organizations share: creation
// with and without an identifier and a taken one, versions, an empty change,
// re-sent values, unknown identifiers, deletion, list order, literal search,
// paging, and a cursor of the other kind's list. kindOf is the kind under
// test, otherOf the other kind, whose cursor the list must refuse.
func runRecordCases(t *testing.T, newFixture Factory, kindOf, otherOf func(*testing.T, GroupFixture) recordKind) {
	t.Helper()

	type testCase struct {
		name string
		// act runs the calls under test on records it creates itself, and
		// checks the state they leave; it returns the error assert judges.
		act    func(ctx context.Context, t *testing.T, k, other recordKind) error
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "a given identifier is kept",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				id := newRef(t)
				r, err := k.create(ctx, id, "Given "+tag(t))
				require.NoError(t, err, "reason matched: %s", reasonOf(err))
				assert.Equal(t, id, r.ID, "the record is stored under the identifier it was given")
				assert.Equal(t, int64(1), r.Version, "a new record is at version one")
				assert.False(t, r.CreatedAt.IsZero(), "the store sets the creation time")

				got, err := k.get(ctx, id)
				require.NoError(t, err, "the created record must read back (reason matched: %s)", reasonOf(err))
				assert.Equal(t, r.Name, got.Name)
				assert.Equal(t, r.Detail, got.Detail)
				assert.Equal(t, r.Version, got.Version)

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "no identifier is generated by the service",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				r, err := k.serviceCreate(ctx, "Generated "+tag(t))
				require.NoError(t, err, "the service must create through the store (reason matched: %s)", reasonOf(err))
				require.NotEmpty(t, r.ID, "the service generates an identifier when none is given")

				got, err := k.get(ctx, r.ID)
				require.NoError(t, err, "the record must read back under the generated identifier")
				assert.Equal(t, r.Name, got.Name)

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "a taken identifier is refused naming it",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				first := mustCreateRecord(ctx, t, k, "First "+tag(t))
				_, err := k.create(ctx, first.ID, "Second "+tag(t))

				got, getErr := k.get(ctx, first.ID)
				require.NoError(t, getErr)
				assert.Equal(t, first.Name, got.Name, "the refused creation replaced the stored record")
				assert.Equal(t, first.Version, got.Version, "the refused creation changed the version")

				return err
			},
			assert: func(t *testing.T, err error) {
				requireAlreadyExists(t, err, admin.FieldID, "a creation under a taken identifier")
			},
		},
		{
			name: "a stale version updates and deletes nothing",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				r := mustCreateRecord(ctx, t, k, "Stale "+tag(t))
				first, _, err := k.rename(ctx, r.ID, r.Version, "First "+tag(t))
				require.NoError(t, err, "the first rename at the version read must succeed (reason matched: %s)", reasonOf(err))
				assert.Equal(t, r.Version+1, first.Version, "a write raises the version by one")

				_, _, err = k.rename(ctx, r.ID, r.Version, "Second "+tag(t))
				require.ErrorIs(t, err, admin.ErrStaleUpdate, "a second rename at the version read is stale")

				delErr := k.remove(ctx, r.ID, r.Version)

				got, err := k.get(ctx, r.ID)
				require.NoError(t, err, "a stale deletion removed the record")
				assert.Equal(t, first.Name, got.Name, "a stale rename was written")
				assert.Equal(t, first.Version, got.Version, "a stale write changed the version")

				return delErr
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrStaleUpdate) },
		},
		{
			name: "an empty change writes nothing",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				r := mustCreateRecord(ctx, t, k, "Empty "+tag(t))
				err := k.serviceEmptyUpdate(ctx, r.ID, r.Version)

				got, getErr := k.get(ctx, r.ID)
				require.NoError(t, getErr)
				assert.Equal(t, r.Version, got.Version, "a refused empty change raised the version")

				return err
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrInvalidInput) },
		},
		{
			name: "re-sent values still write",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				r := mustCreateRecord(ctx, t, k, "Resent "+tag(t))
				updated, previous, err := k.resend(ctx, r)
				require.NoError(t, err, "re-sent values are a write (reason matched: %s)", reasonOf(err))

				assert.Equal(t, r.Version+1, updated.Version, "re-sent values raise the version")
				assert.Equal(t, r.Version, previous.Version, "previous is the record before the write")
				assert.Equal(t, previous.Name, updated.Name, "re-sent values change no field")
				assert.Equal(t, previous.Detail, updated.Detail, "re-sent values change no field")

				got, err := k.get(ctx, r.ID)
				require.NoError(t, err)
				assert.Equal(t, updated.Version, got.Version, "the store holds the raised version")

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "an unknown identifier is not found",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				ghost := newRef(t)
				_, err := k.get(ctx, ghost)
				require.ErrorIs(t, err, admin.ErrNotFound, "a read of an unknown identifier")
				_, _, err = k.rename(ctx, ghost, 1, "Ghost")
				require.ErrorIs(t, err, admin.ErrNotFound, "an update of an unknown identifier")

				return k.remove(ctx, ghost, 1)
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrNotFound) },
		},
		{
			name: "a deleted record is gone",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				r := mustCreateRecord(ctx, t, k, "Deleted "+tag(t))
				require.NoError(t, k.remove(ctx, r.ID, r.Version), "an unreferenced record is deleted")
				assert.ErrorIs(t, k.remove(ctx, r.ID, r.Version), admin.ErrNotFound, "a second deletion finds nothing")

				_, err := k.get(ctx, r.ID)

				return err
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrNotFound) },
		},
		{
			name: "listed by name ignoring case, then identifier, continued after the last",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				key := letterTag(t)
				var created []record
				for _, n := range []string{"b", "A", "c", "a"} {
					created = append(created, mustCreateRecord(ctx, t, k, n+key))
				}

				// "A" and "a" fold alike, so the identifier orders them.
				lowA, highA := created[1], created[3]
				if highA.ID < lowA.ID {
					lowA, highA = highA, lowA
				}
				want := []string{lowA.ID, highA.ID, created[0].ID, created[2].ID}

				all, err := k.list(ctx, key, "", "", 10)
				require.NoError(t, err)
				require.Equal(t, want, recordIDs(all), "one page lists by (lower(name), id)")

				var paged []string
				afterName, afterID := "", ""
				for range 4 {
					page, err := k.list(ctx, key, afterName, afterID, 3)
					require.NoError(t, err)
					paged = append(paged, recordIDs(page)...)
					if len(page) < 3 {
						break
					}
					afterName, afterID = page[len(page)-1].Name, page[len(page)-1].ID
				}
				assert.Equal(t, want, paged, "pages of three continue after the last record, each once, in order")

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "search is literal",
			act: func(ctx context.Context, t *testing.T, k, _ recordKind) error {
				key := letterTag(t)
				underscore := mustCreateRecord(ctx, t, k, "a_b"+key)
				mustCreateRecord(ctx, t, k, "axb"+key)
				percent := mustCreateRecord(ctx, t, k, "c%d"+key)
				mustCreateRecord(ctx, t, k, "cxd"+key)

				got, err := k.list(ctx, "A_B"+key, "", "", 10)
				require.NoError(t, err)
				assert.Equal(t, []string{underscore.ID}, recordIDs(got), "an underscore matches only itself, ignoring case")

				got, err = k.list(ctx, "c%d"+key, "", "", 10)
				require.NoError(t, err)
				assert.Equal(t, []string{percent.ID}, recordIDs(got), "a percent sign matches only itself")

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "a cursor of the other list is refused",
			act: func(ctx context.Context, t *testing.T, k, other recordKind) error {
				key := letterTag(t)
				mustCreateRecord(ctx, t, other, "one"+key)
				mustCreateRecord(ctx, t, other, "two"+key)

				cursor, err := other.serviceCursor(ctx, key)
				require.NoError(t, err, "the other list must page (reason matched: %s)", reasonOf(err))
				require.NotEmpty(t, cursor, "a full page of the other list carries a cursor")

				return k.serviceList(ctx, cursor)
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrInvalidInput) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gf := groupPorts(t, newFixture(t))
			ctx := admin.WithSystemActor(t.Context(), suiteActor)

			tc.assert(t, tc.act(ctx, t, kindOf(t, gf), otherOf(t, gf)))
		})
	}
}

// runGroupInternalCase checks that a group's internal flag is stored on
// create and changed by an update naming it.
func runGroupInternalCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	ctx := t.Context()
	gf := groupPorts(t, newFixture(t))

	g, err := gf.Groups().CreateGroup(ctx, admin.Group{ID: newRef(t), Name: "Internal " + tag(t), Internal: true})
	require.NoError(t, err, "reason matched: %s", reasonOf(err))
	assert.True(t, g.Internal, "CreateGroup returns the flag it stored")

	got, err := gf.Groups().GetGroup(ctx, g.ID)
	require.NoError(t, err)
	assert.True(t, got.Internal, "the flag reads back")

	off := false
	updated, previous, err := gf.Groups().UpdateGroup(ctx, g.ID, g.Version, admin.GroupChange{Internal: &off})
	require.NoError(t, err, "reason matched: %s", reasonOf(err))
	assert.False(t, updated.Internal, "the update clears the flag")
	assert.True(t, previous.Internal, "previous holds the flag before the write")
	assert.Equal(t, g.Name, updated.Name, "an update not naming the name keeps it")
}

// runGroupReferenceCases checks that a group an organization names is not
// deleted, and that one no organization names any more is.
func runGroupReferenceCases(t *testing.T, newFixture Factory) {
	t.Helper()

	type testCase struct {
		name string
		// unname is what happens to the organization naming the group before
		// the deletion; nil leaves it naming the group.
		unname func(ctx context.Context, t *testing.T, gf GroupFixture, o admin.Organization)
		assert func(t *testing.T, err error, after error)
	}

	cases := []testCase{
		{
			name: "named by an organization",
			assert: func(t *testing.T, err, after error) {
				require.ErrorIs(t, err, admin.ErrStillAssigned, "a group an organization names is not deleted")
				assert.NoError(t, after, "the refused deletion removed the group")
			},
		},
		{
			name: "named by an organization since moved out",
			unname: func(ctx context.Context, t *testing.T, gf GroupFixture, o admin.Organization) {
				none := ""
				_, _, err := gf.Organizations().UpdateOrganization(ctx, o.ID, o.Version, admin.OrganizationChange{Group: &none})
				require.NoError(t, err, "reason matched: %s", reasonOf(err))
			},
			assert: func(t *testing.T, err, after error) {
				require.NoError(t, err, "a group no organization names any more is deleted (reason matched: %s)", reasonOf(err))
				assert.ErrorIs(t, after, admin.ErrNotFound, "the deleted group still reads")
			},
		},
		{
			name: "named by a deleted organization",
			unname: func(ctx context.Context, t *testing.T, gf GroupFixture, o admin.Organization) {
				require.NoError(t, gf.Organizations().DeleteOrganization(ctx, o.ID, o.Version))
			},
			assert: func(t *testing.T, err, after error) {
				require.NoError(t, err, "a deleted organization holds no reference (reason matched: %s)", reasonOf(err))
				assert.ErrorIs(t, after, admin.ErrNotFound, "the deleted group still reads")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			gf := groupPorts(t, newFixture(t))

			g := mustCreateGroup(ctx, t, gf, "Suppliers "+tag(t))
			o := mustCreateOrganization(ctx, t, gf, "Acme "+tag(t), g.ID)
			if tc.unname != nil {
				tc.unname(ctx, t, gf, o)
			}

			err := gf.Groups().DeleteGroup(ctx, g.ID, g.Version)
			got, after := gf.Groups().GetGroup(ctx, g.ID)
			if after == nil {
				assert.Equal(t, g.Version, got.Version, "a refused deletion changed the version")
			}

			tc.assert(t, err, after)
		})
	}
}

// loadOrganization loads the user through the identity loader and returns
// the organization the load carries.
func loadOrganization(ctx context.Context, t *testing.T, f Fixture, id identity.UserID) *identity.Organization {
	t.Helper()

	d, err := f.Loader().LoadByUserID(ctx, id)
	require.NoError(t, err, "the user must load")
	require.NotNil(t, d)

	return d.Organization
}

// runGroupVisibleOnLoadCase checks that a group change reaches the next load
// of a user whose organization is in the group.
func runGroupVisibleOnLoadCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	ctx := t.Context()
	f := newFixture(t)
	gf := groupPorts(t, f)

	g := mustCreateGroup(ctx, t, gf, "Suppliers "+tag(t))
	o := mustCreateOrganization(ctx, t, gf, "Acme "+tag(t), g.ID)
	ada := mustCreateMember(ctx, t, f, 0, o.ID)

	before := loadOrganization(ctx, t, f, ada.ID)
	require.NotNil(t, before, "the user loads with her organization")
	require.NotNil(t, before.Group, "the organization loads with its group")
	assert.False(t, before.Group.Internal)

	name, internal := "Renamed "+tag(t), true
	_, _, err := gf.Groups().UpdateGroup(ctx, g.ID, g.Version, admin.GroupChange{Name: &name, Internal: &internal})
	require.NoError(t, err, "reason matched: %s", reasonOf(err))

	after := loadOrganization(ctx, t, f, ada.ID)
	require.NotNil(t, after)
	require.NotNil(t, after.Group)
	assert.Equal(t, g.ID, after.Group.ID)
	assert.Equal(t, name, after.Group.Name, "the next load carries the group's new name")
	assert.True(t, after.Group.Internal, "the next load carries the group's new flag")
}

// runUnknownGroupCases checks that an organization written naming a group
// that does not exist, or no longer does, is refused and nothing is written.
func runUnknownGroupCases(t *testing.T, newFixture Factory) {
	t.Helper()

	type testCase struct {
		name string
		// write makes the refused write and returns a check of what the store
		// holds after it, and the write's error.
		write func(ctx context.Context, t *testing.T, gf GroupFixture) (func(t *testing.T), error)
	}

	cases := []testCase{
		{
			name: "created naming an unknown group",
			write: func(ctx context.Context, t *testing.T, gf GroupFixture) (func(t *testing.T), error) {
				id := newRef(t)
				_, err := gf.Organizations().CreateOrganization(ctx, admin.Organization{ID: id, Name: "Orphan " + tag(t), Group: newRef(t)})

				return func(t *testing.T) {
					_, err := gf.Organizations().GetOrganization(ctx, id)
					assert.ErrorIs(t, err, admin.ErrNotFound, "the refused creation stored the organization")
				}, err
			},
		},
		{
			name: "created naming a deleted group",
			write: func(ctx context.Context, t *testing.T, gf GroupFixture) (func(t *testing.T), error) {
				g := mustCreateGroup(ctx, t, gf, "Gone "+tag(t))
				require.NoError(t, gf.Groups().DeleteGroup(ctx, g.ID, g.Version))

				id := newRef(t)
				_, err := gf.Organizations().CreateOrganization(ctx, admin.Organization{ID: id, Name: "Late " + tag(t), Group: g.ID})

				return func(t *testing.T) {
					_, err := gf.Organizations().GetOrganization(ctx, id)
					assert.ErrorIs(t, err, admin.ErrNotFound, "the refused creation stored the organization")
				}, err
			},
		},
		{
			name: "moved to an unknown group",
			write: func(ctx context.Context, t *testing.T, gf GroupFixture) (func(t *testing.T), error) {
				g := mustCreateGroup(ctx, t, gf, "Home "+tag(t))
				o := mustCreateOrganization(ctx, t, gf, "Mover "+tag(t), g.ID)
				ghost := newRef(t)
				_, _, err := gf.Organizations().UpdateOrganization(ctx, o.ID, o.Version, admin.OrganizationChange{Group: &ghost})

				return func(t *testing.T) {
					got, err := gf.Organizations().GetOrganization(ctx, o.ID)
					require.NoError(t, err)
					assert.Equal(t, g.ID, got.Group, "the refused update moved the organization")
					assert.Equal(t, o.Version, got.Version, "the refused update raised the version")
				}, err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gf := groupPorts(t, newFixture(t))
			check, err := tc.write(t.Context(), t, gf)

			// Every row: refused as invalid input, nothing written.
			require.ErrorIs(t, err, admin.ErrInvalidInput, "reason matched: %s", reasonOf(err))
			check(t)
		})
	}
}

// runOrganizationGroupFilterCase checks that the organization list keeps only
// the organizations of the group it names, and that a group no record has
// lists nothing without an error.
func runOrganizationGroupFilterCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	ctx := t.Context()
	gf := groupPorts(t, newFixture(t))
	key := letterTag(t)

	suppliers := mustCreateGroup(ctx, t, gf, "Suppliers "+key)
	surveyors := mustCreateGroup(ctx, t, gf, "Surveyors "+key)
	acme := mustCreateOrganization(ctx, t, gf, "acme "+key, suppliers.ID)
	initech := mustCreateOrganization(ctx, t, gf, "Initech "+key, suppliers.ID)
	globex := mustCreateOrganization(ctx, t, gf, "globex "+key, surveyors.ID)
	mustCreateOrganization(ctx, t, gf, "hooli "+key, "")

	got, err := gf.Organizations().GetOrganization(ctx, acme.ID)
	require.NoError(t, err)
	assert.Equal(t, suppliers.ID, got.Group, "an organization reads back with its group")

	type testCase struct {
		name  string
		group string
		// assert receives the identifiers of the organizations listed, in order.
		assert func(t *testing.T, ids []string)
	}

	cases := []testCase{
		{
			name: "a group", group: suppliers.ID,
			assert: func(t *testing.T, ids []string) { assert.Equal(t, []string{acme.ID, initech.ID}, ids) },
		},
		{
			name: "another group", group: surveyors.ID,
			assert: func(t *testing.T, ids []string) { assert.Equal(t, []string{globex.ID}, ids) },
		},
		{
			name: "an unknown group", group: newRef(t),
			assert: func(t *testing.T, ids []string) { assert.Empty(t, ids) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Every row: exactly the group's organizations, in name order, no error.
			list, err := gf.Organizations().ListOrganizations(ctx, admin.OrganizationQuery{Search: key, Group: tc.group, Limit: 10})
			require.NoError(t, err, "reason matched: %s", reasonOf(err))

			ids := make([]string, 0, len(list))
			for _, o := range list {
				ids = append(ids, o.ID)
			}

			tc.assert(t, ids)
		})
	}

	t.Run("paged", func(t *testing.T) {
		first, err := gf.Organizations().ListOrganizations(ctx, admin.OrganizationQuery{Search: key, Group: suppliers.ID, Limit: 1})
		require.NoError(t, err, "reason matched: %s", reasonOf(err))
		require.Len(t, first, 1)
		assert.Equal(t, acme.ID, first[0].ID, "the first page of one holds the first of the group")

		rest, err := gf.Organizations().ListOrganizations(ctx, admin.OrganizationQuery{
			Search: key, Group: suppliers.ID, AfterName: first[0].Name, AfterID: first[0].ID, Limit: 5,
		})
		require.NoError(t, err, "reason matched: %s", reasonOf(err))
		require.Len(t, rest, 1, "the next page holds the rest of the group, and only of the group")
		assert.Equal(t, initech.ID, rest[0].ID)
	})
}

// runOrganizationReferenceCases checks that an organization a live user names
// is not deleted, even beside a soft-deleted one, and that one only
// soft-deleted users name is.
func runOrganizationReferenceCases(t *testing.T, newFixture Factory) {
	t.Helper()

	type testCase struct {
		name string
		// live and deleted are how many live and soft-deleted users name the
		// organization.
		live, deleted int
		assert        func(t *testing.T, err, after error)
	}

	refused := func(t *testing.T, err, after error) {
		t.Helper()
		require.ErrorIs(t, err, admin.ErrStillAssigned, "an organization a live user names is not deleted")
		assert.NoError(t, after, "the refused deletion removed the organization")
	}

	cases := []testCase{
		{name: "a live user", live: 1, assert: refused},
		{name: "a live user beside a deleted one", live: 1, deleted: 1, assert: refused},
		{
			name: "only deleted users", deleted: 2,
			assert: func(t *testing.T, err, after error) {
				require.NoError(t, err, "a soft-deleted user is no reference (reason matched: %s)", reasonOf(err))
				assert.ErrorIs(t, after, admin.ErrNotFound, "the deleted organization still reads")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			f := newFixture(t)
			gf := groupPorts(t, f)

			o := mustCreateOrganization(ctx, t, gf, "Acme "+tag(t), "")
			for i := range tc.deleted {
				u := mustCreateMember(ctx, t, f, i, o.ID)
				require.NoError(t, f.Users().DeleteUser(ctx, u.ID, u.Version))
			}
			for i := range tc.live {
				mustCreateMember(ctx, t, f, tc.deleted+i, o.ID)
			}

			err := gf.Organizations().DeleteOrganization(ctx, o.ID, o.Version)
			got, after := gf.Organizations().GetOrganization(ctx, o.ID)
			if after == nil {
				assert.Equal(t, o.Version, got.Version, "a refused deletion changed the version")
			}

			tc.assert(t, err, after)
		})
	}
}

// runOrganizationVisibleOnLoadCase checks that an organization change reaches
// the next load of its users: a rename, a move to another group, and leaving
// every group.
func runOrganizationVisibleOnLoadCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	ctx := t.Context()
	f := newFixture(t)
	gf := groupPorts(t, f)

	suppliers := mustCreateGroup(ctx, t, gf, "Suppliers "+tag(t))
	surveyors := mustCreateGroup(ctx, t, gf, "Surveyors "+tag(t))
	o := mustCreateOrganization(ctx, t, gf, "Acme "+tag(t), suppliers.ID)
	ada := mustCreateMember(ctx, t, f, 0, o.ID)

	name, moved := "Renamed "+tag(t), surveyors.ID
	updated, previous, err := gf.Organizations().UpdateOrganization(ctx, o.ID, o.Version,
		admin.OrganizationChange{Name: &name, Group: &moved})
	require.NoError(t, err, "reason matched: %s", reasonOf(err))
	assert.Equal(t, surveyors.ID, updated.Group, "the update returns the organization in its new group")
	assert.Equal(t, suppliers.ID, previous.Group, "previous holds the group before the write")
	assert.Equal(t, o.Version, previous.Version, "previous holds the version before the write")
	o = updated

	got := loadOrganization(ctx, t, f, ada.ID)
	require.NotNil(t, got, "the user loads with her organization")
	assert.Equal(t, name, got.Name, "the next load carries the new name")
	require.NotNil(t, got.Group, "the next load carries the new group")
	assert.Equal(t, surveyors.ID, got.Group.ID)

	none := ""
	cleared, _, err := gf.Organizations().UpdateOrganization(ctx, o.ID, o.Version, admin.OrganizationChange{Group: &none})
	require.NoError(t, err, "reason matched: %s", reasonOf(err))
	assert.Empty(t, cleared.Group, "the update returns the organization in no group")
	assert.Equal(t, name, cleared.Name, "an update not naming the name keeps it")
	assert.Equal(t, o.Version+1, cleared.Version, "the update raises the version by one")

	got = loadOrganization(ctx, t, f, ada.ID)
	require.NotNil(t, got, "the user keeps her organization")
	assert.Nil(t, got.Group, "an organization in no group loads with none")
}

// runOrganizationDeleteRaceCase races a deletion of an organization no user
// names against an administrative update assigning a user to it, over
// raceRounds rounds. In every round exactly one succeeds: the deletion, and
// the update is refused as invalid input, or the update, and the deletion is
// refused as still assigned. No live user names a deleted organization.
func runOrganizationDeleteRaceCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	ctx := t.Context()
	f := newFixture(t)
	gf := groupPorts(t, f)

	for round := range raceRounds {
		o := mustCreateOrganization(ctx, t, gf, "Acme "+tag(t)+"-"+strconv.Itoa(round), "")
		ada := mustCreateUser(ctx, t, f, admin.NewUser{Username: username(t, round)})
		ref := &identity.Organization{ID: o.ID}

		errs := together(t, 2, func(i int) error {
			if i == 0 {
				return gf.Organizations().DeleteOrganization(ctx, o.ID, o.Version)
			}

			_, _, err := f.Users().UpdateUser(ctx, ada.ID, ada.Version, admin.UserChange{Organization: &ref}, admin.UsernameRelease{})

			return err
		})
		assertOneWinner(t, round, "assignment", errs[0], errs[1])

		assertNoDanglingMember(ctx, t, f, gf, o.ID, round)

		if t.Failed() {
			return
		}
	}
}

// assertOneWinner checks one round of a deletion racing a write that refers to
// what is deleted (named by write: an assignment, a creation): exactly one
// succeeds. A deletion that won leaves the write invalid input, and a write
// that won leaves the deletion refused as still assigned.
func assertOneWinner(t *testing.T, round int, write string, deleteErr, writeErr error) {
	t.Helper()

	exactlyOne := assert.True(t, (deleteErr == nil) != (writeErr == nil),
		"round %d: exactly one of the deletion and the %s must succeed; deletion: %v (%s), %s: %v (%s)",
		round, write, deleteErr, reasonOf(deleteErr), write, writeErr, reasonOf(writeErr))

	switch {
	case !exactlyOne:
	case deleteErr == nil:
		assert.ErrorIs(t, writeErr, admin.ErrInvalidInput,
			"round %d: a %s naming what was deleted first is invalid input", round, write)
	default:
		assert.ErrorIs(t, deleteErr, admin.ErrStillAssigned,
			"round %d: a deletion after the %s finds the reference", round, write)
	}
}

// assertNoDanglingMember checks that, once the organization is gone, no live
// user names it.
func assertNoDanglingMember(ctx context.Context, t *testing.T, f Fixture, gf GroupFixture, org string, round int) {
	t.Helper()

	_, err := gf.Organizations().GetOrganization(ctx, org)
	if !errors.Is(err, admin.ErrNotFound) {
		require.NoError(t, err, "round %d: the organization must read, or be gone", round)

		return
	}

	users, err := f.Users().ListUsers(ctx, admin.UserQuery{Organization: org, Limit: 10})
	require.NoError(t, err, "round %d", round)
	assert.Empty(t, userIDs(users), "round %d: a live user names the deleted organization", round)
}

// runGroupDeleteRaceCase races a deletion of a group no organization names
// against the creation of an organization naming it, over raceRounds rounds.
// In every round exactly one succeeds: the deletion, and the creation is
// refused as invalid input, or the creation, and the deletion is refused as
// still assigned. No organization names a deleted group.
func runGroupDeleteRaceCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	ctx := t.Context()
	gf := groupPorts(t, newFixture(t))

	for round := range raceRounds {
		g := mustCreateGroup(ctx, t, gf, "Suppliers "+tag(t)+"-"+strconv.Itoa(round))
		org := admin.Organization{ID: newRef(t), Name: "Acme " + tag(t) + "-" + strconv.Itoa(round), Group: g.ID}

		errs := together(t, 2, func(i int) error {
			if i == 0 {
				return gf.Groups().DeleteGroup(ctx, g.ID, g.Version)
			}

			_, err := gf.Organizations().CreateOrganization(ctx, org)

			return err
		})
		assertOneWinner(t, round, "creation", errs[0], errs[1])

		_, err := gf.Groups().GetGroup(ctx, g.ID)
		if errors.Is(err, admin.ErrNotFound) {
			orgs, err := gf.Organizations().ListOrganizations(ctx, admin.OrganizationQuery{Group: g.ID, Limit: 10})
			require.NoError(t, err, "round %d", round)
			assert.Empty(t, orgs, "round %d: an organization names the deleted group", round)
		}

		if t.Failed() {
			return
		}
	}
}
