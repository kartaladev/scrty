package pgxstore_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store"
	"github.com/kartaladev/scrty/store/pgxstore"
	"github.com/kartaladev/scrty/test/storetest"
)

// newGroupBackend is the pgx identity store over a migrated database of its
// own, with a way to open a caller's transaction and to see a write blocked on
// a row lock.
func newGroupBackend(t *testing.T) groupBackend {
	t.Helper()

	db := migratedIdentity(t)

	return groupBackend{
		store: newIdentityStore(t, db.Pool),
		begin: func(t *testing.T, isolation storetest.Isolation) storetest.CallerTx {
			t.Helper()

			level := pgx.ReadCommitted
			if isolation == storetest.RepeatableRead {
				level = pgx.RepeatableRead
			}
			tx, err := db.Pool.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: level})
			require.NoError(t, err)
			end := context.WithoutCancel(t.Context())
			t.Cleanup(func() { _ = tx.Rollback(end) })

			return storetest.CallerTx{
				Ctx: pgxstore.WithTx(t.Context(), tx),
				Probe: func() error {
					_, err := tx.Exec(t.Context(), "SELECT 1")
					return err
				},
				Commit:   func() error { return tx.Commit(end) },
				Rollback: func() error { return tx.Rollback(end) },
			}
		},
		raw:     db.DB,
		refused: pgxstore.ErrIsolationTooStrong,
	}
}

// TestAdminGroupStore runs the group and organization store cases against the
// pgx identity store.
func TestAdminGroupStore(t *testing.T) {
	t.Parallel()

	runGroupStoreCases(t, newGroupBackend)
}

// The rest of this file is the backend-neutral part of the group store cases;
// test/sqlstore, test/pgxstore and test/gormstore hold the same text over
// their own backend.

// groupStore is the ports the group store cases exercise.
type groupStore interface {
	admin.GroupStore
	admin.OrganizationStore
	admin.UserStore
}

// groupBackend is one migrated database and the store under test over it.
type groupBackend struct {
	store groupStore
	// begin opens a caller's transaction at isolation, attached to its Ctx
	// the way the backend attaches one, rolled back at cleanup.
	begin func(t *testing.T, isolation storetest.Isolation) storetest.CallerTx
	// raw reaches the database out of band.
	raw *sql.DB
	// refused is the backend's isolation refusal.
	refused error
}

// waitForGroupLockWait blocks until a backend of b's database waits on a lock,
// the point a blocked write has reached.
func waitForGroupLockWait(t *testing.T, b groupBackend) {
	t.Helper()

	require.Eventually(t, func() bool {
		var n int
		err := b.raw.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n)

		return err == nil && n > 0
	}, 10*time.Second, 20*time.Millisecond, "the write never blocked on the lock")
}

func newGroupRef(t *testing.T) string {
	t.Helper()

	v, err := seedIDs.NewID()
	require.NoError(t, err)

	return v.String()
}

func seedGroup(ctx context.Context, t *testing.T, s groupStore, name string) admin.Group {
	t.Helper()

	g, err := s.CreateGroup(ctx, admin.Group{ID: newGroupRef(t), Name: name})
	require.NoError(t, err)

	return g
}

func seedOrganization(ctx context.Context, t *testing.T, s groupStore, name, group string) admin.Organization {
	t.Helper()

	o, err := s.CreateOrganization(ctx, admin.Organization{ID: newGroupRef(t), Name: name, Group: group})
	require.NoError(t, err)

	return o
}

func createMember(ctx context.Context, s groupStore, t *testing.T, org string) (admin.User, error) {
	t.Helper()

	uid := newGroupRef(t)

	return s.CreateUser(ctx, admin.NewUser{
		ID: identity.UserID(uid), Username: "u-" + uid, Organization: &identity.Organization{ID: org},
	})
}

func seedMember(ctx context.Context, t *testing.T, s groupStore, org string) admin.User {
	t.Helper()

	u, err := createMember(ctx, s, t, org)
	require.NoError(t, err)

	return u
}

func userIDs(users []admin.User) []identity.UserID {
	ids := make([]identity.UserID, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}

	return ids
}

func runGroupStoreCases(t *testing.T, newBackend func(t *testing.T) groupBackend) {
	t.Helper()

	t.Run("records", func(t *testing.T) {
		t.Parallel()
		runGroupRecordCases(t, newBackend(t))
	})
	t.Run("unrepresentable identifiers", func(t *testing.T) {
		t.Parallel()
		runGroupIdentifierCases(t, newBackend(t))
	})
	t.Run("caller isolation", func(t *testing.T) {
		t.Parallel()
		runGroupIsolationCases(t, newBackend(t))
	})
	t.Run("races", func(t *testing.T) {
		t.Parallel()
		runGroupRaceCases(t, newBackend)
	})
}

// runGroupRecordCases checks the writes, reads, refusals and filters of both
// ports, each case on records of its own in one shared database.
func runGroupRecordCases(t *testing.T, b groupBackend) {
	t.Helper()

	s := b.store

	type testCase struct {
		name string
		// act runs the call under test on records it seeds itself.
		act func(ctx context.Context, t *testing.T) error
		// assert checks act's error. The state checks a case needs are in act.
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "a group an organization names is not deleted",
			act: func(ctx context.Context, t *testing.T) error {
				g := seedGroup(ctx, t, s, "referenced")
				seedOrganization(ctx, t, s, "member", g.ID)

				err := s.DeleteGroup(ctx, g.ID, g.Version)

				got, getErr := s.GetGroup(ctx, g.ID)
				require.NoError(t, getErr, "the refused deletion removed the group")
				assert.Equal(t, g.Version, got.Version, "the refused deletion changed the version")

				return err
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrStillAssigned) },
		},
		{
			name: "an organization a live user names is not deleted",
			act: func(ctx context.Context, t *testing.T) error {
				o := seedOrganization(ctx, t, s, "referenced", "")
				seedMember(ctx, t, s, o.ID)

				err := s.DeleteOrganization(ctx, o.ID, o.Version)

				_, getErr := s.GetOrganization(ctx, o.ID)
				require.NoError(t, getErr, "the refused deletion removed the organization")

				return err
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrStillAssigned) },
		},
		{
			name: "an organization only a deleted user names is deleted",
			act: func(ctx context.Context, t *testing.T) error {
				o := seedOrganization(ctx, t, s, "left behind", "")
				u := seedMember(ctx, t, s, o.ID)
				require.NoError(t, s.DeleteUser(ctx, u.ID, u.Version))

				if err := s.DeleteOrganization(ctx, o.ID, o.Version); err != nil {
					return err
				}
				_, err := s.GetOrganization(ctx, o.ID)
				assert.ErrorIs(t, err, admin.ErrNotFound, "the deleted organization is still there")

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "a group no organization names is deleted",
			act: func(ctx context.Context, t *testing.T) error {
				g := seedGroup(ctx, t, s, "unreferenced")
				if err := s.DeleteGroup(ctx, g.ID, g.Version); err != nil {
					return err
				}
				_, err := s.GetGroup(ctx, g.ID)
				assert.ErrorIs(t, err, admin.ErrNotFound, "the deleted group is still there")

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "an organization created in an unknown group is refused",
			act: func(ctx context.Context, t *testing.T) error {
				id := newGroupRef(t)
				_, err := s.CreateOrganization(ctx, admin.Organization{ID: id, Name: "orphan", Group: newGroupRef(t)})

				_, getErr := s.GetOrganization(ctx, id)
				assert.ErrorIs(t, getErr, admin.ErrNotFound, "the refused creation stored the organization")

				return err
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrInvalidInput) },
		},
		{
			name: "an organization moved to an unknown group is refused",
			act: func(ctx context.Context, t *testing.T) error {
				g := seedGroup(ctx, t, s, "home")
				o := seedOrganization(ctx, t, s, "mover", g.ID)
				ghost := newGroupRef(t)
				_, _, err := s.UpdateOrganization(ctx, o.ID, o.Version, admin.OrganizationChange{Group: &ghost})

				got, getErr := s.GetOrganization(ctx, o.ID)
				require.NoError(t, getErr)
				assert.Equal(t, o, got, "the refused update changed the organization")

				return err
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrInvalidInput) },
		},
		{
			name: "a stale version updates and deletes nothing",
			act: func(ctx context.Context, t *testing.T) error {
				g := seedGroup(ctx, t, s, "stale")
				name := "renamed"
				_, _, updErr := s.UpdateGroup(ctx, g.ID, g.Version+1, admin.GroupChange{Name: &name})
				require.ErrorIs(t, updErr, admin.ErrStaleUpdate)

				o := seedOrganization(ctx, t, s, "stale", "")
				_, _, updErr = s.UpdateOrganization(ctx, o.ID, o.Version+1, admin.OrganizationChange{Name: &name})
				require.ErrorIs(t, updErr, admin.ErrStaleUpdate)
				require.ErrorIs(t, s.DeleteOrganization(ctx, o.ID, o.Version+1), admin.ErrStaleUpdate)

				return s.DeleteGroup(ctx, g.ID, g.Version+1)
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrStaleUpdate) },
		},
		{
			name: "an unknown identifier is not found",
			act: func(ctx context.Context, t *testing.T) error {
				ghost := newGroupRef(t)
				_, err := s.GetGroup(ctx, ghost)
				require.ErrorIs(t, err, admin.ErrNotFound)
				_, err = s.GetOrganization(ctx, ghost)
				require.ErrorIs(t, err, admin.ErrNotFound)
				name := "x"
				_, _, err = s.UpdateGroup(ctx, ghost, 1, admin.GroupChange{Name: &name})
				require.ErrorIs(t, err, admin.ErrNotFound)
				_, _, err = s.UpdateOrganization(ctx, ghost, 1, admin.OrganizationChange{Name: &name})
				require.ErrorIs(t, err, admin.ErrNotFound)
				require.ErrorIs(t, s.DeleteGroup(ctx, ghost, 1), admin.ErrNotFound)

				return s.DeleteOrganization(ctx, ghost, 1)
			},
			assert: func(t *testing.T, err error) { assert.ErrorIs(t, err, admin.ErrNotFound) },
		},
		{
			name: "a taken identifier is refused naming the identifier",
			act: func(ctx context.Context, t *testing.T) error {
				g := seedGroup(ctx, t, s, "first")
				_, err := s.CreateGroup(ctx, admin.Group{ID: g.ID, Name: "second"})
				var exists admin.AlreadyExistsError
				require.ErrorAs(t, err, &exists)
				assert.Equal(t, admin.FieldID, exists.Field)

				o := seedOrganization(ctx, t, s, "first", "")
				_, err = s.CreateOrganization(ctx, admin.Organization{ID: o.ID, Name: "second"})

				return err
			},
			assert: func(t *testing.T, err error) {
				var exists admin.AlreadyExistsError
				require.ErrorAs(t, err, &exists)
				assert.Equal(t, admin.FieldID, exists.Field)
			},
		},
		{
			name: "an update returns the record before and after, and re-sent values still write",
			act: func(ctx context.Context, t *testing.T) error {
				g := seedGroup(ctx, t, s, "before")
				name, internal := "after", true
				updated, previous, err := s.UpdateGroup(ctx, g.ID, g.Version,
					admin.GroupChange{Name: &name, Internal: &internal})
				require.NoError(t, err)
				assert.Equal(t, g, previous)
				assert.Equal(t, "after", updated.Name)
				assert.True(t, updated.Internal)
				assert.Equal(t, g.Version+1, updated.Version)

				again, previous, err := s.UpdateGroup(ctx, g.ID, updated.Version, admin.GroupChange{Name: &name})
				require.NoError(t, err)
				assert.Equal(t, updated, previous)
				assert.Equal(t, updated.Version+1, again.Version, "re-sent values did not raise the version")

				other := seedGroup(ctx, t, s, "other")
				o := seedOrganization(ctx, t, s, "org", g.ID)
				target := other.ID
				moved, previousOrg, err := s.UpdateOrganization(ctx, o.ID, o.Version,
					admin.OrganizationChange{Group: &target})
				require.NoError(t, err)
				assert.Equal(t, o, previousOrg)
				assert.Equal(t, other.ID, moved.Group)
				assert.Equal(t, o.Name, moved.Name)

				none := ""
				cleared, _, err := s.UpdateOrganization(ctx, o.ID, moved.Version, admin.OrganizationChange{Group: &none})
				require.NoError(t, err)
				assert.Empty(t, cleared.Group)
				assert.Equal(t, moved.Version+1, cleared.Version)

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "lists match the name literally, in name order, continued after the cursor",
			act: func(ctx context.Context, t *testing.T) error {
				tag := newGroupRef(t)[:8]
				b2 := seedGroup(ctx, t, s, "B%_"+tag)
				a := seedGroup(ctx, t, s, "a%_"+tag)
				seedGroup(ctx, t, s, "c"+tag) // no literal "%_"
				groups, err := s.ListGroups(ctx, admin.GroupQuery{Search: "%_" + tag, Limit: 10})
				require.NoError(t, err)
				require.Len(t, groups, 2)
				assert.Equal(t, []string{a.ID, b2.ID}, []string{groups[0].ID, groups[1].ID})

				rest, err := s.ListGroups(ctx, admin.GroupQuery{
					Search: "%_" + tag, AfterName: groups[0].Name, AfterID: groups[0].ID, Limit: 10,
				})
				require.NoError(t, err)
				require.Len(t, rest, 1)
				assert.Equal(t, b2.ID, rest[0].ID)

				o1 := seedOrganization(ctx, t, s, "Y"+tag, a.ID)
				o2 := seedOrganization(ctx, t, s, "x"+tag, a.ID)
				seedOrganization(ctx, t, s, "z"+tag, b2.ID)
				orgs, err := s.ListOrganizations(ctx, admin.OrganizationQuery{Search: tag, Group: a.ID, Limit: 1})
				require.NoError(t, err)
				require.Len(t, orgs, 1)
				assert.Equal(t, o2.ID, orgs[0].ID)
				orgs, err = s.ListOrganizations(ctx, admin.OrganizationQuery{
					Search: tag, Group: a.ID, AfterName: orgs[0].Name, AfterID: orgs[0].ID, Limit: 5,
				})
				require.NoError(t, err)
				require.Len(t, orgs, 1)
				assert.Equal(t, o1.ID, orgs[0].ID)

				orgs, err = s.ListOrganizations(ctx, admin.OrganizationQuery{Group: newGroupRef(t), Limit: 5})
				require.NoError(t, err)
				assert.Empty(t, orgs, "an unknown group lists organizations")

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
		{
			name: "users are listed and counted by organization and by group",
			act: func(ctx context.Context, t *testing.T) error {
				g := seedGroup(ctx, t, s, "g")
				in := seedOrganization(ctx, t, s, "in", g.ID)
				out := seedOrganization(ctx, t, s, "out", "")
				u1 := seedMember(ctx, t, s, in.ID)
				seedMember(ctx, t, s, out.ID)
				gone := seedMember(ctx, t, s, in.ID)
				require.NoError(t, s.DeleteUser(ctx, gone.ID, gone.Version))

				for _, q := range []admin.UserQuery{
					{Organization: in.ID}, {Group: g.ID}, {Organization: in.ID, Group: g.ID},
				} {
					q.Limit = 10
					users, err := s.ListUsers(ctx, q)
					require.NoError(t, err)
					assert.Equal(t, []identity.UserID{u1.ID}, userIDs(users), "query %+v", q)
					n, err := s.CountUsers(ctx, q)
					require.NoError(t, err)
					assert.Equal(t, int64(1), n, "query %+v", q)
				}

				for _, q := range []admin.UserQuery{
					{Organization: out.ID, Group: g.ID}, {Organization: newGroupRef(t)}, {Group: newGroupRef(t)},
				} {
					q.Limit = 10
					users, err := s.ListUsers(ctx, q)
					require.NoError(t, err)
					assert.Empty(t, users, "query %+v", q)
					n, err := s.CountUsers(ctx, q)
					require.NoError(t, err)
					assert.Zero(t, n, "query %+v", q)
				}

				return nil
			},
			assert: func(t *testing.T, err error) { assert.NoError(t, err) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.act(t.Context(), t))
		})
	}
}

// runGroupIdentifierCases checks that every identifier the store cannot
// represent, in an argument, a record, a query or a cursor, is
// admin.ErrInvalidInput, never a storage error or admin.ErrNotFound, and that
// the error does not quote it.
func runGroupIdentifierCases(t *testing.T, b groupBackend) {
	t.Helper()

	s := b.store
	const bad = "not-a-uuid"
	upper := "0190F1A2-B3C4-7D5E-8F60-718293A4B5C6" // a UUID, not in canonical lowercase
	g := seedGroup(t.Context(), t, s, "valid")
	o := seedOrganization(t.Context(), t, s, "valid", "")
	name := "n"
	badRef := bad

	type testCase struct {
		name string
		call func(ctx context.Context) error
	}

	cases := []testCase{
		{"get group", func(ctx context.Context) error { _, err := s.GetGroup(ctx, bad); return err }},
		{"create group", func(ctx context.Context) error {
			_, err := s.CreateGroup(ctx, admin.Group{ID: bad, Name: "n"})
			return err
		}},
		{"create group, upper case", func(ctx context.Context) error {
			_, err := s.CreateGroup(ctx, admin.Group{ID: upper, Name: "n"})
			return err
		}},
		{"update group", func(ctx context.Context) error {
			_, _, err := s.UpdateGroup(ctx, bad, 1, admin.GroupChange{Name: &name})
			return err
		}},
		{"delete group", func(ctx context.Context) error { return s.DeleteGroup(ctx, bad, 1) }},
		{"list groups after", func(ctx context.Context) error {
			_, err := s.ListGroups(ctx, admin.GroupQuery{AfterName: "n", AfterID: bad, Limit: 1})
			return err
		}},
		{"get organization", func(ctx context.Context) error { _, err := s.GetOrganization(ctx, bad); return err }},
		{"create organization", func(ctx context.Context) error {
			_, err := s.CreateOrganization(ctx, admin.Organization{ID: bad, Name: "n"})
			return err
		}},
		{"create organization in a group", func(ctx context.Context) error {
			_, err := s.CreateOrganization(ctx, admin.Organization{ID: newGroupRef(t), Name: "n", Group: bad})
			return err
		}},
		{"update organization", func(ctx context.Context) error {
			_, _, err := s.UpdateOrganization(ctx, bad, 1, admin.OrganizationChange{Name: &name})
			return err
		}},
		{"move organization", func(ctx context.Context) error {
			_, _, err := s.UpdateOrganization(ctx, o.ID, o.Version, admin.OrganizationChange{Group: &badRef})
			return err
		}},
		{"delete organization", func(ctx context.Context) error { return s.DeleteOrganization(ctx, bad, 1) }},
		{"list organizations of a group", func(ctx context.Context) error {
			_, err := s.ListOrganizations(ctx, admin.OrganizationQuery{Group: bad, Limit: 1})
			return err
		}},
		{"list organizations after", func(ctx context.Context) error {
			_, err := s.ListOrganizations(ctx, admin.OrganizationQuery{AfterName: "n", AfterID: bad, Limit: 1})
			return err
		}},
		{"list users of an organization", func(ctx context.Context) error {
			_, err := s.ListUsers(ctx, admin.UserQuery{Organization: bad, Limit: 1})
			return err
		}},
		{"list users of a group", func(ctx context.Context) error {
			_, err := s.ListUsers(ctx, admin.UserQuery{Group: bad, Limit: 1})
			return err
		}},
		{"count users of an organization", func(ctx context.Context) error {
			_, err := s.CountUsers(ctx, admin.UserQuery{Organization: bad})
			return err
		}},
		{"count users of a group", func(ctx context.Context) error {
			_, err := s.CountUsers(ctx, admin.UserQuery{Group: g.ID + "x"})
			return err
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := tc.call(t.Context())

			// Every row: invalid input, not a lookup miss, quoting nothing.
			require.ErrorIs(t, err, admin.ErrInvalidInput)
			assert.NotErrorIs(t, err, admin.ErrNotFound)
			assert.NotContains(t, err.Error(), bad)
			assert.NotContains(t, err.Error(), upper)
		})
	}
}

// runGroupIsolationCases checks that a deletion inside a caller's REPEATABLE
// READ transaction is refused with the backend's isolation error, deletes
// nothing and leaves the transaction usable: under that snapshot the
// reference check could not see a reference committed while it waited.
func runGroupIsolationCases(t *testing.T, b groupBackend) {
	t.Helper()

	s := b.store

	type testCase struct {
		name string
		// delete seeds on seedCtx and deletes on txCtx, the caller's
		// transaction; check runs after the commit.
		delete func(seedCtx, txCtx context.Context, t *testing.T) (check func(ctx context.Context, t *testing.T), err error)
	}

	cases := []testCase{
		{
			name: "group",
			delete: func(seedCtx, txCtx context.Context, t *testing.T) (func(context.Context, *testing.T), error) {
				g := seedGroup(seedCtx, t, s, "kept")
				err := s.DeleteGroup(txCtx, g.ID, g.Version)

				return func(ctx context.Context, t *testing.T) {
					_, err := s.GetGroup(ctx, g.ID)
					assert.NoError(t, err, "the refused deletion removed the group")
				}, err
			},
		},
		{
			name: "organization",
			delete: func(seedCtx, txCtx context.Context, t *testing.T) (func(context.Context, *testing.T), error) {
				o := seedOrganization(seedCtx, t, s, "kept", "")
				err := s.DeleteOrganization(txCtx, o.ID, o.Version)

				return func(ctx context.Context, t *testing.T) {
					_, err := s.GetOrganization(ctx, o.ID)
					assert.NoError(t, err, "the refused deletion removed the organization")
				}, err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tx := b.begin(t, storetest.RepeatableRead)
			check, err := tc.delete(t.Context(), tx.Ctx, t)

			// Every row: refused with the isolation error, transaction usable,
			// nothing deleted.
			require.ErrorIs(t, err, b.refused)
			require.ErrorIs(t, err, store.ErrIsolationTooStrong)
			assert.Contains(t, err.Error(), "repeatable read")
			require.NoError(t, tx.Probe(), "the caller's transaction is not usable after the refusal")
			require.NoError(t, tx.Commit())
			check(t.Context(), t)
		})
	}
}

// runGroupRaceCases checks D3's two interleavings on a real database: a
// deletion that waits on a referencing write's FOR KEY SHARE sees the
// reference once it is granted, and a referencing write that waits on a
// deletion finds the row gone. The first write runs in a caller's READ
// COMMITTED transaction held open until the second is seen waiting on it.
// Each case has a database of its own, so the lock wait it watches for is its
// own.
func runGroupRaceCases(t *testing.T, newBackend func(t *testing.T) groupBackend) {
	t.Helper()

	type testCase struct {
		name string
		// first seeds on seedCtx, writes on txCtx, inside the held
		// transaction, and returns the blocked second call, to run on a
		// goroutine.
		first  func(seedCtx, txCtx context.Context, t *testing.T, s groupStore) (second func(ctx context.Context) error)
		assert func(t *testing.T, s groupStore, err error)
	}

	cases := []testCase{
		{
			name: "an organization deletion waiting on a user write sees the user",
			first: func(seedCtx, txCtx context.Context, t *testing.T, s groupStore) func(context.Context) error {
				o := seedOrganization(seedCtx, t, s, "acme", "")
				seedMember(txCtx, t, s, o.ID)

				return func(ctx context.Context) error { return s.DeleteOrganization(ctx, o.ID, o.Version) }
			},
			assert: func(t *testing.T, _ groupStore, err error) { assert.ErrorIs(t, err, admin.ErrStillAssigned) },
		},
		{
			name: "a group deletion waiting on an organization write sees the organization",
			first: func(seedCtx, txCtx context.Context, t *testing.T, s groupStore) func(context.Context) error {
				g := seedGroup(seedCtx, t, s, "holding")
				seedOrganization(txCtx, t, s, "acme", g.ID)

				return func(ctx context.Context) error { return s.DeleteGroup(ctx, g.ID, g.Version) }
			},
			assert: func(t *testing.T, _ groupStore, err error) { assert.ErrorIs(t, err, admin.ErrStillAssigned) },
		},
		{
			name: "a user write waiting on an organization deletion finds no organization",
			first: func(seedCtx, txCtx context.Context, t *testing.T, s groupStore) func(context.Context) error {
				o := seedOrganization(seedCtx, t, s, "acme", "")
				require.NoError(t, s.DeleteOrganization(txCtx, o.ID, o.Version))

				return func(ctx context.Context) error {
					_, err := createMember(ctx, s, t, o.ID)
					return err
				}
			},
			assert: func(t *testing.T, _ groupStore, err error) { assert.ErrorIs(t, err, admin.ErrInvalidInput) },
		},
		{
			name: "an organization write waiting on a group deletion finds no group",
			first: func(seedCtx, txCtx context.Context, t *testing.T, s groupStore) func(context.Context) error {
				g := seedGroup(seedCtx, t, s, "going")
				require.NoError(t, s.DeleteGroup(txCtx, g.ID, g.Version))

				return func(ctx context.Context) error {
					_, err := s.CreateOrganization(ctx, admin.Organization{ID: newGroupRef(t), Name: "late", Group: g.ID})
					return err
				}
			},
			assert: func(t *testing.T, _ groupStore, err error) { assert.ErrorIs(t, err, admin.ErrInvalidInput) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := newBackend(t)
			tx := b.begin(t, storetest.ReadCommitted)
			second := tc.first(t.Context(), tx.Ctx, t, b.store)

			done := make(chan error, 1)
			go func() { done <- second(t.Context()) }()

			waitForGroupLockWait(t, b)
			select {
			case err := <-done:
				require.Failf(t, "the second write did not wait", "it returned %v", err)
			default:
			}
			require.NoError(t, tx.Commit())

			select {
			case err := <-done:
				tc.assert(t, b.store, err)
			case <-time.After(10 * time.Second):
				require.FailNow(t, "the second write never returned")
			}
		})
	}
}
