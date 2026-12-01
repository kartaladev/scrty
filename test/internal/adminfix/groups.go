package adminfix

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store"
	"github.com/kartaladev/scrty/test/storetest"
)

// The group and organization store cases a public conformance suite cannot
// hold: identifiers scrty's stores cannot represent, a deletion inside a
// caller's transaction, and D3's two lock-wait interleavings observed on the
// database. The record rules, references, filters and races run in the
// administration conformance suite (admintest.RunGroupSuite and
// RunOrganizationSuite) instead.

// GroupStore is the ports the group store cases exercise.
type GroupStore interface {
	admin.GroupStore
	admin.OrganizationStore
	admin.UserStore
}

// GroupBackend is one migrated database and the store under test over it.
type GroupBackend struct {
	Store GroupStore
	// Begin opens a caller's transaction at isolation, attached to its Ctx
	// the way the backend attaches one, rolled back at cleanup.
	Begin func(t *testing.T, isolation storetest.Isolation) storetest.CallerTx
	// Raw reaches the database out of band.
	Raw *sql.DB
	// Refused is the backend's isolation refusal.
	Refused error
}

// waitForGroupLockWait blocks until a backend of b's database waits on a lock,
// the point a blocked write has reached.
func waitForGroupLockWait(t *testing.T, b GroupBackend) {
	t.Helper()

	require.Eventually(t, func() bool {
		var n int
		err := b.Raw.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n)

		return err == nil && n > 0
	}, 10*time.Second, 20*time.Millisecond, "the write never blocked on the lock")
}

func newGroupRef(t *testing.T) string {
	t.Helper()

	return string(newID(t))
}

func seedGroup(ctx context.Context, t *testing.T, s GroupStore, name string) admin.Group {
	t.Helper()

	g, err := s.CreateGroup(ctx, admin.Group{ID: newGroupRef(t), Name: name})
	require.NoError(t, err)

	return g
}

func seedOrganization(ctx context.Context, t *testing.T, s GroupStore, name, group string) admin.Organization {
	t.Helper()

	o, err := s.CreateOrganization(ctx, admin.Organization{ID: newGroupRef(t), Name: name, Group: group})
	require.NoError(t, err)

	return o
}

func createMember(ctx context.Context, s GroupStore, t *testing.T, org string) (admin.User, error) {
	t.Helper()

	uid := newGroupRef(t)

	return s.CreateUser(ctx, admin.NewUser{
		ID: identity.UserID(uid), Username: "u-" + uid, Organization: &identity.Organization{ID: org},
	})
}

func seedMember(ctx context.Context, t *testing.T, s GroupStore, org string) admin.User {
	t.Helper()

	u, err := createMember(ctx, s, t, org)
	require.NoError(t, err)

	return u
}

// RunGroupStoreCases runs the backend-specific group and organization store
// cases. newBackend gives each caller a backend of its own; the race cases
// take one per case, so the lock wait each watches for is its own.
func RunGroupStoreCases(t *testing.T, newBackend func(t *testing.T) GroupBackend) {
	t.Helper()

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

// runGroupIdentifierCases checks that every identifier the store cannot
// represent, in an argument, a record, a query or a cursor, is
// admin.ErrInvalidInput, never a storage error or admin.ErrNotFound, and that
// the error does not quote it.
func runGroupIdentifierCases(t *testing.T, b GroupBackend) {
	t.Helper()

	s := b.Store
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
func runGroupIsolationCases(t *testing.T, b GroupBackend) {
	t.Helper()

	s := b.Store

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

			tx := b.Begin(t, storetest.RepeatableRead)
			check, err := tc.delete(t.Context(), tx.Ctx, t)

			// Every row: refused with the isolation error, transaction usable,
			// nothing deleted.
			require.ErrorIs(t, err, b.Refused)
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
func runGroupRaceCases(t *testing.T, newBackend func(t *testing.T) GroupBackend) {
	t.Helper()

	type testCase struct {
		name string
		// first seeds on seedCtx, writes on txCtx, inside the held
		// transaction, and returns the blocked second call, to run on a
		// goroutine.
		first  func(seedCtx, txCtx context.Context, t *testing.T, s GroupStore) (second func(ctx context.Context) error)
		assert func(t *testing.T, s GroupStore, err error)
	}

	cases := []testCase{
		{
			name: "an organization deletion waiting on a user write sees the user",
			first: func(seedCtx, txCtx context.Context, t *testing.T, s GroupStore) func(context.Context) error {
				o := seedOrganization(seedCtx, t, s, "acme", "")
				seedMember(txCtx, t, s, o.ID)

				return func(ctx context.Context) error { return s.DeleteOrganization(ctx, o.ID, o.Version) }
			},
			assert: func(t *testing.T, _ GroupStore, err error) { assert.ErrorIs(t, err, admin.ErrStillAssigned) },
		},
		{
			name: "a group deletion waiting on an organization write sees the organization",
			first: func(seedCtx, txCtx context.Context, t *testing.T, s GroupStore) func(context.Context) error {
				g := seedGroup(seedCtx, t, s, "holding")
				seedOrganization(txCtx, t, s, "acme", g.ID)

				return func(ctx context.Context) error { return s.DeleteGroup(ctx, g.ID, g.Version) }
			},
			assert: func(t *testing.T, _ GroupStore, err error) { assert.ErrorIs(t, err, admin.ErrStillAssigned) },
		},
		{
			name: "a user write waiting on an organization deletion finds no organization",
			first: func(seedCtx, txCtx context.Context, t *testing.T, s GroupStore) func(context.Context) error {
				o := seedOrganization(seedCtx, t, s, "acme", "")
				require.NoError(t, s.DeleteOrganization(txCtx, o.ID, o.Version))

				return func(ctx context.Context) error {
					_, err := createMember(ctx, s, t, o.ID)
					return err
				}
			},
			assert: func(t *testing.T, _ GroupStore, err error) { assert.ErrorIs(t, err, admin.ErrInvalidInput) },
		},
		{
			name: "an organization write waiting on a group deletion finds no group",
			first: func(seedCtx, txCtx context.Context, t *testing.T, s GroupStore) func(context.Context) error {
				g := seedGroup(seedCtx, t, s, "going")
				require.NoError(t, s.DeleteGroup(txCtx, g.ID, g.Version))

				return func(ctx context.Context) error {
					_, err := s.CreateOrganization(ctx, admin.Organization{ID: newGroupRef(t), Name: "late", Group: g.ID})
					return err
				}
			},
			assert: func(t *testing.T, _ GroupStore, err error) { assert.ErrorIs(t, err, admin.ErrInvalidInput) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := newBackend(t)
			tx := b.Begin(t, storetest.ReadCommitted)
			second := tc.first(t.Context(), tx.Ctx, t, b.Store)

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
				tc.assert(t, b.Store, err)
			case <-time.After(10 * time.Second):
				require.FailNow(t, "the second write never returned")
			}
		})
	}
}
