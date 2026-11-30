package gormstore_test

import (
	"context"
	"database/sql"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gormdb "gorm.io/gorm"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/store/gormstore"
)

// emptyRowsPool is a consumer's connection that answers every statement whose
// text equals query with no row at all, as a handle that is not running the
// store's statement would, and counts how many it answered so.
type emptyRowsPool struct {
	gormdb.ConnPool

	query string
	hits  atomic.Int32
}

func (p *emptyRowsPool) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if query == p.query {
		p.hits.Add(1)

		return p.ConnPool.QueryContext(ctx, `SELECT true WHERE false`)
	}

	return p.ConnPool.QueryContext(ctx, query, args...)
}

// TestIdentityStore_IdentifierCheckWithoutRow pins that a uniqueness or
// reservation check whose boolean query returns no row, which its EXISTS
// statement never does, refuses the write rather than reading the silence as
// "not taken": nothing is written, and the error names no identifier. Every
// check behaves alike, on the administration writes and on provisioning.
func TestIdentityStore_IdentifierCheckWithoutRow(t *testing.T) {
	t.Parallel()

	const secret = "norow-secret-name"

	type testCase struct {
		name  string
		query string
		// call makes the write under test through s, with existing the
		// username of a user stored before the check was silenced.
		call func(ctx context.Context, t *testing.T, s *gormstore.IdentityStore, existing admin.User) error
		// username is the one the write names, whose user rows must stay none.
		username string
	}

	create := func(ctx context.Context, t *testing.T, s *gormstore.IdentityStore, _ admin.User) error {
		t.Helper()

		uid, err := seedIDs.NewID()
		require.NoError(t, err)
		_, err = s.CreateUser(ctx, admin.NewUser{ID: identity.UserID(uid.String()), Username: secret, Email: secret + "@example.com"})

		return err
	}
	rename := func(ctx context.Context, t *testing.T, s *gormstore.IdentityStore, u admin.User) error {
		t.Helper()

		name := secret
		_, _, err := s.UpdateUser(ctx, u.ID, u.Version, admin.UserChange{Username: &name}, admin.UsernameRelease{})

		return err
	}
	provision := func(ctx context.Context, _ *testing.T, s *gormstore.IdentityStore, _ admin.User) error {
		_, err := s.Provision(ctx, secret)

		return err
	}

	cases := []testCase{
		{name: "a creation whose reservation check returns no row", query: pgschema.UsernameReserved,
			call: create, username: secret},
		{name: "a creation whose username check returns no row", query: pgschema.UsernameTaken,
			call: create, username: secret},
		{name: "a creation whose email check returns no row", query: pgschema.EmailHeldByLiveUser,
			call: create, username: secret},
		{name: "a rename whose reservation check returns no row", query: pgschema.UsernameReserved,
			call: rename, username: secret},
		{name: "a rename whose username check returns no row", query: pgschema.UsernameTaken,
			call: rename, username: secret},
		{name: "a provisioning whose reservation check returns no row", query: pgschema.UsernameReserved,
			call: provision, username: secret},
		{name: "a provisioning whose email check returns no row", query: pgschema.EmailHeldByLiveUser,
			call: provision, username: secret},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			d := migratedIdentityDB(t)
			existing := newAdminUser(ctx, t, newIdentityStore(t, d.db), "existing-"+t.Name()+"@example.com")

			tx := beginGorm(ctx, t, d.db)
			pool := &emptyRowsPool{ConnPool: tx.Statement.ConnPool, query: tc.query}
			h := overPool(ctx, tx, pool)
			s := newIdentityStore(t, d.db, gormstore.WithTxResolver(
				func(context.Context) (*gormdb.DB, bool) { return h, true }))

			err := tc.call(ctx, t, s, existing)

			require.Positive(t, pool.hits.Load(), "the write never ran the check the case silences")
			require.Error(t, err, "a check that returned no row must refuse the write")
			assert.NotContains(t, err.Error(), secret, "error text never contains an identifier")

			require.NoError(t, tx.Commit().Error)
			assert.Zero(t, userRowCount(ctx, t, d.conn.DB, tc.username), "a refused write must write nothing")

			again := loaded(ctx, t, newIdentityStore(t, d.db), existing.ID)
			assert.Equal(t, existing.Username, again.Username, "a refused rename must change nothing")
		})
	}
}

// loaded returns the stored user with id.
func loaded(ctx context.Context, t *testing.T, s *gormstore.IdentityStore, uid identity.UserID) admin.User {
	t.Helper()

	u, err := s.GetUser(ctx, uid)
	require.NoError(t, err)

	return u
}

// TestIdentityStore_DeleteRoleHeldCheckWithoutRow pins that the check for a
// live holder of a role, when it returns no row, refuses an unforced delete
// rather than reading the silence as "held by nobody": the role stays, with
// its assignment, and the error names no role.
// It has one case of its own shape, so it is not folded into the table above.
func TestIdentityStore_DeleteRoleHeldCheckWithoutRow(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	d := migratedIdentityDB(t)
	plain := newIdentityStore(t, d.db)

	const roleName = "norow-held-role"

	role, err := plain.CreateRole(ctx, admin.Role{Name: roleName})
	require.NoError(t, err)

	user := newAdminUser(ctx, t, plain, "holder@example.com")
	_, err = plain.AddAssignment(ctx, user.ID, user.Version, admin.Assignment{Role: role.Name, Primary: true})
	require.NoError(t, err)

	tx := beginGorm(ctx, t, d.db)
	pool := &emptyRowsPool{ConnPool: tx.Statement.ConnPool, query: pgschema.RoleHeldByLiveUser}
	s := newIdentityStore(t, d.db, gormstore.WithTxResolver(
		func(context.Context) (*gormdb.DB, bool) { return overPool(ctx, tx, pool), true }))

	err = s.DeleteRole(ctx, role.Name, role.Version, false)

	require.Positive(t, pool.hits.Load(), "the delete never ran the check the case silences")
	require.Error(t, err, "a check that returned no row must refuse the delete")
	assert.NotContains(t, err.Error(), roleName, "error text never contains an identifier")

	require.NoError(t, tx.Commit().Error)

	got, err := plain.GetRole(ctx, role.Name)
	require.NoError(t, err, "a refused delete must leave the role")
	assert.Equal(t, role.Name, got.Name)
}
