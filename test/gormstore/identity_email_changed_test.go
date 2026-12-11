package gormstore_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store/gormstore"
	"github.com/kartaladev/scrty/test/internal/storefix"
)

// TestIdentityStore_EmailChangedAt pins how the gorm identity store records and
// returns the time a user's email last changed by more than letter case: every
// load path returns it, the identity port (which discards an email it is
// given) never moves it, and an import or an administrative write stamps the
// store clock's time exactly when the email changes beyond letter case.
func TestIdentityStore_EmailChangedAt(t *testing.T) {
	t.Parallel()

	world := migratedIdentityDB(t)

	first := time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	second := first.Add(48 * time.Hour)

	// stored reads the user's email_changed_at straight from the table; the
	// zero time is NULL.
	stored := func(t *testing.T, ctx context.Context, db *sql.DB, uid string) time.Time {
		t.Helper()

		var at sql.NullTime
		require.NoError(t, db.QueryRowContext(ctx, `SELECT email_changed_at FROM scrty_users WHERE id = $1`, uid).Scan(&at))

		return at.Time
	}

	// seed gives the identity port's user a verified email and a recorded
	// change time with raw SQL, the one way to write both outside the
	// administration services.
	seed := func(t *testing.T, ctx context.Context, db *sql.DB, uid, addr string, changed any) {
		t.Helper()

		_, err := db.ExecContext(ctx, `UPDATE scrty_users SET email = $2, email_verified_at = $3, email_changed_at = $4
			WHERE id = $1`, uid, addr, first, changed)
		require.NoError(t, err)
	}

	// imported is a minimal import payload for the case's own user.
	imported := func(name, addr string) admin.ImportedUser {
		in := admin.ImportedUser{
			ID: identity.UserID(freshID(t)), Username: name, Name: name, Email: addr, Active: true,
		}
		if addr != "" {
			in.EmailVerifiedAt = first
		}

		return in
	}

	type testCase struct {
		name string
		// ctx modifies the context the case's assert receives; nil means the
		// test's own. A case that cancels it keeps t.Context() for set-up and
		// for reading the table back.
		ctx    func(ctx context.Context) context.Context
		assert func(t *testing.T, ctx context.Context, name string)
	}

	cases := []testCase{
		{
			name: "every load path returns the stored time",
			assert: func(t *testing.T, ctx context.Context, name string) {
				s := newIdentityStore(t, world.db)
				d, err := s.Provision(ctx, name)
				require.NoError(t, err)
				seed(t, ctx, world.conn.DB, string(d.ID), name+"@example.com", second)

				byName, err := s.LoadByUsername(ctx, name)
				require.NoError(t, err)
				byID, err := s.LoadByUserID(ctx, d.ID)
				require.NoError(t, err)
				byEmail, err := s.LoadByEmail(ctx, strings.ToUpper(name)+"@example.com")
				require.NoError(t, err)
				updated, err := s.Update(ctx, name, identity.WithUserName("Renamed"))
				require.NoError(t, err)

				for path, got := range map[string]*identity.Details{
					"LoadByUsername": byName, "LoadByUserID": byID, "LoadByEmail": byEmail, "Update": updated,
				} {
					assert.True(t, second.Equal(got.EmailChangedAt), "%s: want %v, got %v", path, second, got.EmailChangedAt)
				}
				assert.True(t, second.Equal(stored(t, ctx, world.conn.DB, string(d.ID))), "an update that names no email leaves the column")
			},
		},
		{
			name: "a user with no recorded change loads as unknown on every path",
			assert: func(t *testing.T, ctx context.Context, name string) {
				s := newIdentityStore(t, world.db)
				d, err := s.Provision(ctx, name)
				require.NoError(t, err)
				seed(t, ctx, world.conn.DB, string(d.ID), name+"@example.com", nil)

				byName, err := s.LoadByUsername(ctx, name)
				require.NoError(t, err)
				byEmail, err := s.LoadByEmail(ctx, name+"@example.com")
				require.NoError(t, err)

				assert.True(t, byName.EmailChangedAt.IsZero(), "a NULL column reads as unknown, never as a recent change")
				assert.True(t, byEmail.EmailChangedAt.IsZero())
			},
		},
		{
			name: "provisioning with an email discards it and records no change",
			assert: func(t *testing.T, ctx context.Context, name string) {
				s := newIdentityStore(t, world.db, gormstore.WithClock(storefix.NewClock(first)))
				d, err := s.Provision(ctx, name, identity.WithUserEmail(name+"@example.com"))
				require.NoError(t, err)

				assert.Empty(t, d.Email, "the identity port discards an email it is given")
				assert.True(t, d.EmailChangedAt.IsZero())
				assert.True(t, stored(t, ctx, world.conn.DB, string(d.ID)).IsZero(), "a create leaves the column NULL")
			},
		},
		{
			name: "an identity-port update naming a different email discards it and leaves the time as it was",
			assert: func(t *testing.T, ctx context.Context, name string) {
				s := newIdentityStore(t, world.db, gormstore.WithClock(storefix.NewClock(second)))
				d, err := s.Provision(ctx, name)
				require.NoError(t, err)
				seed(t, ctx, world.conn.DB, string(d.ID), name+"@example.com", first)

				got, err := s.Update(ctx, name, identity.WithUserEmail("other-"+name+"@example.com"))
				require.NoError(t, err)

				assert.Equal(t, name+"@example.com", got.Email, "the identity port never writes the email")
				assert.True(t, first.Equal(got.EmailChangedAt), "no change happened, so no change is stamped; got %v", got.EmailChangedAt)
				assert.True(t, first.Equal(stored(t, ctx, world.conn.DB, string(d.ID))))
			},
		},
		{
			name: "an import that creates the user leaves the column NULL",
			assert: func(t *testing.T, ctx context.Context, name string) {
				s := newIdentityStore(t, world.db, gormstore.WithClock(storefix.NewClock(first)))
				in := imported(name, name+"@example.com")

				out, err := s.ImportUser(ctx, in, admin.UsernameRelease{})
				require.NoError(t, err)
				require.Equal(t, admin.ImportCreated, out.Outcome)

				assert.True(t, stored(t, ctx, world.conn.DB, string(in.ID)).IsZero())
			},
		},
		{
			name: "an import that changes the email stamps the store clock's time, and a case-only or re-sent one does not move it",
			assert: func(t *testing.T, ctx context.Context, name string) {
				in := imported(name, name+"@example.com")
				_, err := newIdentityStore(t, world.db, gormstore.WithClock(storefix.NewClock(first))).
					ImportUser(ctx, in, admin.UsernameRelease{})
				require.NoError(t, err)

				at := func(when time.Time, change func(*admin.ImportedUser)) {
					t.Helper()

					next := in
					change(&next)
					_, err := newIdentityStore(t, world.db, gormstore.WithClock(storefix.NewClock(when))).
						ImportUser(ctx, next, admin.UsernameRelease{})
					require.NoError(t, err)
					in = next
				}

				at(second, func(u *admin.ImportedUser) { u.Email = "new-" + name + "@example.com" })
				assert.True(t, second.Equal(stored(t, ctx, world.conn.DB, string(in.ID))), "a different email stamps the store clock")

				third := second.Add(time.Hour)
				at(third, func(u *admin.ImportedUser) { u.Email = strings.ToUpper(u.Email) })
				assert.True(t, second.Equal(stored(t, ctx, world.conn.DB, string(in.ID))), "a letter-case-only change leaves the time")

				at(third, func(u *admin.ImportedUser) { u.Name = "Renamed" })
				assert.True(t, second.Equal(stored(t, ctx, world.conn.DB, string(in.ID))), "a change of another field leaves the time")

				at(third, func(u *admin.ImportedUser) { u.Email, u.EmailVerifiedAt = "", time.Time{} })
				assert.True(t, third.Equal(stored(t, ctx, world.conn.DB, string(in.ID))), "removing the email is a change")

				d, err := newIdentityStore(t, world.db).LoadByUserID(ctx, in.ID)
				require.NoError(t, err)
				assert.True(t, third.Equal(d.EmailChangedAt), "the load returns what the import stamped")
			},
		},
		{
			name: "an administrative update stamps the store clock's time in the column",
			assert: func(t *testing.T, ctx context.Context, name string) {
				created, err := newIdentityStore(t, world.db, gormstore.WithClock(storefix.NewClock(first))).
					CreateUser(ctx, admin.NewUser{ID: identity.UserID(freshID(t)), Username: name, Email: name + "@example.com"})
				require.NoError(t, err)
				assert.True(t, stored(t, ctx, world.conn.DB, string(created.ID)).IsZero(), "a create leaves the column NULL")

				clock := storefix.NewClock(second)
				s := newIdentityStore(t, world.db, gormstore.WithClock(clock))
				change := func(addr string, version int64) admin.User {
					t.Helper()

					u, _, err := s.UpdateUser(ctx, created.ID, version, admin.UserChange{Email: &addr}, admin.UsernameRelease{})
					require.NoError(t, err)

					return u
				}

				u := change(strings.ToUpper(name)+"@example.com", created.Version)
				assert.True(t, stored(t, ctx, world.conn.DB, string(created.ID)).IsZero(), "a letter-case-only change leaves NULL")

				u = change("new-"+name+"@example.com", u.Version)
				assert.True(t, second.Equal(stored(t, ctx, world.conn.DB, string(created.ID))))

				third := second.Add(time.Hour)
				clock.Advance(time.Hour)
				change("", u.Version)
				assert.True(t, third.Equal(stored(t, ctx, world.conn.DB, string(created.ID))), "removing the email stamps the store clock")
			},
		},
		{
			name: "an administrative update under a cancelled context fails and stamps nothing",
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, ctx context.Context, name string) {
				// WithoutCancel keeps the values and drops the cancellation: set-up and
				// the read-back run live, only the write under test is cancelled.
				live := context.WithoutCancel(ctx)
				created, err := newIdentityStore(t, world.db, gormstore.WithClock(storefix.NewClock(first))).
					CreateUser(live, admin.NewUser{ID: identity.UserID(freshID(t)), Username: name, Email: name + "@example.com"})
				require.NoError(t, err)

				addr := "new-" + name + "@example.com"
				_, _, err = newIdentityStore(t, world.db, gormstore.WithClock(storefix.NewClock(second))).
					UpdateUser(ctx, created.ID, created.Version, admin.UserChange{Email: &addr}, admin.UsernameRelease{})

				require.ErrorIs(t, err, context.Canceled)
				assert.True(t, stored(t, live, world.conn.DB, string(created.ID)).IsZero(), "the refused write stamps no change time")
				got, err := newIdentityStore(t, world.db).LoadByUserID(live, created.ID)
				require.NoError(t, err)
				assert.Equal(t, name+"@example.com", got.Email, "the refused write leaves the email as it was")
				assert.True(t, got.EmailChangedAt.IsZero(), "the change time stays unknown")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			tc.assert(t, ctx, "ec-"+strings.ToLower(rand.Text()[:10]))
		})
	}
}
