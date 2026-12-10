package adminfix

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// The username reservation cases only a real database shows: provisioning
// through the default identity store, and writes racing on the identifier
// locks. The harness's stores read the wall clock, so each reservation ends a
// fixed distance from it.

// reservationPeriod is how long a live reservation of these cases lasts.
const reservationPeriod = time.Hour

// releaseUntil is a UsernameRelease ending at end.
func releaseUntil(end time.Time) admin.UsernameRelease {
	return admin.UsernameRelease{ReservedUntil: end}
}

// liveRelease is a release whose reservation is live for reservationPeriod
// from now by the wall clock.
func liveRelease() admin.UsernameRelease { return releaseUntil(time.Now().Add(reservationPeriod)) }

// provisioner is the harness's user store as the identity provisioner, which
// every SQL identity store is.
func provisioner(t *testing.T, h Harness) identity.UserProvisioner {
	t.Helper()

	p, ok := h.Users.(identity.UserProvisioner)
	require.True(t, ok, "the identity store implements identity.UserProvisioner")

	return p
}

// renameReleasing renames u to a fresh username under rel, requiring the
// rename, and returns the renamed user.
func renameReleasing(ctx context.Context, t *testing.T, h Harness, u admin.User, rel admin.UsernameRelease) admin.User {
	t.Helper()

	name := uniq("renamed")
	got, renamed, err := h.Users.UpdateUser(ctx, u.ID, u.Version, admin.UserChange{Username: &name}, rel)
	require.NoError(t, err)
	require.True(t, renamed, "a rename to a different username reports renamed")

	return got
}

// usersNamed counts the users, live or deleted, whose username is name,
// compared exactly.
func usersNamed(t *testing.T, db *sql.DB, name string) int {
	t.Helper()

	return count(t, db, `SELECT count(*) FROM scrty_users WHERE username = $1`, name)
}

// runReservation runs the reservation cases.
func runReservation(t *testing.T, h Harness) {
	t.Run("Provision", func(t *testing.T) { runProvisionReservation(t, h) })
	t.Run("RacingCreation", func(t *testing.T) { runRacingCreation(t, h) })
	t.Run("TwoClaims", func(t *testing.T) { runTwoClaims(t, h) })
	t.Run("CaseFolding", func(t *testing.T) { runReservationCaseFolding(t, h) })
}

// runProvisionReservation checks that the default identity store's Provision,
// which OIDC just-in-time provisioning calls, honours a username reservation:
// a live one refuses the username with identity.ErrUserExists and creates no
// user; one that has ended by the store's clock refuses nothing.
func runProvisionReservation(t *testing.T, h Harness) {
	t.Helper()

	prov := provisioner(t, h)

	type testCase struct {
		name string
		// end is when the reservation the rename records ends, given the
		// wall clock's time.
		end func(now time.Time) time.Time
		// provisioned is the username provisioned, given the reserved one;
		// nil provisions the reserved one itself.
		provisioned func(old string) string
		assert      func(t *testing.T, old string, d *identity.Details, err error)
	}

	cases := []testCase{
		{
			name: "Reserved username provisioned",
			end:  func(now time.Time) time.Time { return now.Add(reservationPeriod) },
			assert: func(t *testing.T, old string, d *identity.Details, err error) {
				require.ErrorIs(t, err, identity.ErrUserExists, "a live reserved username is taken")
				assert.Nil(t, d)
				noValues(t, err, old)
				assert.Equal(t, 0, usersNamed(t, h.DB, old), "a refused provisioning creates no user")
			},
		},
		{
			name:        "Case variant of a reserved username",
			end:         func(now time.Time) time.Time { return now.Add(reservationPeriod) },
			provisioned: strings.ToUpper,
			assert: func(t *testing.T, old string, d *identity.Details, err error) {
				require.ErrorIs(t, err, identity.ErrUserExists, "a reservation keeps every case variant")
				assert.Nil(t, d)
				noValues(t, err, old, strings.ToUpper(old))
				assert.Equal(t, 0, usersNamed(t, h.DB, strings.ToUpper(old)), "a refused provisioning creates no user")
			},
		},
		{
			name: "Expired reservation",
			end:  func(now time.Time) time.Time { return now.Add(-time.Second) },
			assert: func(t *testing.T, old string, d *identity.Details, err error) {
				require.NoError(t, err, "an ended reservation refuses nothing")
				require.NotNil(t, d)
				assert.Equal(t, old, d.Username)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			ada := create(t, h, admin.NewUser{Username: uniq("prov")})
			renameReleasing(ctx, t, h, ada, releaseUntil(tc.end(time.Now())))

			name := ada.Username
			if tc.provisioned != nil {
				name = tc.provisioned(name)
			}
			d, err := prov.Provision(ctx, name)
			tc.assert(t, ada.Username, d, err)
		})
	}
}

// reservationsFolded counts the reservations, live or ended, whose username
// equals name ignoring case.
func reservationsFolded(t *testing.T, db *sql.DB, name string) int {
	t.Helper()

	return count(t, db, `SELECT count(*) FROM scrty_username_reservations WHERE lower(username) = lower($1)`, name)
}

// runReservationCaseFolding checks that reservations compare usernames
// ignoring case: a live one keeps every case variant from every user but its
// releaser, its releaser takes it back in any case, and an ended one refuses
// no variant. Each act starts from ada, renamed away under a reservation of
// her old username, and returns the write's error.
func runReservationCaseFolding(t *testing.T, h Harness) {
	t.Helper()

	type testCase struct {
		name string
		// end is when the reservation of ada's old username ends, given the
		// wall clock's time.
		end    func(now time.Time) time.Time
		act    func(t *testing.T, ada admin.User, old string) error
		assert func(t *testing.T, ada admin.User, old string, err error)
	}

	live := func(now time.Time) time.Time { return now.Add(reservationPeriod) }

	cases := []testCase{
		{
			name: "Case variant of a live reservation created",
			end:  live,
			act: func(t *testing.T, _ admin.User, old string) error {
				ctx := t.Context()
				_, err := h.Users.CreateUser(ctx, admin.NewUser{ID: newID(t), Username: capitalised(old)})
				return err
			},
			assert: func(t *testing.T, _ admin.User, old string, err error) {
				requireExists(t, err, admin.FieldUsername)
				noValues(t, err, old, capitalised(old))
				assert.Equal(t, 0, usersFolded(t, h, old), "no user holds any variant")
			},
		},
		{
			name: "The releaser takes it back in another case",
			end:  live,
			act: func(t *testing.T, ada admin.User, old string) error {
				ctx := t.Context()
				back := capitalised(old)
				_, renamed, err := h.Users.UpdateUser(ctx, ada.ID, ada.Version,
					admin.UserChange{Username: &back}, admin.UsernameRelease{})
				if err == nil {
					assert.True(t, renamed)
				}
				return err
			},
			assert: func(t *testing.T, ada admin.User, old string, err error) {
				require.NoError(t, err, "the releaser may take her name back in any case")
				got, gerr := h.Users.GetUser(t.Context(), ada.ID)
				require.NoError(t, gerr)
				assert.Equal(t, capitalised(old), got.Username)
				assert.Equal(t, 0, reservationsFolded(t, h.DB, old), "neither variant is reserved any longer")
			},
		},
		{
			name: "Case variant of an ended reservation created",
			end:  func(now time.Time) time.Time { return now.Add(-time.Second) },
			act: func(t *testing.T, _ admin.User, old string) error {
				ctx := t.Context()
				_, err := h.Users.CreateUser(ctx, admin.NewUser{ID: newID(t), Username: strings.ToUpper(old)})
				return err
			},
			assert: func(t *testing.T, _ admin.User, old string, err error) {
				require.NoError(t, err, "an ended reservation refuses nothing")
				assert.Equal(t, 1, usersNamed(t, h.DB, strings.ToUpper(old)))
			},
		},
		{
			// ada still holds her username in its new case, so the release
			// reserves nothing; renamed away with no release, every spelling
			// of it is free at once.
			name: "Only the case changes with a release, then renamed away without one",
			end:  live,
			act: func(t *testing.T, ada admin.User, _ string) error {
				ctx := t.Context()
				held := ada.Username
				recased := capitalised(held)
				got, renamed, err := h.Users.UpdateUser(ctx, ada.ID, ada.Version,
					admin.UserChange{Username: &recased}, liveRelease())
				require.NoError(t, err)
				require.True(t, renamed, "a case-only rename renames")
				assert.Equal(t, 0, reservationsFolded(t, h.DB, held), "a case-only rename reserves nothing")

				renameReleasing(ctx, t, h, got, admin.UsernameRelease{})
				_, err = h.Users.CreateUser(ctx, admin.NewUser{ID: newID(t), Username: held})
				return err
			},
			assert: func(t *testing.T, ada admin.User, _ string, err error) {
				require.NoError(t, err, "no reservation keeps the old spelling")
				assert.Equal(t, 0, reservationsFolded(t, h.DB, ada.Username), "no reservation of any spelling remains")
				assert.Equal(t, 1, usersNamed(t, h.DB, ada.Username))
			},
		},
		{
			// The same through an import that renames.
			name: "An import changes only the case with a release, then renames away without one",
			end:  live,
			act: func(t *testing.T, ada admin.User, _ string) error {
				ctx := t.Context()
				held := ada.Username
				in := admin.ImportedUser{ID: ada.ID, Username: capitalised(held), Name: "Imported", Active: true}
				out, err := h.Imports.ImportUser(ctx, in, liveRelease())
				require.NoError(t, err)
				require.Equal(t, admin.ImportUpdated, out.Outcome)
				assert.Equal(t, 0, reservationsFolded(t, h.DB, held), "a case-only import rename reserves nothing")

				in.Username = uniq("away")
				out, err = h.Imports.ImportUser(ctx, in, admin.UsernameRelease{})
				require.NoError(t, err)
				require.Equal(t, admin.ImportUpdated, out.Outcome)
				_, err = h.Users.CreateUser(ctx, admin.NewUser{ID: newID(t), Username: strings.ToUpper(held)})
				return err
			},
			assert: func(t *testing.T, ada admin.User, _ string, err error) {
				require.NoError(t, err, "no reservation keeps any spelling of the old username")
				assert.Equal(t, 0, reservationsFolded(t, h.DB, ada.Username), "no reservation of any spelling remains")
				assert.Equal(t, 1, usersNamed(t, h.DB, strings.ToUpper(ada.Username)))
			},
		},
		{
			// A reservation of a case variant of a name a user holds can only
			// be a row written before reservations folded; it still keeps the
			// name from everyone but its releaser, the holder included.
			name: "Only the case changes while another user's reservation of the other case is live",
			end:  live,
			act: func(t *testing.T, ada admin.User, _ string) error {
				ctx := t.Context()
				bob := create(t, h, admin.NewUser{Username: uniq("bob")})
				_, err := h.DB.ExecContext(ctx, `INSERT INTO scrty_username_reservations (username, released_by, reserved_until)
VALUES ($1, $2, $3)`, strings.ToUpper(bob.Username), string(ada.ID), time.Now().Add(reservationPeriod))
				require.NoError(t, err)

				recased := capitalised(bob.Username)
				_, renamed, err := h.Users.UpdateUser(ctx, bob.ID, bob.Version,
					admin.UserChange{Username: &recased}, admin.UsernameRelease{})
				assert.False(t, renamed, "a refused rename renames nothing")
				got, gerr := h.Users.GetUser(ctx, bob.ID)
				require.NoError(t, gerr)
				assert.Equal(t, bob.Username, got.Username, "bob keeps his username")
				return err
			},
			assert: func(t *testing.T, _ admin.User, _ string, err error) {
				requireExists(t, err, admin.FieldUsername)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			created := create(t, h, admin.NewUser{Username: uniq("ada")})
			ada := renameReleasing(ctx, t, h, created, releaseUntil(tc.end(time.Now())))

			err := tc.act(t, ada, created.Username)
			tc.assert(t, ada, created.Username, err)
		})
	}
}
