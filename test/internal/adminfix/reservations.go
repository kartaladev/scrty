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
		end    func(now time.Time) time.Time
		assert func(t *testing.T, old string, d *identity.Details, err error)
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

			d, err := prov.Provision(ctx, ada.Username)
			tc.assert(t, ada.Username, d, err)
		})
	}
}
