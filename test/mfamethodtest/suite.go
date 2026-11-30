package mfamethodtest

import (
	"crypto/rand"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
)

// users numbers the users the cases enrol, so no two cases, and no two users
// in one case, share an identifier. run is drawn once per process, so a
// method over a persistent store meets no user a previous run enrolled.
var (
	users atomic.Uint64
	run   = rand.Text()
)

func freshUser() identity.UserID {
	return identity.UserID(fmt.Sprintf("mfamethodtest-%s-user-%d", run, users.Add(1)))
}

// Run executes the suite against harness. Each case gets a method from
// harness.New and users no other case uses.
func Run(t *testing.T, harness Harness) {
	t.Helper()

	require.NotNil(t, harness.New, "Harness.New is required")
	require.NotNil(t, harness.Enrol, "Harness.Enrol is required")

	type testCase struct {
		name   string
		assert func(t *testing.T, h Harness, m mfa.Method)
	}

	// requireEnrolled also guards each case against a harness whose Enrol
	// leaves nobody enrolled: a removal case would then pass whatever the
	// method does.
	requireEnrolled := func(t *testing.T, m mfa.Method, user identity.UserID, want bool, why string) {
		t.Helper()

		got, err := m.Enrolled(t.Context(), user)
		require.NoError(t, err, why)
		require.Equal(t, want, got, why)
	}

	cases := []testCase{
		{
			name: "RemoveLeavesNotEnrolled",
			assert: func(t *testing.T, h Harness, m mfa.Method) {
				user := freshUser()
				h.Enrol(t, m, user)
				requireEnrolled(t, m, user, true, "Harness.Enrol left the user not enrolled")

				require.NoError(t, m.RemoveEnrolment(t.Context(), user))
				requireEnrolled(t, m, user, false,
					"RemoveEnrolment returned nil but Enrolled still reports the user enrolled")
			},
		},
		{
			name: "RemoveWhenNotEnrolled",
			assert: func(t *testing.T, _ Harness, m mfa.Method) {
				user := freshUser()
				requireEnrolled(t, m, user, false, "a user never enrolled is reported enrolled")

				require.NoError(t, m.RemoveEnrolment(t.Context(), user),
					"removing an enrolment that does not exist must not be an error")
				requireEnrolled(t, m, user, false, "a removal enrolled the user")
			},
		},
		{
			name: "RemoveLeavesOthersEnrolled",
			assert: func(t *testing.T, h Harness, m mfa.Method) {
				removed, kept := freshUser(), freshUser()
				h.Enrol(t, m, removed)
				h.Enrol(t, m, kept)
				requireEnrolled(t, m, removed, true, "Harness.Enrol left the first user not enrolled")
				requireEnrolled(t, m, kept, true, "Harness.Enrol left the second user not enrolled")

				require.NoError(t, m.RemoveEnrolment(t.Context(), removed))
				requireEnrolled(t, m, removed, false, "the removed user is still enrolled")
				requireEnrolled(t, m, kept, true,
					"removing one user's enrolment removed another user's")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := harness.New(t)
			require.NotNil(t, m, "Harness.New returned a nil method")
			tc.assert(t, harness, m)
		})
	}
}
