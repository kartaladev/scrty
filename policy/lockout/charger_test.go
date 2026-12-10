package lockout_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy/lockout"
)

// TestAttempts_OffersThePolicysCharge pins that the policy's view
// (Policy.Attempts) offers the charge-first port, lockout.Charger, and that
// what it charges, fails and refunds is the policy's own: a component handed
// only the view, as the HTTP chain's logins are, charges before the password
// check through the policy that judges the window.
func TestAttempts_OffersThePolicysCharge(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// settle settles the charge the view admitted.
		settle func(t *testing.T, c lockout.Charger, charge lockout.Charge)
		assert func(t *testing.T, store *lockout.MemoryAttemptStore)
	}

	cases := []testCase{
		{
			name: "a failed charge counts and advances the policy's streak",
			settle: func(t *testing.T, c lockout.Charger, charge lockout.Charge) {
				require.NoError(t, c.Fail(t.Context(), charge))
			},
			assert: func(t *testing.T, store *lockout.MemoryAttemptStore) {
				n, err := store.FailureCount(t.Context(), adaKey.String(), time.Time{})
				require.NoError(t, err)
				assert.Equal(t, 1, n)

				streak, err := store.FailureStreak(t.Context(), adaKey.String(), time.Time{})
				require.NoError(t, err)
				assert.Equal(t, 1, streak.Failures, "Fail through the view advanced the policy's streak")
			},
		},
		{
			name: "a refunded charge leaves nothing",
			settle: func(t *testing.T, c lockout.Charger, charge lockout.Charge) {
				require.NoError(t, c.Refund(t.Context(), charge))
			},
			assert: func(t *testing.T, store *lockout.MemoryAttemptStore) {
				n, err := store.FailureCount(t.Context(), adaKey.String(), time.Time{})
				require.NoError(t, err)
				assert.Zero(t, n)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := must.Must(lockout.NewMemoryAttemptStore())
			p := must.Must(lockout.New(lockout.WithAttemptStore(store), lockout.WithFailureStreakLimit(10)))

			c, ok := p.Attempts().(lockout.Charger)
			require.True(t, ok, "the policy's view offers lockout.Charger")

			charge, err := c.Charge(t.Context(), adaKey, adaKey)
			require.NoError(t, err)
			require.True(t, charge.Admitted)

			tc.settle(t, c, charge)
			tc.assert(t, store)
		})
	}

	t.Run("the policy itself is a Charger", func(t *testing.T) {
		t.Parallel()

		var c lockout.Charger = must.Must(lockout.New())
		assert.NotNil(t, c)
	})
}
