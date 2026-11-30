package pgxstore_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store/pgxstore"
	"github.com/kartaladev/scrty/test/internal/adminfix"
	"github.com/kartaladev/scrty/test/internal/storefix"
	"github.com/kartaladev/scrty/token/onetime"
)

// builtInTasksOver builds every built-in expiry task the pgx stores of the
// security-state set can back over db's pool: the session purge, the
// one-time token purge, the login-attempt purge and the rate-limit prune.
// The tasks that need a relying party, a provider or a recoverer built around
// their stores are left out; they own no identity table either.
func builtInTasksOver(t *testing.T, db database) []expiry.Task {
	t.Helper()

	sessions, err := pgxstore.NewSessionStore(db.Pool, storefix.TestCipher(t))
	require.NoError(t, err)

	oneTime, err := pgxstore.NewOneTimeStore(db.Pool)
	require.NoError(t, err)

	tokens, err := onetime.New("reservation-sweep", onetime.WithStore(oneTime))
	require.NoError(t, err)

	attempts, err := pgxstore.NewAttemptStore(db.Pool)
	require.NoError(t, err)

	policy, err := lockout.New(lockout.WithAttemptStore(attempts))
	require.NoError(t, err)

	limiters, err := pgxstore.NewLimiterFactory(db.Pool)
	require.NoError(t, err)

	return []expiry.Task{
		session.ExpiryTask(sessions),
		onetime.ExpiryTask(tokens),
		lockout.ExpiryTask(policy),
		ratelimit.ExpiryTask(limiters),
	}
}

// TestAdminReservationService runs the reservation scenarios of the user and
// import services over the pgx identity store, on a database of its own so
// that the sweep removes only this test's reservations. Every other built-in
// expiry task of the same database runs with the reservation sweep, which
// must leave every user, role and live reservation alone.
func TestAdminReservationService(t *testing.T) {
	t.Parallel()

	db := migratedIdentity(t)
	store := newIdentityStore(t, db.Pool)

	adminfix.RunReservationService(t, adminfix.ReservationService{
		Users: store, Imports: store, Roles: store, Tasks: builtInTasksOver(t, db),
	})
}
