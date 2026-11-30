package pgxstore_test

import (
	"testing"

	"github.com/kartaladev/scrty/test/internal/adminfix"
)

// TestAdminReservationService runs the reservation scenarios of the user and
// import services over the pgx identity store, on a database of its own so
// that the sweep removes only this test's reservations.
func TestAdminReservationService(t *testing.T) {
	t.Parallel()

	db := migratedIdentity(t)
	store := newIdentityStore(t, db.Pool)

	adminfix.RunReservationService(t, adminfix.ReservationService{Users: store, Imports: store, Roles: store})
}
