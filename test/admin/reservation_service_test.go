//go:build admin_stub

package admintest_test

import (
	"testing"

	"github.com/kartaladev/scrty/test/internal/adminfix"
)

// TestReservationService runs the reservation scenarios of the user and import
// services over the toy store. Each scenario leaves only live reservations
// behind, so the next scenario's sweep counts its own.
func TestReservationService(t *testing.T) {
	t.Parallel()

	s := newToyFixture(defectNone).s
	adminfix.RunReservationService(t, adminfix.ReservationService{Users: s, Imports: s, Roles: s})
}
