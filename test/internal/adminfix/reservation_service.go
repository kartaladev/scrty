package adminfix

import (
	"context"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/identity"
)

// ReservationService is the store a reservation scenario of the services runs
// over. Users and Imports are required; Roles may be nil, which leaves the
// role half of "Identity records untouched" unchecked.
//
// Tasks are the other built-in expiry tasks a caller built over the same
// database. "Identity records untouched" runs every one of them beside the
// reservation task, so a task of another kind that reached the identity tables
// would be caught. It may be nil, when the store has no other task to build.
//
// The store must be empty of other reservations: the purge deletes every
// ended reservation it holds, and the scenarios count what it removes.
type ReservationService struct {
	Users   admin.UserStore
	Imports admin.ImportStore
	Roles   admin.RoleStore
	Tasks   []expiry.Task
}

// RunReservationService runs the service-level reservation scenarios over s:
// the sweep over ended and live reservations, the sweep leaving identity
// records alone, and an import that renames. The store's clock is the wall
// clock; the services' clock is one the scenarios control.
func RunReservationService(t *testing.T, s ReservationService) {
	t.Helper()

	t.Run("Default", func(t *testing.T) { runRenameDefault(t, s) })
	t.Run("Consumer opts in", func(t *testing.T) { runRenameOptIn(t, s) })
	t.Run("Expired and live reservations", func(t *testing.T) { runSweepExpiredAndLive(t, s) })
	t.Run("Identity records untouched", func(t *testing.T) { runSweepKeepsIdentity(t, s) })
	t.Run("Import that renames", func(t *testing.T) { runImportRenames(t, s) })
}

func serviceCtx(t *testing.T) context.Context {
	t.Helper()

	return admin.WithSystemActor(t.Context(), "reservation-scenarios")
}

// renameUnder creates a user and renames it through a Users service with a
// one-hour reservation whose clock reads clk, returning the username given up.
func renameUnder(t *testing.T, s ReservationService, clk clockwork.Clock) (old string, user admin.User) {
	t.Helper()

	svc, err := admin.NewUsers(s.Users, admin.WithClock(clk), admin.WithUsernameReservation(time.Hour))
	require.NoError(t, err)

	old = uniq("old")
	created, err := svc.Create(serviceCtx(t), admin.NewUser{Username: old, Name: "Renamed"})
	require.NoError(t, err)

	next := uniq("new")
	renamed, err := svc.Update(serviceCtx(t), created.ID, created.Version, admin.UserChange{Username: &next})
	require.NoError(t, err)

	return old, renamed
}

// sweepScenario renames one user an hour and a bit ago, by the services' clock,
// and another now, then returns the task over a service on that clock.
func sweepScenario(t *testing.T, s ReservationService) (ended, live string, users []identity.UserID, run func() (int, error)) {
	t.Helper()

	clk := clockwork.NewFakeClockAt(time.Now().Add(-2 * time.Hour))
	ended, first := renameUnder(t, s, clk)

	clk.Advance(2 * time.Hour)

	live, second := renameUnder(t, s, clk)

	svc, err := admin.NewUsers(s.Users, admin.WithClock(clk))
	require.NoError(t, err)

	task := admin.UsernameReservationExpiryTask(svc)
	require.Equal(t, "username-reservations", task.Name)

	return ended, live, []identity.UserID{first.ID, second.ID}, func() (int, error) { return task.Run(t.Context()) }
}

// renameThrough creates a user through a Users service built with opts and
// renames it, returning the username given up.
func renameThrough(t *testing.T, s ReservationService, opts ...admin.UsersOption) string {
	t.Helper()

	svc, err := admin.NewUsers(s.Users, opts...)
	require.NoError(t, err)

	old := uniq("ada")
	created, err := svc.Create(serviceCtx(t), admin.NewUser{Username: old, Name: "Ada"})
	require.NoError(t, err)

	next := old + ".lovelace"
	_, err = svc.Update(serviceCtx(t), created.ID, created.Version, admin.UserChange{Username: &next})
	require.NoError(t, err)

	return old
}

func runRenameDefault(t *testing.T, s ReservationService) {
	old := renameThrough(t, s)

	_, err := s.Users.CreateUser(t.Context(), admin.NewUser{ID: newID(t), Username: old, Name: "Taker"})
	require.NoError(t, err, "without the option a renamed-away username is free at once")
}

func runRenameOptIn(t *testing.T, s ReservationService) {
	// The fake clock starts at the wall clock on purpose: the store judges a
	// reservation by its own (wall) clock, so a start far from now would make
	// the reservation expired (a past start) or trivially live (a future one).
	clk := clockwork.NewFakeClockAt(time.Now())
	old := renameThrough(t, s, admin.WithClock(clk), admin.WithUsernameReservation(time.Hour))

	clk.Advance(10 * time.Minute)

	_, err := s.Users.CreateUser(t.Context(), admin.NewUser{ID: newID(t), Username: old, Name: "Taker"})
	requireExists(t, err, admin.FieldUsername)
	assert.NotContains(t, err.Error(), old, "the refusal carries no username")
}

func runSweepExpiredAndLive(t *testing.T, s ReservationService) {
	ended, live, _, run := sweepScenario(t, s)

	removed, err := run()
	require.NoError(t, err)
	assert.Equal(t, 1, removed, "only the reservation that ended an hour ago is removed")

	_, err = s.Users.CreateUser(t.Context(), admin.NewUser{ID: newID(t), Username: live, Name: "Taker"})
	requireExists(t, err, admin.FieldUsername)
	assert.NotContains(t, err.Error(), live, "the refusal carries no username")

	_, err = s.Users.CreateUser(t.Context(), admin.NewUser{ID: newID(t), Username: ended, Name: "Taker"})
	require.NoError(t, err, "an ended reservation refuses nothing")
}

func runSweepKeepsIdentity(t *testing.T, s ReservationService) {
	var role admin.Role

	if s.Roles != nil {
		var err error

		role, err = s.Roles.CreateRole(t.Context(), admin.Role{Name: uniq("role-")})
		require.NoError(t, err)
	}

	_, live, ids, run := sweepScenario(t, s)

	_, err := run()
	require.NoError(t, err)

	for _, task := range s.Tasks {
		_, err := task.Run(t.Context())
		require.NoError(t, err, "the %s task runs", task.Name)
	}

	if s.Roles != nil {
		got, err := s.Roles.GetRole(t.Context(), role.Name)
		require.NoError(t, err, "the sweep deletes no role")
		assert.Equal(t, role.Name, got.Name)
	}

	for _, id := range ids {
		_, err := s.Users.GetUser(t.Context(), id)
		require.NoError(t, err, "the sweep deletes no user")
	}

	_, err = s.Users.CreateUser(t.Context(), admin.NewUser{ID: newID(t), Username: live, Name: "Taker"})
	requireExists(t, err, admin.FieldUsername)
}

func runImportRenames(t *testing.T, s ReservationService) {
	enc, err := password.NewArgon2idEncoder()
	require.NoError(t, err)

	im, err := admin.NewImporter(s.Imports, enc, admin.WithImportUsernameReservation(time.Hour))
	require.NoError(t, err)

	uid := newID(t)
	old, next := uniq("imp"), uniq("imp-new")
	in := admin.ImportedUser{ID: uid, Username: old, Name: "Imported", Active: true}

	out, err := im.Import(serviceCtx(t), in)
	require.NoError(t, err)
	require.Equal(t, admin.ImportCreated, out.Outcome)

	in.Username = next
	out, err = im.Import(serviceCtx(t), in)
	require.NoError(t, err)
	require.Equal(t, admin.ImportUpdated, out.Outcome)

	_, err = s.Users.CreateUser(t.Context(), admin.NewUser{ID: newID(t), Username: old, Name: "Taker"})
	requireExists(t, err, admin.FieldUsername)

}
