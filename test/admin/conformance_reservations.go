package admintest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// reservationEpoch is the store time the reservation cases start from. The
// cases run the store at fixed clocks (Fixture.PortsAt), so the wall clock
// never decides whether a reservation is live.
var reservationEpoch = time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)

// purgeEpoch is the store time of the purge case. It is decades before
// reservationEpoch, and no other case records a reservation ending at or
// before it, so the purge, which deletes every ended reservation in the store,
// removes no other case's reservation, and the number it reports is the purge
// case's own.
var purgeEpoch = time.Date(1990, 6, 7, 8, 9, 10, 0, time.UTC)

// reservationPeriod is how long the cases reserve a released username.
const reservationPeriod = time.Hour

// portsAt returns the fixture's ports with the store clock at now.
func portsAt(t *testing.T, f Fixture, now time.Time) Ports {
	t.Helper()

	p, err := f.PortsAt(now)
	require.NoError(t, err, "the fixture could not give ports at a fixed clock")
	require.NotNil(t, p.Users, "the fixture gave no user port at a fixed clock")

	return p
}

// release is a UsernameRelease ending at end.
func release(end time.Time) admin.UsernameRelease { return admin.UsernameRelease{ReservedUntil: end} }

// createAt creates a user with username at store time now and a fresh
// identifier, returning the identifier it tried and the error.
func createAt(ctx context.Context, t *testing.T, f Fixture, now time.Time, name string) (identity.UserID, error) {
	t.Helper()

	id := newUserID(t)
	_, err := portsAt(t, f, now).Users.CreateUser(ctx, admin.NewUser{ID: id, Username: name, Name: "Taker"})

	return id, err
}

// renameAt renames the user at store time now, under rel, requiring success.
func renameAt(ctx context.Context, t *testing.T, f Fixture, now time.Time, u admin.User, name string,
	rel admin.UsernameRelease,
) admin.User {
	t.Helper()

	got, renamed, err := portsAt(t, f, now).Users.UpdateUser(ctx, u.ID, u.Version,
		admin.UserChange{Username: &name}, rel)
	require.NoError(t, err, "the case could not rename the user it needs (reason matched: %s)", reasonOf(err))
	require.True(t, renamed, "a rename to a different username must report renamed")

	return got
}

// reservedEnv is what a reservation case starts from: ada, created at
// reservationEpoch with username 0, then renamed to username 5 at that time
// under a release ending at end, so old is reserved for her until end.
type reservedEnv struct {
	f   Fixture
	ada admin.User
	old string
	end time.Time
}

// arrangeReserved creates and renames ada, recording the reservation of her
// old username.
func arrangeReserved(ctx context.Context, t *testing.T, f Fixture) reservedEnv {
	t.Helper()

	p := portsAt(t, f, reservationEpoch)
	old := username(t, 0)

	ada, err := p.Users.CreateUser(ctx, admin.NewUser{ID: newUserID(t), Username: old, Name: "Ada", Email: email(t, 0)})
	require.NoError(t, err, "the case could not create the user it needs (reason matched: %s)", reasonOf(err))

	end := reservationEpoch.Add(reservationPeriod)
	ada = renameAt(ctx, t, f, reservationEpoch, ada, username(t, 5), release(end))

	return reservedEnv{f: f, ada: ada, old: old, end: end}
}

// requireRefusedUnwritten requires err to be the username's AlreadyExistsError
// with no username in its text, and the user with the identifier to have no
// record at all.
func requireRefusedUnwritten(ctx context.Context, t *testing.T, f Fixture, err error, id identity.UserID, old string) {
	t.Helper()

	requireAlreadyExists(t, err, admin.FieldUsername, "a reserved username")
	assert.NotContains(t, err.Error(), old, "error text never contains a username")

	r, rerr := f.UserResidue(ctx, id)
	require.NoError(t, rerr)
	assert.False(t, r.Exists, "a refused write must write nothing")
}

// runReservationCases checks that a store records the reservation a rename's
// release asks for, in the rename's write, and that every username write
// honours a live one: a creation and a rename onto a reserved username are
// refused naming the username, with no value in the text, and write nothing,
// until the store's clock reaches the reservation's end. Usernames compare
// ignoring case, as the users' own usernames do. A purge removes ended reservations only and refuses a zero cutoff.
// Every store runs them (D10, D11).
func runReservationCases(t *testing.T, newFixture Factory) {
	t.Helper()

	runReservedCases(t, newFixture)
	runReservesNothingCases(t, newFixture)
	t.Run("Purge", func(t *testing.T) { runPurgeCase(t, newFixture) })
}

// runReservedCases runs the cases that start from a recorded reservation.
func runReservedCases(t *testing.T, newFixture Factory) {
	t.Helper()

	type testCase struct {
		name string
		// act makes the write under test and returns the record of the user
		// it wrote before the write (zero for a creation), the identifier it
		// wrote, and the error.
		act    func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error)
		assert func(ctx context.Context, t *testing.T, e reservedEnv, before admin.User, id identity.UserID, err error)
	}

	create := func(offset time.Duration, name func(e reservedEnv) string,
	) func(context.Context, *testing.T, reservedEnv) (admin.User, identity.UserID, error) {
		return func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error) {
			id, err := createAt(ctx, t, e.f, e.end.Add(offset), name(e))

			return admin.User{}, id, err
		}
	}
	oldName := func(e reservedEnv) string { return e.old }

	refused := func(ctx context.Context, t *testing.T, e reservedEnv, _ admin.User, id identity.UserID, err error) {
		t.Helper()
		requireRefusedUnwritten(ctx, t, e.f, err, id, e.old)
	}
	created := func(ctx context.Context, t *testing.T, e reservedEnv, _ admin.User, id identity.UserID, err error) {
		t.Helper()
		require.NoError(t, err, "the username must be free (reason matched: %s)", reasonOf(err))
		assert.Equal(t, id, mustGetUser(ctx, t, e.f, id).ID)
	}

	cases := []testCase{
		{
			// Consumer opts in (store side): a creation ten minutes after the
			// rename is refused.
			name:   "RecordedOnRename",
			act:    create(10*time.Minute-reservationPeriod, oldName),
			assert: refused,
		},
		{
			// One second before the end the reservation is still live.
			name:   "CreateRefused",
			act:    create(-time.Second, oldName),
			assert: refused,
		},
		{
			name: "RenameOntoRefused",
			act: func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error) {
				p := portsAt(t, e.f, reservationEpoch)
				bob, err := p.Users.CreateUser(ctx, admin.NewUser{ID: newUserID(t), Username: username(t, 1), Name: "Bob"})
				require.NoError(t, err, "the case could not create the user it needs")

				_, renamed, err := portsAt(t, e.f, reservationEpoch.Add(10*time.Minute)).Users.UpdateUser(ctx,
					bob.ID, bob.Version, admin.UserChange{Username: &e.old}, admin.UsernameRelease{})
				assert.False(t, renamed, "a refused rename reports no rename")

				return bob, bob.ID, err
			},
			assert: func(ctx context.Context, t *testing.T, e reservedEnv, before admin.User, id identity.UserID, err error) {
				t.Helper()
				requireAlreadyExists(t, err, admin.FieldUsername, "a rename onto a reserved username")
				assert.NotContains(t, err.Error(), e.old, "error text never contains a username")
				assert.Equal(t, before, mustGetUser(ctx, t, e.f, id), "the refused rename must change nothing")
			},
		},
		{
			name:   "Expired/one second past the end",
			act:    create(time.Second, oldName),
			assert: created,
		},
		{
			// Live means strictly after the store's clock.
			name:   "Expired/exactly at the end",
			act:    create(0, oldName),
			assert: created,
		},
		{
			// A reservation keeps every case variant of its username, as the
			// users' own usernames are compared.
			name:   "CaseDiffers",
			act:    create(10*time.Minute-reservationPeriod, func(e reservedEnv) string { return strings.ToUpper(e.old) }),
			assert: refused,
		},
		{
			// The releaser takes the name back in another case: the
			// reservation of the spelling she released ends too. Renamed away
			// again with no release, the released spelling is then free to
			// another user well before the first reservation's end.
			name: "ReleaserTakesBackInAnotherCase",
			act: func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error) {
				variant := strings.ToUpper(e.old)
				back := renameAt(ctx, t, e.f, reservationEpoch.Add(10*time.Minute), e.ada, variant, admin.UsernameRelease{})
				require.Equal(t, variant, back.Username, "the releaser must hold the username again, as she spelled it")

				renameAt(ctx, t, e.f, reservationEpoch.Add(20*time.Minute), back, username(t, 6), admin.UsernameRelease{})

				id, err := createAt(ctx, t, e.f, reservationEpoch.Add(30*time.Minute), e.old)

				return admin.User{}, id, err
			},
			assert: created,
		},
		{
			// A rename that releases a username whose earlier reservation has
			// ended replaces it: the new reservation refuses as the first did.
			name: "ReplacesEnded",
			act: func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error) {
				later := e.end.Add(time.Second)
				p := portsAt(t, e.f, later)
				carol, err := p.Users.CreateUser(ctx, admin.NewUser{ID: newUserID(t), Username: e.old, Name: "Carol"})
				require.NoError(t, err, "an ended reservation must not refuse (reason matched: %s)", reasonOf(err))
				renameAt(ctx, t, e.f, later, carol, username(t, 7), release(later.Add(reservationPeriod)))

				id, err := createAt(ctx, t, e.f, later.Add(10*time.Minute), e.old)

				return admin.User{}, id, err
			},
			assert: refused,
		},
		{
			// The releaser takes it back: renamed back onto it while it is
			// live, she succeeds, and the reservation ends. Renamed away
			// again with no release, the name is then free to another user
			// well before the first reservation's end.
			name: "ReleaserTakesBack",
			act: func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error) {
				back := renameAt(ctx, t, e.f, reservationEpoch.Add(10*time.Minute), e.ada, e.old, admin.UsernameRelease{})
				require.Equal(t, e.old, back.Username, "the releaser must hold the username again")

				renameAt(ctx, t, e.f, reservationEpoch.Add(20*time.Minute), back, username(t, 6), admin.UsernameRelease{})

				id, err := createAt(ctx, t, e.f, reservationEpoch.Add(30*time.Minute), e.old)

				return admin.User{}, id, err
			},
			assert: created,
		},
		{
			// The production path with the option on: the releaser takes the
			// name back while renaming away under a new release. The name she
			// leaves is then reserved for her, and the one she took back is
			// free once she leaves it under a zero release.
			name: "ReleaserTakesBackUnderRelease",
			act: func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error) {
				left := e.ada.Username
				back := renameAt(ctx, t, e.f, reservationEpoch.Add(10*time.Minute), e.ada, e.old,
					release(reservationEpoch.Add(10*time.Minute+reservationPeriod)))
				require.Equal(t, e.old, back.Username, "the releaser must hold the username again")

				leftID, err := createAt(ctx, t, e.f, reservationEpoch.Add(20*time.Minute), left)
				requireRefusedUnwritten(ctx, t, e.f, err, leftID, left)

				renameAt(ctx, t, e.f, reservationEpoch.Add(30*time.Minute), back, username(t, 6), admin.UsernameRelease{})

				id, err := createAt(ctx, t, e.f, reservationEpoch.Add(40*time.Minute), e.old)

				return admin.User{}, id, err
			},
			assert: created,
		},
		{
			// A live reservation another user released is kept. Bob takes
			// ada's old username at a store clock past her reservation's
			// end, then releases it at a clock at which hers is still live:
			// hers stands, so he cannot take the name back, and she can.
			name: "KeepsAnotherUsersLive",
			act: func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error) {
				bob, err := portsAt(t, e.f, reservationEpoch).Users.CreateUser(ctx,
					admin.NewUser{ID: newUserID(t), Username: username(t, 1), Name: "Bob"})
				require.NoError(t, err, "the case could not create the user it needs")

				bob = renameAt(ctx, t, e.f, e.end.Add(time.Second), bob, e.old, admin.UsernameRelease{})
				bob = renameAt(ctx, t, e.f, reservationEpoch.Add(10*time.Minute), bob, username(t, 2),
					release(e.end.Add(reservationPeriod)))

				_, renamed, err := portsAt(t, e.f, reservationEpoch.Add(20*time.Minute)).Users.UpdateUser(ctx,
					bob.ID, bob.Version, admin.UserChange{Username: &e.old}, admin.UsernameRelease{})
				assert.False(t, renamed, "a refused rename reports no rename")

				return bob, bob.ID, err
			},
			assert: func(ctx context.Context, t *testing.T, e reservedEnv, before admin.User, id identity.UserID, err error) {
				t.Helper()
				requireAlreadyExists(t, err, admin.FieldUsername,
					"a rename onto a username another user's live reservation holds")
				assert.NotContains(t, err.Error(), e.old, "error text never contains a username")
				assert.Equal(t, before, mustGetUser(ctx, t, e.f, id), "the refused rename must change nothing")

				back := renameAt(ctx, t, e.f, reservationEpoch.Add(20*time.Minute), e.ada, e.old, admin.UsernameRelease{})
				assert.Equal(t, e.old, back.Username, "the kept reservation's releaser takes it back")
			},
		},
		{
			// Zero cutoff: refused, and the live reservation still refuses.
			name: "PurgeZeroCutoff",
			act: func(ctx context.Context, t *testing.T, e reservedEnv) (admin.User, identity.UserID, error) {
				_, err := portsAt(t, e.f, reservationEpoch).Users.PurgeUsernameReservations(ctx, time.Time{})
				require.ErrorIs(t, err, admin.ErrInvalidInput, "a zero cutoff must be refused")

				id, err := createAt(ctx, t, e.f, reservationEpoch.Add(10*time.Minute), e.old)

				return admin.User{}, id, err
			},
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			e := arrangeReserved(ctx, t, newFixture(t))

			before, id, err := tc.act(ctx, t, e)
			tc.assert(ctx, t, e, before, id, err)
		})
	}
}

// runReservesNothingCases checks that a write that releases no username
// records no reservation, whatever release it carries: a re-sent username, a
// rename refused for a stale version, and a rename that changes only the case
// of ada's own username, which she still holds. Each case then renames ada
// away with no release and requires her old username to be free.
func runReservesNothingCases(t *testing.T, newFixture Factory) {
	t.Helper()

	type testCase struct {
		name string
		// act makes the write under test on ada, under a release.
		act    func(ctx context.Context, t *testing.T, p Ports, ada admin.User, rel admin.UsernameRelease) (admin.User, bool, error)
		assert func(t *testing.T, ada, got admin.User, renamed bool, err error)
		// kept is the username the write leaves ada, given her old one; nil
		// means the old one, unchanged.
		kept func(old string) string
	}

	cases := []testCase{
		{
			name: "ResentReservesNothing",
			act: func(ctx context.Context, _ *testing.T, p Ports, ada admin.User, rel admin.UsernameRelease) (admin.User, bool, error) {
				name := "Ada Lovelace"

				return p.Users.UpdateUser(ctx, ada.ID, ada.Version, admin.UserChange{Username: &ada.Username, Name: &name}, rel)
			},
			assert: func(t *testing.T, ada, got admin.User, renamed bool, err error) {
				t.Helper()
				require.NoError(t, err, "re-sending the username is a write (reason matched: %s)", reasonOf(err))
				assert.False(t, renamed, "re-sending the username renames nothing")
				assert.Equal(t, ada.Username, got.Username)
			},
		},
		{
			name: "RefusedRenameReservesNothing",
			act: func(ctx context.Context, t *testing.T, p Ports, ada admin.User, rel admin.UsernameRelease) (admin.User, bool, error) {
				t.Helper()
				name := username(t, 8)

				return p.Users.UpdateUser(ctx, ada.ID, ada.Version-1, admin.UserChange{Username: &name}, rel)
			},
			assert: func(t *testing.T, _, _ admin.User, renamed bool, err error) {
				t.Helper()
				require.ErrorIs(t, err, admin.ErrStaleUpdate, "a rename at a stale version is refused")
				assert.False(t, renamed, "a refused rename reports no rename")
			},
		},
		{
			// ada still holds her username in its new case, so she releases
			// nothing: a reservation of the old case would outlive her next
			// rename made without a release, and keep every case variant from
			// everyone.
			name: "CaseOnlyRenameReservesNothing",
			act: func(ctx context.Context, t *testing.T, p Ports, ada admin.User, rel admin.UsernameRelease) (admin.User, bool, error) {
				t.Helper()
				upper := strings.ToUpper(ada.Username)
				require.NotEqual(t, ada.Username, upper, "the case must differ")

				return p.Users.UpdateUser(ctx, ada.ID, ada.Version, admin.UserChange{Username: &upper}, rel)
			},
			assert: func(t *testing.T, ada, got admin.User, renamed bool, err error) {
				t.Helper()
				require.NoError(t, err, "a case-only rename is a write (reason matched: %s)", reasonOf(err))
				assert.True(t, renamed, "a case-only rename renames")
				assert.Equal(t, strings.ToUpper(ada.Username), got.Username)
			},
			kept: strings.ToUpper,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			f := newFixture(t)
			p := portsAt(t, f, reservationEpoch)
			old := username(t, 0)

			ada, err := p.Users.CreateUser(ctx, admin.NewUser{ID: newUserID(t), Username: old, Name: "Ada"})
			require.NoError(t, err, "the case could not create the user it needs")
			// A second write, so a stale version exists to name.
			name := "Ada"
			ada, _, err = p.Users.UpdateUser(ctx, ada.ID, ada.Version, admin.UserChange{Name: &name}, admin.UsernameRelease{})
			require.NoError(t, err, "the case could not update the user it needs")

			got, renamed, err := tc.act(ctx, t, p, ada, release(reservationEpoch.Add(reservationPeriod)))
			tc.assert(t, ada, got, renamed, err)

			kept := old
			if tc.kept != nil {
				kept = tc.kept(old)
			}
			current := mustGetUser(ctx, t, f, ada.ID)
			require.Equal(t, kept, current.Username, "the write must leave the username it promises")

			// Released with no reservation, the old username is free at once.
			renameAt(ctx, t, f, reservationEpoch, current, username(t, 5), admin.UsernameRelease{})

			_, err = createAt(ctx, t, f, reservationEpoch.Add(10*time.Minute), old)
			require.NoError(t, err, "a write that released nothing must reserve nothing (reason matched: %s)",
				reasonOf(err))
		})
	}
}

// runPurgeCase checks that a purge removes the reservations that ended at or
// before its cutoff and keeps the live ones: one reservation ended an hour
// before the cutoff, one ends exactly at it, and another ends an hour after
// it. The purge reports exactly the two it removed, which no longer refuse
// even at a store time when they would still have been live; the kept one
// still refuses.
//
// The count is exact because no other case records a reservation ending in
// the purge's era (see purgeEpoch). It therefore needs that no other run of
// the suite over the same records purges at the same time.
func runPurgeCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	ctx := t.Context()
	f := newFixture(t)

	ended, atCutoff, live := username(t, 0), username(t, 2), username(t, 1)
	endedAt := purgeEpoch.Add(-reservationPeriod)

	p := portsAt(t, f, endedAt.Add(-reservationPeriod))
	ada, err := p.Users.CreateUser(ctx, admin.NewUser{ID: newUserID(t), Username: ended, Name: "Ada"})
	require.NoError(t, err, "the case could not create the user it needs")
	renameAt(ctx, t, f, endedAt.Add(-reservationPeriod), ada, username(t, 5), release(endedAt))

	carol, err := portsAt(t, f, endedAt).Users.CreateUser(ctx,
		admin.NewUser{ID: newUserID(t), Username: atCutoff, Name: "Carol"})
	require.NoError(t, err, "the case could not create the user it needs")
	renameAt(ctx, t, f, endedAt, carol, username(t, 7), release(purgeEpoch))

	bob, err := portsAt(t, f, purgeEpoch).Users.CreateUser(ctx,
		admin.NewUser{ID: newUserID(t), Username: live, Name: "Bob"})
	require.NoError(t, err, "the case could not create the user it needs")
	renameAt(ctx, t, f, purgeEpoch, bob, username(t, 6), release(purgeEpoch.Add(reservationPeriod)))

	n, err := portsAt(t, f, purgeEpoch).Users.PurgeUsernameReservations(ctx, purgeEpoch)
	require.NoError(t, err, "the purge must succeed (reason matched: %s)", reasonOf(err))
	assert.Equal(t, 2, n, "the purge must report exactly the two reservations that ended at or before its cutoff")

	// Half an hour before its end the purged reservation would still refuse.
	_, err = createAt(ctx, t, f, endedAt.Add(-reservationPeriod/2), ended)
	assert.NoError(t, err, "the ended reservation must be purged (reason matched: %s)", reasonOf(err))

	// A reservation ending exactly at the cutoff has ended by it.
	_, err = createAt(ctx, t, f, purgeEpoch.Add(-reservationPeriod/2), atCutoff)
	assert.NoError(t, err, "the reservation ending at the cutoff must be purged (reason matched: %s)", reasonOf(err))

	id, err := createAt(ctx, t, f, purgeEpoch.Add(10*time.Minute), live)
	requireRefusedUnwritten(ctx, t, f, err, id, live)
}

// importResult is what an import reservation case's act returns: the reserved
// username, the record of the user the write under test changed as it was
// before the write (zero when it creates one), the identifier the write under
// test used, and its error.
type importResult struct {
	old    string
	before admin.User
	id     identity.UserID
	err    error
}

// importAt returns the fixture's import port with the store clock at now.
func importAt(t *testing.T, f Fixture, now time.Time) admin.ImportStore {
	t.Helper()

	p := portsAt(t, f, now)
	require.NotNil(t, p.Importer, "the fixture gave no import port at a fixed clock")

	return p.Importer
}

// importCreated imports in at store time now, requiring it to create the user.
func importCreated(ctx context.Context, t *testing.T, f Fixture, now time.Time, in admin.ImportedUser) {
	t.Helper()

	out, err := importAt(t, f, now).ImportUser(ctx, cloneImport(in), admin.UsernameRelease{})
	require.NoError(t, err, "the case could not import the user it needs (reason matched: %s)", reasonOf(err))
	require.Equal(t, admin.ImportCreated, out.Outcome)
}

// runImportReservationCases checks that an import honours a live reservation
// for another identifier, whether it creates a user or renames one, and that
// an import that renames records the reservation its release asks for, and
// none for a zero release (D11).
func runImportReservationCases(t *testing.T, newFixture Factory) {
	t.Helper()

	type testCase struct {
		name   string
		act    func(ctx context.Context, t *testing.T, f Fixture) importResult
		assert func(ctx context.Context, t *testing.T, f Fixture, r importResult)
	}

	refused := func(ctx context.Context, t *testing.T, f Fixture, r importResult) {
		t.Helper()
		requireRefusedUnwritten(ctx, t, f, r.err, r.id, r.old)
	}

	cases := []testCase{
		{
			// Import of another identifier.
			name: "ImportRefused",
			act: func(ctx context.Context, t *testing.T, f Fixture) importResult {
				e := arrangeReserved(ctx, t, f)

				in := importedUser(t, 2)
				in.Username = e.old
				_, err := importAt(t, f, reservationEpoch.Add(10*time.Minute)).ImportUser(ctx, in, admin.UsernameRelease{})

				return importResult{old: e.old, id: in.ID, err: err}
			},
			assert: refused,
		},
		{
			// An import renaming an existing user onto a username another
			// user's live reservation holds is refused, and changes nothing.
			name: "ImportRenameOntoRefused",
			act: func(ctx context.Context, t *testing.T, f Fixture) importResult {
				e := arrangeReserved(ctx, t, f)

				in := importedUser(t, 2)
				importCreated(ctx, t, f, reservationEpoch, in)
				before := mustGetUser(ctx, t, f, in.ID)

				renamed := cloneImport(in)
				renamed.Username = e.old
				_, err := importAt(t, f, reservationEpoch.Add(10*time.Minute)).ImportUser(ctx, renamed,
					release(reservationEpoch.Add(10*time.Minute+reservationPeriod)))

				return importResult{old: e.old, before: before, id: in.ID, err: err}
			},
			assert: func(ctx context.Context, t *testing.T, f Fixture, r importResult) {
				t.Helper()
				requireAlreadyExists(t, r.err, admin.FieldUsername, "an import renaming onto a reserved username")
				assert.NotContains(t, r.err.Error(), r.old, "error text never contains a username")
				assert.Equal(t, r.before, mustGetUser(ctx, t, f, r.id), "the refused import must change nothing")
			},
		},
		{
			name: "ImportRenameRecords",
			act: func(ctx context.Context, t *testing.T, f Fixture) importResult {
				in := importedUser(t, 0)
				importCreated(ctx, t, f, reservationEpoch, in)

				renamed := cloneImport(in)
				renamed.Username = username(t, 5)
				out, err := importAt(t, f, reservationEpoch).ImportUser(ctx, renamed,
					release(reservationEpoch.Add(reservationPeriod)))
				require.NoError(t, err, "an import that renames must succeed (reason matched: %s)", reasonOf(err))
				require.Equal(t, admin.ImportUpdated, out.Outcome)

				id, err := createAt(ctx, t, f, reservationEpoch.Add(10*time.Minute), in.Username)

				return importResult{old: in.Username, id: id, err: err}
			},
			assert: refused,
		},
		{
			// An import renaming the releaser back onto her reserved
			// username takes it back and ends the reservation: renamed away
			// again with no release, the name is free to another user well
			// before the reservation's end.
			name: "ImportReleaserTakesBack",
			act: func(ctx context.Context, t *testing.T, f Fixture) importResult {
				in := importedUser(t, 0)
				importCreated(ctx, t, f, reservationEpoch, in)

				for i, step := range []struct {
					name string
					rel  admin.UsernameRelease
				}{
					{username(t, 5), release(reservationEpoch.Add(reservationPeriod))},
					{in.Username, admin.UsernameRelease{}},
					{username(t, 6), admin.UsernameRelease{}},
				} {
					next := cloneImport(in)
					next.Username = step.name
					out, err := importAt(t, f, reservationEpoch.Add(time.Duration(i)*time.Minute)).ImportUser(ctx, next,
						step.rel)
					require.NoError(t, err, "import rename %d must succeed (reason matched: %s)", i, reasonOf(err))
					require.Equal(t, admin.ImportUpdated, out.Outcome)
				}

				id, err := createAt(ctx, t, f, reservationEpoch.Add(10*time.Minute), in.Username)

				return importResult{old: in.Username, id: id, err: err}
			},
			assert: func(ctx context.Context, t *testing.T, f Fixture, r importResult) {
				t.Helper()
				require.NoError(t, r.err, "a username taken back is no longer reserved (reason matched: %s)",
					reasonOf(r.err))
				assert.Equal(t, r.id, mustGetUser(ctx, t, f, r.id).ID)
			},
		},
		{
			// An import that changes only the case of the user's own username
			// releases nothing, whatever release it carries: renamed away
			// again with no release, the old spelling is free to another user
			// at once.
			name: "ImportCaseOnlyRenameReservesNothing",
			act: func(ctx context.Context, t *testing.T, f Fixture) importResult {
				in := importedUser(t, 0)
				importCreated(ctx, t, f, reservationEpoch, in)

				for i, step := range []struct {
					name string
					rel  admin.UsernameRelease
				}{
					{strings.ToUpper(in.Username), release(reservationEpoch.Add(reservationPeriod))},
					{username(t, 6), admin.UsernameRelease{}},
				} {
					next := cloneImport(in)
					next.Username = step.name
					out, err := importAt(t, f, reservationEpoch.Add(time.Duration(i)*time.Minute)).ImportUser(ctx, next,
						step.rel)
					require.NoError(t, err, "import rename %d must succeed (reason matched: %s)", i, reasonOf(err))
					require.Equal(t, admin.ImportUpdated, out.Outcome)
				}

				id, err := createAt(ctx, t, f, reservationEpoch.Add(10*time.Minute), in.Username)

				return importResult{old: in.Username, id: id, err: err}
			},
			assert: func(ctx context.Context, t *testing.T, f Fixture, r importResult) {
				t.Helper()
				require.NoError(t, r.err, "a case-only import rename must reserve nothing (reason matched: %s)",
					reasonOf(r.err))
				assert.Equal(t, r.id, mustGetUser(ctx, t, f, r.id).ID)
			},
		},
		{
			// An import that renames under a zero release records nothing:
			// the old username is free at once.
			name: "ImportRenameZeroReleaseRecordsNothing",
			act: func(ctx context.Context, t *testing.T, f Fixture) importResult {
				in := importedUser(t, 0)
				importCreated(ctx, t, f, reservationEpoch, in)

				renamed := cloneImport(in)
				renamed.Username = username(t, 5)
				out, err := importAt(t, f, reservationEpoch).ImportUser(ctx, renamed, admin.UsernameRelease{})
				require.NoError(t, err, "an import that renames must succeed (reason matched: %s)", reasonOf(err))
				require.Equal(t, admin.ImportUpdated, out.Outcome)

				id, err := createAt(ctx, t, f, reservationEpoch.Add(10*time.Minute), in.Username)

				return importResult{old: in.Username, id: id, err: err}
			},
			assert: func(ctx context.Context, t *testing.T, f Fixture, r importResult) {
				t.Helper()
				require.NoError(t, r.err, "a zero release must reserve nothing (reason matched: %s)", reasonOf(r.err))
				assert.Equal(t, r.id, mustGetUser(ctx, t, f, r.id).ID)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			f := newFixture(t)

			tc.assert(ctx, t, f, tc.act(ctx, t, f))
		})
	}
}
