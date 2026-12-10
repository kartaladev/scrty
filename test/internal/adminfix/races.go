package adminfix

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
)

// callResult is what one concurrent call returned.
type callResult struct{ err error }

// runRetireRacesDelete checks that a password retire and a soft deletion of
// one user serialise on the user's row (D13, F76), in either order, so no
// history entry outlives the deletion. A password change reads the user, the
// policy retires the replaced hash, then the store writes the new one; a
// deletion committing in between must leave no history behind.
//
// Caller B holds one of the two operations open in its own transaction, the
// other runs concurrently and must wait for B; B then commits.
func runRetireRacesDelete(t *testing.T, h Harness) {
	t.Helper()

	hist, ok := h.Users.(password.History)
	require.True(t, ok, "the identity store implements password.History")

	type testCase struct {
		name string
		// held runs inside caller B's transaction, which stays open.
		held func(ctx context.Context, id identity.UserID, version int64) error
		// waiting runs concurrently, outside B, and must wait for B.
		waiting func(ctx context.Context, id identity.UserID, version int64) error
		assert  func(t *testing.T, waitingErr error)
	}

	retire := func(ctx context.Context, id identity.UserID, _ int64) error {
		return hist.RetirePassword(ctx, id, []byte("$old-hash"), 5)
	}
	remove := func(ctx context.Context, id identity.UserID, version int64) error {
		return h.Users.DeleteUser(ctx, id, version)
	}

	cases := []testCase{
		{
			name: "a retire waiting on a deletion finds the user deleted and records nothing",
			held: remove, waiting: retire,
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, identity.ErrUserNotFound,
					"a retire for a user deleted while it waited is refused as not found")
				assert.ErrorIs(t, err, admin.ErrNotFound, "and matches the administration ports' not-found")
				noValues(t, err, "$old-hash")
			},
		},
		{
			name: "a deletion waiting on a retire removes what the retire recorded",
			held: retire, waiting: remove,
			assert: func(t *testing.T, err error) {
				require.NoError(t, err, "the deletion goes ahead once the retire commits")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			u := create(t, h, admin.NewUser{Username: uniq("retire")})

			ctxB, pidB, commitB, _ := h.Ambient(ctx, t)
			require.NoError(t, tc.held(ctxB, u.ID, u.Version))

			done := make(chan callResult, 1)
			ctxA, cancelA := context.WithTimeout(ctx, importQueueBound)
			defer cancelA()
			go func() { done <- callResult{tc.waiting(ctxA, u.ID, u.Version)} }()

			waitBlockedBy(t, h.DB, pidB, done)
			require.NoError(t, commitB())

			select {
			case r := <-done:
				tc.assert(t, r.err)
			case <-time.After(importQueueBound):
				require.Fail(t, "the waiting call never finished")
			}

			assert.Equal(t, 0, count(t, h.DB, `SELECT count(*) FROM scrty_password_history WHERE user_id = $1`,
				string(u.ID)), "a deleted user keeps no password history")
			assert.Equal(t, 1, count(t, h.DB,
				`SELECT count(*) FROM scrty_users WHERE id = $1 AND deleted_at IS NOT NULL`, string(u.ID)),
				"the user is deleted")
		})
	}
}

// runImportCollisionField checks that an import changing both the username
// and the email names the field that actually collided, when the collision is
// only seen by the database's unique index: caller B, a writer that takes none
// of the store's identifier locks (the consumer's own SQL), inserts a user
// holding the email and leaves it uncommitted, so the import's check does not
// see it and its write waits on the index. B commits, and the write fails on
// the email alone: the new username is free.
func runImportCollisionField(t *testing.T, h Harness, newImported func(t *testing.T, roles ...string) admin.ImportedUser) {
	t.Parallel()

	ctx := t.Context()
	in := newImported(t)
	out, err := h.Imports.ImportUser(ctx, in, admin.UsernameRelease{})
	require.NoError(t, err)
	require.Equal(t, admin.ImportCreated, out.Outcome)

	taken := uniq("raced") + "@example.com"

	txB, err := h.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = txB.Rollback() })
	var pidB int
	require.NoError(t, txB.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pidB))
	_, err = txB.ExecContext(ctx, `INSERT INTO scrty_users (id, name, username, password, role, email, created_at,
  updated_at) VALUES ($1, 'Raced', $2, '\x01', '', $3, now(), now())`, string(newID(t)), uniq("raced"), taken)
	require.NoError(t, err)

	changed := in
	changed.Username = uniq("free")
	changed.Email = taken

	done := make(chan importResult, 1)
	ctxA, cancelA := context.WithTimeout(ctx, importQueueBound)
	defer cancelA()
	go func() {
		o, err := h.Imports.ImportUser(ctxA, changed, admin.UsernameRelease{})
		done <- importResult{o.Outcome, err}
	}()

	waitBlockedBy(t, h.DB, pidB, done)
	require.NoError(t, txB.Commit())

	select {
	case a := <-done:
		requireExists(t, a.err, admin.FieldEmail)
		noValues(t, a.err, changed.Username, changed.Email)
	case <-time.After(importQueueBound):
		require.Fail(t, "the waiting import never finished")
	}

	got, err := h.Users.GetUser(ctx, in.ID)
	require.NoError(t, err)
	assert.Equal(t, in.Username, got.Username, "the refused import changed nothing")
	assert.Equal(t, in.Email, got.Email, "the refused import changed nothing")
}

// runRetireThenSetPassword checks that two password changes of one user, each
// inside its caller's transaction, queue rather than deadlock. A password
// change retires the replaced hash (RetirePassword) and then writes the new
// one (SetPassword), and the caller's transaction holds every row lock either
// takes until it ends. Were the retire's user-row lock weaker than the
// write's, both callers could hold it and each then wait on the other's to
// take the write's lock: a deadlock, which PostgreSQL breaks by aborting one
// of them (SQLSTATE 40P01). With one lock strength the second change waits for
// the first to commit, then fails on its version alone.
func runRetireThenSetPassword(t *testing.T, h Harness) {
	t.Helper()
	t.Parallel()

	hist, ok := h.Users.(password.History)
	require.True(t, ok, "the identity store implements password.History")

	ctx := t.Context()
	u := create(t, h, admin.NewUser{Username: uniq("retire-set")})

	change := func(ctx context.Context, hash string) error {
		if err := hist.RetirePassword(ctx, u.ID, []byte("$old-hash"), 5); err != nil {
			return err
		}
		_, err := h.Users.SetPassword(ctx, u.ID, u.Version, []byte(hash), time.Now())

		return err
	}

	ctxA, pidA, commitA, _ := h.Ambient(ctx, t)
	ctxB, _, commitB, rollbackB := h.Ambient(ctx, t)

	require.NoError(t, hist.RetirePassword(ctxA, u.ID, []byte("$old-hash"), 5),
		"caller A retires the replaced hash")

	done := make(chan callResult, 1)
	go func() {
		err := change(ctxB, "$hash-b")
		if err == nil {
			err = commitB()
		} else {
			rollbackB()
		}
		done <- callResult{err}
	}()

	waitBlockedBy(t, h.DB, pidA, done)

	_, errA := h.Users.SetPassword(ctxA, u.ID, u.Version, []byte("$hash-a"), time.Now())
	require.NoError(t, errA, "caller A's password write must not be aborted by caller B's change")
	require.NoError(t, commitA())

	select {
	case r := <-done:
		require.ErrorIs(t, r.err, admin.ErrStaleUpdate,
			"caller B waits for A and then fails on its version alone, never on a deadlock: %v", r.err)
	case <-time.After(importQueueBound):
		require.Fail(t, "caller B's password change never finished")
	}

	hash, err := h.Users.CurrentPasswordHash(ctx, u.ID)
	require.NoError(t, err)
	assert.Equal(t, []byte("$hash-a"), hash, "caller A's password is the one stored")
}

// racingRenameRounds is how many times runRacingRename releases its pair.
const racingRenameRounds = 50

// runRacingRename checks that a rename and an email update claiming one value
// serialise on the identifier lock (D2): a rename of ada to x@example.com and
// an email update of bob to x@example.com, released together, never both
// succeed, since no unique index spans a username and an email. Exactly one
// succeeds, as nobody else holds the value, and the other is refused naming
// its own field.
func runRacingRename(t *testing.T, h Harness) {
	t.Parallel()

	for round := range racingRenameRounds {
		value := uniq("x") + "@example.com"
		ada := create(t, h, admin.NewUser{Username: uniq("ada")})
		bob := create(t, h, admin.NewUser{Username: uniq("bob")})

		// A bounded round: a stuck lock fails the round rather than hanging
		// the run until the test timeout.
		ctx, cancel := context.WithTimeout(t.Context(), importQueueBound)

		errs := race(2, func(i int) error {
			if i == 0 {
				_, _, err := h.Users.UpdateUser(ctx, ada.ID, ada.Version, admin.UserChange{Username: &value}, admin.UsernameRelease{})
				return err
			}
			_, _, err := h.Users.UpdateUser(ctx, bob.ID, bob.Version, admin.UserChange{Email: &value}, admin.UsernameRelease{})
			return err
		})

		cancel()

		fields := [2]string{admin.FieldUsername, admin.FieldEmail}
		ok := 0
		for i, err := range errs {
			if err == nil {
				ok++
				continue
			}
			requireExists(t, err, fields[i])
			noValues(t, err, value)
		}
		require.Equal(t, 1, ok, "round %d: a rename and an email update claiming one value must not both "+
			"succeed, nor both fail when nobody else holds it", round)
	}
}

// reservationRaceRounds is how many times each released-together race of the
// reservation cases runs.
const reservationRaceRounds = 20

// runRacingCreation checks that a creation of a username racing the rename
// that releases it under a reservation is refused whichever commits first
// (D10, "Racing creation"), through the admin port's CreateUser and the
// identity port's Provision alike. Two interleavings are forced:
//
//   - rename held open: caller B renames ada away under a live release in its
//     own transaction and leaves it uncommitted; the creation must wait for B
//     on the identifier lock of ada's username, which the rename takes, and
//     once B commits it is refused, the name being reserved. A creation that
//     checked the reservation before taking that lock would find none and
//     then take the freed name.
//   - released together: the rename and the creation start at one barrier,
//     each in its own transaction, round after round; whichever runs first,
//     the creation is refused (before the rename the name is taken, after it
//     reserved) and the rename succeeds.
func runRacingCreation(t *testing.T, h Harness) {
	t.Helper()

	prov := provisioner(t, h)

	type testCase struct {
		name string
		// create creates a user named name. The identifier is minted by the
		// caller, so create makes no assertion on a goroutine other than the
		// test's own.
		create func(ctx context.Context, name string, id identity.UserID) error
		// refused asserts err is the creation's refusal of a taken username.
		refused func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "CreateUser",
			create: func(ctx context.Context, name string, id identity.UserID) error {
				_, err := h.Users.CreateUser(ctx, admin.NewUser{ID: id, Username: name})
				return err
			},
			refused: func(t *testing.T, err error) {
				t.Helper()
				requireExists(t, err, admin.FieldUsername)
			},
		},
		{
			name: "Provision",
			create: func(ctx context.Context, name string, _ identity.UserID) error {
				_, err := prov.Provision(ctx, name)
				return err
			},
			refused: func(t *testing.T, err error) {
				t.Helper()
				require.ErrorIs(t, err, identity.ErrUserExists)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/rename held open", func(t *testing.T) {
			t.Parallel()
			require.NotNil(t, h.Ambient, "the case needs the harness to open a caller's transaction")

			ctx := t.Context()
			ada := create(t, h, admin.NewUser{Username: uniq("held")})

			ctxB, pidB, commitB, _ := h.Ambient(ctx, t)
			renameReleasing(ctxB, t, h, ada, liveRelease())

			done := make(chan callResult, 1)
			ctxA, cancelA := context.WithTimeout(ctx, importQueueBound)
			defer cancelA()
			id := newID(t)
			go func() { done <- callResult{tc.create(ctxA, ada.Username, id)} }()

			waitBlockedBy(t, h.DB, pidB, done)
			require.NoError(t, commitB())

			select {
			case r := <-done:
				tc.refused(t, r.err)
				noValues(t, r.err, ada.Username)
			case <-time.After(importQueueBound):
				require.Fail(t, "the waiting creation never finished")
			}

			assert.Equal(t, 0, usersNamed(t, h.DB, ada.Username), "the reserved username is held by no one")
		})

		t.Run(tc.name+"/released together", func(t *testing.T) {
			t.Parallel()

			for round := range reservationRaceRounds {
				ada := create(t, h, admin.NewUser{Username: uniq("race")})
				to := uniq("renamed")
				id := newID(t)

				ctx, cancel := context.WithTimeout(t.Context(), importQueueBound)
				errs := race(2, func(i int) error {
					if i == 0 {
						_, _, err := h.Users.UpdateUser(ctx, ada.ID, ada.Version, admin.UserChange{Username: &to},
							liveRelease())
						return err
					}

					return tc.create(ctx, ada.Username, id)
				})
				cancel()

				require.NoError(t, errs[0], "round %d: the rename must succeed", round)
				require.Error(t, errs[1], "round %d: the creation of the released username must be refused", round)
				tc.refused(t, errs[1])
				noValues(t, errs[1], ada.Username)
				require.Equal(t, 0, usersNamed(t, h.DB, ada.Username),
					"round %d: the reserved username is held by no one", round)
			}
		})
	}
}

// runTwoClaims checks that two renames claiming one released username at once
// serialise on its identifier lock: at most one succeeds, and the other is
// refused naming the username. While the reservation is live, only its
// releaser's take-back can succeed; once it has ended, exactly one of two
// other users takes the name.
func runTwoClaims(t *testing.T, h Harness) {
	t.Helper()

	type testCase struct {
		name string
		// release is the release ada's rename away from the name records.
		release func() admin.UsernameRelease
		// claimants are the users racing to rename onto the name, given ada
		// after she released it.
		claimants func(t *testing.T, ada admin.User) []admin.User
		assert    func(t *testing.T, round int, errs []error)
	}

	cases := []testCase{
		{
			name:    "the releaser's take-back and another user's rename",
			release: liveRelease,
			claimants: func(t *testing.T, ada admin.User) []admin.User {
				return []admin.User{ada, create(t, h, admin.NewUser{Username: uniq("bob")})}
			},
			assert: func(t *testing.T, round int, errs []error) {
				t.Helper()
				require.NoError(t, errs[0], "round %d: the releaser takes the name back", round)
				requireExists(t, errs[1], admin.FieldUsername)
			},
		},
		{
			name:    "two other users after the reservation ended",
			release: func() admin.UsernameRelease { return releaseUntil(time.Now().Add(-time.Second)) },
			claimants: func(t *testing.T, _ admin.User) []admin.User {
				return []admin.User{
					create(t, h, admin.NewUser{Username: uniq("bob")}),
					create(t, h, admin.NewUser{Username: uniq("carol")}),
				}
			},
			assert: func(t *testing.T, round int, errs []error) {
				t.Helper()
				ok := 0
				for _, err := range errs {
					if err == nil {
						ok++
						continue
					}
					requireExists(t, err, admin.FieldUsername)
				}
				require.Equal(t, 1, ok, "round %d: exactly one claim of a free username succeeds", round)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for round := range reservationRaceRounds {
				ada := create(t, h, admin.NewUser{Username: uniq("claimed")})
				name := ada.Username
				ada = renameReleasing(t.Context(), t, h, ada, tc.release())
				claimants := tc.claimants(t, ada)

				ctx, cancel := context.WithTimeout(t.Context(), importQueueBound)
				errs := race(len(claimants), func(i int) error {
					u := claimants[i]
					_, _, err := h.Users.UpdateUser(ctx, u.ID, u.Version, admin.UserChange{Username: &name},
						admin.UsernameRelease{})
					return err
				})
				cancel()

				tc.assert(t, round, errs)
				for _, err := range errs {
					if err != nil {
						noValues(t, err, name)
					}
				}
				require.Equal(t, 1, usersNamed(t, h.DB, name), "round %d: one user holds the name", round)
			}
		})
	}
}
