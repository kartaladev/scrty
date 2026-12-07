package admintest

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
)

// guardRaces checks the write guards under concurrent writes. Each race runs
// raceRounds rounds, each a subtest over a world of its own, so the users a
// round seeds are deleted before the next starts. In every round the writes
// are released together (together) while a barrier from GuardedFixture holds
// the lock they all need, and the barrier is released only once every write
// waits for it: both are in flight before either takes it.
func guardRaces(t *testing.T, f Fixture) {
	type race struct {
		name string
		// round seeds a world and runs one round.
		round func(ctx context.Context, t *testing.T, w *guardWorld)
	}

	races := []race{
		{name: "DemotionRacesWrite", round: raceDemotion},
		{name: "DemotionQueuedBeforeWrite", round: raceDemotionQueued},
		{name: "LastTwoHoldersRemoved", round: raceLastTwoHolders},
		{name: "CrossRoleUpdates", round: raceCrossRoles},
		{name: "SharedRoleUpdates", round: raceSharedRole},
		{name: "RoleDeleteRacesLock", round: raceRoleDelete},
	}

	for _, r := range races {
		t.Run(r.name, func(t *testing.T) {
			for round := range raceRounds {
				ok := t.Run("round-"+strconv.Itoa(round), func(t *testing.T) {
					ctx := t.Context()
					r.round(ctx, t, newGuardWorld(ctx, t, f))
				})
				if !ok {
					return
				}
			}
		})
	}
}

// raceDemotion: ann holds super role sec and root's active role is super role
// ops; ann clears the super flag of ops while root updates carol's display
// name, a write that takes no last-super point. ops is held locked for
// update until both wait for it: root's write must lock the role it judges
// root by. Root's update commits before the clearing, or is judged after it
// and refused by super-actor.
func raceDemotion(ctx context.Context, t *testing.T, w *guardWorld) {
	root := w.addUser(ctx, t, w.ops)
	ann := w.addUser(ctx, t, w.sec)
	carol := w.addUser(ctx, t, w.help)
	cv, rv := w.version(ctx, t, carol), w.roleVersion(ctx, t, w.ops)

	hold, err := w.g.HoldRole(ctx, w.ops, RoleLockUpdate)
	require.NoError(t, err)

	errs := togetherHeld(ctx, t, hold, 2, func(ctx context.Context, i int) error {
		if i == 0 {
			return w.clearSuper(asRole(ctx, ann, w.sec, true), w.ops, rv)
		}

		name := "Renamed in the race"
		_, _, err := w.g.Users().UpdateUser(asRole(ctx, root, w.ops, true), carol.id, cv,
			admin.UserChange{Name: &name}, admin.UsernameRelease{})

		return err
	})

	require.NoError(t, errs[0], "ann's clearing must commit: she remains a super-role holder through sec")

	if errs[1] != nil {
		requireEscalation(t, errs[1], admin.RuleSuperActor, root, carol)
		assert.Equal(t, cv, w.version(ctx, t, carol), "a refused update must change nothing")
	}
}

// raceDemotionQueued: as raceDemotion, but in a known order. ops is held
// locked for update; ann's clearing of its super flag starts and queues for
// it, then root's update of carol's display name starts and queues behind
// her. Row locks are granted in queue order, so once the hold is released
// ann's clearing commits first, and root's write, judged after it, must be
// refused by super-actor. A store that reads the actor's role before locking
// it, and decides by that read once it holds the lock, lets root's write
// through.
func raceDemotionQueued(ctx context.Context, t *testing.T, w *guardWorld) {
	root := w.addUser(ctx, t, w.ops)
	ann := w.addUser(ctx, t, w.sec)
	carol := w.addUser(ctx, t, w.help)
	cv, rv := w.version(ctx, t, carol), w.roleVersion(ctx, t, w.ops)

	hold, err := w.g.HoldRole(ctx, w.ops, RoleLockUpdate)
	require.NoError(t, err)

	q := newQueuedCalls(t, hold)

	annDone := q.start(ctx, func(ctx context.Context) error {
		return w.clearSuper(asRole(ctx, ann, w.sec, true), w.ops, rv)
	})
	q.awaitWaiting(ctx, 1)

	rootDone := q.start(ctx, func(ctx context.Context) error {
		name := "Renamed behind the demotion"
		_, _, err := w.g.Users().UpdateUser(asRole(ctx, root, w.ops, true), carol.id, cv,
			admin.UserChange{Name: &name}, admin.UsernameRelease{})

		return err
	})
	q.awaitWaiting(ctx, 2)

	q.release()

	require.NoError(t, q.result(annDone), "ann's clearing, queued first, must commit: she remains a super-role "+
		"holder through sec")

	err = q.result(rootDone)
	require.Error(t, err, "root's write, queued behind the clearing of his role's super flag, must be judged after it")
	requireEscalation(t, err, admin.RuleSuperActor, root, carol)
	assert.Equal(t, cv, w.version(ctx, t, carol), "a refused update must change nothing")
}

// queuedCalls starts calls one by one while hold is held, so they queue for
// it in a known order.
type queuedCalls struct {
	t    *testing.T
	hold ProtectionHold

	released atomic.Bool
	returned atomic.Int64
	once     sync.Once
	relErr   error
}

func newQueuedCalls(t *testing.T, hold ProtectionHold) *queuedCalls {
	t.Helper()

	q := &queuedCalls{t: t, hold: hold}
	t.Cleanup(func() { q.doRelease() })

	return q
}

func (q *queuedCalls) doRelease() {
	q.once.Do(func() {
		q.released.Store(true)
		q.relErr = q.hold.Release()
	})
}

// start runs fn in a goroutine of its own and returns where its error
// arrives. A call that returns while the hold is held fails the case: it did
// not wait for the held lock.
func (q *queuedCalls) start(ctx context.Context, fn func(ctx context.Context) error) <-chan error {
	done := make(chan error, 1)

	go func() {
		err := fn(ctx)
		if !q.released.Load() {
			err = errors.Join(errReturnedEarly, err)
		}

		q.returned.Add(1)
		done <- err
	}()

	return done
}

var errReturnedEarly = errors.New("admintest: a guarded write did not wait for the held lock")

// awaitWaiting waits until at least n calls wait for the hold, failing the
// case at raceBound or as soon as a call returns while the hold is held.
func (q *queuedCalls) awaitWaiting(ctx context.Context, n int) {
	q.t.Helper()

	deadline := time.Now().Add(raceBound)

	for {
		if q.returned.Load() > 0 {
			require.FailNow(q.t, "a guarded write did not wait for the held lock",
				"a write returned while the lock was held, before %d writes queued for it", n)
		}

		waiting, err := waitingBy(ctx, q.hold, deadline)
		require.NoError(q.t, err, "the case could not read how many writes wait")

		if waiting >= n {
			return
		}

		if time.Now().After(deadline) {
			require.FailNowf(q.t, "the guarded writes never queued for the held lock",
				"%d of %d writes waited after %v", waiting, n, raceBound)
		}

		time.Sleep(waitPoll)
	}
}

// waitingBy reads how many calls wait for hold, giving the read no longer
// than deadline: a Waiting that blocks cannot hold the case past raceBound.
func waitingBy(ctx context.Context, hold ProtectionHold, deadline time.Time) (int, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	return hold.Waiting(ctx)
}

// release gives the hold up.
func (q *queuedCalls) release() {
	q.t.Helper()

	q.doRelease()
	require.NoError(q.t, q.relErr, "the held lock could not be released")
}

// result returns the error of the call done reports, failing the case when it
// has not returned within raceBound.
func (q *queuedCalls) result(done <-chan error) error {
	q.t.Helper()

	timer := time.NewTimer(raceBound)
	defer timer.Stop()

	select {
	case err := <-done:
		require.NotErrorIs(q.t, err, errReturnedEarly, "concurrent guarded writes are not serialised on the role")

		return err
	case <-timer.C:
		require.FailNowf(q.t, "a guarded write never returned", "it had not returned %v after the lock was released",
			raceBound)

		return nil
	}
}

// raceLastTwoHolders: ann and ben are the only super-role holders, and ann
// deactivates ben while ben deactivates ann, both waiting for the last-super
// point. Exactly one commits, and the other is refused as removing the last
// super-role holder.
func raceLastTwoHolders(ctx context.Context, t *testing.T, w *guardWorld) {
	ann := w.addUser(ctx, t, w.ops)
	ben := w.addUser(ctx, t, w.sec)
	av, bv := w.version(ctx, t, ann), w.version(ctx, t, ben)

	hold, err := w.g.HoldLastSuper(ctx)
	require.NoError(t, err)

	errs := togetherHeld(ctx, t, hold, 2, func(ctx context.Context, i int) error {
		if i == 0 {
			_, _, err := w.g.Users().SetActive(asRole(ctx, ann, w.ops, true), ben.id, bv, false)

			return err
		}

		_, _, err := w.g.Users().SetActive(asRole(ctx, ben, w.sec, true), ann.id, av, false)

		return err
	})

	var ok, refused int

	for i, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, admin.ErrLastHolder):
			requireLastSuper(t, err, ann, ben)

			refused++
		default:
			assert.Failf(t, "unexpected error", "write %d: %v", i, err)
		}
	}

	assert.Equal(t, 1, ok, "exactly one deactivation must commit: %v", errs)
	assert.Equal(t, 1, refused, "exactly one deactivation must be refused: %v", errs)

	holders := 0
	if w.holdsSuper(ctx, t, ann, w.ops) {
		holders++
	}

	if w.holdsSuper(ctx, t, ben, w.sec) {
		holders++
	}

	assert.Equal(t, 1, holders, "exactly one super-role holder must remain")
}

// raceCrossRoles: ann, whose active role is super role ops, updates the
// description of sec while ben, whose active role is super role sec, updates
// the description of ops. Both roles are held locked for share until both
// writes wait: a write that locks its actor's role for share first, out of
// name order, then holds it when the holds are released, and the two writes
// deadlock on each other's role. Both commit; neither fails with a deadlock.
func raceCrossRoles(ctx context.Context, t *testing.T, w *guardWorld) {
	ann := w.addUser(ctx, t, w.ops)
	ben := w.addUser(ctx, t, w.sec)
	opsV, secV := w.roleVersion(ctx, t, w.ops), w.roleVersion(ctx, t, w.sec)

	hold := holdRoles(ctx, t, w.g, RoleLockShare, w.ops, w.sec)

	errs := togetherHeld(ctx, t, hold, 2, func(ctx context.Context, i int) error {
		d := "Described across"
		if i == 0 {
			_, err := w.g.Roles().UpdateRole(asRole(ctx, ann, w.ops, true), w.sec, secV, admin.RoleChange{Description: &d})

			return err
		}

		_, err := w.g.Roles().UpdateRole(asRole(ctx, ben, w.sec, true), w.ops, opsV, admin.RoleChange{Description: &d})

		return err
	})

	assert.NoError(t, errs[0], "ann's update of sec must commit, not deadlock")
	assert.NoError(t, errs[1], "ben's update of ops must commit, not deadlock")
}

// raceSharedRole: ann and ben, both with active role ops, update the
// description of ops at the same time, from the same version. ops is held
// locked for share until both wait: a write that locks the role it changes
// for share first, then upgrades the lock, shares it with the other write
// when the hold is released, and the two upgrades deadlock. Neither fails
// with a deadlock: one commits and the other fails as stale, or both commit.
func raceSharedRole(ctx context.Context, t *testing.T, w *guardWorld) {
	ann := w.addUser(ctx, t, w.ops)
	ben := w.addUser(ctx, t, w.ops)
	actors := []guardUser{ann, ben}
	v := w.roleVersion(ctx, t, w.ops)

	hold, err := w.g.HoldRole(ctx, w.ops, RoleLockShare)
	require.NoError(t, err)

	errs := togetherHeld(ctx, t, hold, 2, func(ctx context.Context, i int) error {
		d := "Described together " + strconv.Itoa(i)
		_, err := w.g.Roles().UpdateRole(asRole(ctx, actors[i], w.ops, true), w.ops, v, admin.RoleChange{Description: &d})

		return err
	})

	var ok int

	for i, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, admin.ErrStaleUpdate):
		default:
			assert.Failf(t, "unexpected error", "update %d must commit or be stale, never deadlock: %v", i, err)
		}
	}

	assert.GreaterOrEqual(t, ok, 1, "at least one update of the shared role must commit: %v", errs)
}

// raceRoleDelete: ann, whose active role is ops, deletes role doomed, which
// she does not hold, while ben, whose active role is sec, updates doomed's
// description, from the same version. doomed is held locked until both wait.
// The deletion commits or fails as stale, and the update commits or fails as
// stale or not found; neither deadlocks.
func raceRoleDelete(ctx context.Context, t *testing.T, w *guardWorld) {
	doomed := roleName(t, "doomed")
	w.role(ctx, t, doomed, false)

	ann := w.addUser(ctx, t, w.ops)
	ben := w.addUser(ctx, t, w.sec)
	v := w.roleVersion(ctx, t, doomed)

	hold, err := w.g.HoldRole(ctx, doomed, RoleLockUpdate)
	require.NoError(t, err)

	errs := togetherHeld(ctx, t, hold, 2, func(ctx context.Context, i int) error {
		if i == 0 {
			return w.g.Roles().DeleteRole(asRole(ctx, ann, w.ops, true), doomed, v, false)
		}

		d := "Described while deleted"
		_, err := w.g.Roles().UpdateRole(asRole(ctx, ben, w.sec, true), doomed, v, admin.RoleChange{Description: &d})

		return err
	})

	if errs[0] != nil {
		assert.ErrorIs(t, errs[0], admin.ErrStaleUpdate, "the deletion must commit or be stale, never deadlock")
	}

	if errs[1] != nil && !errors.Is(errs[1], admin.ErrNotFound) {
		assert.ErrorIs(t, errs[1], admin.ErrStaleUpdate, "the update must commit, be stale or find no role, never deadlock")
	}

	assert.False(t, errs[0] == nil && errs[1] == nil, "a deletion and an update from one version cannot both commit")
}

// holdRoles holds every named role locked in mode, as one hold whose
// Waiting counts the calls waiting for any of them.
func holdRoles(ctx context.Context, t *testing.T, g GuardedFixture, mode RoleLockMode, names ...string) ProtectionHold {
	t.Helper()

	var holds multiHold

	for _, n := range names {
		h, err := g.HoldRole(ctx, n, mode)
		if err != nil {
			require.NoError(t, errors.Join(err, holds.Release()),
				"the case could not hold the role it needs, or give up the ones it held")
		}

		holds = append(holds, h)
	}

	return holds
}

// multiHold is several holds taken and released as one.
//
// Waiting sums the per-hold transitive counts, so a session reachable from two
// holds, one that waits for a role while holding another, counts once per
// hold. A case using multiHold must therefore require a count that such a
// double count cannot satisfy early. The only caller, raceCrossRoles, requires
// 2 for two writes that each queue behind a different hold; a write that
// locks its roles in name order never waits while holding one, so no session is
// reachable from both holds, and a write that does would end the case in the
// deadlock it asserts against.
type multiHold []ProtectionHold

func (m multiHold) Waiting(ctx context.Context) (int, error) {
	total := 0

	for _, h := range m {
		n, err := h.Waiting(ctx)
		if err != nil {
			return 0, err
		}

		total += n
	}

	return total, nil
}

func (m multiHold) Release() error {
	errs := make([]error, 0, len(m))
	for _, h := range m {
		errs = append(errs, h.Release())
	}

	return errors.Join(errs...)
}

// togetherHeld runs fn n times with together, each call given ctx, while
// hold is held, releases the hold once all n calls wait for it, and returns
// each call's error by index. A call that returns while the hold is held did
// not wait for it, which fails the case: the store has no serialisation point
// there, so the writes could interleave. It fails the case too when the calls
// do not all wait within raceBound. The hold is released on every path.
func togetherHeld(ctx context.Context, t *testing.T, hold ProtectionHold, n int,
	fn func(ctx context.Context, i int) error,
) []error {
	t.Helper()

	var (
		released atomic.Bool
		early    atomic.Int64
		once     sync.Once
	)

	early.Store(-1)

	var releaseErr error

	release := func() {
		once.Do(func() {
			released.Store(true)
			releaseErr = hold.Release()
		})
	}
	t.Cleanup(release)

	returned := make(chan struct{}, n)
	polled := make(chan string, 1)

	go func() {
		defer release()

		deadline := time.Now().Add(raceBound)

		for {
			select {
			case <-returned:
				polled <- ""

				return
			default:
			}

			waiting, err := waitingBy(ctx, hold, deadline)

			switch {
			case err != nil:
				polled <- "the case could not read how many writes wait: " + err.Error()

				return
			case waiting >= n:
				polled <- ""

				return
			case time.Now().After(deadline):
				polled <- strconv.Itoa(waiting) + " of " + strconv.Itoa(n) + " writes waited for the held lock after " +
					raceBound.String()

				return
			}

			time.Sleep(waitPoll)
		}
	}()

	errs := together(t, n, func(i int) error {
		err := fn(ctx, i)
		if !released.Load() {
			early.CompareAndSwap(-1, int64(i))
		}

		returned <- struct{}{}

		return err
	})

	problem := <-polled
	release()

	require.NoError(t, releaseErr, "the held lock could not be released")

	if i := early.Load(); i >= 0 {
		require.FailNowf(t, "a guarded write did not wait for the held lock",
			"write %d returned (%v) while the lock was held, so concurrent guarded writes are not serialised there",
			i, errs[i])
	}

	require.Empty(t, problem, "the guarded writes never all waited for the held lock")

	return errs
}
