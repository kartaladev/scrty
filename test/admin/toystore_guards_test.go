//go:build admin_stub

package admintest_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	admintest "github.com/kartaladev/scrty/test/admin"
)

// variantNoGuardFixture is the toy store behind a fixture that is no
// admintest.GuardFixture, but still a GroupFixture.
const variantNoGuardFixture defect = "no-guard-fixture"

// noGuardFixture hides every method of a fixture but admintest.Fixture's and
// admintest.GroupFixture's, so it offers no write guards.
type noGuardFixture struct {
	admintest.Fixture
	admintest.GroupFixture
}

// TestGuardSuiteNeedsHook checks that RunWriteGuardSuite fails a fixture
// without the guard hook before any case runs, naming the hook and
// admintest.ErrHookUnsupported.
func TestGuardSuiteNeedsHook(t *testing.T) {
	t.Parallel()

	output, err := runSuiteInProcess(t, guard{defect: variantNoGuardFixture, part: "writeguards"})

	require.Error(t, err, "RunWriteGuardSuite ran without the guard hook:\n%s", output)
	assert.Contains(t, output,
		"admintest: required hook GuardFixture is missing: "+admintest.ErrHookUnsupported.Error(), output)
	assert.NotContains(t, output, "=== RUN   TestBrokenAdminStore/", "cases ran without the guard hook")
}

// TestConformanceSuiteIgnoresGuardHook checks that RunConformanceSuite neither
// requires the guard hook nor runs a write-guard case.
func TestConformanceSuiteIgnoresGuardHook(t *testing.T) {
	t.Parallel()

	output, err := runSuiteInProcess(t, guard{defect: variantNoGuardFixture})

	require.NoError(t, err, "RunConformanceSuite failed a fixture without the guard hook:\n%s", output)
	assert.NotContains(t, output, "GuardFixture", "RunConformanceSuite asked for the guard hook")
	assert.NotContains(t, output, "=== RUN   TestBrokenAdminStore/SuperActor", "a write-guard case ran")
	assert.Contains(t, output, "=== RUN   TestBrokenAdminStore/Groups",
		"the fixture's group ports were lost, so the run is not the whole suite")
}

// The toy store's write-guard defects: each undoes one rule of the guards,
// so TestAdminSuiteIsLoadBearing can show the case written for it fails.
const (
	// The actor's role is judged by the principal's super flag, not by the
	// stored role.
	defectTrustsPrincipalFlag defect = "trusts-principal-flag"
	// The actor's role is matched to a stored role ignoring letter case.
	defectFoldsActorRole defect = "folds-actor-role"
	// The actor's role is read without locking it.
	defectUnlockedActorRead defect = "unlocked-actor-read"
	// A role the write changes is locked for share first, and the lock is
	// upgraded once every role is locked.
	defectShareThenUpgrade defect = "share-then-upgrade"
	// The actor's role is locked before every other role, out of name
	// order.
	defectShareLockFirst defect = "share-lock-first"
	// One port write method, unjudgedOp, skips the guards.
	defectUnjudgedWrite defect = "unjudged-write"
	// No last-super protection.
	defectNoLastSuper defect = "no-last-super"
	// Rule self is not applied.
	defectNoSelf defect = "no-self"
	// A write with no actor is trusted as a system actor's.
	defectNoActorTrusted defect = "no-actor-trusted"
	// The actor's role is read before its lock is taken, and the write is
	// decided by that read once the lock is held.
	defectReadThenLock defect = "read-then-lock"
	// checkFirstOp checks existence and version before the guards judge it.
	defectChecksBeforeJudging defect = "checks-before-judging"
	// UpdateUser finds the user by the identifier folded to lower case, but
	// rule self compares the identifier exactly.
	defectFoldedSelfLookup defect = "folded-self-lookup"
	// A write that can remove a super-role holder logs that none exists
	// whether or not one does.
	defectLogsSuperAlways defect = "logs-super-always"
	// CheckActor answers nil for every actor.
	defectAllowsAnyActor defect = "allows-any-actor"
	// The last-super refusal is a text of its own that merely starts with
	// the fixed text, wrapping admin.ErrLastHolder.
	defectDecoratedLastSuper defect = "decorated-last-super"
	// Provision and RetirePassword are judged by super-actor and self.
	defectJudgesIdentityPort defect = "judges-identity-port"
	// variantFaultReachesSeeding is a conforming store whose injected fault
	// on the read of a role also fails the seeding of a grant of it.
	variantFaultReachesSeeding defect = "fault-reaches-seeding"
)

// checkFirstOp is the write method defectChecksBeforeJudging checks first.
const checkFirstOp = "ReplaceGrants"

// unjudgedOp is the write method defectUnjudgedWrite leaves unjudged.
const unjudgedOp = "SetPrimary"

// noSuperHolderMessage is what a guarded view of the toy store logs, once,
// when a write that can remove a super-role holder finds none.
const noSuperHolderMessage = "write guards: no super-role holder"

// toyDeadlockTimeout is how long a guarded write that already holds a role
// lock waits for another before the toy store reports a deadlock, as
// PostgreSQL's deadlock detection would. A write waiting for its first lock
// waits as long as its context allows: it holds nothing anyone could wait on.
const toyDeadlockTimeout = 5 * time.Second

var errToyDeadlock = errors.New("toy store: deadlock detected")

var (
	_ admintest.GuardFixture    = toyFixture{}
	_ admintest.GuardedFixture  = toyFixture{}
	_ admintest.RoleReadFaulter = toyFixture{}
	_ admin.GuardReporter       = (*toyStore)(nil)
	_ admin.TargetChecker       = (*toyStore)(nil)
)

// toyGuards is the write-guard state of one guarded view of the toy store.
type toyGuards struct {
	reported atomic.Bool

	logMu sync.Mutex
	log   []slog.Record
}

func (g *toyGuards) reportNoHolder() {
	if !g.reported.CompareAndSwap(false, true) {
		return
	}

	r := slog.NewRecord(time.Now(), slog.LevelWarn, noSuperHolderMessage, 0)

	g.logMu.Lock()
	g.log = append(g.log, r)
	g.logMu.Unlock()
}

// toyGuardLocks are the row locks of the toy store's roles and its last-super
// serialisation point, shared by every view of one store, and the faults a
// case installed on the read of an actor's role.
type toyGuardLocks struct {
	mu        sync.Mutex
	roles     map[string]*toyRowLock
	failRead  map[string]bool
	lastSuper toyRowLock
}

func newToyGuardLocks() *toyGuardLocks {
	return &toyGuardLocks{roles: map[string]*toyRowLock{}, failRead: map[string]bool{}}
}

func (l *toyGuardLocks) role(name string) *toyRowLock {
	l.mu.Lock()
	defer l.mu.Unlock()

	r, ok := l.roles[name]
	if !ok {
		r = &toyRowLock{}
		l.roles[name] = r
	}

	return r
}

func (l *toyGuardLocks) readFails(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.failRead[name]
}

// toyRowLock emulates a PostgreSQL row lock: shared by any number of readers,
// or held by one writer. A request compatible with the current holders takes
// the lock at once; any other queues, and queued requests are granted in the
// order they queued, each only once every request ahead of it has been: the
// first waiter holds the row's tuple lock, and later ones wait behind it.
// waiting counts every caller blocked on the lock, queued or upgrading.
type toyRowLock struct {
	mu      sync.Mutex
	readers int
	writer  bool
	// queue holds the tickets of the queued requests, oldest first.
	queue  []uint64
	ticket uint64
	// changed is closed, and replaced, whenever the lock is released or a
	// queued request is granted.
	changed chan struct{}
	waiting atomic.Int64
}

// compatible reports whether a request in the mode could share the lock with
// its current holders. Call it holding l.mu.
func (l *toyRowLock) compatible(exclusive bool) bool {
	if exclusive {
		return !l.writer && l.readers == 0
	}

	return !l.writer
}

// grant takes the lock in the mode. Call it holding l.mu.
func (l *toyRowLock) grant(exclusive bool) {
	if exclusive {
		l.writer = true
	} else {
		l.readers++
	}
}

// broadcast wakes every waiter to look again. Call it holding l.mu.
func (l *toyRowLock) broadcast() {
	if l.changed != nil {
		close(l.changed)
	}

	l.changed = make(chan struct{})
}

// try takes the lock when it is free for the request, or returns the channel
// to wait on. ticket is 0 for a request that has not queued yet; a request
// that cannot be granted at once queues and gets its ticket back. An upgrade
// turns the caller's own shared lock exclusive once no other reader holds it.
func (l *toyRowLock) try(exclusive, upgrade bool, ticket uint64) (bool, uint64, <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.changed == nil {
		l.changed = make(chan struct{})
	}

	switch {
	case upgrade:
		if !l.writer && l.readers == 1 {
			l.readers, l.writer = 0, true

			return true, 0, nil
		}

		return false, 0, l.changed
	case ticket == 0 && l.compatible(exclusive):
		l.grant(exclusive)

		return true, 0, nil
	case ticket == 0:
		l.ticket++
		l.queue = append(l.queue, l.ticket)

		return false, l.ticket, l.changed
	case l.queue[0] == ticket && l.compatible(exclusive):
		l.queue = l.queue[1:]
		l.grant(exclusive)
		// The next request in the queue may be compatible too.
		l.broadcast()

		return true, 0, nil
	}

	return false, ticket, l.changed
}

// leave takes an abandoned request out of the queue.
func (l *toyRowLock) leave(ticket uint64) {
	if ticket == 0 {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.queue = slices.DeleteFunc(l.queue, func(q uint64) bool { return q == ticket })
	l.broadcast()
}

// wait takes the lock, waiting while it is taken. A bounded wait gives up
// with errToyDeadlock after toyDeadlockTimeout.
func (l *toyRowLock) wait(ctx context.Context, exclusive, upgrade, bounded bool) error {
	ok, ticket, ch := l.try(exclusive, upgrade, 0)
	if ok {
		return nil
	}

	l.waiting.Add(1)
	defer l.waiting.Add(-1)

	var deadline <-chan time.Time

	if bounded {
		timer := time.NewTimer(toyDeadlockTimeout)
		defer timer.Stop()

		deadline = timer.C
	}

	for {
		select {
		case <-ch:
		case <-deadline:
			l.leave(ticket)

			return errToyDeadlock
		case <-ctx.Done():
			l.leave(ticket)

			return ctx.Err()
		}

		if ok, ticket, ch = l.try(exclusive, upgrade, ticket); ok {
			return nil
		}
	}
}

func (l *toyRowLock) release(exclusive bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if exclusive {
		l.writer = false
	} else {
		l.readers--
	}

	l.broadcast()
}

// toyRowHold is a lock HoldRole or HoldLastSuper took.
type toyRowHold struct {
	l         *toyRowLock
	exclusive bool
	once      sync.Once
}

func (h *toyRowHold) Waiting(context.Context) (int, error) { return int(h.l.waiting.Load()), nil }

func (h *toyRowHold) Release() error {
	h.once.Do(func() { h.l.release(h.exclusive) })

	return nil
}

// WithGuards returns a view of the store sharing its records and locks, whose
// writes are judged by the write guards.
func (f toyFixture) WithGuards() (admintest.Fixture, error) {
	view := *f.s
	view.guards = &toyGuards{}

	return toyFixture{s: &view}, nil
}

func (f toyFixture) HoldRole(ctx context.Context, name string, mode admintest.RoleLockMode) (admintest.ProtectionHold, error) {
	return holdLock(ctx, f.s.locks.role(name), mode == admintest.RoleLockUpdate)
}

func (f toyFixture) HoldLastSuper(ctx context.Context) (admintest.ProtectionHold, error) {
	return holdLock(ctx, &f.s.locks.lastSuper, true)
}

// holdLock takes l in the requested mode and wraps it as a hold the caller
// releases.
func holdLock(ctx context.Context, l *toyRowLock, exclusive bool) (admintest.ProtectionHold, error) {
	if err := l.wait(ctx, exclusive, false, false); err != nil {
		return nil, err
	}

	return &toyRowHold{l: l, exclusive: exclusive}, nil
}

func (f toyFixture) GuardLog() []slog.Record {
	g := f.s.guards
	if g == nil {
		return nil
	}

	g.logMu.Lock()
	defer g.logMu.Unlock()

	out := make([]slog.Record, 0, len(g.log))
	for _, r := range g.log {
		out = append(out, r.Clone())
	}

	return out
}

func (f toyFixture) FailActorRoleRead(_ context.Context, role string) error {
	f.s.locks.mu.Lock()
	defer f.s.locks.mu.Unlock()

	f.s.locks.failRead[role] = true

	return nil
}

// WriteGuards reports the guards on for a guarded view.
func (s *toyStore) WriteGuards() admin.GuardReport {
	return admin.GuardReport{Enabled: s.guards != nil}
}

// guardSpec is what the guards need to know of one write.
type guardSpec struct {
	// op names the port method.
	op string
	// target is the user the write changes, for rule self; empty for none.
	target identity.UserID
	// roles are the roles the write locks, each true when it changes or
	// deletes that role.
	roles map[string]bool
	// removes is set when the write can remove a super-role holder.
	removes bool
	// identityPort marks a write of the identity port: judged by the
	// last-super protection only.
	identityPort bool
}

// unguarded returns a view of the store that applies no guards, sharing its
// records and lock.
func (s *toyStore) unguarded() *toyStore {
	view := *s
	view.guards = nil

	return &view
}

// guardActor returns the principal a guarded call judges, nil for a system
// actor, which is not judged by super-actor or self, and admin.ErrNoActor for
// a context with neither.
func (s *toyStore) guardActor(ctx context.Context) (*identity.Principal, error) {
	if p, ok := identity.PrincipalFromContext(ctx); ok && p != nil && p.ID != "" {
		return p, nil
	}

	if admin.IsSystemActor(ctx) || s.d == defectNoActorTrusted {
		return nil, nil
	}

	return nil, admin.ErrNoActor
}

// guard runs write under the guards, as a guarded SQL store would in one
// transaction: the actor is taken from ctx; a write that can remove a
// super-role holder takes the last-super point; every role the write locks,
// the actor's included, is locked once, in name order, in the strongest mode
// the write needs; then, under the store's lock, super-actor and self are
// judged, the write runs, and a write that removed the last super-role
// holder is undone. Every lock is released when it returns.
func (s *toyStore) guard(ctx context.Context, spec guardSpec, write func(in *toyStore) error) error {
	if s.d == defectUnjudgedWrite && spec.op == unjudgedOp {
		return write(s.unguarded())
	}

	var actor *identity.Principal

	if !spec.identityPort {
		var err error
		if actor, err = s.guardActor(ctx); err != nil {
			return err
		}
	}

	// Under defectReadThenLock the actor is judged here, before any lock,
	// and the write is decided by this read below.
	var early error

	readFirst := actor != nil && s.d == defectReadThenLock
	if readFirst {
		s.mu.Lock()
		early = s.judgeActor(actor)
		s.mu.Unlock()
	}

	removes := spec.removes && s.d != defectNoLastSuper
	if removes {
		if err := s.locks.lastSuper.wait(ctx, true, false, false); err != nil {
			return err
		}
		defer s.locks.lastSuper.release(true)
	}

	unlock, err := s.lockRoles(ctx, spec.roles, actor)
	if err != nil {
		return err
	}
	defer unlock()

	s.mu.Lock()
	defer s.mu.Unlock()

	if actor != nil {
		judged := early
		if !readFirst {
			judged = s.judgeActor(actor)
		}

		if judged != nil {
			return judged
		}

		self := sameUser(spec.target, actor.ID)
		if s.d == defectFoldedSelfLookup {
			self = spec.target == actor.ID
		}

		if s.d != defectNoSelf && spec.target != "" && self {
			return admin.EscalationError{Rule: admin.RuleSelf}
		}
	}

	var (
		before bool
		snap   toySnapshot
	)

	if removes {
		if before = s.superHolderExists(); !before || s.d == defectLogsSuperAlways {
			s.guards.reportNoHolder()
		}

		snap = s.snapshot()
	}

	in := *s
	in.mu, in.guards = &sync.Mutex{}, nil

	if err := write(&in); err != nil {
		return err
	}

	if removes && before && !s.superHolderExists() {
		s.restore(snap)

		if s.d == defectDecoratedLastSuper {
			return fmt.Errorf("%s (a super role): %w", admin.LastSuperHolderError(), admin.ErrLastHolder)
		}

		return admin.LastSuperHolderError()
	}

	return nil
}

// lockRoles locks the roles a write needs, the actor's active role among them
// for share, and returns the function that releases them.
func (s *toyStore) lockRoles(ctx context.Context, roles map[string]bool, actor *identity.Principal) (func(), error) {
	set := make(map[string]bool, len(roles)+1)
	for n, exclusive := range roles {
		set[n] = exclusive
	}

	var own string

	if actor != nil && actor.ActiveRole != nil && strings.TrimSpace(actor.ActiveRole.Name) != "" &&
		s.d != defectUnlockedActorRead {
		own = actor.ActiveRole.Name
		if _, ok := set[own]; !ok {
			set[own] = false
		}
	}

	order := slices.Sorted(maps.Keys(set))
	if s.d == defectShareLockFirst && own != "" {
		order = append([]string{own}, slices.DeleteFunc(order, func(n string) bool { return n == own })...)
	}

	var releases []func()

	unlock := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}

	var upgrades []int

	for _, n := range order {
		l := s.locks.role(n)
		exclusive := set[n]
		shareFirst := exclusive && s.d == defectShareThenUpgrade

		if err := l.wait(ctx, exclusive && !shareFirst, false, len(releases) > 0); err != nil {
			unlock()

			return nil, err
		}

		if shareFirst {
			upgrades = append(upgrades, len(releases))
		}

		releases = append(releases, func() { l.release(exclusive && !shareFirst) })
	}

	for _, i := range upgrades {
		l := s.locks.role(order[i])
		if err := l.wait(ctx, true, true, true); err != nil {
			unlock()

			return nil, err
		}

		releases[i] = func() { l.release(true) }
	}

	return unlock, nil
}

// judgeActor applies rule super-actor: the actor's active role must be
// stored, under exactly its name, as a super role. Call it holding s.mu.
func (s *toyStore) judgeActor(p *identity.Principal) error {
	refused := admin.EscalationError{Rule: admin.RuleSuperActor}

	r := p.ActiveRole
	if r == nil || strings.TrimSpace(r.Name) == "" {
		return refused
	}

	if s.locks.readFails(r.Name) {
		return fmt.Errorf("toy store: read the actor's role: %w", errInjected)
	}

	switch s.d {
	case defectTrustsPrincipalFlag:
		if r.SuperRole {
			return nil
		}
	case defectFoldsActorRole:
		for name, role := range s.roles {
			if fold(name) == fold(r.Name) && role.role.SuperRole {
				return nil
			}
		}
	default:
		if role, ok := s.roles[r.Name]; ok && role.role.SuperRole {
			return nil
		}
	}

	return refused
}

// sameUser compares two user identifiers as the toy store identifies users:
// canonical UUIDs, compared ignoring letter case.
func sameUser(a, b identity.UserID) bool { return strings.EqualFold(string(a), string(b)) }

// superHolderExists reports whether any active, live user's first primary
// grant in force has a non-blank role whose grant copy of the super flag is
// set. Call it holding s.mu.
func (s *toyStore) superHolderExists() bool {
	at := s.clock()

	for _, u := range s.users {
		if u.deleted || !u.active {
			continue
		}

		i := slices.IndexFunc(u.grants, func(g *identity.AssignedRole) bool {
			return g.Primary && (g.StartDate.IsZero() || !g.StartDate.After(at)) &&
				(g.ValidUntil.IsZero() || g.ValidUntil.After(at))
		})
		if i >= 0 && strings.TrimSpace(u.grants[i].Name) != "" && u.grants[i].SuperRole {
			return true
		}
	}

	return false
}

// CheckTarget judges an action on the user as a guarded write would, writing
// nothing: super-actor (without a lock), then existence, then self; existence
// only for a system actor. Without the guards it answers nil.
func (s *toyStore) CheckTarget(ctx context.Context, id identity.UserID) error {
	if s.guards == nil {
		return nil
	}

	actor, err := s.guardActor(ctx)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if actor != nil {
		if err := s.judgeActor(actor); err != nil {
			return err
		}
	}

	u, ok := s.users[identity.UserID(strings.ToLower(string(id)))]
	if !ok || u.deleted {
		return admin.ErrNotFound
	}

	if actor != nil && s.d != defectNoSelf && sameUser(id, actor.ID) {
		return admin.EscalationError{Rule: admin.RuleSelf}
	}

	return nil
}

// CheckActor judges the actor alone, as CheckTarget does before it looks at
// the user: super-actor (without a lock) for a principal, nothing for a system
// actor. Without the guards it answers nil.
func (s *toyStore) CheckActor(ctx context.Context) error {
	if s.guards == nil {
		return nil
	}

	actor, err := s.guardActor(ctx)
	if err != nil || actor == nil || s.d == defectAllowsAnyActor {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.judgeActor(actor)
}

// sharedRoles is the lock set of a write that only reads the named roles.
func sharedRoles(names ...string) map[string]bool {
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = false
	}

	return out
}

// checkRoleVersion is the existence and version check defectChecksBeforeJudging
// makes before the guards judge checkFirstOp.
func (s *toyStore) checkRoleVersion(role string, version int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.roles[role]
	switch {
	case !ok:
		return admin.ErrNotFound
	case r.role.Version != version:
		return admin.ErrStaleUpdate
	}

	return nil
}
