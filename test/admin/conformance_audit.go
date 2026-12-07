package admintest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// RunAuditSuite checks that a store carries a required audit delivery
// (admin.WithAuditRequired): the administration services of the fixture's
// user, role and assignment ports, built with an audit sink that fails, that
// panics, or that does not return before the audit timeout, return an error
// matching admin.ErrAuditFailed and leave the store as it was before the
// write: a created record is absent, an updated or granted one is at the
// version and with the values it had.
//
// Its preflight requires the Users, Roles, Assignments and Loader ports, and
// that each of the first three implements admin.AuditInTx. It requires the
// guard and last-holder hooks as well: the fixture must be a GuardFixture whose
// WithGuards is supported and a ProtectionFixture whose WithProtection is
// supported, and the Users port of the guarded fixture and the Assignments
// port of the protected one must implement admin.AuditInTx too. A fixture
// whose ports or hooks do not fails the run before any case, naming the hook
// and ErrHookUnsupported: a store without them cannot carry a required audit
// delivery under the write guards and last-holder protection every scrty store
// supports, so the cases are never skipped for want of them. A test-only store
// that offers neither does not call this function. Only GuardedFixture's
// HoldLastSuper stays optional: a fixture without it is not probed for a
// lingering last-super lock.
//
// The failure leaves no cause of the sink behind: the error returned never
// wraps the sink's own error, and its text never contains the sink's. A
// timeout is the exception that proves the bound: its error still matches
// context.DeadlineExceeded.
//
// Every case also checks that the sink ran after the write: called with the
// transaction's context, it reads the record the write changed through the
// fixture's own port, and the change must already be visible there, so a
// delivery made before the write, or outside its transaction, fails the case.
//
// Every write case runs a second time over a store enforcing the write guards,
// so the guards' locks and reads run inside the audited transaction: the write
// is undone as before, and, when the guarded fixture is a GuardedFixture, the
// last-super lock is free afterwards. A last-holder case runs too: a write
// that would remove the last holder of a protected privilege is refused with
// admin.ErrLastHolder, not admin.ErrAuditFailed, and never reaches the audit
// sink; one the protection allows is audited and undone when the audit fails.
//
// RunConformanceSuite does not run it. Cases run in parallel over one
// database, each with names unique to it and the run. The last-holder cases
// protect a privilege of their own, so they only need no active user holding
// a super role that the run did not seed: run the part over records where no
// other suite leaves one.
//
// A consumer whose store implements admin.AuditInTx calls it from their own
// test:
//
//	func TestMyStoreAudit(t *testing.T) {
//	    admintest.RunAuditSuite(t, func(t *testing.T) admintest.Fixture {
//	        return newMyAdminFixture(t)
//	    })
//	}
func RunAuditSuite(t *testing.T, newFixture Factory) {
	t.Helper()

	requireAuditPorts(t, newFixture)
	requireGuardHook(t, newFixture)
	requireProtectionHook(t, newFixture)

	variants := []auditVariant{
		{name: "plain", serve: func(_ *testing.T, f Fixture) Fixture { return f }},
		{name: "guarded", guarded: true, serve: serveGuarded},
	}

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()

			for _, sk := range auditSinkKinds() {
				t.Run(sk.name, func(t *testing.T) {
					t.Parallel()

					for _, c := range auditWriteCases() {
						t.Run(c.name, func(t *testing.T) {
							t.Parallel()

							runAuditCase(t, newFixture, v, sk, c)
						})
					}
				})
			}
		})
	}

	t.Run("last holder", func(t *testing.T) { auditLastHolder(t, newFixture) })
}

// auditVariant is one way the services under test meet the store: over the
// fixture's own ports, or over the ports of a store enforcing the write
// guards, so that the guards' locks and reads run inside the audited
// transaction.
type auditVariant struct {
	name    string
	guarded bool
	// serve returns the fixture the services are built over. Seeding and
	// reading back always go through the fixture itself.
	serve func(t *testing.T, f Fixture) Fixture
}

// requireGuardHook fails the run, before any case, when the fixture offers no
// working write-guard hook: it is no GuardFixture, its WithGuards is
// unsupported or fails, or the guarded store's Users port is no
// admin.AuditInTx. The audit part's guarded cases are required, not optional.
func requireGuardHook(t *testing.T, newFixture Factory) {
	t.Helper()

	gf, ok := newFixture(t).(GuardFixture)
	if !ok {
		t.Fatalf("admintest: required hook GuardFixture is missing: %v: the fixture is no GuardFixture",
			ErrHookUnsupported)
	}

	got, err := gf.WithGuards()

	switch {
	case errors.Is(err, ErrHookUnsupported):
		t.Fatalf("admintest: required hook GuardFixture.WithGuards is unsupported: %v", err)
	case err != nil:
		t.Fatalf("admintest: GuardFixture.WithGuards failed on the audit probe: %v", err)
	case got == nil:
		t.Fatalf("admintest: GuardFixture.WithGuards returned no fixture")
	}

	if _, ok := got.Users().(admin.AuditInTx); !ok {
		t.Fatalf("admintest: required hook AuditInTx is missing: %v: the guarded fixture's Users port does not "+
			"implement admin.AuditInTx", ErrHookUnsupported)
	}
}

// serveGuarded returns the fixture over a store enforcing the write guards.
func serveGuarded(t *testing.T, f Fixture) Fixture {
	t.Helper()

	gf, ok := f.(GuardFixture)
	require.True(t, ok, "the probe let a fixture without GuardFixture through")

	got, err := gf.WithGuards()
	require.NoError(t, err, "the case could not build the guarded store it needs")
	require.NotNil(t, got)

	return got
}

// requireProtectionHook is requireGuardHook for last-holder protection.
func requireProtectionHook(t *testing.T, newFixture Factory) {
	t.Helper()

	pf, ok := newFixture(t).(ProtectionFixture)
	if !ok {
		t.Fatalf("admintest: required hook ProtectionFixture is missing: %v: the fixture is no ProtectionFixture",
			ErrHookUnsupported)
	}

	got, err := pf.WithProtection(admin.ProtectedPrivilege{
		Group: "audit-probe-" + tag(t), Resource: "probe", Privilege: "probe",
	})

	switch {
	case errors.Is(err, ErrHookUnsupported):
		t.Fatalf("admintest: required hook ProtectionFixture.WithProtection is unsupported: %v", err)
	case err != nil:
		t.Fatalf("admintest: ProtectionFixture.WithProtection failed on the audit probe: %v", err)
	case got == nil:
		t.Fatalf("admintest: ProtectionFixture.WithProtection returned no fixture")
	}

	if _, ok := got.Assignments().(admin.AuditInTx); !ok {
		t.Fatalf("admintest: required hook AuditInTx is missing: %v: the protected fixture's Assignments port "+
			"does not implement admin.AuditInTx", ErrHookUnsupported)
	}
}

// requireAuditPorts fails the run, before any case, when the factory's
// fixture lacks a port the audit part uses, or a port is no admin.AuditInTx.
func requireAuditPorts(t *testing.T, newFixture Factory) {
	t.Helper()

	require.NotNil(t, newFixture, "the suite needs a factory to build the implementation under test")

	f := newFixture(t)
	require.NotNil(t, f, "the factory returned no fixture, so no contract can be checked")

	ports := []struct {
		name string
		port any
	}{
		{"Users", f.Users()},
		{"Roles", f.Roles()},
		{"Assignments", f.Assignments()},
	}

	for _, p := range ports {
		if p.port == nil {
			t.Errorf("admintest: the fixture returned no %s port", p.name)

			continue
		}

		if _, ok := p.port.(admin.AuditInTx); !ok {
			t.Errorf("admintest: required hook AuditInTx is missing: %v: the fixture's %s port does not "+
				"implement admin.AuditInTx", ErrHookUnsupported, p.name)
		}
	}

	if f.Loader() == nil {
		t.Errorf("admintest: the fixture returned no Loader port")
	}

	if t.Failed() {
		t.FailNow()
	}
}

// auditSinkKind is one way a required audit delivery fails.
type auditSinkKind struct {
	name string
	// timeout is the audit timeout the services are built with; zero keeps
	// the default.
	timeout time.Duration
	// sink builds the failing sink. The case counts its calls itself, on
	// entry, so a slow read of the probe cannot hide a call.
	sink func() admin.AuditSink
	// assert checks the error the write returned, beyond ErrAuditFailed.
	assert func(t *testing.T, err error)
}

// auditBoundCeiling is how long the timeout case's sink waits for the audit
// deadline before giving up, having found the bound broken.
const auditBoundCeiling = 30 * time.Second

func auditSinkKinds() []auditSinkKind {
	failing := func(fn func(ctx context.Context) error) func() admin.AuditSink {
		return func() admin.AuditSink {
			return func(ctx context.Context, _ admin.Change) error { return fn(ctx) }
		}
	}

	errSinkDown := errors.New("the audit store is down")

	// boundBroken is set by the timeout case's sink when it waited out its
	// ceiling. The service answers a late sink with the deadline error whatever
	// the sink returned, so the answer alone cannot show it.
	var boundBroken atomic.Bool

	return []auditSinkKind{
		{
			name: "audit failure undoes the write",
			sink: failing(func(context.Context) error { return errSinkDown }),
			assert: func(t *testing.T, err error) {
				t.Helper()
				assert.NotErrorIs(t, err, errSinkDown, "the error must not wrap the sink's own error")
				assert.NotContains(t, err.Error(), errSinkDown.Error(), "the sink's text must not reach the error")
			},
		},
		{
			name:    "audit timeout undoes the write",
			timeout: time.Second,
			sink: failing(func(ctx context.Context) error {
				// The sink waits for the deadline the service passes it. Were
				// the audit timeout's bound broken, it would wait for ever and
				// the case would hang until go test's own timeout; after a
				// generous ceiling it gives up with an error that does not
				// flag it, so the case fails fast and says why.
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(auditBoundCeiling):
					boundBroken.Store(true)

					return errSinkDown
				}
			}),
			assert: func(t *testing.T, err error) {
				t.Helper()
				assert.ErrorIs(t, err, context.DeadlineExceeded, "the error must wrap the passed deadline")
				assert.False(t, boundBroken.Load(),
					"the audit timeout never reached the sink: it waited out its %s ceiling for a deadline", auditBoundCeiling)
			},
		},
		{
			name: "audit panic undoes the write",
			sink: failing(func(context.Context) error { panic("the audit sink blew up") }),
			assert: func(t *testing.T, err error) {
				t.Helper()
				assert.NotContains(t, fmt.Sprint(err), "blew up", "the panic's value must not reach the error")
			},
		},
	}
}

// auditServices are the three services a case builds over the fixture's
// ports, each requiring the audit delivery.
type auditServices struct {
	users       *admin.Users
	roles       *admin.Roles
	assignments *admin.Assignments
}

// auditWrite is one service write and how to check it left nothing behind.
type auditWrite struct {
	// do makes the write under test.
	do func(ctx context.Context) error
	// unchanged asserts the store holds exactly what it held before do.
	unchanged func(ctx context.Context, t *testing.T)
	// applied reports, as an error, what of the change is not yet visible
	// through the port ctx reaches, and nil when it is visible. The audit sink
	// calls it on its own goroutine, so it takes no *testing.T: it returns
	// what it saw, and the test goroutine asserts it.
	applied func(ctx context.Context) error
}

// auditCase arranges one write through the services, over records seeded
// through the fixture's own ports.
type auditCase struct {
	name string
	// arrange seeds through f, the fixture's own ports, and builds the write
	// over s. served is the fixture s was built over: the store whose
	// transaction the sink's context carries, so applied reads through it.
	arrange func(ctx context.Context, t *testing.T, f, served Fixture, s auditServices) auditWrite
}

func auditWriteCases() []auditCase {
	return []auditCase{
		{
			name: "user create",
			arrange: func(_ context.Context, t *testing.T, f, served Fixture, s auditServices) auditWrite {
				name := username(t, 0)

				return auditWrite{
					do: func(ctx context.Context) error {
						_, err := s.users.Create(ctx, admin.NewUser{Username: name, Name: "Ada", Email: email(t, 0)})

						return err
					},
					applied: func(ctx context.Context) error {
						if _, err := served.Loader().LoadByUsername(ctx, name); err != nil {
							return fmt.Errorf("the created user is not visible: %w", err)
						}

						return nil
					},
					unchanged: func(ctx context.Context, t *testing.T) {
						t.Helper()

						_, err := f.Loader().LoadByUsername(ctx, name)
						assert.ErrorIs(t, err, identity.ErrUserNotFound, "the created user must not exist")
					},
				}
			},
		},
		{
			name: "user update",
			arrange: func(ctx context.Context, t *testing.T, f, served Fixture, s auditServices) auditWrite {
				before := mustCreateUser(ctx, t, f, admin.NewUser{Username: username(t, 0), Name: "Ada"})
				name := "Grace"

				return auditWrite{
					do: func(ctx context.Context) error {
						_, err := s.users.Update(ctx, before.ID, before.Version, admin.UserChange{Name: &name})

						return err
					},
					applied: func(ctx context.Context) error {
						got, err := served.Users().GetUser(ctx, before.ID)
						if err != nil {
							return fmt.Errorf("reading the updated user: %w", err)
						}

						if got.Name != name {
							return fmt.Errorf("the user's name is %q, not the updated %q", got.Name, name)
						}

						return nil
					},
					unchanged: func(ctx context.Context, t *testing.T) {
						t.Helper()

						after := mustGetUser(ctx, t, f, before.ID)
						assert.Equal(t, before.Version, after.Version, "the user's version must be unchanged")
						assert.Equal(t, before.Name, after.Name, "the user's name must be unchanged")
					},
				}
			},
		},
		{
			// A write that can remove a super-role holder: a guarded store
			// takes its last-super lock first, inside the audited transaction.
			name: "user deactivate",
			arrange: func(ctx context.Context, t *testing.T, f, served Fixture, s auditServices) auditWrite {
				before := mustCreateUser(ctx, t, f, admin.NewUser{Username: username(t, 0), Name: "Ada"})

				return auditWrite{
					do: func(ctx context.Context) error {
						_, err := s.users.Deactivate(ctx, before.ID, before.Version)

						return err
					},
					applied: func(ctx context.Context) error {
						got, err := served.Users().GetUser(ctx, before.ID)
						if err != nil {
							return fmt.Errorf("reading the deactivated user: %w", err)
						}

						if got.Active {
							return errors.New("the user is still active")
						}

						return nil
					},
					unchanged: func(ctx context.Context, t *testing.T) {
						t.Helper()

						after := mustGetUser(ctx, t, f, before.ID)
						assert.Equal(t, before.Version, after.Version, "the user's version must be unchanged")
						assert.True(t, after.Active, "the user must still be active")
					},
				}
			},
		},
		{
			name: "role create",
			arrange: func(_ context.Context, t *testing.T, f, served Fixture, s auditServices) auditWrite {
				name := roleName(t, "new")

				return auditWrite{
					do: func(ctx context.Context) error {
						_, err := s.roles.Create(ctx, admin.Role{Name: name, DisplayName: "New"})

						return err
					},
					applied: func(ctx context.Context) error {
						if _, err := served.Roles().GetRole(ctx, name); err != nil {
							return fmt.Errorf("the created role is not visible: %w", err)
						}

						return nil
					},
					unchanged: func(ctx context.Context, t *testing.T) {
						t.Helper()

						_, err := f.Roles().GetRole(ctx, name)
						assert.ErrorIs(t, err, admin.ErrNotFound, "the created role must not exist")
					},
				}
			},
		},
		{
			name: "role update",
			arrange: func(ctx context.Context, t *testing.T, f, served Fixture, s auditServices) auditWrite {
				before := mustCreateRole(ctx, t, f, roleName(t, "old"))
				display := "Changed"

				return auditWrite{
					do: func(ctx context.Context) error {
						_, err := s.roles.Update(ctx, before.Name, before.Version, admin.RoleChange{DisplayName: &display})

						return err
					},
					applied: func(ctx context.Context) error {
						got, err := served.Roles().GetRole(ctx, before.Name)
						if err != nil {
							return fmt.Errorf("reading the updated role: %w", err)
						}

						if got.DisplayName != display {
							return fmt.Errorf("the role's display name is %q, not the updated %q", got.DisplayName, display)
						}

						return nil
					},
					unchanged: func(ctx context.Context, t *testing.T) {
						t.Helper()

						after, err := f.Roles().GetRole(ctx, before.Name)
						require.NoError(t, err)
						assert.Equal(t, before.Version, after.Version, "the role's version must be unchanged")
						assert.Equal(t, before.DisplayName, after.DisplayName, "the role's display name must be unchanged")
					},
				}
			},
		},
		{
			name: "assignment add",
			arrange: func(ctx context.Context, t *testing.T, f, served Fixture, s auditServices) auditWrite {
				role := mustCreateRole(ctx, t, f, roleName(t, "held"))
				before := mustCreateUser(ctx, t, f, admin.NewUser{Username: username(t, 0)})

				return auditWrite{
					do: func(ctx context.Context) error {
						_, err := s.assignments.Add(ctx, before.ID, before.Version, admin.Assignment{Role: role.Name})

						return err
					},
					applied: func(ctx context.Context) error {
						roles, _, err := served.Assignments().ListAssignments(ctx, before.ID)
						if err != nil {
							return fmt.Errorf("reading the user's assignments: %w", err)
						}

						for _, r := range roles {
							if r.Name == role.Name {
								return nil
							}
						}

						return fmt.Errorf("the user does not hold the added role %q", role.Name)
					},
					unchanged: func(ctx context.Context, t *testing.T) {
						t.Helper()

						roles, version, err := f.Assignments().ListAssignments(ctx, before.ID)
						require.NoError(t, err)
						assert.Empty(t, roles, "the user must hold no role")
						assert.Equal(t, before.Version, version, "the user's version must be unchanged")
					},
				}
			},
		},
	}
}

// sinkProbe records, for the test goroutine, whether the change was already
// applied when the audit sink was called. The sink runs on a goroutine of the
// services', and may outlive the write at the audit timeout, so it never
// asserts: it records, and the case asserts after the write returned.
type sinkProbe struct {
	// seen is closed once the sink has recorded what it saw.
	seen chan struct{}
	once sync.Once

	mu  sync.Mutex
	err error
	// late is whether the context's deadline had already passed when the read
	// finished: the services had given up on the sink by then, and rolled the
	// write back, so a read error is no proof about the write.
	late bool
}

func newSinkProbe() *sinkProbe { return &sinkProbe{seen: make(chan struct{})} }

// observe reads through applied with ctx's transaction but not its deadline,
// and records the result of the first call, and whether ctx was already done
// when the read finished.
func (p *sinkProbe) observe(ctx context.Context, applied func(context.Context) error) {
	err := applied(context.WithoutCancel(ctx))
	late := ctx.Err() != nil

	p.once.Do(func() {
		p.mu.Lock()
		p.err, p.late = err, late
		p.mu.Unlock()
		close(p.seen)
	})
}

// requireApplied waits for the sink's observation, and requires that it found
// the change already applied. With tolerateLate, a read error is inconclusive,
// and only logged, when the deadline had already passed when the read
// finished: under load a read can outlast the audit timeout, and the write is
// then rolled back under it. A read error with the context still live is
// always a failure.
func (p *sinkProbe) requireApplied(t *testing.T, tolerateLate bool) {
	t.Helper()

	select {
	case <-p.seen:
	case <-time.After(10 * time.Second):
		t.Fatal("the audit sink never recorded what it saw")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if tolerateLate && p.err != nil && p.late {
		t.Logf("inconclusive: the sink's read outlasted the audit timeout and failed: %v", p.err)

		return
	}

	assert.NoError(t, p.err, "the write must be applied inside the transaction before the audit sink is called")
}

// runAuditCase builds the services over the case's fixture with a failing
// sink, makes the write, and checks it failed as required, that the sink ran
// after the write, and that nothing was left.
func runAuditCase(t *testing.T, newFixture Factory, v auditVariant, sk auditSinkKind, c auditCase) {
	t.Helper()

	ctx := admin.WithSystemActor(t.Context(), "admintest")
	f := newFixture(t)

	inner := sk.sink()
	probe := newSinkProbe()

	var calls atomic.Int64

	// w is set before the write starts, and the sink only runs inside it, on
	// a goroutine the write starts: the assignment happens before every read.
	var w auditWrite

	sink := func(ctx context.Context, ch admin.Change) error {
		// Count on entry: the probe's read may outlast the audit timeout.
		calls.Add(1)
		probe.observe(ctx, w.applied)

		return inner(ctx, ch)
	}
	opts := []admin.RequiredAuditOption{admin.WithAuditRequired()}

	if sk.timeout > 0 {
		opts = append(opts, admin.WithAuditTimeout(sk.timeout))
	}

	// The seeding and the read-back go through the fixture's own ports; only
	// the write under test goes through the services, over the variant's.
	served := v.serve(t, f)
	s := buildAuditServices(t, served, sink, opts)
	w = c.arrange(ctx, t, f, served, s)

	err := w.do(ctx)

	require.ErrorIs(t, err, admin.ErrAuditFailed,
		"a required audit delivery that fails must fail the write (reason matched: %s)", reasonOf(err))
	sk.assert(t, err)
	assert.EqualValues(t, 1, calls.Load(), "the sink must have been called once, inside the write")
	probe.requireApplied(t, sk.timeout > 0)

	w.unchanged(ctx, t)

	if v.guarded {
		requireLastSuperLockFree(t, served)
	}
}

// requireLastSuperLockFree checks the failed write left no lock behind: the
// serialisation point a guarded write that can remove a super-role holder
// takes can be taken at once. A transaction the failure left open would hold
// it, and the probe would wait out its bound. A fixture without the hook is
// not probed.
func requireLastSuperLockFree(t *testing.T, served Fixture) {
	t.Helper()

	gf, ok := served.(GuardedFixture)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	hold, err := gf.HoldLastSuper(ctx)
	if errors.Is(err, ErrHookUnsupported) {
		return
	}

	require.NoError(t, err, "the failed audited write must leave the last-super lock free")
	require.NoError(t, hold.Release())
}

// holderSink is the sink of a last-holder case: it counts its calls and
// answers err.
func holderSink(err error) (admin.AuditSink, *atomic.Int64) {
	var calls atomic.Int64

	return func(context.Context, admin.Change) error {
		calls.Add(1)

		return err
	}, &calls
}

// auditLastHolder checks that last-holder protection runs inside the audited
// transaction: a write that would remove the last holder is refused with
// admin.ErrLastHolder and never reaches the audit sink, and one that does not
// is audited, and undone when the audit fails.
func auditLastHolder(t *testing.T, newFixture Factory) {
	t.Parallel()

	type result struct {
		err   error
		calls int64
		// holds is whether the user whose grant was removed still holds it.
		holds bool
		w     *holderWorld
	}

	type testCase struct {
		name string
		// others is how many holders besides root the privilege has.
		others int
		// sinkErr is what the audit sink answers.
		sinkErr error
		assert  func(t *testing.T, r result)
	}

	errSinkDown := errors.New("the audit store is down")

	cases := []testCase{
		{
			name:    "removing the last holder's grant is refused before the audit",
			sinkErr: errSinkDown,
			assert: func(t *testing.T, r result) {
				requireLastHolder(t, r.err, r.w.key(r.w.p), r.w.root)
				assert.NotErrorIs(t, r.err, admin.ErrAuditFailed, "the refusal comes before the audit, not from it")
				assert.Zero(t, r.calls, "a refused write must not reach the audit sink")
				assert.True(t, r.holds, "the last holder must still hold the privilege")
			},
		},
		{
			name:    "removing a holder's grant when another holds is undone by a failing audit",
			others:  1,
			sinkErr: errSinkDown,
			assert: func(t *testing.T, r result) {
				require.ErrorIs(t, r.err, admin.ErrAuditFailed)
				assert.NotErrorIs(t, r.err, admin.ErrLastHolder, "another holder exists, so the protection lets it through")
				assert.EqualValues(t, 1, r.calls, "the write the protection allows must reach the audit sink")
				assert.True(t, r.holds, "the failed audit must undo the removal")
			},
		},
		{
			name:   "removing a holder's grant when another holds is audited and kept",
			others: 1,
			assert: func(t *testing.T, r result) {
				require.NoError(t, r.err)
				assert.EqualValues(t, 1, r.calls, "the sink must have been called once")
				assert.False(t, r.holds, "the removal must be kept")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := admin.WithSystemActor(t.Context(), "admintest")
			f := newFixture(t)

			w := seedHolderWorld(ctx, t, f, "")
			for range tc.others {
				w.addUser(ctx, t, f, w.admin)
			}

			pf, ok := f.(ProtectionFixture)
			require.True(t, ok, "the probe let a fixture without protection through")

			protected, err := pf.WithProtection(w.p)
			require.NoError(t, err, "the case could not build the protected store it needs")

			sink, calls := holderSink(tc.sinkErr)
			assignments, err := admin.NewAssignments(protected.Assignments(),
				admin.WithAudit(sink), admin.WithAuditRequired())
			require.NoError(t, err, "the assignments service must accept the protected store with a required audit")

			_, err = assignments.Remove(ctx, w.root.id, w.version(ctx, t, f, w.root), w.grantID(ctx, t, f, w.root, w.admin))

			tc.assert(t, result{
				err: err, calls: calls.Load(), w: w,
				holds: w.holds(ctx, t, f, w.root, w.admin),
			})
		})
	}
}

// buildAuditServices builds Users, Roles and Assignments over the fixture's
// ports, each with sink and the required-audit options.
func buildAuditServices(t *testing.T, f Fixture, sink admin.AuditSink, req []admin.RequiredAuditOption) auditServices {
	t.Helper()

	users, err := admin.NewUsers(f.Users(), auditUsersOptions(sink, req)...)
	require.NoError(t, err, "the users service must accept the fixture's store with a required audit")

	roles, err := admin.NewRoles(f.Roles(), auditRolesOptions(sink, req)...)
	require.NoError(t, err, "the roles service must accept the fixture's store with a required audit")

	assignments, err := admin.NewAssignments(f.Assignments(), auditAssignmentsOptions(sink, req)...)
	require.NoError(t, err, "the assignments service must accept the fixture's store with a required audit")

	return auditServices{users: users, roles: roles, assignments: assignments}
}

func auditUsersOptions(sink admin.AuditSink, req []admin.RequiredAuditOption) []admin.UsersOption {
	opts := []admin.UsersOption{admin.WithAudit(sink)}
	for _, o := range req {
		opts = append(opts, o)
	}

	return opts
}

func auditRolesOptions(sink admin.AuditSink, req []admin.RequiredAuditOption) []admin.RolesOption {
	opts := []admin.RolesOption{admin.WithAudit(sink)}
	for _, o := range req {
		opts = append(opts, o)
	}

	return opts
}

func auditAssignmentsOptions(sink admin.AuditSink, req []admin.RequiredAuditOption) []admin.AssignmentsOption {
	opts := []admin.AssignmentsOption{admin.WithAudit(sink)}
	for _, o := range req {
		opts = append(opts, o)
	}

	return opts
}
