package authenticate_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/identity"
)

// gatePrefix marks the hashes gateEncoder produces.
const gatePrefix = "gate$"

// gateEncoder is an encoder whose Match blocks on a gate, so a test can hold
// derivations in flight and count how many run at once. Its hashes are the
// input behind a prefix: nothing here is about the strength of the hash.
type gateEncoder struct {
	gate chan struct{} // closed to let every held Match proceed

	needsUpgrade bool
	// panicOn makes Match panic, once, for this input.
	panicOn atomic.Pointer[string]
	// encodeGate, when set, holds every Encode after the first (the
	// reference hash) until it is closed.
	encodeGate chan struct{}
	// onEncode runs inside every Encode after the first, before the gate.
	onEncode func()

	inFlight atomic.Int64
	peak     atomic.Int64
	matches  atomic.Int64
	encodes  atomic.Int64
	matched  sync.Map // input -> number of Match calls
}

func newGateEncoder() *gateEncoder {
	return &gateEncoder{gate: make(chan struct{})}
}

func (g *gateEncoder) open() { close(g.gate) }

func (g *gateEncoder) Encode(in string) ([]byte, error) {
	if g.encodes.Add(1) > 1 {
		if g.onEncode != nil {
			g.onEncode()
		}
		if g.encodeGate != nil {
			<-g.encodeGate
		}
	}

	return []byte(gatePrefix + in), nil
}

func (g *gateEncoder) Match(in string, encoded []byte) bool {
	n := g.inFlight.Add(1)
	defer g.inFlight.Add(-1)
	for {
		p := g.peak.Load()
		if n <= p || g.peak.CompareAndSwap(p, n) {
			break
		}
	}

	if p := g.panicOn.Load(); p != nil && *p == in && g.panicOn.CompareAndSwap(p, nil) {
		panic("the encoder failed")
	}

	<-g.gate
	g.matches.Add(1)
	v, _ := g.matched.LoadOrStore(in, new(atomic.Int64))
	v.(*atomic.Int64).Add(1) //nolint:forcetypeassert // only *atomic.Int64 is stored

	return bytes.Equal(encoded, []byte(gatePrefix+in))
}

func (g *gateEncoder) Recognizes(encoded []byte) bool {
	return bytes.HasPrefix(encoded, []byte(gatePrefix))
}

func (g *gateEncoder) NeedsUpgrade([]byte) bool { return g.needsUpgrade }

// gateUser is a known user whose stored hash gateEncoder verifies.
func gateUser() *identity.Details {
	return &identity.Details{
		ID:       identity.UserID("u1"),
		Username: "ada",
		Password: []byte(gatePrefix + storedPassword),
		Active:   true,
	}
}

// knownUsers is a user loader that knows ada, and no one else.
func knownUsers(ctrl *gomock.Controller) identity.UserLoader {
	users := NewMockUserLoader(ctrl)
	users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, username string) (*identity.Details, error) {
			if username == "ada" {
				return gateUser(), nil
			}

			return nil, identity.ErrUserNotFound
		}).AnyTimes()

	return users
}

func TestNewUsernamePasswordAuthenticator_VerificationLimit(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []authenticate.PasswordOption
		assert func(t *testing.T, a *authenticate.UsernamePasswordAuthenticator, err error)
	}

	refused := func(names string) func(t *testing.T, a *authenticate.UsernamePasswordAuthenticator, err error) {
		return func(t *testing.T, a *authenticate.UsernamePasswordAuthenticator, err error) {
			t.Helper()

			require.ErrorIs(t, err, authenticate.ErrConfig)
			assert.ErrorContains(t, err, names)
			assert.Nil(t, a)
		}
	}

	cases := []testCase{
		{
			name:   "zero slots is a configuration error naming the slots",
			opts:   []authenticate.PasswordOption{authenticate.WithPasswordVerificationLimit(0, time.Second)},
			assert: refused("slots"),
		},
		{
			name:   "negative slots is a configuration error naming the slots",
			opts:   []authenticate.PasswordOption{authenticate.WithPasswordVerificationLimit(-1, time.Second)},
			assert: refused("slots"),
		},
		{
			name:   "a negative wait is a configuration error naming the wait",
			opts:   []authenticate.PasswordOption{authenticate.WithPasswordVerificationLimit(1, -time.Nanosecond)},
			assert: refused("wait"),
		},
		{
			name: "one slot and no wait are accepted",
			opts: []authenticate.PasswordOption{authenticate.WithPasswordVerificationLimit(1, 0)},
			assert: func(t *testing.T, a *authenticate.UsernamePasswordAuthenticator, err error) {
				t.Helper()

				require.NoError(t, err)
				slots, wait := a.VerificationLimit()
				assert.Equal(t, 1, slots)
				assert.Equal(t, time.Duration(0), wait)
				assert.Equal(t, 1, a.FreeSlots())
			},
		},
		{
			name: "without the option, GOMAXPROCS slots and a two-second wait",
			assert: func(t *testing.T, a *authenticate.UsernamePasswordAuthenticator, err error) {
				t.Helper()

				require.NoError(t, err)
				slots, wait := a.VerificationLimit()
				assert.Equal(t, max(1, runtime.GOMAXPROCS(0)), slots)
				assert.Equal(t, 2*time.Second, wait)
				assert.Equal(t, slots, a.FreeSlots())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			opts := append([]authenticate.PasswordOption{authenticate.WithPasswordEncoder(newGateEncoder())}, tc.opts...)
			a, err := authenticate.NewUsernamePasswordAuthenticator(NewMockUserLoader(ctrl), opts...)
			tc.assert(t, a, err)
		})
	}
}

// attempt is the outcome of one concurrent Authenticate call.
type attempt struct {
	auth *authenticate.Authentication
	err  error
}

func TestUsernamePassword_BoundsConcurrentDerivations(t *testing.T) {
	t.Parallel()

	const (
		slots    = 2
		callers  = 10
		username = "ada"
	)

	type testCase struct {
		name     string
		username string
		password string
		// cancelWaiting cancels the callers still waiting for a slot, once
		// every caller is blocked.
		cancelWaiting bool
		assert        func(t *testing.T, enc *gateEncoder, results []attempt)
	}

	cases := []testCase{
		{
			name:     "a known user's verifications run at most slots at once, and all are judged",
			username: username, password: storedPassword,
			assert: func(t *testing.T, enc *gateEncoder, results []attempt) {
				t.Helper()

				for _, r := range results {
					require.NoError(t, r.err, "a waiting verification was refused")
					assert.NotNil(t, r.auth)
				}
				assert.Equal(t, int64(callers), enc.matches.Load())
			},
		},
		{
			name:     "wrong passwords are bounded the same way, and each is refused as a wrong password",
			username: username, password: "not-the-password",
			assert: func(t *testing.T, enc *gateEncoder, results []attempt) {
				t.Helper()

				for _, r := range results {
					require.ErrorIs(t, r.err, authenticate.ErrAuthenticationFailed)
				}
				assert.Equal(t, int64(callers), enc.matches.Load())
			},
		},
		{
			name:     "unknown usernames spend the reference verification under the same bound",
			username: "nobody", password: storedPassword,
			assert: func(t *testing.T, enc *gateEncoder, results []attempt) {
				t.Helper()

				for _, r := range results {
					require.ErrorIs(t, r.err, authenticate.ErrAuthenticationFailed)
				}
				assert.Equal(t, int64(callers), enc.matches.Load())
			},
		},
		{
			name:     "a context cancelled while waiting ends with its error, and no slot leaks",
			username: username, password: storedPassword, cancelWaiting: true,
			assert: func(t *testing.T, enc *gateEncoder, results []attempt) {
				t.Helper()

				var judged, cancelled int
				for _, r := range results {
					if r.err == nil {
						judged++

						continue
					}
					require.ErrorIs(t, r.err, context.Canceled)
					assert.ErrorIs(t, r.err, authenticate.ErrAuthenticationFailed)
					cancelled++
				}
				assert.Equal(t, slots, judged, "the callers holding a slot were not judged")
				assert.Equal(t, callers-slots, cancelled)
				assert.Equal(t, int64(slots), enc.matches.Load(), "a cancelled caller derived a key")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				enc := newGateEncoder()
				a, err := authenticate.NewUsernamePasswordAuthenticator(knownUsers(ctrl),
					authenticate.WithPasswordEncoder(enc),
					authenticate.WithPasswordVerificationLimit(slots, time.Second))
				require.NoError(t, err)

				results := make([]attempt, callers)
				cancels := make([]context.CancelFunc, callers)
				var wg sync.WaitGroup
				for i := range callers {
					ctx, cancel := context.WithCancel(t.Context())
					cancels[i] = cancel
					wg.Go(func() {
						creds := identity.NewUsernamePassword(tc.username, []byte(tc.password))
						auth, err := a.Authenticate(ctx, creds)
						results[i] = attempt{auth: auth, err: err}
					})
				}

				// Every caller is now either deriving behind the gate or
				// waiting for a slot.
				synctest.Wait()
				assert.LessOrEqual(t, enc.peak.Load(), int64(slots),
					"peak in-flight Match = %d with %d slots", enc.peak.Load(), slots)
				assert.Equal(t, int64(0), enc.matches.Load())

				if tc.cancelWaiting {
					for _, cancel := range cancels {
						cancel()
					}
					synctest.Wait()
				}

				enc.open()
				wg.Wait()
				for _, cancel := range cancels {
					cancel()
				}

				assert.Equal(t, slots, a.FreeSlots(), "a slot leaked")
				tc.assert(t, enc, results)
			})
		})
	}
}

// slotsFixture is one authenticator, built inside a synctest bubble, with a
// gate encoder whose gate starts open unless a case closes it.
type slotsFixture struct {
	a   *authenticate.UsernamePasswordAuthenticator
	enc *gateEncoder
	// releaseHeld is the release of a slot a case's setup holds, when it
	// keeps one to free later.
	releaseHeld func()
}

func newSlotsFixture(t *testing.T, slots int, wait time.Duration, opts ...authenticate.PasswordOption) *slotsFixture {
	t.Helper()

	enc := newGateEncoder()
	enc.open()
	opts = append([]authenticate.PasswordOption{
		authenticate.WithPasswordEncoder(enc),
		authenticate.WithPasswordVerificationLimit(slots, wait),
	}, opts...)
	a, err := authenticate.NewUsernamePasswordAuthenticator(knownUsers(gomock.NewController(t)), opts...)
	require.NoError(t, err)

	return &slotsFixture{a: a, enc: enc}
}

// hold takes one slot of a for the rest of the case, and returns its release.
func hold(t *testing.T, a authenticate.VerificationSlots) func() {
	t.Helper()

	_, release, err := a.AcquireVerification(t.Context())
	require.NoError(t, err)
	t.Cleanup(release)

	return release
}

var errHungUp = errors.New("the client hung up")

func TestUsernamePassword_AcquireVerification(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name  string
		slots int
		wait  time.Duration
		// setup prepares the authenticator before the acquisition, typically
		// by holding slots.
		setup func(t *testing.T, f *slotsFixture)
		ctx   func(ctx context.Context) context.Context
		// during runs while the acquisition is blocked, when it blocks.
		during func(t *testing.T, f *slotsFixture)
		assert func(t *testing.T, f *slotsFixture, held context.Context, release func(), err error)
	}

	cases := []testCase{
		{
			name:  "with the only slot held and no wait, busy",
			slots: 1, wait: 0,
			setup: func(t *testing.T, f *slotsFixture) { hold(t, f.a) },
			assert: func(t *testing.T, f *slotsFixture, _ context.Context, release func(), err error) {
				t.Helper()

				require.ErrorIs(t, err, authenticate.ErrVerificationBusy)
				assert.NotErrorIs(t, err, authenticate.ErrAuthenticationFailed)
				assert.NotErrorIs(t, err, authenticate.ErrUnavailable)
				release()
				assert.Equal(t, 0, f.a.FreeSlots(), "a refused acquisition's release returned a slot")
			},
		},
		{
			name:  "with a free slot and no wait, granted",
			slots: 1, wait: 0,
			assert: func(t *testing.T, f *slotsFixture, held context.Context, release func(), err error) {
				t.Helper()

				require.NoError(t, err)
				assert.NotNil(t, held)
				assert.Equal(t, 0, f.a.FreeSlots())
				release()
				assert.Equal(t, 1, f.a.FreeSlots())
			},
		},
		{
			name:  "an already-cancelled context is busy with its cause, and takes no slot",
			slots: 1, wait: time.Second,
			ctx: func(ctx context.Context) context.Context {
				ctx, cancel := context.WithCancelCause(ctx)
				cancel(errHungUp)

				return ctx
			},
			assert: func(t *testing.T, f *slotsFixture, _ context.Context, release func(), err error) {
				t.Helper()

				require.ErrorIs(t, err, authenticate.ErrVerificationBusy)
				assert.ErrorIs(t, err, context.Canceled)
				assert.ErrorIs(t, err, errHungUp)
				release()
				assert.Equal(t, 1, f.a.FreeSlots(), "a cancelled acquisition took a slot")
			},
		},
		{
			name:  "every slot held past the wait, busy without a context error",
			slots: 1, wait: time.Second,
			setup: func(t *testing.T, f *slotsFixture) { hold(t, f.a) },
			during: func(*testing.T, *slotsFixture) {
				time.Sleep(time.Second) // synctest: the fake clock moves the wait past
			},
			assert: func(t *testing.T, f *slotsFixture, _ context.Context, _ func(), err error) {
				t.Helper()

				require.ErrorIs(t, err, authenticate.ErrVerificationBusy)
				assert.NotErrorIs(t, err, context.Canceled)
				assert.NotErrorIs(t, err, context.DeadlineExceeded)
				assert.Equal(t, 0, f.a.FreeSlots())
			},
		},
		{
			name:  "a slot freed within the wait is granted",
			slots: 1, wait: time.Second,
			setup:  func(t *testing.T, f *slotsFixture) { f.releaseHeld = hold(t, f.a) },
			during: func(_ *testing.T, f *slotsFixture) { f.releaseHeld() },
			assert: func(t *testing.T, f *slotsFixture, _ context.Context, release func(), err error) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, 0, f.a.FreeSlots())
				release()
				assert.Equal(t, 1, f.a.FreeSlots())
			},
		},
		{
			name:  "a context ended while waiting is busy with its error, and takes no slot",
			slots: 1, wait: time.Hour,
			setup: func(t *testing.T, f *slotsFixture) { hold(t, f.a) },
			ctx: func(ctx context.Context) context.Context {
				ctx, cancel := context.WithTimeout(ctx, time.Second)
				// Ended by its own deadline; the cancel runs once it has.
				context.AfterFunc(ctx, cancel)

				return ctx
			},
			during: func(*testing.T, *slotsFixture) { time.Sleep(time.Second) },
			assert: func(t *testing.T, f *slotsFixture, _ context.Context, _ func(), err error) {
				t.Helper()

				require.ErrorIs(t, err, authenticate.ErrVerificationBusy)
				assert.ErrorIs(t, err, context.DeadlineExceeded)
				assert.Equal(t, 0, f.a.FreeSlots())
			},
		},
		{
			name:  "release called twice returns one slot, not two",
			slots: 2, wait: 0,
			setup: func(t *testing.T, f *slotsFixture) { hold(t, f.a) },
			assert: func(t *testing.T, f *slotsFixture, _ context.Context, release func(), err error) {
				t.Helper()

				require.NoError(t, err)
				release()
				release()
				assert.Equal(t, 1, f.a.FreeSlots(), "a second release took another caller's slot")
			},
		},
		{
			name:  "acquiring again under a held slot is granted without a second slot",
			slots: 1, wait: 0,
			ctx: func(ctx context.Context) context.Context { return ctx },
			assert: func(t *testing.T, f *slotsFixture, held context.Context, release func(), err error) {
				t.Helper()

				require.NoError(t, err)
				again, releaseAgain, err := f.a.AcquireVerification(held)
				require.NoError(t, err, "re-acquiring under the held slot deadlocked into busy")
				assert.Equal(t, held, again)
				releaseAgain()
				assert.Equal(t, 0, f.a.FreeSlots(), "the inner release returned the outer slot")
				release()
				assert.Equal(t, 1, f.a.FreeSlots())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				f := newSlotsFixture(t, tc.slots, tc.wait)
				if tc.setup != nil {
					tc.setup(t, f)
				}
				ctx := t.Context()
				if tc.ctx != nil {
					ctx = tc.ctx(ctx)
				}

				var (
					held    context.Context
					release func()
					err     error
				)
				done := make(chan struct{})
				go func() {
					defer close(done)
					held, release, err = f.a.AcquireVerification(ctx)
				}()
				synctest.Wait()
				if tc.during != nil {
					tc.during(t, f)
				}
				<-done

				tc.assert(t, f, held, release, err)
			})
		})
	}
}

// derivation is one call that may need a derivation slot.
type derivation func(ctx context.Context, f *slotsFixture) error

func authenticateAda(ctx context.Context, f *slotsFixture) error {
	_, err := f.a.Authenticate(ctx, identity.NewUsernamePassword("ada", []byte(storedPassword)))

	return err
}

func TestUsernamePassword_DerivationUnderSlots(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// prepare returns the context the call runs under, and what frees the
		// slot it may be waiting for.
		prepare func(t *testing.T, f *slotsFixture) (ctx context.Context, unblock func())
		call    derivation
		// waits is whether the call must be blocked until unblock runs.
		waits  bool
		assert func(t *testing.T, f *slotsFixture, err error)
	}

	judged := func(t *testing.T, f *slotsFixture, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.Equal(t, int64(1), f.enc.matches.Load(), "not exactly one verification")
	}

	cases := []testCase{
		{
			name: "taken ahead through FirstOf, Authenticate through FirstOf takes no second slot",
			prepare: func(t *testing.T, f *slotsFixture) (context.Context, func()) {
				t.Helper()
				m, err := authenticate.NewFirstOf(f.a)
				require.NoError(t, err)
				held, release, err := m.AcquireVerification(t.Context())
				require.NoError(t, err)
				t.Cleanup(release)
				require.Equal(t, 0, f.a.FreeSlots(), "the manager did not take the member's only slot")

				return held, func() {}
			},
			call: func(ctx context.Context, f *slotsFixture) error {
				m, err := authenticate.NewFirstOf(f.a)
				if err != nil {
					return err
				}
				_, err = m.Authenticate(ctx, identity.NewUsernamePassword("ada", []byte(storedPassword)))

				return err
			},
			assert: judged,
		},
		{
			name: "a decoy under the held slot takes no second slot",
			prepare: func(t *testing.T, f *slotsFixture) (context.Context, func()) {
				t.Helper()
				held, release, err := f.a.AcquireVerification(t.Context())
				require.NoError(t, err)
				t.Cleanup(release)

				return held, func() {}
			},
			call: func(ctx context.Context, f *slotsFixture) error {
				m, err := authenticate.NewFirstOf(f.a)
				if err != nil {
					return err
				}
				m.VerifyDecoy(ctx, identity.NewUsernamePassword("ada", []byte(storedPassword)))

				return nil
			},
			assert: judged,
		},
		{
			name: "a context kept after release waits for a slot like any other",
			prepare: func(t *testing.T, f *slotsFixture) (context.Context, func()) {
				t.Helper()
				held, release, err := f.a.AcquireVerification(t.Context())
				require.NoError(t, err)
				release()

				return held, hold(t, f.a)
			},
			call:   authenticateAda,
			waits:  true,
			assert: judged,
		},
		{
			name: "another authenticator's mark does not count, its own slot is taken",
			prepare: func(t *testing.T, f *slotsFixture) (context.Context, func()) {
				t.Helper()
				other := newSlotsFixture(t, 1, 0)
				held, release, err := other.a.AcquireVerification(t.Context())
				require.NoError(t, err)
				t.Cleanup(release)

				return held, hold(t, f.a)
			},
			call:   authenticateAda,
			waits:  true,
			assert: judged,
		},
		{
			name: "a slot of this authenticator taken beneath another's mark still counts",
			prepare: func(t *testing.T, f *slotsFixture) (context.Context, func()) {
				t.Helper()
				held, release, err := f.a.AcquireVerification(t.Context())
				require.NoError(t, err)
				t.Cleanup(release)
				other := newSlotsFixture(t, 1, 0)
				held, releaseOther, err := other.a.AcquireVerification(held)
				require.NoError(t, err)
				t.Cleanup(releaseOther)

				return held, func() {}
			},
			call:   authenticateAda,
			assert: judged,
		},
		{
			name: "a decoy with every slot held and none of its own waits, then verifies once",
			prepare: func(t *testing.T, f *slotsFixture) (context.Context, func()) {
				t.Helper()

				return t.Context(), hold(t, f.a)
			},
			call: func(ctx context.Context, f *slotsFixture) error {
				if !f.a.VerifyDecoy(ctx, identity.NewUsernamePassword("ada", []byte("presented"))) {
					return errors.New("the decoy was not handled")
				}

				return nil
			},
			waits: true,
			assert: func(t *testing.T, f *slotsFixture, err error) {
				t.Helper()

				require.NoError(t, err)
				v, ok := f.enc.matched.Load("presented")
				require.True(t, ok, "the decoy never verified")
				assert.Equal(t, int64(1), v.(*atomic.Int64).Load()) //nolint:forcetypeassert // only *atomic.Int64 is stored
			},
		},
		{
			name: "a decoy whose context ends while waiting is handled without verifying",
			prepare: func(t *testing.T, f *slotsFixture) (context.Context, func()) {
				t.Helper()
				hold(t, f.a)
				ctx, cancel := context.WithCancel(t.Context())

				return ctx, cancel
			},
			call: func(ctx context.Context, f *slotsFixture) error {
				if !f.a.VerifyDecoy(ctx, identity.NewUsernamePassword("ada", []byte("presented"))) {
					return errors.New("the decoy was not handled")
				}

				return nil
			},
			waits: true,
			assert: func(t *testing.T, f *slotsFixture, err error) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int64(0), f.enc.matches.Load())
				assert.Equal(t, 0, f.a.FreeSlots(), "the abandoned decoy disturbed the held slot")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				f := newSlotsFixture(t, 1, 0)
				ctx, unblock := tc.prepare(t, f)

				var err error
				var finished atomic.Bool
				done := make(chan struct{})
				go func() {
					defer close(done)
					err = tc.call(ctx, f)
					finished.Store(true)
				}()
				synctest.Wait()
				assert.Equal(t, !tc.waits, finished.Load(), "waited for a slot: want %v", tc.waits)

				unblock()
				<-done
				tc.assert(t, f, err)
			})
		})
	}
}

func TestUsernamePassword_PanicInMatchReleasesTheSlot(t *testing.T) {
	t.Parallel()

	f := newSlotsFixture(t, 1, 0)
	poison := "poison"
	f.enc.panicOn.Store(&poison)

	assert.Panics(t, func() {
		_, _ = f.a.Authenticate(t.Context(), identity.NewUsernamePassword("ada", []byte(poison)))
	})
	assert.Equal(t, 1, f.a.FreeSlots(), "the panicking derivation kept its slot")

	// Bounded, so a leaked slot fails the test instead of hanging it.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := f.a.Authenticate(ctx, identity.NewUsernamePassword("ada", []byte(storedPassword)))
	require.NoError(t, err, "a second attempt after the panic did not get a slot")
}

// TestVerificationSlots_LeaveNoGoroutine runs acquisitions that are granted,
// refused at the wait, and cut short by their context, then checks nothing
// they started is still running. It is not parallel, so goleak sees only what
// it started.
func TestVerificationSlots_LeaveNoGoroutine(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	f := newSlotsFixture(t, 1, 20*time.Millisecond)
	release := hold(t, f.a)

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if i%2 == 0 {
				cancel()
			}
			_, rel, _ := f.a.AcquireVerification(ctx)
			rel()
		})
	}
	wg.Wait()
	release()

	for range 50 {
		wg.Go(func() {
			_, rel, err := f.a.AcquireVerification(t.Context())
			if err == nil {
				rel()
			}
		})
	}
	wg.Wait()
	assert.Equal(t, 1, f.a.FreeSlots())
}

func TestPasswordUpgrade_EncodeTakesASlot(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// underHeld authenticates under a slot taken ahead and asks for the
		// result before releasing it.
		underHeld bool
		// holdOther holds the only slot for another caller while Result runs.
		holdOther bool
		// cancel ends the request's context while Result waits.
		cancel bool
		// maxWait is the authenticator's acquisition wait; expire lets it
		// pass while Result waits, before the other caller's slot is freed.
		maxWait time.Duration
		expire  bool
		waits   bool
		assert  func(t *testing.T, f *slotsFixture, upgraded []byte, ok bool, freeDuringEncode int64)
	}

	cases := []testCase{
		{
			name:      "with every slot held, the encode waits, then releases before returning",
			holdOther: true, waits: true, maxWait: time.Hour,
			assert: func(t *testing.T, f *slotsFixture, upgraded []byte, ok bool, freeDuringEncode int64) {
				t.Helper()

				require.True(t, ok)
				assert.Equal(t, []byte(gatePrefix+storedPassword), upgraded)
				assert.Equal(t, int64(0), freeDuringEncode, "the encode ran without a slot")
				assert.Equal(t, 1, f.a.FreeSlots(), "the slot was still held when Result returned, before the write")
			},
		},
		{
			name: "with a free slot, the encode takes it and gives it back",
			assert: func(t *testing.T, f *slotsFixture, _ []byte, ok bool, freeDuringEncode int64) {
				t.Helper()

				require.True(t, ok)
				assert.Equal(t, int64(0), freeDuringEncode)
				assert.Equal(t, 1, f.a.FreeSlots())
			},
		},
		{
			name:      "under the request's own held slot, no second slot is taken",
			underHeld: true,
			assert: func(t *testing.T, _ *slotsFixture, _ []byte, ok bool, freeDuringEncode int64) {
				t.Helper()

				require.True(t, ok)
				assert.Equal(t, int64(0), freeDuringEncode)
			},
		},
		{
			name:      "a request that ends while waiting is not upgraded, and takes no slot",
			holdOther: true, cancel: true, waits: true, maxWait: time.Hour,
			assert: func(t *testing.T, f *slotsFixture, _ []byte, ok bool, freeDuringEncode int64) {
				t.Helper()

				assert.False(t, ok)
				assert.Equal(t, int64(-1), freeDuringEncode, "the password was encoded after the request ended")
				assert.Equal(t, int64(1), f.enc.encodes.Load(), "something beyond the reference hash was encoded")
			},
		},
		{
			name:      "with every slot held past the wait, Result returns within it and the upgrade is skipped",
			holdOther: true, waits: true, maxWait: 2 * time.Second, expire: true,
			assert: func(t *testing.T, f *slotsFixture, upgraded []byte, ok bool, freeDuringEncode int64) {
				t.Helper()

				assert.False(t, ok, "the hash was upgraded after the wait passed")
				assert.Nil(t, upgraded)
				assert.Equal(t, int64(-1), freeDuringEncode, "the password was encoded after the wait passed")
				assert.Equal(t, int64(1), f.enc.encodes.Load(), "something beyond the reference hash was encoded")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var logs bytes.Buffer
				f := newSlotsFixture(t, 1, tc.maxWait, authenticate.WithPasswordLogger(slog.New(slog.NewTextHandler(&logs, nil))))
				f.enc.needsUpgrade = true
				var freeDuringEncode atomic.Int64
				freeDuringEncode.Store(-1)
				f.enc.onEncode = func() { freeDuringEncode.Store(int64(f.a.FreeSlots())) }

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx, u := authenticate.RequestPasswordUpgrade(ctx)
				releaseHeld := func() {}
				if tc.underHeld {
					var err error
					ctx, releaseHeld, err = f.a.AcquireVerification(ctx)
					require.NoError(t, err)
				}
				_, err := f.a.Authenticate(ctx, identity.NewUsernamePassword("ada", []byte(storedPassword)))
				require.NoError(t, err)

				releaseOther := func() {}
				if tc.holdOther {
					releaseOther = hold(t, f.a)
				}

				var (
					upgraded []byte
					ok       bool
					finished atomic.Bool
				)
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _, upgraded, ok = u.Result()
					finished.Store(true)
				}()
				synctest.Wait()
				assert.Equal(t, !tc.waits, finished.Load(), "waited for a slot: want %v", tc.waits)

				if tc.expire {
					time.Sleep(tc.maxWait)
					synctest.Wait()
					assert.True(t, finished.Load(), "Result still waited once the wait had passed")
				}

				if tc.cancel {
					cancel()
				} else {
					releaseOther()
				}
				<-done
				releaseHeld()
				releaseOther()

				if tc.cancel || tc.expire {
					assert.Contains(t, logs.String(), "level=INFO")
					assert.Contains(t, logs.String(), "password-upgrade")
				}
				tc.assert(t, f, upgraded, ok, freeDuringEncode.Load())
			})
		})
	}
}

func TestFirstOf_AcquireVerification(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// build returns the manager and the authenticator whose slot it must
		// take, nil when none offers slots.
		build  func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator)
		assert func(t *testing.T, ctx, held context.Context, release func(), err error)
	}

	emailMember := func(t *testing.T) *authenticate.UsernamePasswordAuthenticator {
		t.Helper()
		ctrl := gomock.NewController(t)
		enc := newGateEncoder()
		a, err := authenticate.NewUsernamePasswordAuthenticator(
			emailUserLoader{MockUserLoader: NewMockUserLoader(ctrl), MockEmailLoader: NewMockEmailLoader(ctrl)},
			authenticate.WithPasswordEncoder(enc),
			authenticate.WithEmailLogin(),
			authenticate.WithPasswordVerificationLimit(1, 0))
		require.NoError(t, err)

		return a
	}
	usernameMember := func(t *testing.T) *authenticate.UsernamePasswordAuthenticator {
		t.Helper()

		return newSlotsFixture(t, 1, 0).a
	}
	granted := func(t *testing.T, _, _ context.Context, _ func(), err error) {
		t.Helper()
		require.NoError(t, err)
	}

	cases := []testCase{
		{
			name: "a resolver and a second password provider, the resolver's slot is taken",
			build: func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator) {
				t.Helper()
				resolver, second := emailMember(t), usernameMember(t)
				m, err := authenticate.NewFirstOf(resolver, second)
				require.NoError(t, err)

				return m, resolver, []*authenticate.UsernamePasswordAuthenticator{second}
			},
			assert: granted,
		},
		{
			name: "no resolver, the first password provider's slot is taken",
			build: func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator) {
				t.Helper()
				first, second := usernameMember(t), usernameMember(t)
				m, err := authenticate.NewFirstOf(plainDelegate{}, first, second)
				require.NoError(t, err)

				return m, first, []*authenticate.UsernamePasswordAuthenticator{second}
			},
			assert: granted,
		},
		{
			name: "nested FirstOfs, the deciding member is found however deep",
			build: func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator) {
				t.Helper()
				first, second := usernameMember(t), usernameMember(t)
				inner, err := authenticate.NewFirstOf(plainDelegate{}, first)
				require.NoError(t, err)
				outer, err := authenticate.NewFirstOf(plainDelegate{}, inner, second)
				require.NoError(t, err)

				return outer, first, []*authenticate.UsernamePasswordAuthenticator{second}
			},
			assert: granted,
		},
		{
			name: "nested FirstOf holding the resolver, the resolver's slot is taken",
			build: func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator) {
				t.Helper()
				resolver, second := emailMember(t), usernameMember(t)
				inner, err := authenticate.NewFirstOf(plainDelegate{}, resolver)
				require.NoError(t, err)
				outer, err := authenticate.NewFirstOf(inner, second)
				require.NoError(t, err)

				return outer, resolver, []*authenticate.UsernamePasswordAuthenticator{second}
			},
			assert: granted,
		},
		{
			name: "a consumer wrapper forwarding the slots of the built-in provider, the wrapper's slots are taken",
			build: func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator) {
				t.Helper()
				inner := usernameMember(t)
				m, err := authenticate.NewFirstOf(slotsWrapper{inner: inner})
				require.NoError(t, err)

				return m, inner, nil
			},
			assert: granted,
		},
		{
			name: "a consumer wrapper offered first, ahead of a built-in provider, the wrapper's slots are taken",
			build: func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator) {
				t.Helper()
				wrapped, second := usernameMember(t), usernameMember(t)
				m, err := authenticate.NewFirstOf(slotsWrapper{inner: wrapped}, second)
				require.NoError(t, err)

				return m, wrapped, []*authenticate.UsernamePasswordAuthenticator{second}
			},
			assert: granted,
		},
		{
			name: "a member offering no slots ahead of a nested wrapper, the nested wrapper's slots are taken",
			build: func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator) {
				t.Helper()
				wrapped, second := usernameMember(t), usernameMember(t)
				inner, err := authenticate.NewFirstOf(plainDelegate{}, slotsWrapper{inner: wrapped})
				require.NoError(t, err)
				outer, err := authenticate.NewFirstOf(plainDelegate{}, inner, second)
				require.NoError(t, err)

				return outer, wrapped, []*authenticate.UsernamePasswordAuthenticator{second}
			},
			assert: granted,
		},
		{
			name: "no member offers slots, granted at once and the release does nothing",
			build: func(t *testing.T) (*authenticate.FirstOf, *authenticate.UsernamePasswordAuthenticator, []*authenticate.UsernamePasswordAuthenticator) {
				t.Helper()
				m, err := authenticate.NewFirstOf(plainDelegate{})
				require.NoError(t, err)

				return m, nil, nil
			},
			assert: func(t *testing.T, ctx, held context.Context, release func(), err error) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, ctx, held, "a manager with no slots marked the context")
				assert.NotPanics(t, func() { release(); release() })
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m, owner, others := tc.build(t)
			ctx := t.Context()
			held, release, err := m.AcquireVerification(ctx)
			tc.assert(t, ctx, held, release, err)

			if owner != nil {
				assert.Equal(t, 0, owner.FreeSlots(), "the deciding member's slot was not taken")
			}
			for _, o := range others {
				assert.Equal(t, 1, o.FreeSlots(), "another member's slot was taken")
			}
			release()
			if owner != nil {
				assert.Equal(t, 1, owner.FreeSlots(), "the release did not return the slot")
			}
		})
	}
}

// slotsWrapper is a consumer's wrapper around the built-in provider that
// forwards its verification slots, and nothing that would make FirstOf
// recognise it as a password provider or a resolver.
type slotsWrapper struct {
	inner *authenticate.UsernamePasswordAuthenticator
}

func (w slotsWrapper) Authenticate(ctx context.Context, c identity.Credentials) (*authenticate.Authentication, error) {
	return w.inner.Authenticate(ctx, c)
}

func (w slotsWrapper) AcquireVerification(ctx context.Context) (context.Context, func(), error) {
	return w.inner.AcquireVerification(ctx)
}
