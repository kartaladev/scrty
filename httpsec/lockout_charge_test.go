package httpsec_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/session"
)

const (
	chargeUser     = identity.UserID("u-ada")
	chargeUsername = "ada"
	chargePassword = "correct horse battery" //nolint:gosec // G101: a fixture password, not a credential
	chargeHashText = "plain$" + chargePassword

	// bob is a second account, whose checks the encoder neither counts nor
	// holds.
	bobUser     = identity.UserID("u-bob")
	bobUsername = "bob"
	bobPassword = "bob's own passphrase" //nolint:gosec // G101: a fixture password, not a credential
)

// chargeEncoder is a cheap encoder that counts the checks of ada's own hash,
// which only a real password check reaches (a decoy verifies against the
// authenticator's reference hash), and holds each for delay, as a real
// derivation would, so concurrent checks overlap.
type chargeEncoder struct {
	checks atomic.Int32
	delay  time.Duration

	// started, when set, receives once each time a check of ada's hash
	// starts, and gate, when set, holds every such check until it is closed.
	started chan struct{}
	gate    chan struct{}
}

func (*chargeEncoder) Encode(in string) ([]byte, error) { return []byte("plain$" + in), nil }

func (e *chargeEncoder) Match(in string, encoded []byte) bool {
	if string(encoded) == chargeHashText {
		e.checks.Add(1)
		if e.started != nil {
			e.started <- struct{}{}
		}
		if e.gate != nil {
			<-e.gate
		}
		time.Sleep(e.delay)
	}

	return string(encoded) == "plain$"+in
}

func (*chargeEncoder) Recognizes(encoded []byte) bool {
	return bytes.HasPrefix(encoded, []byte("plain$"))
}

func (*chargeEncoder) NeedsUpgrade([]byte) bool { return false }

// hookedLockoutStore is a lockout store over the memory store whose charge,
// refund and streak write can fail, and which runs afterCharge once a charge
// was admitted, as a client that ends its request at that moment would.
type hookedLockoutStore struct {
	lockout.Store

	chargeErr error
	refundErr error

	// hangUpInCharge, when set, ends the caller's request inside the charge,
	// which then fails with the context's error, as a driver does.
	hangUpInCharge func()
	streakErr      error
	afterCharge    func()

	// heldMeanwhile has the streak write find the identifier held by another
	// attempt.
	heldMeanwhile bool

	// streakEntered, when set, is closed as the first streak write begins,
	// and streakBlock holds that write until it is closed.
	streakEntered chan struct{}
	streakBlock   chan struct{}
	enterOnce     sync.Once

	charges atomic.Int32
	refunds atomic.Int32
}

func (s *hookedLockoutStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	s.charges.Add(1)

	if s.chargeErr != nil {
		return lockout.Charge{}, s.chargeErr
	}

	if s.hangUpInCharge != nil {
		s.hangUpInCharge()

		return lockout.Charge{}, fmt.Errorf("charge_test: charge: %w", ctx.Err())
	}

	c, err := s.Store.ChargeFailures(ctx, key, typed, at, rule)
	if c.Admitted && s.afterCharge != nil {
		s.afterCharge()
	}

	return c, err
}

func (s *hookedLockoutStore) Refund(ctx context.Context, c lockout.Charge) error {
	s.refunds.Add(1)

	if s.refundErr != nil {
		return s.refundErr
	}

	return s.Store.Refund(ctx, c)
}

func (s *hookedLockoutStore) AddStreakFailure(
	ctx context.Context, key string, at, since time.Time, limit int, retainUntil time.Time,
) (lockout.FailureStreak, bool, error) {
	if s.streakErr != nil {
		return lockout.FailureStreak{}, false, s.streakErr
	}

	if s.streakBlock != nil {
		s.enterOnce.Do(func() { close(s.streakEntered) })
		<-s.streakBlock
	}

	if s.heldMeanwhile {
		return lockout.FailureStreak{Failures: limit, Newest: at, HeldAt: at.Add(-time.Second)}, false, nil
	}

	return s.Store.AddStreakFailure(ctx, key, at, since, limit, retainUntil)
}

// chargeAuthn is a consumer's authenticator that resolves no identifier, so
// the user is judged inside Authenticate, after the charge.
type chargeAuthn func(ctx context.Context, c identity.Credentials) (*authenticate.Authentication, error)

func (f chargeAuthn) Authenticate(ctx context.Context, c identity.Credentials) (*authenticate.Authentication, error) {
	return f(ctx, c)
}

// chargeRigSpec configures a chargeRig.
type chargeRigSpec struct {
	// slots is the authenticator's verification slot count, and 0 the default
	// count (runtime.GOMAXPROCS), each with a wait long enough that no request
	// is answered busy unless slotWait replaces it.
	slots    int
	slotWait time.Duration
	// delay is how long a check of ada's password takes.
	delay time.Duration
	// authn replaces the built-in authenticator.
	authn authenticate.Authenticator
	// lockOpts are added to the lockout policy's options.
	lockOpts []lockout.Option
	// store wraps the memory store the policy reads.
	store *hookedLockoutStore
	// enc replaces the rig's encoder, to gate ada's checks.
	enc *chargeEncoder
}

// chargeRig is form login and Basic over the built-in authenticator and a real
// lockout policy, at a fake clock.
type chargeRig struct {
	clk   *clockwork.FakeClock
	store *hookedLockoutStore
	enc   *chargeEncoder
	lock  *lockout.Policy
	chain *httpsec.Chain
	logs  *capturingHandler
	key   string
	seq   atomic.Int32
}

func newChargeRig(t *testing.T, spec chargeRigSpec) *chargeRig {
	t.Helper()

	r := &chargeRig{
		clk:   clockwork.NewFakeClockAt(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)),
		enc:   spec.enc,
		logs:  &capturingHandler{},
		store: spec.store,
		key:   acctKey(chargeUser),
	}
	if r.enc == nil {
		r.enc = &chargeEncoder{delay: spec.delay}
	}
	if r.store == nil {
		r.store = &hookedLockoutStore{}
	}
	r.store.Store = must.Must(lockout.NewMemoryAttemptStore())

	ctrl := gomock.NewController(t)
	users := NewMockUserLoader(ctrl)
	users.EXPECT().LoadByUsername(gomock.Any(), chargeUsername).AnyTimes().
		Return(&identity.Details{ID: chargeUser, Username: chargeUsername, Password: []byte(chargeHashText), Active: true}, nil)
	users.EXPECT().LoadByUsername(gomock.Any(), bobUsername).AnyTimes().
		Return(&identity.Details{ID: bobUser, Username: bobUsername, Password: []byte("plain$" + bobPassword), Active: true}, nil)
	users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).AnyTimes().Return(nil, identity.ErrUserNotFound)

	authn := spec.authn
	if authn == nil {
		slots := spec.slots
		if slots == 0 {
			slots = runtime.GOMAXPROCS(0)
		}

		wait := spec.slotWait
		if wait == 0 {
			wait = time.Minute
		}

		authn = must.Must(authenticate.NewUsernamePasswordAuthenticator(users,
			authenticate.WithPasswordEncoder(r.enc),
			authenticate.WithPasswordLogger(discardLogger()),
			authenticate.WithPasswordVerificationLimit(slots, wait)))
	} else {
		r.key = policy.IdentifierKey(chargeUsername).String()
	}

	r.lock = must.Must(lockout.New(append([]lockout.Option{
		lockout.WithClock(r.clk), lockout.WithAttemptStore(r.store), lockout.WithLogger(slog.New(r.logs)),
	}, spec.lockOpts...)...))

	tokens := newMockGenerator(ctrl)
	tokens.EXPECT().Generate(gomock.Any(), gomock.Any(), gomock.Any()).Return("tok", nil).AnyTimes()

	r.chain = must.Must(httpsec.New(
		httpsec.WithClock(r.clk),
		httpsec.WithLogger(slog.New(r.logs)),
		httpsec.WithPolicyEngine(engineOf(t, r.lock)),
		httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: authn,
			Sessions:      must.Must(session.New(session.WithStore(must.Must(session.NewMemoryStore())))),
			Tokens:        tokens,
			Attempts:      r.lock.Attempts(),
		}),
		httpsec.EnableBasicAuth(httpsec.BasicAuthDeps{Authenticator: authn, Attempts: r.lock.Attempts()}),
	))

	return r
}

// seed records n failures for ada straight into the store, the newest ago
// before the rig's now and each one a second before the next.
func (r *chargeRig) seed(t *testing.T, n int, ago time.Duration) {
	t.Helper()

	newest := r.clk.Now().Add(-ago)
	for i := range n {
		require.NoError(t, r.store.RecordFailure(t.Context(), r.key, newest.Add(-time.Duration(n-1-i)*time.Second)))
	}
}

// failures is ada's count in the policy's window.
func (r *chargeRig) failures(t *testing.T) int {
	t.Helper()

	n, err := r.store.FailureCount(t.Context(), r.key, r.clk.Now().Add(-r.lock.FailureWindow()))
	require.NoError(t, err)

	return n
}

// streak is ada's consecutive count.
func (r *chargeRig) streak(t *testing.T) int {
	t.Helper()

	s, err := r.store.FailureStreak(t.Context(), r.key, r.clk.Now().Add(-24*time.Hour))
	require.NoError(t, err)

	return s.Failures
}

// chargeFlow is one of the two password endpoints the charge is pinned at.
type chargeFlow struct {
	name    string
	request func(ctx context.Context, username, password string) *http.Request
}

var chargeFlows = []chargeFlow{
	{name: "form login", request: func(ctx context.Context, username, pw string) *http.Request {
		return formRequest(ctx, httpsec.DefaultLoginPath,
			url.Values{"username": {username}, "password": {pw}}.Encode())
	}},
	{name: "basic", request: func(ctx context.Context, username, pw string) *http.Request {
		return basicRequest(ctx, username, pw)
	}},
}

// send runs one login of ada by flow, as sendAs does.
func (r *chargeRig) send(ctx context.Context, flow chargeFlow, pw string) error {
	return r.sendAs(ctx, flow, chargeUsername, pw)
}

// sendAs runs one login of username by flow, from a source of its own so the
// password-login guard never throttles a burst, and returns the chain's error.
func (r *chargeRig) sendAs(ctx context.Context, flow chargeFlow, username, pw string) error {
	req := flow.request(ctx, username, pw)
	n := r.seq.Add(1)
	req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:40000", n>>16&0xff, n>>8&0xff, n&0xff)

	run := r.chain.Assemble(func(*httpsec.Exchange) error { return nil }) //nolint:contextcheck // the exchange carries ctx, which the interceptors read through ex.Context()

	return run(httpsec.NewExchange(ctx, httpsec.NewHTTPRequest(req), httpsec.NewHTTPResponseWriter(httptest.NewRecorder())))
}

// burst sends n wrong passwords of flow at once and returns their errors.
func (r *chargeRig) burst(t *testing.T, flow chargeFlow, n int) []error {
	t.Helper()

	errs := make([]error, n)

	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { errs[i] = r.send(t.Context(), flow, "wrong guess") })
	}
	wg.Wait()

	return errs
}

// burstOutcome is what a burst of wrong passwords left behind.
type burstOutcome struct {
	errs []error
	// checks is how many passwords were checked, failures ada's window
	// count afterwards.
	checks   int32
	failures int
}

// burstAtALapse pins the spec's burst: ada has five failures whose wait has
// just passed, and 40 wrong passwords arrive at once. Exactly one has its
// password checked, ada has six failures, and the other 39 are refused as
// locked, with 4 slots and with the default slot count.
func burstAtALapse(t *testing.T, flow chargeFlow) {
	t.Helper()

	oneGuess := func(t *testing.T, got burstOutcome) {
		t.Helper()

		locked := 0
		for _, err := range got.errs {
			require.ErrorIs(t, err, authenticate.ErrAuthenticationFailed, "every guess is refused as a failure")
			if errors.Is(err, lockout.ErrAccountLocked) {
				locked++
			}
		}

		assert.Equal(t, int32(1), got.checks, "exactly one password was checked")
		assert.Equal(t, 6, got.failures, "exactly one failure was recorded")
		assert.Equal(t, 39, locked, "the other 39 were refused as locked")
	}

	type testCase struct {
		name   string
		slots  int
		assert func(t *testing.T, got burstOutcome)
	}

	cases := []testCase{
		{name: "4 slots", slots: 4, assert: oneGuess},
		{name: "default slots", assert: oneGuess},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newChargeRig(t, chargeRigSpec{slots: tc.slots, delay: 20 * time.Millisecond})
			r.seed(t, 5, 31*time.Second)

			errs := r.burst(t, flow, 40)

			tc.assert(t, burstOutcome{errs: errs, checks: r.enc.checks.Load(), failures: r.failures(t)})
		})
	}
}

func TestFormLogin_BurstAtALapseRecordsOneGuess(t *testing.T) {
	t.Parallel()

	burstAtALapse(t, chargeFlows[0])
}

func TestBasicAuth_BurstAtALapseRecordsOneGuess(t *testing.T) {
	t.Parallel()

	burstAtALapse(t, chargeFlows[1])
}

// TestFormLogin_PacedBurstsReachTheCeilingWithinTheWindow is the regression
// for paced bursts: an attacker sending a burst of 8 wrong passwords each
// time ada's wait lapses, for 24 hours, never brings her window to its
// ceiling, so her correct password is accepted once her wait lapses.
func TestFormLogin_PacedBurstsReachTheCeilingWithinTheWindow(t *testing.T) {
	t.Parallel()

	r := newChargeRig(t, chargeRigSpec{delay: 5 * time.Millisecond})

	// The longest wait is an hour, so each burst starts after the wait the
	// previous one left has lapsed. 23 bursts an hour apart, and the owner's
	// login an hour after the last, all fall inside the 24-hour window.
	for range 23 {
		r.clk.Advance(time.Hour + time.Second)
		r.burst(t, chargeFlows[0], 8)
	}

	assert.Less(t, r.failures(t), 100, "the window stayed below its ceiling")

	r.clk.Advance(time.Hour + time.Second)
	require.NoError(t, r.send(t.Context(), chargeFlows[0], chargePassword), "the owner's correct password is accepted")
	assert.Zero(t, r.failures(t), "her login cleared the failures")
}

// errChargeStoreDown is the outage the hooked lockout store reports.
var errChargeStoreDown = errors.New("charge_test: attempt store down, dsn=secret")

// recordsWith reports whether the rig logged an ERROR record with msg.
func (r *chargeRig) recordsWith(msg string) bool {
	for _, rec := range r.logs.records() {
		if rec.Level == slog.LevelError && rec.Message == msg {
			return true
		}
	}

	return false
}

// TestPasswordLogin_SettlesItsCharge pins how form login and Basic settle the
// lockout charge they take before the password check: a judged-wrong password
// fails it, whatever became of the request; an outage, or a caller that ended
// its request before the check, refunds it; a charge the store cannot take
// denies before any password work; and a store that cannot settle is logged
// without changing the outcome.
func TestPasswordLogin_SettlesItsCharge(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// spec builds the rig, with cancel ending the request's context.
		spec func(cancel context.CancelFunc) chargeRigSpec
		// password is the one presented; empty means a wrong one.
		password string
		assert   func(t *testing.T, r *chargeRig, err error)
	}

	capped := []lockout.Option{lockout.WithFailureStreakLimit(10)}

	cases := []testCase{
		{
			name: "a login abandoned after its charge leaves the window and the streak unchanged",
			spec: func(cancel context.CancelFunc) chargeRigSpec {
				return chargeRigSpec{lockOpts: capped, store: &hookedLockoutStore{afterCharge: cancel}}
			},
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.Zero(t, r.enc.checks.Load(), "no password was checked")
				assert.Equal(t, int32(1), r.store.refunds.Load(), "the charge was refunded")
				assert.Equal(t, 2, r.failures(t), "the window is what it was")
				assert.Zero(t, r.streak(t), "the streak is what it was")
			},
		},
		{
			name: "a password judged wrong after the caller left still counts",
			spec: func(cancel context.CancelFunc) chargeRigSpec {
				return chargeRigSpec{lockOpts: capped, authn: chargeAuthn(
					func(context.Context, identity.Credentials) (*authenticate.Authentication, error) {
						cancel()

						return nil, authenticate.ErrAuthenticationFailed
					})}
			},
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.ErrorIs(t, err, authenticate.ErrAuthenticationFailed)
				assert.Zero(t, r.store.refunds.Load(), "a judged-wrong password is not refunded")
				assert.Equal(t, 3, r.failures(t), "the failure counts")
				assert.Equal(t, 1, r.streak(t), "the streak advanced")
			},
		},
		{
			name: "an outage after the charge refunds it",
			spec: func(context.CancelFunc) chargeRigSpec {
				return chargeRigSpec{lockOpts: capped, authn: chargeAuthn(
					func(context.Context, identity.Credentials) (*authenticate.Authentication, error) {
						return nil, authenticate.ErrUnavailable
					})}
			},
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.ErrorIs(t, err, authenticate.ErrUnavailable)
				assert.Equal(t, int32(1), r.store.refunds.Load(), "the charge was refunded")
				assert.Equal(t, 2, r.failures(t), "the window is what it was")
				assert.Zero(t, r.streak(t), "the streak is what it was")
			},
		},
		{
			name: "a charge the store cannot take is denied before any password work",
			spec: func(context.CancelFunc) chargeRigSpec {
				return chargeRigSpec{lockOpts: capped, store: &hookedLockoutStore{chargeErr: errChargeStoreDown}}
			},
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.ErrorIs(t, err, policy.ErrDenied)
				require.NotErrorIs(t, err, authenticate.ErrAuthenticationFailed)
				assert.NotContains(t, err.Error(), "dsn=secret")
				assert.Equal(t, int32(1), r.store.charges.Load(), "the charge was asked for")
				assert.Zero(t, r.enc.checks.Load(), "no password was checked")
				assert.Equal(t, 2, r.failures(t), "nothing was recorded")
				assert.True(t, r.recordsWith("httpsec: a login attempt could not be charged to the lockout"),
					"the outage is logged")
			},
		},
		{
			name: "a caller that hangs up during the charge is answered as one, not as an outage",
			spec: func(cancel context.CancelFunc) chargeRigSpec {
				return chargeRigSpec{store: &hookedLockoutStore{hangUpInCharge: cancel}}
			},
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.ErrorIs(t, err, authenticate.ErrAuthenticationFailed)
				require.ErrorIs(t, err, context.Canceled)
				require.NotErrorIs(t, err, policy.ErrDenied)
				assert.Zero(t, r.enc.checks.Load(), "no password was checked")
				assert.False(t, r.recordsWith("httpsec: a login attempt could not be charged to the lockout"),
					"a hang-up is no outage")
			},
		},
		{
			name: "a streak write that fails still refuses the wrong password, and is logged",
			spec: func(context.CancelFunc) chargeRigSpec {
				return chargeRigSpec{lockOpts: capped, store: &hookedLockoutStore{streakErr: errChargeStoreDown}}
			},
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.ErrorIs(t, err, authenticate.ErrAuthenticationFailed)
				require.NotErrorIs(t, err, policy.ErrDenied)
				assert.Equal(t, int32(1), r.enc.checks.Load())
				assert.Zero(t, r.store.refunds.Load(), "a judged-wrong password is not refunded")
				assert.Equal(t, 3, r.failures(t), "the window keeps the failure")
				assert.True(t, r.recordsWith("httpsec: a failed login attempt could not be recorded"),
					"the lost streak step is logged")
			},
		},
		{
			name: "a wrong password for an identifier another attempt held meanwhile is refused as held",
			spec: func(context.CancelFunc) chargeRigSpec {
				return chargeRigSpec{lockOpts: capped, store: &hookedLockoutStore{heldMeanwhile: true}}
			},
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.ErrorIs(t, err, authenticate.ErrAuthenticationFailed, "concealed, as a wrong password")
				require.ErrorIs(t, err, lockout.ErrAccountHeld)
				assert.Zero(t, r.store.refunds.Load(), "a judged-wrong password is not refunded")
				assert.Equal(t, 3, r.failures(t))
			},
		},
		{
			name: "a refund that fails leaves the outcome as it was, and is logged",
			spec: func(context.CancelFunc) chargeRigSpec {
				return chargeRigSpec{store: &hookedLockoutStore{refundErr: errChargeStoreDown}, authn: chargeAuthn(
					func(context.Context, identity.Credentials) (*authenticate.Authentication, error) {
						return nil, authenticate.ErrUnavailable
					})}
			},
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.ErrorIs(t, err, authenticate.ErrUnavailable)
				assert.Equal(t, int32(1), r.store.refunds.Load())
				assert.True(t, r.recordsWith("httpsec: a login attempt's lockout charge could not be refunded"),
					"the failed refund is logged")
			},
		},
		{
			name:     "a correct password clears the window",
			spec:     func(context.CancelFunc) chargeRigSpec { return chargeRigSpec{lockOpts: capped} },
			password: chargePassword,
			assert: func(t *testing.T, r *chargeRig, err error) {
				require.NoError(t, err)
				assert.Equal(t, int32(1), r.store.refunds.Load(), "a right password is no failure: its charge is refunded")
				assert.Zero(t, r.failures(t))
			},
		},
	}

	for _, flow := range chargeFlows {
		for _, tc := range cases {
			t.Run(flow.name+": "+tc.name, func(t *testing.T) {
				t.Parallel()

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				r := newChargeRig(t, tc.spec(cancel))
				r.seed(t, 2, time.Minute)

				pw := tc.password
				if pw == "" {
					pw = "wrong guess"
				}

				tc.assert(t, r, r.send(ctx, flow, pw))
			})
		}
	}
}

// TestPasswordLogin_PanicAfterChargeRefundsIt pins that a consumer
// authenticator that panics once the charge is taken leaves the window as it
// was: the panic reaches the caller, and the charge is refunded on the way.
func TestPasswordLogin_PanicAfterChargeRefundsIt(t *testing.T) {
	t.Parallel()

	for _, flow := range chargeFlows {
		t.Run(flow.name, func(t *testing.T) {
			t.Parallel()

			r := newChargeRig(t, chargeRigSpec{authn: chargeAuthn(
				func(context.Context, identity.Credentials) (*authenticate.Authentication, error) {
					panic("charge_test: the authenticator broke")
				})})
			r.seed(t, 2, time.Minute)

			assert.Panics(t, func() { _ = r.send(t.Context(), flow, "wrong guess") })
			assert.Equal(t, int32(1), r.store.refunds.Load(), "the charge was refunded")
			assert.Equal(t, 2, r.failures(t), "the window is what it was")
		})
	}
}

// concurrentCorrectLogins sends 8 logins of ada with her correct password at
// once, under the default threshold of 5, with every login holding its own
// slot while its password is checked: each charge counts until it settles,
// and a charge refused while others are in flight waits for them
// (lockout.WithChargeSettleWait), so every login succeeds and leaves no
// failure behind. lockOpts are added to the rig's lockout options.
func concurrentCorrectLogins(t *testing.T, flow chargeFlow, lockOpts ...lockout.Option) burstOutcome {
	t.Helper()

	r := newChargeRig(t, chargeRigSpec{slots: 8, delay: 20 * time.Millisecond, lockOpts: lockOpts})

	errs := make([]error, 8)

	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = r.send(t.Context(), flow, chargePassword) })
	}
	wg.Wait()

	return burstOutcome{errs: errs, checks: r.enc.checks.Load(), failures: r.failures(t)}
}

// allLoggedIn asserts every login of a concurrentCorrectLogins run succeeded.
func allLoggedIn(t *testing.T, got burstOutcome) {
	t.Helper()

	for i, err := range got.errs {
		assert.NoError(t, err, "login %d", i+1)
	}
	assert.Equal(t, int32(8), got.checks, "every password was checked")
	assert.Zero(t, got.failures, "no failure is left behind")
}

func TestFormLogin_ConcurrentCorrectLoginsSucceed(t *testing.T) {
	t.Parallel()

	allLoggedIn(t, concurrentCorrectLogins(t, chargeFlows[0]))
}

func TestBasicAuth_ConcurrentCorrectLoginsSucceed(t *testing.T) {
	t.Parallel()

	allLoggedIn(t, concurrentCorrectLogins(t, chargeFlows[1]))
}

// TestPasswordLogin_BurstOnOneIdentifierDoesNotStarveAnother pins the ruling
// that a login waiting for another login's charge to settle keeps its
// verification slot: it holds it only while a login of the same identifier is
// being verified, not for the whole settle wait, so a burst of wrong
// passwords against one account does not starve another account's login.
//
// Four slots, a threshold of two and a settle wait far longer than any slot
// wait: eight wrong passwords for ada are sent at once, and ada's checks are
// held until both admitted ones have started. bob then logs in with his right
// password, and ada's checks are released. bob must be served within the slot
// wait, neither answered busy nor locked. Were a waiter to keep its slot past
// the settlement it waits for, ada's waiters would fill every slot for the
// settle wait and bob would be answered busy.
func TestPasswordLogin_BurstOnOneIdentifierDoesNotStarveAnother(t *testing.T) {
	t.Parallel()

	for _, flow := range chargeFlows {
		t.Run(flow.name, func(t *testing.T) {
			t.Parallel()

			enc := &chargeEncoder{started: make(chan struct{}, 8), gate: make(chan struct{})}
			r := newChargeRig(t, chargeRigSpec{
				slots: 4, slotWait: 5 * time.Second, enc: enc,
				lockOpts: []lockout.Option{lockout.WithWaitThreshold(2), lockout.WithChargeSettleWait(time.Minute)},
			})

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			burst := make(chan []error, 1)

			go func() {
				errs := make([]error, 8)

				var wg sync.WaitGroup
				for i := range errs {
					wg.Go(func() { errs[i] = r.send(ctx, flow, "wrong guess") })
				}
				wg.Wait()
				burst <- errs
			}()

			// Both admitted guesses are being checked, each in its slot.
			<-enc.started
			<-enc.started

			bob := make(chan error, 1)

			go func() { bob <- r.sendAs(ctx, flow, bobUsername, bobPassword) }()

			close(enc.gate)

			select {
			case err := <-bob:
				require.NoError(t, err, "bob was served while ada's burst was in flight")
			case <-time.After(30 * time.Second):
				t.Fatal("bob's login never finished")
			}

			// Read before the request context ends, so a waiter that kept its
			// slot past the settlement it waited for is seen: the settle wait
			// is a minute, so such a waiter would hold the burst far past this
			// timeout.
			var errs []error
			select {
			case errs = <-burst:
			case <-time.After(10 * time.Second):
				t.Fatal("ada's waiters held their slots past the settlement they waited for")
			}

			cancel()

			assert.Equal(t, int32(2), enc.checks.Load(), "only the two admitted guesses were checked")
			for i, err := range errs {
				assert.Error(t, err, "guess %d was refused or judged wrong", i+1)
			}
		})
	}
}

// TestPasswordLogin_SettlesItsChargeWithoutASlot pins that a wrong password's
// Fail, which may take up to a minute against a slow store, runs once the
// verification slot is given back: with one slot, a second login while the
// first one's Fail is stuck is checked, not answered busy.
func TestPasswordLogin_SettlesItsChargeWithoutASlot(t *testing.T) {
	t.Parallel()

	for _, flow := range chargeFlows {
		t.Run(flow.name, func(t *testing.T) {
			t.Parallel()

			store := &hookedLockoutStore{streakEntered: make(chan struct{}), streakBlock: make(chan struct{})}
			r := newChargeRig(t, chargeRigSpec{
				slots: 1, slotWait: 200 * time.Millisecond, store: store,
				lockOpts: []lockout.Option{lockout.WithFailureStreakLimit(10)},
			})

			first := make(chan error, 1)
			go func() { first <- r.send(t.Context(), flow, "wrong guess") }()

			<-store.streakEntered

			err := r.send(t.Context(), flow, chargePassword)
			close(store.streakBlock)

			require.NoError(t, err, "the second login was checked while the first one's Fail was stuck")
			assert.ErrorIs(t, <-first, authenticate.ErrAuthenticationFailed)
		})
	}
}
