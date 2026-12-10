package httpsec_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/recovery"
	"github.com/kartaladev/scrty/session"
)

const (
	busyUsername = "ada"
	busyLocked   = "locked-ada"
	busyPassword = "correct horse battery" //nolint:gosec // G101: a fixture password, not a credential

	// busyReason is the reason key a busy refusal is logged under.
	busyReason = "verification_busy"
	// busyHangupReason is the reason key a caller that hung up while waiting
	// for a slot is logged under.
	busyHangupReason = "verification_caller_ended"
)

var errBusyStoreDown = errors.New("busy_test: user store down, dsn=secret")

// busyRig is a password flow over the built-in authenticator with a bounded
// slot count, behind strict doubles: a step a row did not expect fails it.
type busyRig struct {
	authn    *authenticate.UsernamePasswordAuthenticator
	users    *MockUserLoader
	attempts *MockAttemptStore
	limiter  *MockLimiter
	logs     *capturingHandler
	events   *eventRecorder

	// lockedPolicy refuses busyLocked as a locked account in the
	// pre-authentication phase, and lets every other username through.
	lockedPolicy *MockPolicy

	// rehashFree records, for each rehash write, whether a slot was free
	// while it ran.
	rehashFree []bool

	ctrl *gomock.Controller
}

// upgradingEncoder reports every stored hash as outdated, so a login that
// verifies prepares an upgrade.
type upgradingEncoder struct{ password.Encoder }

func (upgradingEncoder) NeedsUpgrade([]byte) bool { return true }

func newBusyRig(t *testing.T, maxWait time.Duration, enc password.Encoder) *busyRig {
	t.Helper()

	ctrl := gomock.NewController(t)
	r := &busyRig{
		users:        NewMockUserLoader(ctrl),
		attempts:     NewMockAttemptStore(ctrl),
		limiter:      newMockLimiter(ctrl),
		logs:         &capturingHandler{},
		events:       &eventRecorder{},
		lockedPolicy: NewMockPolicy(ctrl),
		ctrl:         ctrl,
	}

	if enc == nil {
		enc = e2eEncoder(t)
	}

	authn, err := authenticate.NewUsernamePasswordAuthenticator(r.users,
		authenticate.WithPasswordEncoder(enc),
		authenticate.WithPasswordLogger(discardLogger()),
		authenticate.WithPasswordVerificationLimit(1, maxWait))
	require.NoError(t, err)

	r.authn = authn

	r.lockedPolicy.EXPECT().Name().Return("busy_test: locked").AnyTimes()
	r.lockedPolicy.EXPECT().Phases().Return([]policy.Phase{policy.PreAuthentication}).AnyTimes()

	return r
}

// knowsUsers lets the user store answer for both fixture users, as often as
// asked, with hashes enc derived.
func (r *busyRig) knowsUsers(t *testing.T, enc password.Encoder) {
	t.Helper()

	hash, err := enc.Encode(busyPassword)
	require.NoError(t, err)

	r.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, name string) (*identity.Details, error) {
			id := identity.UserID("u-" + name)

			return &identity.Details{ID: id, Username: name, Password: hash, Active: true}, nil
		})
}

// judgesLocks lets the locked policy evaluate, refusing busyLocked as locked.
func (r *busyRig) judgesLocks() {
	r.lockedPolicy.EXPECT().Evaluate(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, in *policy.Input) policy.Decision {
			if in.Username == busyLocked {
				return policy.Decision{Outcome: policy.Deny, Reason: lockout.ErrAccountLocked}
			}

			return policy.Decision{Outcome: policy.Allow}
		})
}

// recordsAnything lets the attempt store and the limiter record and read, for
// a row whose request is judged.
func (r *busyRig) recordsAnything() {
	r.attempts.EXPECT().RecordFailure(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	r.attempts.EXPECT().FailureCount(gomock.Any(), gomock.Any(), gomock.Any()).Return(0, nil).AnyTimes()
	r.attempts.EXPECT().Reset(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	r.limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
}

// spendsNothing pins that nothing account-specific is read, and nothing is
// recorded or charged: the user store, the pre-authentication phase, the
// attempt store and the source's failures.
func (r *busyRig) spendsNothing() {
	r.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Times(0)
	r.lockedPolicy.EXPECT().Evaluate(gomock.Any(), gomock.Any()).Times(0)
	r.attempts.EXPECT().RecordFailure(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	r.attempts.EXPECT().FailureCount(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	r.attempts.EXPECT().Reset(gomock.Any(), gomock.Any()).Times(0)
	r.limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).Times(0)
}

// holdEverySlot takes the authenticator's only slot until the test ends, as
// a concurrent derivation would hold it.
func (r *busyRig) holdEverySlot(t *testing.T) {
	t.Helper()

	_, release, err := r.authn.AcquireVerification(t.Context())
	require.NoError(t, err, "precondition: the slot was free")
	t.Cleanup(release)
}

// slotFree reports whether the authenticator's slot is free, by taking and
// releasing it. It needs a rig with a wait of zero, so a held slot answers
// at once.
func (r *busyRig) slotFree(ctx context.Context) bool {
	_, release, err := r.authn.AcquireVerification(ctx)
	if err != nil {
		return false
	}

	release()

	return true
}

// rehash is a rehash write that records whether the slot was free while it
// ran.
func (r *busyRig) rehash(ctx context.Context, _ *identity.Details, _, _ []byte) error {
	r.rehashFree = append(r.rehashFree, r.slotFree(ctx))

	return nil
}

// busyFlow is one of the password flows a busy refusal is pinned at.
type busyFlow struct {
	name    string
	enable  func(t *testing.T, r *busyRig, authn authenticate.Authenticator) httpsec.Option
	request func(ctx context.Context, username, password string) *http.Request
	basic   bool
}

func busyFormLogin() busyFlow {
	return busyFlow{
		name: "form login",
		enable: func(t *testing.T, r *busyRig, authn authenticate.Authenticator) httpsec.Option {
			t.Helper()

			tokens := newMockGenerator(r.ctrl)
			tokens.EXPECT().Generate(gomock.Any(), gomock.Any(), gomock.Any()).Return("tok", nil).AnyTimes()

			return httpsec.EnableFormLogin(httpsec.FormLoginDeps{
				Authenticator: authn,
				Sessions:      must.Must(session.New(session.WithStore(must.Must(session.NewMemoryStore())))),
				Tokens:        tokens,
				Attempts:      r.attempts,
			}, httpsec.WithLoginLimiter(r.limiter), httpsec.WithLoginRehash(r.rehash))
		},
		request: func(ctx context.Context, username, password string) *http.Request {
			return formRequest(ctx, httpsec.DefaultLoginPath,
				url.Values{"username": {username}, "password": {password}}.Encode())
		},
	}
}

func busyBasic() busyFlow {
	return busyFlow{
		name: "basic",
		enable: func(_ *testing.T, r *busyRig, authn authenticate.Authenticator) httpsec.Option {
			return httpsec.EnableBasicAuth(httpsec.BasicAuthDeps{Authenticator: authn, Attempts: r.attempts},
				httpsec.WithBasicAuthLimiter(r.limiter), httpsec.WithBasicAuthRehash(r.rehash))
		},
		request: basicRequest,
		basic:   true,
	}
}

// slotlessAuthenticator is a consumer's wrapper around the built-in
// authenticator that forwards its identifier resolver and its decoy, but not
// its verification slots.
type slotlessAuthenticator struct {
	inner *authenticate.UsernamePasswordAuthenticator
}

func (a slotlessAuthenticator) Authenticate(
	ctx context.Context,
	c identity.Credentials,
) (*authenticate.Authentication, error) {
	return a.inner.Authenticate(ctx, c)
}

func (a slotlessAuthenticator) ResolveIdentifier(
	ctx context.Context,
	identifier string,
) (authenticate.ResolvedIdentifier, error) {
	return a.inner.ResolveIdentifier(ctx, identifier)
}

func (a slotlessAuthenticator) VerifyDecoy(ctx context.Context, c identity.Credentials) bool {
	return a.inner.VerifyDecoy(ctx, c)
}

// tokenSlots is a consumer's wrapper around the built-in authenticator whose
// verification slots are its own channel of tokens: an acquisition sends one
// and its release receives one. The release is deliberately not idempotent,
// as a consumer's may not be: a second call takes another holder's token, or
// waits for one.
type tokenSlots struct {
	inner  *authenticate.UsernamePasswordAuthenticator
	tokens chan struct{}
}

func (a tokenSlots) Authenticate(ctx context.Context, c identity.Credentials) (*authenticate.Authentication, error) {
	return a.inner.Authenticate(ctx, c)
}

func (a tokenSlots) ResolveIdentifier(ctx context.Context, identifier string) (authenticate.ResolvedIdentifier, error) {
	return a.inner.ResolveIdentifier(ctx, identifier)
}

func (a tokenSlots) VerifyDecoy(ctx context.Context, c identity.Credentials) bool {
	return a.inner.VerifyDecoy(ctx, c)
}

func (a tokenSlots) AcquireVerification(ctx context.Context) (context.Context, func(), error) {
	select {
	case a.tokens <- struct{}{}:
		return ctx, func() { <-a.tokens }, nil
	default:
		return ctx, func() {}, authenticate.ErrVerificationBusy
	}
}

// busyOut is what one request through a busy rig produced.
type busyOut served

// busyRefusal pins the busy answer: 503 with Retry-After: 1, no Basic
// challenge, the application not reached, and no security event.
func busyRefusal(t *testing.T, r *busyRig, out busyOut) {
	t.Helper()

	require.ErrorIs(t, out.err, authenticate.ErrVerificationBusy)
	assert.NotErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "busy read as a refused credential")
	assert.Equal(t, http.StatusServiceUnavailable, httpsec.StatusForError(out.err))
	assert.Equal(t, "1", out.rec.Header().Get("Retry-After"))
	assert.Empty(t, out.rec.Header().Get("WWW-Authenticate"), "a busy refusal was challenged as a 401")
	assert.False(t, out.handlerRan, "the application was reached")
	assert.Empty(t, r.events.all(), "a busy refusal emitted a security event")
}

// reasonRecords is every record r's logs hold under reason.
func reasonRecords(r *busyRig, reason string) []slog.Record {
	var out []slog.Record

	for _, rec := range r.logs.records() {
		if v, ok := attrValue(rec, "reason"); ok && v.String() == reason {
			out = append(out, rec)
		}
	}

	return out
}

// TestPasswordFlows_VerificationBusy pins the busy refusal of the password
// flows, and that the slot the chain takes is released on every path.
func TestPasswordFlows_VerificationBusy(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		flow busyFlow

		// maxWait is the authenticator's acquisition wait; held takes its
		// only slot before the requests.
		maxWait time.Duration
		held    bool

		// upgrading makes the encoder report every hash as outdated.
		upgrading bool

		// wire sets the row's expectations, and may return a consumer's
		// authenticator to put in front of the built-in one, and extra chain
		// options.
		wire func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option)

		// usernames are the requests served, in order; password is theirs.
		usernames []string
		password  string

		// ctx modifies each request's context; nil gives a 5s deadline.
		ctx func(ctx context.Context) context.Context

		assert func(t *testing.T, r *busyRig, outs []busyOut)
	}

	// nothing is a row that only sets the expectations spendsNothing sets.
	nothing := func(_ *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
		r.spendsNothing()

		return nil, nil
	}

	// judged is a row whose requests are judged against both fixture users.
	judged := func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
		r.knowsUsers(t, e2eEncoder(t))
		r.judgesLocks()
		r.recordsAnything()

		return nil, nil
	}

	// busyOnce is the busy answer, logged once under the busy reason.
	busyOnce := func(t *testing.T, r *busyRig, outs []busyOut) {
		t.Helper()

		require.Len(t, outs, 1)
		busyRefusal(t, r, outs[0])
		assert.Len(t, reasonRecords(r, busyReason), 1, "the busy refusal was not logged once")
	}

	// identical pins that every response matches the first, byte for byte.
	identical := func(t *testing.T, r *busyRig, outs []busyOut) {
		t.Helper()

		require.Len(t, outs, 2)
		for _, out := range outs {
			busyRefusal(t, r, out)
		}

		assert.Equal(t, outs[0].err.Error(), outs[1].err.Error())
		assert.Equal(t, outs[0].rec.Header(), outs[1].rec.Header())
		assert.Equal(t, outs[0].rec.Body.String(), outs[1].rec.Body.String())
		assert.Equal(t, httpsec.StatusForError(outs[0].err), httpsec.StatusForError(outs[1].err))
	}

	// freedAfter pins that the request ended as want says, and left the slot
	// free.
	freedAfter := func(want func(t *testing.T, out busyOut)) func(*testing.T, *busyRig, []busyOut) {
		return func(t *testing.T, r *busyRig, outs []busyOut) {
			t.Helper()

			require.Len(t, outs, 1)
			want(t, outs[0])
			assert.NotErrorIs(t, outs[0].err, authenticate.ErrVerificationBusy)
			assert.Empty(t, outs[0].rec.Header().Get("Retry-After"))
			assert.True(t, r.slotFree(t.Context()), "the request left its slot held")
		}
	}

	// unwaited pins a refusal that came before the slot was asked for: the
	// request's deadline had not passed, and it is not busy.
	unwaited := func(want error) func(*testing.T, *busyRig, []busyOut) {
		return func(t *testing.T, _ *busyRig, outs []busyOut) {
			t.Helper()

			require.Len(t, outs, 1)
			require.ErrorIs(t, outs[0].err, want)
			assert.NotErrorIs(t, outs[0].err, authenticate.ErrVerificationBusy, "it waited for a slot")
			assert.NotErrorIs(t, outs[0].err, context.DeadlineExceeded, "it waited for a slot")
		}
	}

	throttled := func(_ *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
		r.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Times(0)
		r.limiter.EXPECT().Exceeded(gomock.Any(), gomock.Any()).Return(true, nil).AnyTimes()
		r.limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

		return nil, nil
	}

	challengeRefused := func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
		r.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Times(0)
		r.attempts.EXPECT().FailureCount(gomock.Any(), gomock.Any(), gomock.Any()).Return(0, nil).AnyTimes()
		r.limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
		r.limiter.EXPECT().HasRecentFailures(gomock.Any(), gomock.Any()).Return(true, nil).AnyTimes()

		v := NewMockChallengeVerifier(gomock.NewController(t))
		v.EXPECT().Verify(gomock.Any(), gomock.Any(), gomock.Any()).Return(httpsec.ChallengeRefuse, nil)

		return nil, []httpsec.Option{challengeFor(httpsec.ChallengeFlowFormLogin, v)}
	}

	// consumerFails is a consumer's authenticator offering no slots, so the
	// chain takes none and judges the account before asking it; it fails
	// once with err. charges is how many failures the source is charged with
	// across the row's requests; nothing is recorded against an account.
	consumerFails := func(err error, charges int) func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
		return func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
			r.judgesLocks()
			r.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Times(0)
			r.attempts.EXPECT().RecordFailure(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
			r.attempts.EXPECT().Reset(gomock.Any(), gomock.Any()).Times(0)
			r.limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).Return(nil).Times(charges)

			authn := NewMockAuthenticator(gomock.NewController(t))
			authn.EXPECT().Authenticate(gomock.Any(), gomock.Any()).Return(nil, err)

			return authn, nil
		}
	}

	// lateBusy is a consumer authenticator's own busy error, returned after
	// the chain judged the account.
	lateBusy := errors.Join(authenticate.ErrVerificationBusy, errors.New("consumer: pool exhausted"))

	// outage pins the answer a user-store outage gets: 401, no Retry-After,
	// a Basic challenge on Basic, and not the busy refusal.
	outage := func(basic bool) func(t *testing.T, r *busyRig, outs []busyOut) {
		return func(t *testing.T, r *busyRig, outs []busyOut) {
			t.Helper()

			require.Len(t, outs, 1)
			out := outs[0]
			require.ErrorIs(t, out.err, authenticate.ErrUnavailable)
			assert.NotErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "an outage read as a refused credential")
			assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(out.err))
			assert.Empty(t, out.rec.Header().Get("Retry-After"), "an outage was answered as busy")
			assert.NotContains(t, out.err.Error(), "pool exhausted")
			assert.False(t, out.handlerRan, "the application was reached")
			assert.Empty(t, r.events.named(event.AuthnLoginFail), "an outage was reported as a failed login")
			if basic {
				assert.NotEmpty(t, out.rec.Header().Get("WWW-Authenticate"), "the outage was not challenged")
			}
		}
	}

	// sameAnswer pins that a concealed locked account and a free one whose
	// consumer authenticator answered busy get the same response.
	sameAnswer := func(t *testing.T, _ *busyRig, outs []busyOut) {
		t.Helper()

		require.Len(t, outs, 2)
		require.ErrorIs(t, outs[0].err, lockout.ErrAccountLocked, "precondition: the first is the locked account")
		assert.NotErrorIs(t, outs[1].err, authenticate.ErrVerificationBusy, "the late busy was answered as busy")
		assert.Equal(t, httpsec.StatusForError(outs[0].err), httpsec.StatusForError(outs[1].err))
		assert.Equal(t, outs[0].rec.Header(), outs[1].rec.Header())
		assert.Equal(t, outs[0].rec.Body.String(), outs[1].rec.Body.String())
	}

	// onceReleased puts a consumer authenticator over the built-in one, whose
	// slots are a channel of tokens and whose release is a bare receive: not
	// idempotent, so a second release takes another holder's token. Another
	// holder keeps one token for the whole row, and the assert pins it is
	// still there.
	onceReleased := func() (
		func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option),
		func(t *testing.T, r *busyRig, outs []busyOut),
	) {
		tokens := make(chan struct{}, 2)
		tokens <- struct{}{} // the other holder's

		wire := func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
			judged(t, r)

			return tokenSlots{inner: r.authn, tokens: tokens}, nil
		}
		check := func(t *testing.T, _ *busyRig, outs []busyOut) {
			t.Helper()

			require.Len(t, outs, 1)
			require.NoError(t, outs[0].err)
			assert.Len(t, tokens, 1, "the request released other than once: another holder's token was taken or its own kept")
		}

		return wire, check
	}
	basicOnceWire, basicOnceCheck := onceReleased()
	formOnceWire, formOnceCheck := onceReleased()

	// shortDeadline is a client that gives up after a moment, so a request
	// that waits for a slot ends at its deadline.
	shortDeadline := func(ctx context.Context) context.Context {
		cctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		context.AfterFunc(cctx, cancel)

		return cctx
	}

	cases := []testCase{
		{
			name: "form login, every slot held: 503 with Retry-After, nothing loaded, recorded, charged or reported",
			flow: busyFormLogin(), held: true, wire: nothing,
			usernames: []string{busyUsername}, password: busyPassword,
			assert: busyOnce,
		},
		{
			name: "basic, every slot held: 503 with Retry-After and no challenge, nothing loaded, recorded, charged or reported",
			flow: busyBasic(), held: true, wire: nothing,
			usernames: []string{busyUsername}, password: busyPassword,
			assert: busyOnce,
		},
		{
			name: "form login, every slot held: a concealed locked account and a free one answer alike",
			flow: busyFormLogin(), held: true, wire: nothing,
			usernames: []string{busyLocked, busyUsername}, password: busyPassword,
			assert: identical,
		},
		{
			name: "basic, every slot held: a concealed locked account and a free one answer alike",
			flow: busyBasic(), held: true, wire: nothing,
			usernames: []string{busyLocked, busyUsername}, password: busyPassword,
			assert: identical,
		},
		{
			name: "form login, every slot held: a failing resolver is never called, and the answer is the same 503",
			flow: busyFormLogin(), held: true,
			wire: func(_ *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
				r.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Return(nil, errBusyStoreDown).Times(0)
				r.spendsNothing()

				return nil, nil
			},
			usernames: []string{busyUsername}, password: busyPassword,
			assert: busyOnce,
		},
		{
			name: "form login, a throttled source while every slot is held: refused as throttled, without waiting",
			flow: busyFormLogin(), held: true, maxWait: time.Hour, wire: throttled,
			usernames: []string{busyUsername}, password: busyPassword,
			assert: unwaited(ratelimit.ErrThrottled),
		},
		{
			name: "basic, a throttled source while every slot is held: refused as throttled, without waiting",
			flow: busyBasic(), held: true, maxWait: time.Hour, wire: throttled,
			usernames: []string{busyUsername}, password: busyPassword,
			assert: unwaited(ratelimit.ErrThrottled),
		},
		{
			name: "form login, a failed automation challenge while every slot is held: refused by it, without waiting",
			flow: busyFormLogin(), held: true, maxWait: time.Hour, wire: challengeRefused,
			usernames: []string{busyUsername}, password: busyPassword,
			assert: unwaited(httpsec.ErrChallengeRequired),
		},
		{
			name: "form login, a wrapper hiding the slots: no 503, and locked and free accounts both wait until the deadline",
			flow: busyFormLogin(), held: true,
			wire: func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
				judged(t, r)

				return slotlessAuthenticator{inner: r.authn}, nil
			},
			usernames: []string{busyLocked, busyUsername}, password: busyPassword,
			ctx: shortDeadline,
			assert: func(t *testing.T, _ *busyRig, outs []busyOut) {
				require.Len(t, outs, 2)
				for i, out := range outs {
					require.Error(t, out.err, "request %d", i+1)
					assert.NotErrorIs(t, out.err, authenticate.ErrVerificationBusy, "request %d was answered busy", i+1)
					assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(out.err), "request %d", i+1)
					assert.Empty(t, out.rec.Header().Get("Retry-After"), "request %d", i+1)
				}
				require.ErrorIs(t, outs[0].err, lockout.ErrAccountLocked, "precondition: the first is the locked account")
				assert.ErrorIs(t, outs[1].err, context.DeadlineExceeded, "the free account did not wait for a slot")
			},
		},
		{
			name: "form login, a consumer authenticator answering busy after the lock check: answered and charged as an outage",
			flow: busyFormLogin(), wire: consumerFails(lateBusy, 1),
			usernames: []string{busyUsername}, password: busyPassword,
			assert: outage(false),
		},
		{
			name: "basic, a consumer authenticator answering busy after the lock check: answered, challenged and charged as an outage",
			flow: busyBasic(), wire: consumerFails(lateBusy, 1),
			usernames: []string{busyUsername}, password: busyPassword,
			assert: outage(true),
		},
		{
			name: "form login, a consumer authenticator answering busy: a concealed locked account and a free one answer alike",
			flow: busyFormLogin(), wire: consumerFails(lateBusy, 2),
			usernames: []string{busyLocked, busyUsername}, password: busyPassword,
			assert: sameAnswer,
		},
		{
			name: "basic, a consumer authenticator answering busy: a concealed locked account and a free one answer alike",
			flow: busyBasic(), wire: consumerFails(lateBusy, 2),
			usernames: []string{busyLocked, busyUsername}, password: busyPassword,
			assert: sameAnswer,
		},
		{
			name:      "form login, a consumer error both unavailable and busy: the outage wins, charged, no Retry-After",
			flow:      busyFormLogin(),
			wire:      consumerFails(errors.Join(authenticate.ErrUnavailable, authenticate.ErrVerificationBusy), 1),
			usernames: []string{busyUsername}, password: busyPassword,
			assert: outage(false),
		},
		{
			name:      "basic, a consumer error both unavailable and busy: the outage wins, challenged, charged, no Retry-After",
			flow:      busyBasic(),
			wire:      consumerFails(errors.Join(authenticate.ErrUnavailable, authenticate.ErrVerificationBusy), 1),
			usernames: []string{busyUsername}, password: busyPassword,
			assert: outage(true),
		},
		{
			name: "basic, a consumer's release that is not idempotent: released exactly once",
			flow: busyBasic(), wire: basicOnceWire,
			usernames: []string{busyUsername}, password: busyPassword,
			assert: basicOnceCheck,
		},
		{
			name: "form login, a consumer's release that is not idempotent: released exactly once",
			flow: busyFormLogin(), wire: formOnceWire,
			usernames: []string{busyUsername}, password: busyPassword,
			assert: formOnceCheck,
		},
		{
			name: "form login, a client that hangs up while every slot is held: logged as a hang-up, not as busy",
			flow: busyFormLogin(), held: true, maxWait: time.Hour, wire: nothing,
			usernames: []string{busyUsername}, password: busyPassword,
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, r *busyRig, outs []busyOut) {
				require.Len(t, outs, 1)
				require.ErrorIs(t, outs[0].err, authenticate.ErrVerificationBusy)
				assert.ErrorIs(t, outs[0].err, context.Canceled)
				assert.Empty(t, r.events.all())
				assert.Empty(t, reasonRecords(r, busyReason), "a hang-up was logged as busy")
				hangups := reasonRecords(r, busyHangupReason)
				require.Len(t, hangups, 1, "the hang-up was not logged")
				assert.Equal(t, slog.LevelDebug, hangups[0].Level)
			},
		},
		{
			name: "form login, a pre-authentication deny: the slot is free again",
			flow: busyFormLogin(), wire: judged,
			usernames: []string{busyLocked}, password: busyPassword,
			assert: freedAfter(func(t *testing.T, out busyOut) {
				require.ErrorIs(t, out.err, lockout.ErrAccountLocked)
				assert.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "the lock was not concealed")
			}),
		},
		{
			name: "form login, a resolver failure: the slot is free again",
			flow: busyFormLogin(),
			wire: func(_ *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
				r.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Return(nil, errBusyStoreDown).AnyTimes()
				r.limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

				return nil, nil
			},
			usernames: []string{busyUsername}, password: busyPassword,
			assert: freedAfter(func(t *testing.T, out busyOut) {
				require.ErrorIs(t, out.err, authenticate.ErrUnavailable)
			}),
		},
		{
			name: "form login, a wrong password: the slot is free again",
			flow: busyFormLogin(), wire: judged,
			usernames: []string{busyUsername}, password: "wrong",
			assert: freedAfter(func(t *testing.T, out busyOut) {
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)
			}),
		},
		{
			name: "basic, a wrong password: the slot is free again",
			flow: busyBasic(), wire: judged,
			usernames: []string{busyUsername}, password: "wrong",
			assert: freedAfter(func(t *testing.T, out busyOut) {
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)
			}),
		},
		{
			name: "form login, a success with an outdated hash: one slot, released before the rehash write",
			flow: busyFormLogin(), upgrading: true,
			wire: func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
				r.knowsUsers(t, e2eEncoder(t))
				r.judgesLocks()
				r.recordsAnything()

				return nil, nil
			},
			usernames: []string{busyUsername}, password: busyPassword,
			assert: func(t *testing.T, r *busyRig, outs []busyOut) {
				freedAfter(func(t *testing.T, out busyOut) {
					require.NoError(t, out.err)
				})(t, r, outs)
				assert.Equal(t, []bool{true}, r.rehashFree, "the rehash write did not run with the slot free")
			},
		},
		{
			name: "basic, a success with an outdated hash: one slot, released before the rehash write",
			flow: busyBasic(), upgrading: true,
			wire: func(t *testing.T, r *busyRig) (authenticate.Authenticator, []httpsec.Option) {
				r.knowsUsers(t, e2eEncoder(t))
				r.judgesLocks()
				r.recordsAnything()

				return nil, nil
			},
			usernames: []string{busyUsername}, password: busyPassword,
			assert: func(t *testing.T, r *busyRig, outs []busyOut) {
				freedAfter(func(t *testing.T, out busyOut) {
					require.NoError(t, out.err)
					assert.True(t, out.handlerRan)
				})(t, r, outs)
				assert.Equal(t, []bool{true}, r.rehashFree, "the rehash write did not run with the slot free")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			enc := e2eEncoder(t)
			if tc.upgrading {
				enc = upgradingEncoder{Encoder: enc}
			}

			r := newBusyRig(t, tc.maxWait, enc)

			authn, extra := tc.wire(t, r)
			if authn == nil {
				authn = r.authn
			}

			// After the row's own: gomock matches expectations in the order
			// they were set, so a row that throttles has scripted Exceeded
			// first.
			r.limiter.EXPECT().Exceeded(gomock.Any(), gomock.Any()).Return(false, nil).AnyTimes()

			opts := append([]httpsec.Option{
				httpsec.WithLogger(slog.New(r.logs)),
				httpsec.EnableSecurityEvents(r.events.sink),
				httpsec.WithPolicyEngine(engineOf(t, r.lockedPolicy)),
				tc.flow.enable(t, r, authn),
			}, extra...)

			chain, err := httpsec.New(opts...)
			require.NoError(t, err)

			if tc.held {
				r.holdEverySlot(t)
			}

			outs := make([]busyOut, 0, len(tc.usernames))
			for _, name := range tc.usernames {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				if tc.ctx != nil {
					ctx = tc.ctx(ctx)
				}

				outs = append(outs, busyOut(serveContext(ctx, t, chain, tc.flow.request(ctx, name, tc.password))))

				cancel()
			}

			tc.assert(t, r, outs)
		})
	}
}

// TestReauthPassword_VerificationBusy pins a password re-proof refused as
// busy: 503 with Retry-After: 1, nothing loaded, recorded or reported, and
// the session left as it was. It stands alone because it needs the bearer
// re-authentication harness, a setup of its own.
func TestReauthPassword_VerificationBusy(t *testing.T) {
	t.Parallel()

	f := newPwFixture(t)

	// The authenticator form login judges passwords with, over a user store
	// that must not be asked.
	users := NewMockUserLoader(gomock.NewController(t))
	users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Times(0)

	authn, err := authenticate.NewUsernamePasswordAuthenticator(users,
		authenticate.WithPasswordEncoder(e2eEncoder(t)),
		authenticate.WithPasswordLogger(discardLogger()),
		authenticate.WithPasswordVerificationLimit(1, 0))
	require.NoError(t, err)

	f.password = authn
	f.attempts.EXPECT().RecordFailure(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	f.attempts.EXPECT().Reset(gomock.Any(), gomock.Any()).Times(0)

	events := &eventRecorder{}
	f.chainOpts = append(f.chainOpts, httpsec.EnableSecurityEvents(events.sink))

	s := f.newSession(t, factor.Password, session.MFANone)
	f.clock.Advance(10 * time.Minute)

	c, err := f.build(nil)
	require.NoError(t, err)

	_, release, err := authn.AcquireVerification(t.Context())
	require.NoError(t, err, "precondition: the slot was free")
	t.Cleanup(release)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	out := serveContext(ctx, t, c, passwordOf(reauthAdaPassword)(ctx, t, mfaTokenFor(s.ID)))

	require.ErrorIs(t, out.err, authenticate.ErrVerificationBusy)
	assert.Equal(t, http.StatusServiceUnavailable, httpsec.StatusForError(out.err))
	assert.Equal(t, "1", out.rec.Header().Get("Retry-After"))
	assert.False(t, out.handlerRan)
	assert.Empty(t, events.named("reauthentication.fail"), "a busy re-proof was reported as failed")
	assert.Empty(t, events.all(), "a busy re-proof emitted an event")
	unchanged(t, f.reauthHarness, s)

	var busy int
	for _, rec := range f.logs.records() {
		if v, ok := attrValue(rec, "reason"); ok && v.String() == busyReason {
			busy++
		}
	}
	assert.Equal(t, 1, busy, "the busy refusal was not logged once")
}

// TestRecoveryComplete_VerificationBusy pins the recovery endpoint's slot: a
// completion with a password proof takes one before the user is loaded, and
// a busy one is answered alike for every user and code, spending, charging
// and counting nothing.
func TestRecoveryComplete_VerificationBusy(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// strictUsers replaces the harness's user store with one that must
		// not be asked; held takes the login authenticator's only slot
		// before the requests.
		strictUsers bool
		held        bool

		arrange func(t *testing.T, h *recoveryHarness)
		act     func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder
		assert  func(t *testing.T, h *recoveryHarness, recs []*httptest.ResponseRecorder)
	}

	complete := func(t *testing.T, h *recoveryHarness, values url.Values) *httptest.ResponseRecorder {
		t.Helper()

		return h.through(postValues(t.Context(), httpsec.DefaultRecoveryCompletePath, e2eSource, values))
	}

	// chargesNothing counts no failure against the source or the user.
	chargesNothing := func(_ *testing.T, h *recoveryHarness) {
		h.recOpts = append(h.recOpts,
			httpsec.WithRecoveryLimiter(countingLimiter(t, 0)),
			httpsec.WithRecoveryUserLimiter(userChargingLimiter(t, 0)))
	}

	busyAnswer := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	}

	// outageAnswer is the answer an outage gets: 401 and no Retry-After.
	outageAnswer := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Empty(t, rec.Header().Get("Retry-After"), "answered as busy")
	}

	// consumerCheck replaces the chain's password check with a consumer's
	// that fails with err, on a chain without form login.
	consumerCheck := func(err error) func(t *testing.T, h *recoveryHarness) {
		return func(_ *testing.T, h *recoveryHarness) {
			h.noFormLogin = true
			h.recOpts = append(h.recOpts, httpsec.WithRecoveryTokens(h.tokens))
			h.coreOpts = append(h.coreOpts, recovery.WithPasswordCheck(
				func(context.Context, string, []byte) error { return err }))
		}
	}

	// blocked is the sender of the row whose notice send blocks until the
	// row lets it go.
	blocked := &heldSender{entered: make(chan struct{}, 1), unblock: make(chan struct{})}

	// onceTokens are the slots of the row whose release is not idempotent,
	// one of them held by another caller for the whole row.
	onceTokens := make(chan struct{}, 2)
	onceTokens <- struct{}{}

	cases := []testCase{
		{
			name:        "every slot held: an unknown user, a wrong code and a valid code all answer the same busy response",
			strictUsers: true, held: true, arrange: chargesNothing,
			act: func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder {
				code := h.saved(t)

				unknown := recoveryForm(httpsec.RecoverySavedCodeParam, code, httpsec.RecoveryPasswordParam, e2ePassword)
				unknown.Set(httpsec.RecoveryUsernameParam, "nobody@example.com")

				return []*httptest.ResponseRecorder{
					complete(t, h, unknown),
					complete(t, h, recoveryForm(
						httpsec.RecoverySavedCodeParam, code+"X", httpsec.RecoveryPasswordParam, e2ePassword)),
					complete(t, h, recoveryForm(
						httpsec.RecoverySavedCodeParam, code, httpsec.RecoveryPasswordParam, e2ePassword)),
				}
			},
			assert: func(t *testing.T, h *recoveryHarness, recs []*httptest.ResponseRecorder) {
				require.Len(t, recs, 3)
				for i, rec := range recs {
					busyAnswer(t, rec)
					assert.Equal(t, recs[0].Header(), rec.Header(), "response %d", i+1)
					assert.Equal(t, recs[0].Body.String(), rec.Body.String(), "response %d", i+1)
				}
				assert.Zero(t, h.activeSessions(t), "a busy recovery signed someone in")
			},
		},
		{
			name: "codes and a second factor only, every slot held: no slot is taken and the recovery completes",
			held: true,
			act: func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder {
				return []*httptest.ResponseRecorder{complete(t, h, recoveryForm(
					httpsec.RecoverySavedCodeParam, h.saved(t),
					httpsec.RecoveryIssuedCodeParam, h.issued(t)))}
			},
			assert: func(t *testing.T, _ *recoveryHarness, recs []*httptest.ResponseRecorder) {
				require.Len(t, recs, 1)
				assert.Equal(t, http.StatusOK, recs[0].Code, "the recovery did not complete")
				assert.Empty(t, recs[0].Header().Get("Retry-After"))
			},
		},
		{
			name: "a consumer's password check answering busy: answered as an outage, charged to the source only, and the code unspent",
			arrange: func(t *testing.T, h *recoveryHarness) {
				h.recOpts = append(h.recOpts,
					httpsec.WithRecoveryLimiter(countingLimiter(t, 1)),
					httpsec.WithRecoveryUserLimiter(userChargingLimiter(t, 0)))
				consumerCheck(errors.Join(authenticate.ErrVerificationBusy, errors.New("consumer: pool exhausted")))(t, h)
			},
			act: func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder {
				code := h.saved(t)
				busy := complete(t, h, recoveryForm(
					httpsec.RecoverySavedCodeParam, code, httpsec.RecoveryPasswordParam, e2ePassword))

				// The code still redeems with a second proof that needs no
				// password.
				return []*httptest.ResponseRecorder{busy, complete(t, h, recoveryForm(
					httpsec.RecoverySavedCodeParam, code, httpsec.RecoveryIssuedCodeParam, h.issued(t)))}
			},
			assert: func(t *testing.T, _ *recoveryHarness, recs []*httptest.ResponseRecorder) {
				require.Len(t, recs, 2)
				outageAnswer(t, recs[0])
				assert.Equal(t, http.StatusOK, recs[1].Code, "the busy recovery spent the code")
			},
		},
		{
			name:    "a consumer's password check answering busy: a wrong code and a valid code answer alike",
			arrange: consumerCheck(authenticate.ErrVerificationBusy),
			act: func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder {
				code := h.saved(t)

				return []*httptest.ResponseRecorder{
					complete(t, h, recoveryForm(
						httpsec.RecoverySavedCodeParam, code+"X", httpsec.RecoveryPasswordParam, e2ePassword)),
					complete(t, h, recoveryForm(
						httpsec.RecoverySavedCodeParam, code, httpsec.RecoveryPasswordParam, e2ePassword)),
				}
			},
			assert: func(t *testing.T, _ *recoveryHarness, recs []*httptest.ResponseRecorder) {
				require.Len(t, recs, 2)
				outageAnswer(t, recs[0])
				assert.Equal(t, recs[0].Code, recs[1].Code, "a valid code answered differently from a wrong one")
				assert.Equal(t, recs[0].Header(), recs[1].Header())
				assert.Equal(t, recs[0].Body.String(), recs[1].Body.String())
			},
		},
		{
			name: "a consumer error both unavailable and busy from the password check: the outage wins, charged to the source",
			arrange: func(t *testing.T, h *recoveryHarness) {
				h.recOpts = append(h.recOpts,
					httpsec.WithRecoveryLimiter(countingLimiter(t, 1)),
					httpsec.WithRecoveryUserLimiter(userChargingLimiter(t, 0)))
				consumerCheck(errors.Join(authenticate.ErrUnavailable, authenticate.ErrVerificationBusy))(t, h)
			},
			act: func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder {
				return []*httptest.ResponseRecorder{complete(t, h, recoveryForm(
					httpsec.RecoverySavedCodeParam, h.saved(t), httpsec.RecoveryPasswordParam, e2ePassword))}
			},
			assert: func(t *testing.T, _ *recoveryHarness, recs []*httptest.ResponseRecorder) {
				require.Len(t, recs, 1)
				outageAnswer(t, recs[0])
			},
		},
		{
			name: "every slot held: a malformed completion carrying a password is refused as malformed, not busy",
			held: true,
			act: func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder {
				// A password and no recovery code: one proof, where two are
				// needed.
				return []*httptest.ResponseRecorder{complete(t, h, recoveryForm(
					httpsec.RecoveryPasswordParam, e2ePassword))}
			},
			assert: func(t *testing.T, _ *recoveryHarness, recs []*httptest.ResponseRecorder) {
				require.Len(t, recs, 1)
				assert.Equal(t, http.StatusBadRequest, recs[0].Code)
				assert.Empty(t, recs[0].Header().Get("Retry-After"))
			},
		},
		{
			name: "a recovery whose notice send blocks holds no slot while it waits: a form login still takes one",
			arrange: func(_ *testing.T, h *recoveryHarness) {
				h.send = blocked
				h.coreOpts = append(h.coreOpts, recovery.WithSynchronousDelivery())
			},
			act: func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder {
				code := h.saved(t)

				done := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					done <- complete(t, h, recoveryForm(
						httpsec.RecoverySavedCodeParam, code, httpsec.RecoveryPasswordParam, e2ePassword))
				}()

				select {
				case <-blocked.entered:
				case <-time.After(5 * time.Second):
					t.Fatal("the recovery never sent its notice")
				}

				login := h.through(formRequest(t.Context(), httpsec.DefaultLoginPath,
					url.Values{"username": {e2eAddress}, "password": {e2ePassword}}.Encode()))
				close(blocked.unblock)

				return []*httptest.ResponseRecorder{login, <-done}
			},
			assert: func(t *testing.T, _ *recoveryHarness, recs []*httptest.ResponseRecorder) {
				require.Len(t, recs, 2)
				assert.NotEqual(t, http.StatusServiceUnavailable, recs[0].Code,
					"the login found the slot still held by a recovery waiting on its notice")
				assert.Equal(t, http.StatusOK, recs[0].Code)
				assert.Equal(t, http.StatusOK, recs[1].Code, "the recovery did not complete")
			},
		},
		{
			name: "a consumer's release that is not idempotent: the recovery releases exactly once",
			arrange: func(_ *testing.T, h *recoveryHarness) {
				h.authn = tokenSlots{inner: h.authn.(*authenticate.UsernamePasswordAuthenticator), tokens: onceTokens}
			},
			act: func(t *testing.T, h *recoveryHarness) []*httptest.ResponseRecorder {
				return []*httptest.ResponseRecorder{complete(t, h, recoveryForm(
					httpsec.RecoverySavedCodeParam, h.saved(t), httpsec.RecoveryPasswordParam, e2ePassword))}
			},
			assert: func(t *testing.T, _ *recoveryHarness, recs []*httptest.ResponseRecorder) {
				require.Len(t, recs, 1)
				assert.Equal(t, http.StatusOK, recs[0].Code, "the recovery did not complete")
				assert.Len(t, onceTokens, 1,
					"the recovery released other than once: another holder's token was taken or its own kept")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRecoveryHarness(t)
			if tc.strictUsers {
				h.users = NewMockUserLoader(gomock.NewController(t))
				h.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Times(0)
			}

			authn, err := authenticate.NewUsernamePasswordAuthenticator(h.users,
				authenticate.WithPasswordEncoder(e2eEncoder(t)),
				authenticate.WithPasswordVerificationLimit(1, 0))
			require.NoError(t, err)

			h.authn = authn

			if tc.arrange != nil {
				tc.arrange(t, h)
			}

			h.build(t)

			if tc.held {
				_, release, err := authn.AcquireVerification(t.Context())
				require.NoError(t, err, "precondition: the slot was free")
				t.Cleanup(release)
			}

			tc.assert(t, h, tc.act(t, h))
		})
	}
}

// heldSender is a sender that waits for delivery: it signals entered,
// then blocks until unblock is closed or the send's context ends.
type heldSender struct {
	entered chan struct{}
	unblock chan struct{}
}

func (s *heldSender) Send(ctx context.Context, _ notify.Message) error {
	select {
	case s.entered <- struct{}{}:
	default:
	}

	select {
	case <-s.unblock:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
