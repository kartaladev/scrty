package httpsec_test

// These tests pin that a successful password change through the chain ends the
// user's other sessions. They run a real session manager over the in-memory
// store, a real form login over the real password authenticator, and a cookie
// or bearer chain, so that "no longer loads" and "the new password
// authenticates" are what the store and the login actually answer. Only the
// user store is a double, and, where a row needs to fail or watch the end, the
// store's DeleteByUserExcept is routed through the mockgen session store.

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/session"
)

const (
	// pwEndPath is where the consumer's password change answers.
	pwEndPath = "/account/password"

	// endBob is another user, whose sessions a change of ada's never touches.
	endBob identity.UserID = "u-2"

	// endNewPassword is the password ada changes to.
	endNewPassword = "a brand new passphrase for ada"
)

// errEndStoreDown is the outage the end's store write fails with. Its text must
// reach no response and no record.
var errEndStoreDown = errors.New("end_test: session store row 42 unreachable")

// pwEndStore is the in-memory session store with its DeleteByUserExcept routed
// through end when a row asks for a double, so the row can fail the end, watch
// its context, or forbid it.
type pwEndStore struct {
	session.Store

	end *MockStore
}

func (s pwEndStore) DeleteByUserExcept(ctx context.Context, user identity.UserID, keep string) (int, error) {
	if s.end != nil {
		return s.end.DeleteByUserExcept(ctx, user, keep)
	}

	return s.Store.DeleteByUserExcept(ctx, user, keep)
}

// pwEndReports keeps every end report the session manager sends its observers.
type pwEndReports struct {
	mu  sync.Mutex
	all []session.EndReport
}

func (r *pwEndReports) observe(_ context.Context, rep session.EndReport) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.all = append(r.all, rep)
}

func (r *pwEndReports) reports() []session.EndReport {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]session.EndReport(nil), r.all...)
}

// pwEndSetup is what a world is built with beyond its defaults.
type pwEndSetup struct {
	// bearer delivers sessions by reference in the Authorization header
	// instead of by cookie.
	bearer bool
	// cookieOpts are the cookie session's options.
	cookieOpts []httpsec.SessionCookieOption
	// gateOpts are further options of the password-change gate.
	gateOpts []httpsec.PasswordChangeOption
	// endDouble routes the store's DeleteByUserExcept through a mockgen
	// double, with no expectation until the row sets one.
	endDouble bool
	// mfa puts the second-factor gate on the chain.
	mfa bool
	// lock registers a lockout policy and gives form login its attempt view
	// in place of a plain in-memory attempt store.
	lock *lockout.Policy
	// idle replaces the sessions' idle timeout of an hour, so a row can age a
	// sign-in past it without the session expiring.
	idle time.Duration
	// oneSlot bounds the password authenticator to a single verification slot
	// that never waits, so a row can hold the slot and see a check refused
	// busy.
	oneSlot bool
}

// pwEndWorld is a chain with form login, role switching and the password-change
// gate over one real session manager on a fake clock. ada holds two sign-ins
// and bob one.
type pwEndWorld struct {
	clk      *clockwork.FakeClock
	end      *MockStore
	store    session.Store
	sessions *session.Sessions
	chain    *httpsec.Chain
	events   *eventRecorder
	ends     *pwEndReports
	logs     *syncBuffer
	bearer   bool

	// authn is the password authenticator the world's form login checks
	// through, for a row that holds one of its verification slots.
	authn *authenticate.UsernamePasswordAuthenticator

	// attempts is the attempt store form login records into.
	attempts policy.AttemptStore

	// ada is the sign-in a change arrives with, ada2 her other one and bob
	// another user's.
	ada, ada2, bob *session.Session

	// change is the row's change function; nil changes the password and
	// answers 204.
	change func(ex *httpsec.Exchange) error

	mu   sync.Mutex
	hash []byte
	enc  password.Encoder
}

func newPwEndWorld(t *testing.T, setup pwEndSetup) *pwEndWorld {
	t.Helper()

	clk := clockwork.NewFakeClockAt(time.Now().Truncate(time.Minute))
	mem := must.Must(session.NewMemoryStore(session.WithMemoryStoreClock(clk)))

	w := &pwEndWorld{
		clk:    clk,
		events: &eventRecorder{},
		ends:   &pwEndReports{},
		logs:   &syncBuffer{},
		bearer: setup.bearer,
	}

	store := pwEndStore{Store: mem}
	if setup.endDouble {
		w.end = NewMockStore(gomock.NewController(t))
		store.end = w.end
	}

	w.store = mem
	w.sessions = must.Must(session.New(
		session.WithClock(clk),
		session.WithStore(store),
		session.WithIdleTimeout(cmp.Or(setup.idle, time.Hour)),
		session.WithAbsoluteTimeout(8*time.Hour),
		session.WithEndObserver(session.EndObserverFunc(w.ends.observe)),
	))

	enc := e2eEncoder(t)
	w.enc = enc
	w.hash = must.Must(enc.Encode(e2ePassword))

	details := func(user identity.UserID) *identity.Details {
		d := adaWithGrants()
		d.ID = user
		d.Username = string(user)

		if user == e2eUser {
			w.mu.Lock()
			d.Username, d.Password = e2eAddress, append([]byte(nil), w.hash...)
			w.mu.Unlock()
		}

		return d
	}

	users := NewMockUserLoader(gomock.NewController(t))
	users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, user identity.UserID) (*identity.Details, error) {
			return details(user), nil
		})
	users.EXPECT().LoadByUsername(gomock.Any(), e2eAddress).AnyTimes().
		DoAndReturn(func(context.Context, string) (*identity.Details, error) { return details(e2eUser), nil })

	authnOpts := []authenticate.PasswordOption{authenticate.WithPasswordEncoder(enc)}
	if setup.oneSlot {
		authnOpts = append(authnOpts, authenticate.WithPasswordVerificationLimit(1, 0))
	}

	authn := must.Must(authenticate.NewUsernamePasswordAuthenticator(users, authnOpts...))
	w.authn = authn

	deps := httpsec.SessionBearerDeps{Sessions: w.sessions, Users: users}
	delivery := httpsec.EnableSessionCookie(deps, setup.cookieOpts...)
	if setup.bearer {
		delivery = httpsec.EnableSessionBearer(deps)
	}

	w.attempts = must.Must(lockout.NewMemoryAttemptStore())
	if setup.lock != nil {
		w.attempts = setup.lock.Attempts()
	}

	opts := []httpsec.Option{
		httpsec.WithClock(clk),
		httpsec.WithLogger(slog.New(slog.NewTextHandler(w.logs, nil))),
		httpsec.EnableSecurityEvents(w.events.sink),
		httpsec.WithoutCSRFProtection(),
		httpsec.EnableSecurityHeaders(),
		delivery,
		httpsec.WithSwitchableRoles(),
		httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: authn, Sessions: w.sessions, Attempts: w.attempts,
		}),
		httpsec.EnablePasswordChangeGate(w.sessions, append([]httpsec.PasswordChangeOption{
			httpsec.WithPasswordChangeEndpoint(pwEndPath, w.changePassword),
		}, setup.gateOpts...)...),
	}

	if setup.lock != nil {
		opts = append(opts, httpsec.WithPolicyEngine(engineOf(t, setup.lock)))
	}

	if setup.mfa {
		totp, err := mfa.NewTOTP(mfa.NewMemoryEnrolmentStore(), "Example", mfa.WithClock(clk))
		require.NoError(t, err)

		opts = append(opts, httpsec.EnableMFA([]mfa.Method{totp}))
	}

	w.chain = must.Must(httpsec.New(opts...))

	w.ada = w.signIn(t, e2eUser)
	w.ada2 = w.signIn(t, e2eUser)
	w.bob = w.signIn(t, endBob)

	return w
}

// changePassword is the consumer's change function: the row's, or one that
// writes the new password and answers 204.
func (w *pwEndWorld) changePassword(ex *httpsec.Exchange) error {
	if w.change != nil {
		return w.change(ex)
	}

	return w.writeNewPassword(ex)
}

// writeNewPassword stores endNewPassword as ada's password and answers 204.
func (w *pwEndWorld) writeNewPassword(ex *httpsec.Exchange) error {
	hash, err := w.enc.Encode(endNewPassword)
	if err != nil {
		return err
	}

	w.mu.Lock()
	w.hash = hash
	w.mu.Unlock()

	ex.Writer.WriteHeader(http.StatusNoContent)

	return nil
}

// signIn stores a new password sign-in of user.
func (w *pwEndWorld) signIn(t *testing.T, user identity.UserID) *session.Session {
	t.Helper()

	return must.Must(w.sessions.Create(t.Context(), user, session.WithFirstFactor(factor.Password)))
}

// present makes req present the session id as the world delivers sessions.
func (w *pwEndWorld) present(req *http.Request, id string) {
	if w.bearer {
		req.Header.Set("Authorization", "Bearer "+id)

		return
	}

	req.Header.Set("Cookie", named(id))
}

// changeRequest is ada's password change, presenting id, on ctx.
func (w *pwEndWorld) changeRequest(ctx context.Context, id string) *http.Request {
	req := postValues(ctx, pwEndPath, e2eSource, url.Values{"password": {endNewPassword}})
	w.present(req, id)

	return req
}

// changeFrom posts a password change presenting id, on a context the change
// function can hang up through cancelKey.
func (w *pwEndWorld) changeFrom(t *testing.T, id string) served {
	t.Helper()

	return serveHangingUp(t, w.chain, w.changeRequest(t.Context(), id))
}

// login posts ada's username and password to form login.
func (w *pwEndWorld) login(t *testing.T, password string) served {
	t.Helper()

	return serve(t, w.chain, postValues(t.Context(), httpsec.DefaultLoginPath, e2eSource, url.Values{
		httpsec.DefaultLoginUsernameParam: {e2eAddress},
		httpsec.DefaultLoginPasswordParam: {password},
	}))
}

// loads reports whether the session id still loads.
func (w *pwEndWorld) loads(t *testing.T, id string) bool {
	t.Helper()

	_, err := w.sessions.Load(t.Context(), id)

	return err == nil
}

// forwardEnd lets the end through the double to the real store, calling
// watch with the context it ran on first.
func (w *pwEndWorld) forwardEnd(watch func(ctx context.Context)) *MockStoreDeleteByUserExceptCall {
	return w.end.EXPECT().DeleteByUserExcept(gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, user identity.UserID, keep string) (int, error) {
			if watch != nil {
				watch(ctx)
			}

			return w.store.DeleteByUserExcept(ctx, user, keep)
		})
}

// TestPasswordChange_EndsOtherSessionsByDefault pins that a successful change
// ends the user's other sessions by default, keeps the arriving one and every
// other user's, reports one SignInEnded and one end report; that a user with no
// other session ends nothing and is reported as ending nothing; and that the
// opt-out keeps the other sessions.
func TestPasswordChange_EndsOtherSessionsByDefault(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		gateOpts []httpsec.PasswordChangeOption
		// cookie runs the row on a cookie chain, which rotates the session at
		// the change, instead of a bearer one.
		cookie bool
		// alone ends ada's second sign-in before the change, so she has no
		// other session.
		alone bool
		// change is the row's change function; nil writes the new password.
		change func(w *pwEndWorld) func(ex *httpsec.Exchange) error
		assert func(t *testing.T, w *pwEndWorld, out served)
	}

	// nothingReported is what a row whose user has no other sign-in asserts:
	// the change succeeds, and no SignInEnded is reported although the end may
	// have removed sessions of the caller's own sign-in.
	nothingReported := func(t *testing.T, w *pwEndWorld, out served) {
		t.Helper()

		require.NoError(t, out.err)
		assert.Equal(t, http.StatusNoContent, out.rec.Code)
		assert.True(t, w.loads(t, w.bob.ID))
		assert.Empty(t, w.events.named(event.SignInEnded), "no other sign-in ended, so none is reported")
	}

	cases := []testCase{
		{
			name: "the default ends ada's other session, keeps the arriving one and bob's",
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.NoError(t, out.err)
				assert.Equal(t, http.StatusNoContent, out.rec.Code)
				assert.False(t, w.loads(t, w.ada2.ID), "ada's second session no longer loads")
				assert.True(t, w.loads(t, w.ada.ID), "the arriving session works")
				assert.True(t, w.loads(t, w.bob.ID), "another user's session is untouched")

				ended := w.events.named(event.SignInEnded)
				require.Len(t, ended, 1, "one SignInEnded for the change")
				assert.Equal(t, event.OutcomeSuccess, ended[0].Outcome)
				assert.Equal(t, e2eUser, ended[0].User)
				assert.Equal(t, "password_change", ended[0].Cause)
			},
		},
		{
			name: "end observers are told once, of the other sign-ins, sparing the caller's family",
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.NoError(t, out.err)

				reports := w.ends.reports()
				require.Len(t, reports, 1, "exactly one end report")
				assert.Equal(t, session.EndOtherSignIns, reports[0].Cause)
				assert.Equal(t, e2eUser, reports[0].User)
				assert.Equal(t, w.ada.FamilyID, reports[0].KeptFamily)
			},
		},
		{
			name:  "a user with only one session ends nothing, reports nothing, and the change succeeds",
			alone: true,
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.NoError(t, out.err)
				assert.Equal(t, http.StatusNoContent, out.rec.Code)
				assert.True(t, w.loads(t, w.ada.ID))
				assert.True(t, w.loads(t, w.bob.ID))
				assert.Empty(t, w.events.named(event.SignInEnded), "ending nothing is not reported")
			},
		},
		{
			name:   "a user alone whose change outlasts half the grace window reports no end of her own arriving session",
			cookie: true,
			alone:  true,
			change: func(w *pwEndWorld) func(ex *httpsec.Exchange) error {
				return func(ex *httpsec.Exchange) error {
					// Past half the window, still inside it: the end keeps the
					// successor and removes the arriving session, which is
					// the caller's own sign-in.
					w.clk.Advance(session.DefaultRenewalGrace * 3 / 4)

					return w.writeNewPassword(ex)
				}
			},
			assert: nothingReported,
		},
		{
			name:   "a user alone who switches role inside the change reports no end of her own superseded sessions",
			cookie: true,
			alone:  true,
			change: func(w *pwEndWorld) func(ex *httpsec.Exchange) error {
				return func(ex *httpsec.Exchange) error {
					if err := w.chain.SwitchActiveRole(ex.Context(), "audit"); err != nil {
						return err
					}

					return w.writeNewPassword(ex)
				}
			},
			assert: nothingReported,
		},
		{
			name:   "a user alone who switches role twice inside the change reports no end of her own superseded sessions",
			cookie: true,
			alone:  true,
			change: func(w *pwEndWorld) func(ex *httpsec.Exchange) error {
				return func(ex *httpsec.Exchange) error {
					if err := w.chain.SwitchActiveRole(ex.Context(), "audit"); err != nil {
						return err
					}

					if err := w.chain.SwitchActiveRole(ex.Context(), "sales"); err != nil {
						return err
					}

					return w.writeNewPassword(ex)
				}
			},
			assert: nothingReported,
		},
		{
			name:     "with the opt-out, ada's other session keeps working",
			gateOpts: []httpsec.PasswordChangeOption{httpsec.WithoutPasswordChangeSessionRevocation()},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.NoError(t, out.err)
				assert.Equal(t, http.StatusNoContent, out.rec.Code)
				assert.True(t, w.loads(t, w.ada2.ID), "the other session survives the change")
				assert.True(t, w.loads(t, w.ada.ID))
				assert.Empty(t, w.events.named(event.SignInEnded))
				assert.Empty(t, w.ends.reports(), "nothing was ended")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newPwEndWorld(t, pwEndSetup{bearer: !tc.cookie, gateOpts: tc.gateOpts})
			if tc.change != nil {
				w.change = tc.change(w)
			}

			if tc.alone {
				require.NoError(t, w.sessions.Delete(t.Context(), w.ada2.ID))
			}

			before := len(w.ends.reports())

			out := w.changeFrom(t, w.ada.ID)

			// Only the reports the change caused are the row's.
			w.ends.mu.Lock()
			w.ends.all = w.ends.all[before:]
			w.ends.mu.Unlock()

			tc.assert(t, w, out)
		})
	}
}

// TestPasswordChange_SessionRevocationOptionWiring pins that the opt-out is a
// configuration error on a gate with no change to apply it to.
func TestPasswordChange_SessionRevocationOptionWiring(t *testing.T) {
	t.Parallel()

	change := func(*httpsec.Exchange) error { return nil }

	type testCase struct {
		name   string
		opts   []httpsec.PasswordChangeOption
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "the opt-out without a resolve endpoint is refused",
			opts: []httpsec.PasswordChangeOption{httpsec.WithoutPasswordChangeSessionRevocation()},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.ErrorContains(t, err, "WithoutPasswordChangeSessionRevocation")
				assert.ErrorContains(t, err, "WithPasswordChangeEndpoint")
			},
		},
		{
			name: "the opt-out with a resolve endpoint builds",
			opts: []httpsec.PasswordChangeOption{
				httpsec.WithPasswordChangeEndpoint(pwEndPath, change),
				httpsec.WithoutPasswordChangeSessionRevocation(),
			},
			assert: func(t *testing.T, err error) { t.Helper(); require.NoError(t, err) },
		},
		{
			name: "the opt-out given before the endpoint builds",
			opts: []httpsec.PasswordChangeOption{
				httpsec.WithoutPasswordChangeSessionRevocation(),
				httpsec.WithPasswordChangeEndpoint(pwEndPath, change),
			},
			assert: func(t *testing.T, err error) { t.Helper(); require.NoError(t, err) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := httpsec.New(httpsec.EnablePasswordChangeGate(must.Must(session.New()), tc.opts...))
			tc.assert(t, err)
		})
	}
}

// TestPasswordChange_EndFollowsTheChange pins that the end runs only after the
// consumer's function succeeds: a refused change, or one refused before the
// function runs, never reaches DeleteByUserExcept; an end that fails leaves the
// change standing and is reported; and a caller that hangs up once the
// function has returned does not stop the end.
func TestPasswordChange_EndFollowsTheChange(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		mfa  bool
		// arm sets the row's expectations on the end double and its change
		// function, and may change the stored sessions.
		arm    func(t *testing.T, w *pwEndWorld)
		assert func(t *testing.T, w *pwEndWorld, out served)
	}

	// untouched is what every row that ends nothing asserts: the double saw no
	// call (gomock fails the row on one), and ada's other session works.
	untouched := func(t *testing.T, w *pwEndWorld) {
		t.Helper()

		assert.True(t, w.loads(t, w.ada2.ID), "nothing was ended")
		assert.Empty(t, w.events.named(event.SignInEnded))
	}

	cases := []testCase{
		{
			name: "a change the consumer refuses ends nothing",
			arm: func(_ *testing.T, w *pwEndWorld) {
				w.change = func(*httpsec.Exchange) error { return errChangeRefused }
			},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.ErrorIs(t, out.err, errChangeRefused, "the refusal is answered as today")
				untouched(t, w)
			},
		},
		{
			name: "an end that fails after the change leaves the change standing and is reported",
			arm: func(_ *testing.T, w *pwEndWorld) {
				w.end.EXPECT().DeleteByUserExcept(gomock.Any(), e2eUser, w.ada.ID).Return(0, errEndStoreDown)
			},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.NoError(t, out.err, "the change's own answer stands")
				assert.Equal(t, http.StatusNoContent, out.rec.Code)

				failed := w.events.named(event.SignInEnded)
				require.Len(t, failed, 1, "a security event reports the sessions were not ended")
				assert.Equal(t, event.OutcomeFailure, failed[0].Outcome)
				assert.Equal(t, e2eUser, failed[0].User)
				assert.Equal(t, "password_change", failed[0].Cause)
				assert.Equal(t, eventsink.SessionDigest(reSetAs(t, w.chain, out, w.ada.ID)), failed[0].Session,
					"the failure names the caller's session by its digest, as the success does")

				logs := w.logs.String()
				assert.Contains(t, logs, "could not be ended", "the failure is logged")
				assert.NotContains(t, logs, "row 42", "never with the store's text")
				assert.NotContains(t, logs, w.ada.ID, "never with a session identifier")
				assert.NotContains(t, logs, w.ada2.ID)

				assert.True(t, w.loads(t, w.ada2.ID), "the other session outlives the failed end")
				assert.NoError(t, w.login(t, endNewPassword).err, "the new password authenticates")
				assert.Error(t, w.login(t, e2ePassword).err, "the old one does not")
			},
		},
		{
			name: "a caller that hangs up after the function does not stop the end",
			arm: func(t *testing.T, w *pwEndWorld) {
				t.Helper()

				w.change = func(ex *httpsec.Exchange) error {
					cancel, ok := ex.Context().Value(cancelKey{}).(context.CancelFunc)
					require.True(t, ok)

					err := w.writeNewPassword(ex)
					cancel()

					return err
				}

				w.forwardEnd(func(ctx context.Context) {
					assert.NoError(t, ctx.Err(), "the end runs on a context the caller cannot cancel")

					deadline, bounded := ctx.Deadline()
					require.True(t, bounded, "the end is bounded")
					assert.WithinDuration(t, time.Now().Add(detach.RevocationTimeout), deadline, 2*time.Second)
				}).Times(1)
			},
			assert: func(t *testing.T, w *pwEndWorld, _ served) {
				t.Helper()

				assert.False(t, w.loads(t, w.ada2.ID), "the end completed")
				assert.True(t, w.loads(t, w.ada.ID))
			},
		},
		{
			name: "a recovery-pending session past its lowered deadline is refused before any end",
			arm: func(t *testing.T, w *pwEndWorld) {
				t.Helper()

				s := must.Must(w.sessions.Load(t.Context(), w.ada.ID))
				w.sessions.MarkRecoveryPending(s, 10*time.Minute, w.clk.Now())
				require.NoError(t, w.sessions.Save(t.Context(), s))

				w.clk.Advance(11 * time.Minute)
			},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.ErrorIs(t, out.err, httpsec.ErrAuthenticationRequired)
				untouched(t, w)
			},
		},
		{
			name: "a session that owes a second factor is refused by its gate first",
			mfa:  true,
			arm: func(t *testing.T, w *pwEndWorld) {
				t.Helper()

				s := must.Must(w.sessions.Load(t.Context(), w.ada.ID))
				s.MFA = session.MFAPending
				require.NoError(t, w.sessions.Save(t.Context(), s))
			},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.Error(t, out.err)
				assert.NotEqual(t, http.StatusNoContent, out.rec.Code)
				untouched(t, w)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newPwEndWorld(t, pwEndSetup{endDouble: true, mfa: tc.mfa})
			tc.arm(t, w)

			tc.assert(t, w, w.changeFrom(t, w.ada.ID))
		})
	}
}

// TestPasswordChange_EndKeepsTheArrivingSession pins which sessions survive the
// end under each delivery: the arriving session always, through its grace
// window on a cookie chain that rotates, and the rotation's successor, a role
// switch's successor included.
func TestPasswordChange_EndKeepsTheArrivingSession(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		setup  pwEndSetup
		change func(w *pwEndWorld) func(ex *httpsec.Exchange) error
		assert func(t *testing.T, w *pwEndWorld, out served)
	}

	// othersEnded is what every row asserts beside its own: ada's other
	// session is gone, bob's stays, and the arriving one still loads.
	othersEnded := func(t *testing.T, w *pwEndWorld, out served) {
		t.Helper()

		require.NoError(t, out.err)
		assert.False(t, w.loads(t, w.ada2.ID), "ada's other session is ended")
		assert.True(t, w.loads(t, w.bob.ID))
		assert.True(t, w.loads(t, w.ada.ID), "the arriving session still loads")
	}

	// successorKept is what a row whose arriving session is gone before the
	// end asserts: the change succeeds, the successor the cookie names is
	// kept and saved resolved, ada's other session is ended and bob's stays.
	successorKept := func(t *testing.T, w *pwEndWorld, out served) {
		t.Helper()

		require.NoError(t, out.err, "the change succeeds although the arriving session is gone")
		assert.Equal(t, http.StatusNoContent, out.rec.Code)

		successor := reSetAs(t, w.chain, out, w.ada.ID)
		s, err := w.sessions.Load(t.Context(), successor)
		require.NoError(t, err, "the successor the cookie names survives the end")
		assert.False(t, s.PasswordChangePending, "the resolution is saved on the successor")

		assert.False(t, w.loads(t, w.ada.ID), "the arriving session is gone")
		assert.False(t, w.loads(t, w.ada2.ID), "ada's other session is ended")
		assert.True(t, w.loads(t, w.bob.ID), "another user's session is untouched")

		visit := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/orders", nil)
		w.present(visit, successor)
		assert.NoError(t, serve(t, w.chain, visit).err, "a request on the successor works")
	}

	cases := []testCase{
		{
			name: "cookie delivery with rotation keeps the successor and the arriving session in its window",
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				othersEnded(t, w, out)

				successor := reSetAs(t, w.chain, out, w.ada.ID)
				assert.True(t, w.loads(t, successor), "the successor the cookie names works")

				visit := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/orders", nil)
				w.present(visit, w.ada.ID)
				assert.NoError(t, serve(t, w.chain, visit).err, "an in-flight request on the arriving cookie still works")
			},
		},
		{
			name: "with the change's rotation off the arriving session is kept",
			setup: pwEndSetup{cookieOpts: []httpsec.SessionCookieOption{
				httpsec.WithoutSessionRotation(httpsec.RotateOnPasswordChange),
			}},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				othersEnded(t, w, out)
				assert.Nil(t, cookieNamed(out.rec, httpsec.DefaultSessionCookieName), "no cookie is set")
			},
		},
		{
			name:   "bearer delivery, where nothing rotates, keeps the arriving session",
			setup:  pwEndSetup{bearer: true},
			assert: othersEnded,
		},
		{
			name: "a function that already ended the other sessions with the exchange's session still succeeds",
			change: func(w *pwEndWorld) func(ex *httpsec.Exchange) error {
				return func(ex *httpsec.Exchange) error {
					// Inside the function the exchange's session is the
					// rotated successor, so this ends the arriving session.
					if _, err := w.sessions.EndOtherSignIns(ex.Context(), ex.Session.UserID, ex.Session); err != nil {
						return err
					}

					return w.writeNewPassword(ex)
				}
			},
			assert: successorKept,
		},
		{
			name: "an arriving session deleted by another writer before the end still succeeds",
			change: func(w *pwEndWorld) func(ex *httpsec.Exchange) error {
				return func(ex *httpsec.Exchange) error {
					if err := w.sessions.Delete(ex.Context(), w.ada.ID); err != nil {
						return err
					}

					return w.writeNewPassword(ex)
				}
			},
			assert: successorKept,
		},
		{
			name: "a function that outlasts the arriving session's grace window revokes nothing as reuse",
			change: func(w *pwEndWorld) func(ex *httpsec.Exchange) error {
				return func(ex *httpsec.Exchange) error {
					w.clk.Advance(session.DefaultRenewalGrace + time.Second)

					return w.writeNewPassword(ex)
				}
			},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.NoError(t, out.err, "the change succeeds")
				assert.Equal(t, http.StatusNoContent, out.rec.Code)

				successor := reSetAs(t, w.chain, out, w.ada.ID)
				s, err := w.sessions.Load(t.Context(), successor)
				require.NoError(t, err, "the successor is not revoked as reuse of the arriving session")
				assert.False(t, s.PasswordChangePending)

				assert.False(t, w.loads(t, w.ada2.ID), "ada's other session is ended")
				assert.True(t, w.loads(t, w.bob.ID))
				assert.Empty(t, w.events.named(event.AuthnTokenReuse), "no reuse is reported")
			},
		},
		{
			name: "a role switch inside the function happens on the successor, which survives the end",
			change: func(w *pwEndWorld) func(ex *httpsec.Exchange) error {
				return func(ex *httpsec.Exchange) error {
					if err := w.chain.SwitchActiveRole(ex.Context(), "audit"); err != nil {
						return err
					}

					return w.writeNewPassword(ex)
				}
			},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				othersEnded(t, w, out)

				var last *http.Cookie
				for _, c := range out.rec.Result().Cookies() { //nolint:bodyclose // a recorder's result has no body to close
					if c.Name == httpsec.DefaultSessionCookieName {
						last = c
					}
				}
				require.NotNil(t, last)

				s, err := w.sessions.Load(t.Context(), last.Value)
				require.NoError(t, err, "the switch's successor survives the end")
				assert.Equal(t, "audit", s.SelectedRole)
				assert.False(t, s.PasswordChangePending)
			},
		},
		{
			name: "a function that switches role and then ends the other sessions itself keeps the switch's successor",
			change: func(w *pwEndWorld) func(ex *httpsec.Exchange) error {
				return func(ex *httpsec.Exchange) error {
					if err := w.chain.SwitchActiveRole(ex.Context(), "audit"); err != nil {
						return err
					}

					// The exchange's session, not the latest successor the
					// switch made: neither the arriving session nor the
					// change's rotation is the session the response saves.
					if _, err := w.sessions.EndOtherSignIns(ex.Context(), ex.Session.UserID, ex.Session); err != nil {
						return err
					}

					return w.writeNewPassword(ex)
				}
			},
			assert: func(t *testing.T, w *pwEndWorld, out served) {
				t.Helper()

				require.NoError(t, out.err, "the change succeeds")
				assert.Equal(t, http.StatusNoContent, out.rec.Code)

				var last *http.Cookie
				for _, c := range out.rec.Result().Cookies() { //nolint:bodyclose // a recorder's result has no body to close
					if c.Name == httpsec.DefaultSessionCookieName {
						last = c
					}
				}
				require.NotNil(t, last)

				s, err := w.sessions.Load(t.Context(), last.Value)
				require.NoError(t, err, "the switch's successor the cookie names survives the end")
				assert.Equal(t, "audit", s.SelectedRole)
				assert.False(t, s.PasswordChangePending, "the resolution is saved on it")

				visit := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/orders", nil)
				w.present(visit, last.Value)
				assert.NoError(t, serve(t, w.chain, visit).err, "a request on the switch's successor works")

				assert.False(t, w.loads(t, w.ada2.ID), "ada's other session is ended")
				assert.True(t, w.loads(t, w.bob.ID), "another user's session is untouched")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newPwEndWorld(t, tc.setup)
			if tc.change != nil {
				w.change = tc.change(w)
			}

			tc.assert(t, w, w.changeFrom(t, w.ada.ID))
		})
	}
}

// TestPasswordChange_EndsSignInsMadeDuringTheChange pins that a sign-in with
// the old password that completes while the consumer's function is still
// writing the new one is ended once the change has succeeded.
func TestPasswordChange_EndsSignInsMadeDuringTheChange(t *testing.T) {
	t.Parallel()

	w := newPwEndWorld(t, pwEndSetup{})

	entered, release := make(chan struct{}), make(chan struct{})
	w.change = func(ex *httpsec.Exchange) error {
		close(entered)

		select {
		case <-release:
		case <-ex.Context().Done():
			return ex.Context().Err()
		}

		return w.writeNewPassword(ex)
	}

	ctx := t.Context()
	req := w.changeRequest(ctx, w.ada.ID)
	done := make(chan served, 1)

	go func() {
		out := served{rec: httptest.NewRecorder()}
		run := w.chain.Assemble(func(*httpsec.Exchange) error { return nil }) //nolint:contextcheck // the exchange carries the request context
		out.err = run(httpsec.NewExchange(ctx, httpsec.NewHTTPRequest(req), httpsec.NewHTTPResponseWriter(out.rec)))
		done <- out
	}()

	// A regression that never reaches the function fails the test rather
	// than hanging it.
	select {
	case <-entered:
	case out := <-done:
		require.FailNow(t, "the change returned before its function ran", "err: %v", out.err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the change function was never entered")
	case <-ctx.Done():
		require.FailNow(t, "the test ended before the change function was entered")
	}

	during := w.login(t, e2ePassword)
	require.NoError(t, during.err, "the old password still signs in while the change runs")

	c := cookieNamed(during.rec, httpsec.DefaultSessionCookieName)
	require.NotNil(t, c)
	require.True(t, w.loads(t, c.Value))

	close(release)

	var out served
	select {
	case out = <-done:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the change did not return once released")
	}

	require.NoError(t, out.err)
	assert.False(t, w.loads(t, c.Value), "the sign-in made during the change is ended")
	assert.True(t, w.loads(t, w.ada.ID))
}

// TestPasswordChange_EndsGrantsOfEndedSignIns pins, against a real provider,
// that the grants the ended sign-ins hold without offline_access end with them,
// while offline_access grants and the caller's own sign-in's grants keep
// working, and that the opt-out ends none.
func TestPasswordChange_EndsGrantsOfEndedSignIns(t *testing.T) {
	t.Parallel()

	type scene struct {
		caller, other *session.Session

		callerOnline, otherOnline, otherOffline endsGrant
	}

	type testCase struct {
		name     string
		gateOpts []httpsec.PasswordChangeOption
		assert   func(t *testing.T, f *signInEnds, s scene)
	}

	cases := []testCase{
		{
			name: "the default ends the other sign-in's online grant only",
			assert: func(t *testing.T, f *signInEnds, s scene) {
				t.Helper()

				assert.False(t, f.loads(t, s.other))
				f.refreshRefused(t, s.otherOnline)
				f.refreshWorks(t, s.otherOffline)
				f.refreshWorks(t, s.callerOnline)
			},
		},
		{
			name:     "the opt-out ends no grant",
			gateOpts: []httpsec.PasswordChangeOption{httpsec.WithoutPasswordChangeSessionRevocation()},
			assert: func(t *testing.T, f *signInEnds, s scene) {
				t.Helper()

				assert.True(t, f.loads(t, s.other))
				f.refreshWorks(t, s.otherOnline)
				f.refreshWorks(t, s.otherOffline)
				f.refreshWorks(t, s.callerOnline)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newSignInEnds(t, endsSetup{chain: func(_ *testing.T, f *signInEnds) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordChangeGate(f.sessions, append([]httpsec.PasswordChangeOption{
					httpsec.WithPasswordChangeEndpoint(pwEndPath, func(ex *httpsec.Exchange) error {
						ex.Writer.WriteHeader(http.StatusNoContent)

						return nil
					}),
				}, tc.gateOpts...)...)}
			}})

			s := scene{caller: f.signIn(t), other: f.signIn(t)}
			s.callerOnline = f.grantFrom(t, s.caller, endsOnlineScope)
			s.otherOnline = f.grantFrom(t, s.other, endsOnlineScope)
			s.otherOffline = f.grantFrom(t, s.other, endsOffline)

			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, f.issuer+pwEndPath,
				strings.NewReader(url.Values{"password": {endNewPassword}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			a := f.serve(t, r, []flowChange{flowBearer(s.caller.ID)})
			require.Equal(t, http.StatusNoContent, a.status, "%s %v", a.body, a.err)

			tc.assert(t, f, s)
		})
	}
}
