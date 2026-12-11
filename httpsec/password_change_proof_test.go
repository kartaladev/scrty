package httpsec_test

// These tests pin what the password-change resolve endpoint asks of its caller
// before anything changes: a recent authentication by default, and the current
// password when the consumer opts in. They run on the password-change world of
// password_change_sessions_test.go: a real session manager on a fake clock, a
// real form login over the real password authenticator, and a cookie chain, so
// that "not rotated" and "no other session ended" are what the store and the
// response actually show.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// proofField is the form field the current password is read from by default.
const proofField = "current_password"

// proofRun is one password change through a pwEndWorld, with whether the
// consumer's function ran.
type proofRun struct {
	out served
	ran bool
}

// sessionCookieSet reports whether the response set the session cookie, which
// only a rotation does on this path.
func sessionCookieSet(out served) bool {
	for _, c := range out.rec.Result().Cookies() {
		if c.Name == httpsec.DefaultSessionCookieName {
			return true
		}
	}

	return false
}

// changeAs posts req, presenting ada's session, on ctx, counting whether the
// consumer's function ran.
func (w *pwEndWorld) changeAs(ctx context.Context, t *testing.T, req *http.Request) proofRun {
	t.Helper()

	// A row's own change function, set before the call, runs in place of the
	// one that writes the new password.
	inner := w.change
	if inner == nil {
		inner = w.writeNewPassword
	}

	var ran atomic.Bool
	w.change = func(ex *httpsec.Exchange) error {
		ran.Store(true)

		return inner(ex)
	}

	w.present(req, w.ada.ID)
	out := serveContext(ctx, t, w.chain, req.WithContext(ctx))

	return proofRun{out: out, ran: ran.Load()}
}

// changeValues is ada's password change posting values as a form.
func changeValues(ctx context.Context, values url.Values) *http.Request {
	if values.Get("password") == "" {
		values.Set("password", endNewPassword)
	}

	return postValues(ctx, pwEndPath, e2eSource, values)
}

// refusedUnchanged asserts that nothing a change does happened: the function
// did not run, the cookie was not rotated and no other sign-in ended.
func refusedUnchanged(t *testing.T, w *pwEndWorld, got proofRun) {
	t.Helper()

	assert.False(t, got.ran, "the consumer's function was not called")
	assert.False(t, sessionCookieSet(got.out), "the session was not rotated")
	assert.True(t, w.loads(t, w.ada.ID), "the arriving session is untouched")
	assert.True(t, w.loads(t, w.ada2.ID), "ada's other sign-in was not ended")
	assert.Empty(t, w.events.named(event.SignInEnded), "no sign-in ended")
}

// changed asserts the change went through.
func changed(t *testing.T, w *pwEndWorld, got proofRun) {
	t.Helper()

	require.NoError(t, got.out.err)
	assert.Equal(t, http.StatusNoContent, got.out.rec.Code)
	assert.True(t, got.ran, "the consumer's function ran")
	assert.False(t, w.loads(t, w.ada2.ID), "the change ended ada's other sign-in")
}

// markRecoveryPending turns ada's session into one a completed recovery
// produced now, as the recovery marks it.
func markRecoveryPending(t *testing.T, w *pwEndWorld) {
	t.Helper()

	s := must.Must(w.sessions.Load(t.Context(), w.ada.ID))
	w.sessions.MarkRecoveryPending(s, time.Hour, w.clk.Now())
	require.NoError(t, w.sessions.Save(t.Context(), s))
}

// TestPasswordChangeEndpoint_NeedsARecentProof pins that the resolve endpoint
// refuses a full session whose authentication is older than the window, before
// it rotates, revokes or calls the consumer's function; that the window is the
// recency default unless the consumer replaces it; and that a recovery-pending
// session is exempt while one owing a password change is not.
func TestPasswordChangeEndpoint_NeedsARecentProof(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		gateOpts []httpsec.PasswordChangeOption
		// prepare ages or marks ada's session before the change.
		prepare func(t *testing.T, w *pwEndWorld)
		assert  func(t *testing.T, w *pwEndWorld, got proofRun)
	}

	refusedFor := func(window time.Duration) func(*testing.T, *pwEndWorld, proofRun) {
		return func(t *testing.T, w *pwEndWorld, got proofRun) {
			t.Helper()

			var reauth *httpsec.ReauthenticationRequiredError
			require.ErrorAs(t, got.out.err, &reauth)
			assert.Equal(t, window, reauth.Window)
			require.ErrorIs(t, got.out.err, httpsec.ErrReauthenticationRequired)
			assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(got.out.err))
			refusedUnchanged(t, w, got)
		}
	}

	fiveMinutes := []httpsec.PasswordChangeOption{httpsec.WithPasswordChangeRecency(5 * time.Minute)}

	cases := []testCase{
		{
			name:    "a session authenticated 2 hours ago is refused and nothing changes",
			prepare: func(_ *testing.T, w *pwEndWorld) { w.clk.Advance(2 * time.Hour) },
			assert:  refusedFor(httpsec.DefaultRecentAuthenticationWindow),
		},
		{
			name:    "a session authenticated 1 minute ago proceeds",
			prepare: func(_ *testing.T, w *pwEndWorld) { w.clk.Advance(time.Minute) },
			assert:  changed,
		},
		{
			name: "a session authenticated exactly the window ago proceeds",
			prepare: func(_ *testing.T, w *pwEndWorld) {
				w.clk.Advance(httpsec.DefaultRecentAuthenticationWindow)
			},
			assert: changed,
		},
		{
			name: "a recovery-pending session created 10 minutes ago proceeds",
			prepare: func(t *testing.T, w *pwEndWorld) {
				t.Helper()

				markRecoveryPending(t, w)
				w.clk.Advance(10 * time.Minute)
			},
			assert: changed,
		},
		{
			name:     "a recovery-pending session older than the consumer's window proceeds",
			gateOpts: fiveMinutes,
			prepare: func(t *testing.T, w *pwEndWorld) {
				t.Helper()

				markRecoveryPending(t, w)
				w.clk.Advance(10 * time.Minute)
			},
			assert: changed,
		},
		{
			name: "a stale session that owes a password change is not exempt",
			prepare: func(t *testing.T, w *pwEndWorld) {
				t.Helper()

				s := must.Must(w.sessions.Load(t.Context(), w.ada.ID))
				s.PasswordChangePending = true
				require.NoError(t, w.sessions.Save(t.Context(), s))
				w.clk.Advance(2 * time.Hour)
			},
			assert: refusedFor(httpsec.DefaultRecentAuthenticationWindow),
		},
		{
			name:     "the consumer's 5-minute window refuses a session authenticated 6 minutes ago",
			gateOpts: fiveMinutes,
			prepare:  func(_ *testing.T, w *pwEndWorld) { w.clk.Advance(6 * time.Minute) },
			assert:   refusedFor(5 * time.Minute),
		},
		{
			name:     "the consumer's 5-minute window admits a session authenticated 4 minutes ago",
			gateOpts: fiveMinutes,
			prepare:  func(_ *testing.T, w *pwEndWorld) { w.clk.Advance(4 * time.Minute) },
			assert:   changed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newPwEndWorld(t, pwEndSetup{gateOpts: tc.gateOpts, idle: 3 * time.Hour})
			tc.prepare(t, w)

			tc.assert(t, w, w.changeAs(t.Context(), t, changeValues(t.Context(), url.Values{})))
		})
	}
}

// proofSetup is how a TestPasswordChangeEndpoint_CurrentPassword row builds
// its world.
type proofSetup struct {
	gateOpts []httpsec.PasswordChangeOption
	// store, when set, is the store a registered lockout policy reads, so
	// the check runs through the lockout's charge.
	store *hookedLockoutStore
	// oneSlot gives the password authenticator one verification slot that
	// never waits.
	oneSlot bool
}

// errConsumerRejectsChange is what a consumer's change function answers when
// it refuses the new password.
var errConsumerRejectsChange = errors.New("the new password is not allowed")

// TestPasswordChangeEndpoint_CurrentPassword pins the opt-in current-password
// check: it goes through form login's password machinery, under the account
// lockout, before anything changes; a wrong password is refused as a failed
// login and counted; and it is off by default.
func TestPasswordChangeEndpoint_CurrentPassword(t *testing.T) {
	t.Parallel()

	checked := []httpsec.PasswordChangeOption{httpsec.WithPasswordChangeCurrentPassword()}

	type rowWorld struct {
		*pwEndWorld

		store *hookedLockoutStore
		// cancel ends the change request's context.
		cancel context.CancelFunc
	}

	type testCase struct {
		name  string
		setup proofSetup
		// prepare runs after the world is built, before the change.
		prepare func(t *testing.T, w *rowWorld)
		request func(ctx context.Context) *http.Request
		assert  func(t *testing.T, w *rowWorld, got proofRun)
	}

	withCurrent := func(pw string) func(ctx context.Context) *http.Request {
		return func(ctx context.Context) *http.Request {
			return changeValues(ctx, url.Values{proofField: {pw}})
		}
	}

	failures := func(t *testing.T, w *rowWorld) int {
		t.Helper()

		n, err := w.attempts.FailureCount(t.Context(), acctKey(e2eUser), w.clk.Now().Add(-24*time.Hour))
		require.NoError(t, err)

		return n
	}

	streak := func(t *testing.T, w *rowWorld) int {
		t.Helper()

		s, err := w.store.FailureStreak(t.Context(), acctKey(e2eUser), time.Now().Add(-24*time.Hour))
		require.NoError(t, err)

		return s.Failures
	}

	wrongRefused := func(t *testing.T, w *rowWorld, got proofRun) {
		t.Helper()

		require.ErrorIs(t, got.out.err, authenticate.ErrAuthenticationFailed)
		assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(got.out.err))
		assert.Equal(t, 1, failures(t, w), "one failed attempt is recorded")
		refusedUnchanged(t, w.pwEndWorld, got)
	}

	nothingCounted := func(t *testing.T, w *rowWorld, got proofRun) {
		t.Helper()

		assert.Zero(t, failures(t, w), "no failure is counted")
		refusedUnchanged(t, w.pwEndWorld, got)
	}

	cases := []testCase{
		{
			name:    "a wrong current password is refused as a failed login, counted, and changes nothing",
			setup:   proofSetup{gateOpts: checked},
			request: withCurrent("not the password"),
			assert:  wrongRefused,
		},
		{
			name:    "the right current password lets the change through",
			setup:   proofSetup{gateOpts: checked},
			request: withCurrent(e2ePassword),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				changed(t, w.pwEndWorld, got)
			},
		},
		{
			name:    "off by default: a change with no current password is not refused for it",
			request: func(ctx context.Context) *http.Request { return changeValues(ctx, url.Values{}) },
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				changed(t, w.pwEndWorld, got)
			},
		},
		{
			name:    "a missing current password is refused as missing and counts nothing",
			setup:   proofSetup{gateOpts: checked},
			request: func(ctx context.Context) *http.Request { return changeValues(ctx, url.Values{}) },
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, httpsec.ErrCredentialsMissing)
				assert.Equal(t, http.StatusBadRequest, httpsec.StatusForError(got.out.err))
				nothingCounted(t, w, got)
			},
		},
		{
			name:    "an empty current password is refused as missing and counts nothing",
			setup:   proofSetup{gateOpts: checked},
			request: withCurrent(""),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, httpsec.ErrCredentialsMissing)
				nothingCounted(t, w, got)
			},
		},
		{
			name:    "a body over form login's limit is refused before anything is read",
			setup:   proofSetup{gateOpts: checked},
			request: withCurrent(e2ePassword + strings.Repeat("x", int(httpsec.DefaultLoginBodyLimit))),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, httpsec.ErrRequestTooLarge)
				nothingCounted(t, w, got)
			},
		},
		{
			name: "the consumer's field name replaces the default",
			setup: proofSetup{gateOpts: []httpsec.PasswordChangeOption{
				httpsec.WithPasswordChangeCurrentPassword("old_password"),
			}},
			request: func(ctx context.Context) *http.Request {
				return changeValues(ctx, url.Values{"old_password": {e2ePassword}, proofField: {"ignored"}})
			},
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				changed(t, w.pwEndWorld, got)
			},
		},
		{
			name:  "a JSON body carries the current password too",
			setup: proofSetup{gateOpts: checked},
			request: func(ctx context.Context) *http.Request {
				req := postBody(ctx, pwEndPath, "application/json",
					strings.NewReader(`{"`+proofField+`":"`+e2ePassword+`"}`))
				req.RemoteAddr = e2eSource + ":51000"

				return req
			},
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				changed(t, w.pwEndWorld, got)
			},
		},
		{
			name:  "a recovery-pending session is exempt",
			setup: proofSetup{gateOpts: checked},
			prepare: func(t *testing.T, w *rowWorld) {
				t.Helper()

				markRecoveryPending(t, w.pwEndWorld)
			},
			request: func(ctx context.Context) *http.Request { return changeValues(ctx, url.Values{}) },
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				changed(t, w.pwEndWorld, got)
			},
		},
		{
			name:    "under the lockout, a wrong password keeps its charge and advances the streak",
			setup:   proofSetup{gateOpts: checked, store: &hookedLockoutStore{}},
			request: withCurrent("not the password"),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				wrongRefused(t, w, got)
				assert.Equal(t, 1, streak(t, w), "the wrong password failed its charge")
				assert.Zero(t, w.store.refunds.Load(), "a judged-wrong charge is not refunded")
			},
		},
		{
			name:    "under the lockout, the right password refunds its charge",
			setup:   proofSetup{gateOpts: checked, store: &hookedLockoutStore{}},
			request: withCurrent(e2ePassword),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				changed(t, w.pwEndWorld, got)
				assert.Equal(t, int32(1), w.store.charges.Load(), "the check was charged")
				assert.Equal(t, int32(1), w.store.refunds.Load(), "the charge was given back")
				assert.Zero(t, failures(t, w))
				assert.Zero(t, streak(t, w))
			},
		},
		{
			name:  "a locked account is refused as locked without a change",
			setup: proofSetup{gateOpts: checked, store: &hookedLockoutStore{}},
			prepare: func(t *testing.T, w *rowWorld) {
				t.Helper()

				for i := range 7 {
					require.NoError(t, w.store.RecordFailure(t.Context(), acctKey(e2eUser),
						time.Now().Add(-time.Duration(i)*time.Second)))
				}
			},
			request: withCurrent(e2ePassword),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, lockout.ErrAccountLocked)
				require.ErrorIs(t, got.out.err, authenticate.ErrAuthenticationFailed)
				assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(got.out.err),
					"a locked account is answered as a failed login")
				assert.Equal(t, 7, failures(t, w), "a refused attempt counts nothing more")
				refusedUnchanged(t, w.pwEndWorld, got)
			},
		},
		{
			name:    "a wrong current password emits the password-change failure event",
			setup:   proofSetup{gateOpts: checked},
			request: withCurrent("not the password"),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, authenticate.ErrAuthenticationFailed)
				require.Len(t, w.events.named(event.AuthnPasswordChangeFail), 1, "one failure event")
				assert.Equal(t, event.OutcomeFailure, w.events.named(event.AuthnPasswordChangeFail)[0].Outcome)
			},
		},
		{
			name:  "no free verification slot is answered busy with Retry-After and counts nothing",
			setup: proofSetup{gateOpts: checked, oneSlot: true},
			prepare: func(t *testing.T, w *rowWorld) {
				t.Helper()

				_, release, err := w.authn.AcquireVerification(t.Context())
				require.NoError(t, err)
				t.Cleanup(release)
			},
			request: withCurrent(e2ePassword),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, authenticate.ErrVerificationBusy)
				assert.Equal(t, http.StatusServiceUnavailable, httpsec.StatusForError(got.out.err))
				assert.Equal(t, "1", got.out.rec.Header().Get("Retry-After"))
				nothingCounted(t, w, got)
			},
		},
		{
			name:  "the proved password clears the failures even when the consumer's function refuses the new one",
			setup: proofSetup{gateOpts: checked, store: &hookedLockoutStore{}},
			prepare: func(t *testing.T, w *rowWorld) {
				t.Helper()

				for i := range 3 {
					at := time.Now().Add(-time.Duration(i) * time.Second)

					require.NoError(t, w.store.RecordFailure(t.Context(), acctKey(e2eUser), at))

					_, _, err := w.store.AddStreakFailure(t.Context(), acctKey(e2eUser), at,
						at.Add(-24*time.Hour), 10, at.Add(24*time.Hour))
					require.NoError(t, err)
				}

				require.Equal(t, 3, failures(t, w), "the failures are seeded")
				require.Equal(t, 3, streak(t, w), "the streak is seeded")

				w.change = func(*httpsec.Exchange) error { return errConsumerRejectsChange }
			},
			request: withCurrent(e2ePassword),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, errConsumerRejectsChange)
				assert.True(t, got.ran, "the consumer's function ran")
				assert.Zero(t, failures(t, w), "the proof cleared the failures")
				assert.Zero(t, streak(t, w), "the proof cleared the streak")
			},
		},
		{
			name:  "the consumer's function still reads the new password from the body after the check",
			setup: proofSetup{gateOpts: checked},
			prepare: func(_ *testing.T, w *rowWorld) {
				w.change = func(ex *httpsec.Exchange) error {
					if got := ex.Request.FormValue("password"); got != endNewPassword {
						return fmt.Errorf("form value password = %q", got)
					}

					body, err := ex.Request.Body(httpsec.DefaultLoginBodyLimit)
					if err != nil {
						return err
					}

					if !strings.Contains(string(body), "password="+url.QueryEscape(endNewPassword)) {
						return fmt.Errorf("body lost the new password: %q", body)
					}

					return w.writeNewPassword(ex)
				}
			},
			request: withCurrent(e2ePassword),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				changed(t, w.pwEndWorld, got)
			},
		},
		{
			name:    "a charge the store cannot take is denied and changes nothing",
			setup:   proofSetup{gateOpts: checked, store: &hookedLockoutStore{chargeErr: errChargeStoreDown}},
			request: withCurrent(e2ePassword),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, policy.ErrDenied)
				assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(got.out.err))
				assert.NotContains(t, got.out.err.Error(), "dsn=secret")
				nothingCounted(t, w, got)
			},
		},
		{
			name:  "a caller that hangs up once charged is refunded and changes nothing",
			setup: proofSetup{gateOpts: checked, store: &hookedLockoutStore{}},
			prepare: func(_ *testing.T, w *rowWorld) {
				w.store.afterCharge = w.cancel
			},
			request: withCurrent("not the password"),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.Error(t, got.out.err)
				assert.Equal(t, int32(1), w.store.refunds.Load(), "the charge was given back")
				assert.Zero(t, streak(t, w), "a refunded charge leaves the streak")
				nothingCounted(t, w, got)
			},
		},
		{
			name:  "a caller that hangs up during the charge changes nothing",
			setup: proofSetup{gateOpts: checked, store: &hookedLockoutStore{}},
			prepare: func(_ *testing.T, w *rowWorld) {
				w.store.hangUpInCharge = w.cancel
			},
			request: withCurrent(e2ePassword),
			assert: func(t *testing.T, w *rowWorld, got proofRun) {
				t.Helper()

				require.ErrorIs(t, got.out.err, context.Canceled)
				assert.Zero(t, streak(t, w))
				nothingCounted(t, w, got)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			setup := pwEndSetup{gateOpts: tc.setup.gateOpts, oneSlot: tc.setup.oneSlot}
			if tc.setup.store != nil {
				tc.setup.store.Store = must.Must(lockout.NewMemoryAttemptStore())
				setup.lock = must.Must(lockout.New(lockout.WithAttemptStore(tc.setup.store),
					lockout.WithFailureStreakLimit(10)))
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			w := &rowWorld{pwEndWorld: newPwEndWorld(t, setup), store: tc.setup.store, cancel: cancel}
			if tc.prepare != nil {
				tc.prepare(t, w)
			}

			tc.assert(t, w, w.changeAs(ctx, t, tc.request(ctx)))
		})
	}
}

// TestPasswordChangeEndpoint_LockIsNotAnOracle pins that a locked account's
// refusal is the same response as a wrong password's, so the endpoint does not
// tell the caller whether the account is locked.
func TestPasswordChangeEndpoint_LockIsNotAnOracle(t *testing.T) {
	t.Parallel()

	// run answers the change through the chain's net/http middleware, so the
	// refusal is rendered by the chain's own error handler: the endpoint only
	// returns the error, and a comparison of the untouched recorder from a
	// direct run would hold whatever the answer was.
	run := func(t *testing.T, locked bool, current string) *httptest.ResponseRecorder {
		t.Helper()

		store := &hookedLockoutStore{Store: must.Must(lockout.NewMemoryAttemptStore())}
		lock := must.Must(lockout.New(lockout.WithAttemptStore(store), lockout.WithFailureStreakLimit(10)))
		w := newPwEndWorld(t, pwEndSetup{
			gateOpts: []httpsec.PasswordChangeOption{httpsec.WithPasswordChangeCurrentPassword()},
			lock:     lock,
		})

		if locked {
			for i := range 7 {
				require.NoError(t, store.RecordFailure(t.Context(), acctKey(e2eUser),
					time.Now().Add(-time.Duration(i)*time.Second)))
			}
		}

		w.change = w.writeNewPassword

		req := changeValues(t.Context(), url.Values{proofField: {current}})
		w.present(req, w.ada.ID)

		rec := httptest.NewRecorder()
		w.chain.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)

		return rec
	}

	wrong := run(t, false, "not the password")
	locked := run(t, true, e2ePassword)

	require.Equal(t, http.StatusUnauthorized, wrong.Code, "the wrong password is refused 401")
	require.Equal(t, http.StatusUnauthorized, locked.Code, "the locked account, right password, is refused 401")
	assert.Equal(t, wrong.Code, locked.Code, "the locked answer has the wrong password's status")
	assert.Equal(t, wrong.Body.String(), locked.Body.String(), "the locked answer has the wrong password's body")
	assert.Equal(t, wrong.Header().Get("Retry-After"), locked.Header().Get("Retry-After"))
	assert.Equal(t, wrong.Header().Values("WWW-Authenticate"), locked.Header().Values("WWW-Authenticate"))
}

// TestPasswordChangeEndpoint_CurrentPasswordIsTheSessionUsers pins that the
// current password is checked for the session's own user, named by the
// resolved caller and never by the request: a caller who is not the session's
// user, or who has no username, is refused before any password is checked.
func TestPasswordChangeEndpoint_CurrentPasswordIsTheSessionUsers(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name      string
		principal func() *identity.Principal
		assert    func(t *testing.T, s served)
	}

	refused := func(t *testing.T, s served) {
		t.Helper()

		require.ErrorIs(t, s.err, authenticate.ErrAuthenticationFailed)
		assert.False(t, s.handlerRan)
	}

	cases := []testCase{
		{
			name: "a caller who is another user",
			principal: func() *identity.Principal {
				p := testPrincipal()
				p.ID = "u-other"

				return p
			},
			assert: refused,
		},
		{
			name: "a caller with no username",
			principal: func() *identity.Principal {
				p := testPrincipal()
				p.Username = ""

				return p
			},
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAuthHarness(t)

			s := touchableSession()
			s.AuthenticatedAt = time.Now().Add(-time.Minute)

			carrier := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
				ex.Authentication = &authenticate.Authentication{Principal: tc.principal(), Time: time.Now()}
				ex.Session = s
				ex.SetContext(httpsec.WithSession(httpsec.WithCaller(ex.Context(), ex.Authentication), s))

				return next(ex)
			})

			chain, err := httpsec.New(
				httpsec.WithLogger(h.logger()),
				httpsec.EnableFormLogin(h.formLoginDeps()),
				httpsec.RegisterInterceptor(carrier, httpsec.Before(httpsec.OrderPasswordChange)),
				httpsec.EnablePasswordChangeGate(h.sessions,
					httpsec.WithPasswordChangeEndpoint(testChangePasswordPath, func(*httpsec.Exchange) error {
						t.Error("the consumer's function ran for a caller who is not the session's user")

						return nil
					}),
					httpsec.WithPasswordChangeCurrentPassword()),
			)
			require.NoError(t, err)

			req := changeValues(t.Context(), url.Values{proofField: {"a guess"}})
			req.URL.Path = testChangePasswordPath

			// No authenticator call is expected: the harness's double fails
			// the test if the password is checked.
			tc.assert(t, serve(t, chain, req))
		})
	}
}

// TestPasswordChangeEndpoint_ProofConstruction pins the wirings the recency
// and current-password options refuse at construction.
func TestPasswordChangeEndpoint_ProofConstruction(t *testing.T) {
	t.Parallel()

	change := func(*httpsec.Exchange) error { return nil }

	type testCase struct {
		name   string
		opts   func(h *authHarness) []httpsec.Option
		assert func(t *testing.T, err error)
	}

	gate := func(opts ...httpsec.PasswordChangeOption) func(h *authHarness) []httpsec.Option {
		return func(h *authHarness) []httpsec.Option {
			return []httpsec.Option{
				httpsec.EnableFormLogin(h.formLoginDeps()),
				httpsec.EnablePasswordChangeGate(h.sessions, append([]httpsec.PasswordChangeOption{
					httpsec.WithPasswordChangeEndpoint(testChangePasswordPath, change),
				}, opts...)...),
			}
		}
	}

	refused := func(names ...string) func(*testing.T, error) {
		return func(t *testing.T, err error) {
			t.Helper()

			require.ErrorIs(t, err, httpsec.ErrConfig)
			for _, name := range names {
				assert.ErrorContains(t, err, name)
			}
		}
	}

	builds := func(t *testing.T, err error) {
		t.Helper()

		require.NoError(t, err)
	}

	cases := []testCase{
		{name: "a zero window", opts: gate(httpsec.WithPasswordChangeRecency(0)),
			assert: refused("WithPasswordChangeRecency")},
		{name: "a negative window", opts: gate(httpsec.WithPasswordChangeRecency(-time.Minute)),
			assert: refused("WithPasswordChangeRecency")},
		{name: "a window above zero", opts: gate(httpsec.WithPasswordChangeRecency(time.Minute)),
			assert: builds},
		{
			name: "a window with no resolve endpoint",
			opts: func(h *authHarness) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordChangeGate(h.sessions,
					httpsec.WithPasswordChangeRecency(time.Minute))}
			},
			assert: refused("WithPasswordChangeRecency", "WithPasswordChangeEndpoint"),
		},
		{
			name: "the current password enabled without password login",
			opts: func(h *authHarness) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordChangeGate(h.sessions,
					httpsec.WithPasswordChangeEndpoint(testChangePasswordPath, change),
					httpsec.WithPasswordChangeCurrentPassword())}
			},
			assert: refused("WithPasswordChangeCurrentPassword", "EnableFormLogin"),
		},
		{
			name: "the current password with no resolve endpoint",
			opts: func(h *authHarness) []httpsec.Option {
				return []httpsec.Option{
					httpsec.EnableFormLogin(h.formLoginDeps()),
					httpsec.EnablePasswordChangeGate(h.sessions, httpsec.WithPasswordChangeCurrentPassword()),
				}
			},
			assert: refused("WithPasswordChangeCurrentPassword", "WithPasswordChangeEndpoint"),
		},
		{name: "an empty field name", opts: gate(httpsec.WithPasswordChangeCurrentPassword("")),
			assert: refused("WithPasswordChangeCurrentPassword")},
		{name: "two field names", opts: gate(httpsec.WithPasswordChangeCurrentPassword("a", "b")),
			assert: refused("WithPasswordChangeCurrentPassword")},
		{name: "the current password with password login", opts: gate(httpsec.WithPasswordChangeCurrentPassword()),
			assert: builds},
		{
			name: "the current password with password login given after the gate",
			opts: func(h *authHarness) []httpsec.Option {
				return []httpsec.Option{
					httpsec.EnablePasswordChangeGate(h.sessions,
						httpsec.WithPasswordChangeEndpoint(testChangePasswordPath, change),
						httpsec.WithPasswordChangeCurrentPassword()),
					httpsec.EnableFormLogin(h.formLoginDeps()),
				}
			},
			assert: builds,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := httpsec.New(tc.opts(newAuthHarness(t))...)
			tc.assert(t, err)
		})
	}
}
