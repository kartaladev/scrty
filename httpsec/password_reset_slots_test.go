package httpsec_test

//go:generate mockgen -destination=verificationslots_mock_test.go -package=httpsec_test -typed github.com/kartaladev/scrty/authenticate VerificationSlots

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
)

// slottedAuthn is a form-login authenticator that also offers verification
// slots, through a double the case scripts.
type slottedAuthn struct {
	*MockAuthenticator

	slots *MockVerificationSlots
}

func (a slottedAuthn) AcquireVerification(ctx context.Context) (context.Context, func(), error) {
	return a.slots.AcquireVerification(ctx)
}

// slotLog counts the acquisitions and releases a case saw, and whether the
// slots are all taken.
type slotLog struct {
	acquired, released atomic.Int32
	busy               atomic.Bool

	// hangup makes the double wait for the caller to give up and refuse as
	// busy then; entered is closed once a request is waiting.
	hangup  atomic.Bool
	entered chan struct{}
	once    sync.Once

	// logs holds what the chain logged.
	logs *capturingHandler
}

// newSlotLog is a slotLog with its log capture and wait signal ready.
func newSlotLog() *slotLog {
	return &slotLog{entered: make(chan struct{}), logs: &capturingHandler{}}
}

// reasonRecords is every record the chain logged under reason.
func (l *slotLog) reasonRecords(reason string) []slog.Record {
	var out []slog.Record

	for _, rec := range l.logs.records() {
		if v, ok := attrValue(rec, "reason"); ok && v.String() == reason {
			out = append(out, rec)
		}
	}

	return out
}

// script makes the double answer from l: busy while l.busy is set, a counted
// slot otherwise.
func (l *slotLog) script(m *MockVerificationSlots) {
	m.EXPECT().AcquireVerification(gomock.Any()).AnyTimes().
		DoAndReturn(func(ctx context.Context) (context.Context, func(), error) {
			if l.hangup.Load() {
				l.once.Do(func() { close(l.entered) })
				<-ctx.Done()

				return ctx, func() {}, errors.Join(authenticate.ErrVerificationBusy, ctx.Err())
			}

			if l.busy.Load() {
				return ctx, func() {}, authenticate.ErrVerificationBusy
			}

			l.acquired.Add(1)

			return ctx, func() { l.released.Add(1) }, nil
		})
}

// buildSlotted builds the rig's chain with authn as the form-login
// authenticator, or with Basic authentication only when authn is nil.
func (r *resetRig) buildSlotted(t *testing.T, authn authenticate.Authenticator, log *slog.Logger) *httpsec.Chain {
	t.Helper()

	r.users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(
		func(_ context.Context, id identity.UserID) (*identity.Details, error) {
			if id == resetUserID {
				return r.row.load(), nil
			}

			return nil, identity.ErrUserNotFound
		})
	r.users.EXPECT().Update(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(r.row.update)
	r.sessions.EXPECT().DeleteByUser(gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
	r.grants.EXPECT().RevokeUserGrants(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
	r.formAttempts.EXPECT().Reset(gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
	r.basicAttempts.EXPECT().Reset(gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

	ctrl := gomock.NewController(t)

	opts := []httpsec.Option{
		httpsec.WithClock(r.clk),
		httpsec.WithLogger(log),
		httpsec.EnableSecurityEvents(r.events.sink),
		httpsec.EnableBasicAuth(httpsec.BasicAuthDeps{Authenticator: NewMockAuthenticator(ctrl), Attempts: r.basicAttempts}),
		httpsec.EnablePasswordReset(r.manager(t), r.resetOpts...),
	}

	if authn != nil {
		opts = append(opts, httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: authn,
			Sessions:      must.Must(session.New()),
			Tokens:        newMockGenerator(ctrl),
			Attempts:      r.formAttempts,
		}))
	}

	c, err := httpsec.New(opts...)
	require.NoError(t, err)

	return c
}

func TestPasswordReset_RedeemHoldsFormLoginSlot(t *testing.T) {
	t.Parallel()

	// chargedOnce makes the redeem limiter refuse a source after one charged
	// refusal, so a charge shows in the next redemption.
	chargedOnce := func(r *resetRig) {
		r.resetOpts = append(r.resetOpts, httpsec.WithPasswordResetRedeemLimiter(
			must.Must(ratelimit.NewMemoryLimiter(1, time.Hour))))
	}

	type result struct {
		first, again, after served
		token               string
		log                 *slotLog

		// eventsFirst and writesFirst are the events and password writes
		// after the first answer, before any retry.
		eventsFirst, writesFirst int
	}

	type testCase struct {
		name     string
		formless bool
		busy     bool
		hangup   bool
		setup    func(r *resetRig)
		send     func(t *testing.T, r *resetRig, c *httpsec.Chain, l *slotLog) result
		assert   func(t *testing.T, r *resetRig, res result)
	}

	redeem := func(t *testing.T, r *resetRig, c *httpsec.Chain, pw string) result {
		tok := r.mint(t, passwordreset.PurposeReset)

		return result{first: serve(t, c, redeemForm(t.Context(), tok, pw)), token: tok}
	}

	noAcquisition := func(t *testing.T, _ *resetRig, res result) {
		t.Helper()

		assert.Zero(t, res.log.acquired.Load(), "a slot was taken")
	}

	cases := []testCase{
		{
			name: "a free slot is taken once and released once",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain, _ *slotLog) result {
				return redeem(t, r, c, resetGoodPassword)
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)
				assert.True(t, r.spent(t, res.token))
				assert.EqualValues(t, 1, res.log.acquired.Load())
				assert.EqualValues(t, 1, res.log.released.Load())
			},
		},
		{
			name:  "every slot busy answers 503, keeps the token, charges nothing and emits nothing",
			busy:  true,
			setup: chargedOnce,
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain, l *slotLog) result {
				res := redeem(t, r, c, resetGoodPassword)
				res.eventsFirst, res.writesFirst = len(r.events.all()), r.row.writeCount()
				// A second busy refusal from the same source: were busy
				// refusals charged, the limiter (one charged refusal) would
				// now be spent and the redemption below throttled.
				res.again = serve(t, c, redeemForm(t.Context(), res.token, resetGoodPassword))
				l.busy.Store(false)
				res.after = serve(t, c, redeemForm(t.Context(), res.token, resetGoodPassword))

				return res
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, authenticate.ErrVerificationBusy)
				assert.NotErrorIs(t, res.first.err, passwordreset.ErrInvalidReset)
				assert.Equal(t, http.StatusServiceUnavailable, httpsec.StatusForError(res.first.err))
				assert.Equal(t, "1", res.first.rec.Header().Get("Retry-After"))
				busy := res.log.reasonRecords(busyReason)
				require.Len(t, busy, 1, "the busy refusal was not logged exactly once")
				assert.Equal(t, slog.LevelWarn, busy[0].Level)
				assert.Equal(t, "no-referrer", res.first.rec.Header().Get("Referrer-Policy"))
				assert.Equal(t, "no-store", res.first.rec.Header().Get("Cache-Control"))
				assert.Zero(t, res.eventsFirst, "a busy refusal emitted an event")
				assert.Zero(t, res.writesFirst, "the busy redemption wrote")

				require.ErrorIs(t, res.again.err, authenticate.ErrVerificationBusy, "the repeat was throttled, not busy")
				assert.Equal(t, http.StatusServiceUnavailable, httpsec.StatusForError(res.again.err))

				require.NoError(t, res.after.err, "the source was charged, or the token spent")
				assert.Equal(t, http.StatusNoContent, res.after.rec.Code)
				assert.True(t, r.spent(t, res.token))
			},
		},
		{
			name:   "a caller that hangs up while every slot is held answers 503, keeps the token and logs a hang-up at debug",
			hangup: true,
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain, l *slotLog) result {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				go func() {
					<-l.entered
					cancel()
				}()

				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serveContext(ctx, t, c, redeemForm(ctx, tok, resetGoodPassword)), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, authenticate.ErrVerificationBusy)
				assert.ErrorIs(t, res.first.err, context.Canceled)
				assert.Equal(t, http.StatusServiceUnavailable, httpsec.StatusForError(res.first.err))
				assert.Equal(t, "1", res.first.rec.Header().Get("Retry-After"))
				assert.False(t, r.spent(t, res.token), "the token was spent")
				assert.Empty(t, res.log.reasonRecords(busyReason), "a hang-up was logged as busy")

				hangups := res.log.reasonRecords(busyHangupReason)
				require.Len(t, hangups, 1, "the hang-up was not logged")
				assert.Equal(t, slog.LevelDebug, hangups[0].Level)
			},
		},
		{
			name: "a password the policy rejects answers 422, releases the slot and keeps the token",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain, _ *slotLog) result {
				return redeem(t, r, c, resetBadPassword)
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, password.ErrPasswordRejected)
				assert.Equal(t, http.StatusUnprocessableEntity, httpsec.StatusForError(res.first.err))
				assert.EqualValues(t, 1, res.log.acquired.Load())
				assert.EqualValues(t, 1, res.log.released.Load())
				assert.False(t, r.spent(t, res.token))
			},
		},
		{
			name: "busy slots and an empty body answer invalid reset without a slot",
			busy: true,
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain, _ *slotLog) result {
				return result{first: serve(t, c, resetForm(t.Context(), httpsec.DefaultPasswordResetRedeemPath, url.Values{}))}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, passwordreset.ErrInvalidReset)
				noAcquisition(t, r, res)
			},
		},
		{
			name: "busy slots and a missing token answer invalid reset without a slot",
			busy: true,
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain, _ *slotLog) result {
				return result{first: serve(t, c, resetForm(t.Context(), httpsec.DefaultPasswordResetRedeemPath,
					url.Values{"password": {resetGoodPassword}}))}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, passwordreset.ErrInvalidReset)
				noAcquisition(t, r, res)
			},
		},
		{
			name: "busy slots and an unparseable body answer invalid reset without a slot",
			busy: true,
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain, _ *slotLog) result {
				return result{first: serve(t, c, resetPost(t.Context(), httpsec.DefaultPasswordResetRedeemPath,
					"application/json", "{not json"))}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, passwordreset.ErrInvalidReset)
				noAcquisition(t, r, res)
			},
		},
		{
			name: "a body over the limit is refused as too large without a slot",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain, _ *slotLog) result {
				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, resetForm(t.Context(), httpsec.DefaultPasswordResetRedeemPath,
					url.Values{"token": {tok}, "password": {strings.Repeat("a", 64<<10)}})), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, httpsec.ErrRequestTooLarge)
				assert.False(t, r.spent(t, res.token))
				noAcquisition(t, r, res)
			},
		},
		{
			name:     "a chain without form login takes no slot and redeems as before",
			formless: true,
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain, _ *slotLog) result {
				return redeem(t, r, c, resetGoodPassword)
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)
				assert.True(t, r.spent(t, res.token))
				noAcquisition(t, r, res)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newResetRig(t)
			if tc.setup != nil {
				tc.setup(r)
			}

			l := newSlotLog()
			l.hangup.Store(tc.hangup)
			l.busy.Store(tc.busy)

			var authn authenticate.Authenticator

			if !tc.formless {
				ctrl := gomock.NewController(t)
				slots := NewMockVerificationSlots(ctrl)
				l.script(slots)
				authn = slottedAuthn{MockAuthenticator: NewMockAuthenticator(ctrl), slots: slots}
			}

			c := r.buildSlotted(t, authn, slog.New(l.logs))

			res := tc.send(t, r, c, l)
			res.log = l
			tc.assert(t, r, res)
		})
	}
}
