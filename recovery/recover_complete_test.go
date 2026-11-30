package recovery_test

//go:generate mockgen -source=../pkg/id/generator.go -destination=generator_mock_test.go -package=recovery_test -typed

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/recovery"
	"github.com/kartaladev/scrty/session"
)

func TestRecoverer_Complete(t *testing.T) {
	t.Parallel()

	errRemove := errors.New("enrolment store unreachable")
	errInsert := errors.New("record store unreachable")
	grantCalls := &atomic.Int32{}

	type testCase struct {
		name  string
		opts  func(e *completeEnv) []recovery.Option
		deps  func(e *completeEnv, d *recovery.Deps)
		setup func(t *testing.T, e *completeEnv)
		req   func(e *completeEnv) recovery.Request
		ctx   func(ctx context.Context, e *completeEnv) context.Context
		// act runs the recovery; nil runs Recover once with req.
		act    func(ctx context.Context, t *testing.T, e *completeEnv, r *recovery.Recoverer) (*recovery.Result, error)
		assert func(t *testing.T, e *completeEnv, res *recovery.Result, err error)
	}

	cases := []testCase{
		{
			name: "a spent saved code replaces the whole set",
			req:  savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.Len(t, res.Codes, 10)
				assert.Equal(t, recovery.RemainingCodes{N: 10, Low: false}, res.Remaining, "the new set is counted")
				assert.Nil(t, res.Held)

				// The new set first: each refused old code is charged to the
				// saved-code limiter.
				assert.True(t, e.savedUsable(t.Context(), t, res.Codes[0]), "the new set is live")
				for _, old := range e.saved {
					assert.False(t, e.savedUsable(t.Context(), t, old), "every code of the old set is refused")
				}
			},
		},
		{
			// The issuer is optional: without one the recovery still stores its
			// recovery-pending session, and the caller gets no credential.
			name: "no credential issuer leaves the credential empty and the session stored",
			req:  savedAndIssuedReq,
			act: func(ctx context.Context, t *testing.T, e *completeEnv, _ *recovery.Recoverer) (*recovery.Result, error) {
				r, err := recovery.NewRecoverer(e.completeDeps(),
					e.opts(recovery.WithMessages(e.capturingMessages()))...)
				require.NoError(t, err)

				return r.Recover(ctx, savedAndIssuedReq(e))
			},
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Empty(t, res.Credential, "no issuer, no credential")

				require.NotNil(t, res.Session)
				s, lerr := e.sessions.Load(t.Context(), res.Session.ID)
				require.NoError(t, lerr, "the session is stored")
				assert.Equal(t, session.MFARecoveryPending, s.MFA)
			},
		},
		{
			name: "a reissued set is counted with the manager's low threshold",
			deps: func(e *completeEnv, d *recovery.Deps) {
				codes, err := recovery.NewCodes(recovery.WithCodesSetSize(2))
				if err != nil {
					panic(err)
				}

				e.altCodes = codes
				d.Codes = codes
			},
			act: func(ctx context.Context, t *testing.T, e *completeEnv, r *recovery.Recoverer) (*recovery.Result, error) {
				return r.Recover(ctx, recovery.Request{Username: anaUsername, Saved: e.twoSet(ctx, t), Issued: e.issued})
			},
			assert: func(t *testing.T, _ *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.Len(t, res.Codes, 2)
				assert.Equal(t, recovery.RemainingCodes{N: 2, Low: true}, res.Remaining,
					"two codes, at the default threshold of two, is low")
			},
		},
		{
			name: "the result carries the recovered user's details",
			req:  savedAndIssuedReq,
			assert: func(t *testing.T, _ *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.NotNil(t, res.Details)
				assert.Equal(t, anaID, res.Details.ID)
				assert.Equal(t, anaUsername, res.Details.Username)
				assert.Equal(t, res.Session.UserID, res.Details.ID)
			},
		},
		{
			name: "a finished hold's result carries the recovered user's details",
			opts: func(*completeEnv) []recovery.Option { return holdFor(time.Hour) },
			act: func(ctx context.Context, t *testing.T, e *completeEnv, r *recovery.Recoverer) (*recovery.Result, error) {
				h := heldRecovery(ctx, t, r, savedAndIssuedReq(e))
				e.clock.Advance(time.Hour)

				return r.Finish(ctx, h.CompletionToken)
			},
			assert: func(t *testing.T, _ *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.NotNil(t, res.Details)
				assert.Equal(t, anaID, res.Details.ID)
				assert.Len(t, res.Codes, 10)
				assert.Equal(t, recovery.RemainingCodes{N: 10, Low: false}, res.Remaining)
			},
		},
		{
			name: "no saved code spent reports the remaining count",
			setup: func(t *testing.T, e *completeEnv) {
				for _, code := range e.saved[:8] {
					spendCode(t, e.codes, anaID, code)
				}
			},
			req: issuedAndPasswordReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Nil(t, res.Codes)
				assert.Equal(t, recovery.RemainingCodes{N: 2, Low: true}, res.Remaining)
				assert.True(t, e.savedUsable(t.Context(), t, e.saved[9]), "the set is not replaced")
			},
		},
		{
			name: "the authenticators are reset",
			req:  savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, _ *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Empty(t, e.held.snapshot())
			},
		},
		{
			name: "a consumer's reset policy decides what the reset removes",
			opts: func(*completeEnv) []recovery.Option {
				return []recovery.Option{recovery.WithResetPolicy(
					func(context.Context, recovery.ResetInput) ([]recovery.AuthenticatorRef, error) {
						return []recovery.AuthenticatorRef{refTOTP}, nil
					})}
			},
			req: savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, _ *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, []recovery.AuthenticatorRef{refEmail}, e.held.snapshot(),
					"the policy's choice, TOTP, is removed and email-code is kept")
			},
		},
		{
			name: "other sessions end, and the recovery session is confined, stored in one write with its credential",
			setup: func(t *testing.T, e *completeEnv) {
				e.prior = e.priorSessions(t, 2)
				// A second write, saving the mark after the creation, would fail.
				e.faults.arm(faultSessionsSave, errors.New("a second write"))
			},
			req: savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				for _, sid := range e.prior {
					assert.False(t, e.loads(t, sid), "an earlier session no longer loads")
				}

				require.NotNil(t, res.Session)
				s, err := e.sessions.Load(t.Context(), res.Session.ID)
				require.NoError(t, err)
				assert.Equal(t, anaID, s.UserID)
				assert.Equal(t, session.MFARecoveryPending, s.MFA)
				assert.Equal(t, factor.Recovery, s.FirstFactor)
				assert.True(t, s.RecoveredAt.Equal(monday1000), "recovered at %s", s.RecoveredAt)
				assert.Equal(t, issuedForPrefix+s.ID, res.Credential, "the credential names the stored session")
			},
		},
		{
			name:  "session revocation turned off keeps the earlier sessions",
			opts:  func(*completeEnv) []recovery.Option { return []recovery.Option{recovery.WithoutSessionRevocation()} },
			setup: func(t *testing.T, e *completeEnv) { e.prior = e.priorSessions(t, 2) },
			req:   savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				for _, sid := range e.prior {
					assert.True(t, e.loads(t, sid), "an earlier session still loads")
				}
				assert.True(t, e.loads(t, res.Session.ID))
			},
		},
		{
			name: "the caller's session options are written with the session, and the recovery's own attributes win",
			req: func(e *completeEnv) recovery.Request {
				req := savedAndIssuedReq(e)
				req.KeyBinding = session.KeyBinding{JKT: provedJKT}
				req.SessionOptions = callerSessionOptions()

				return req
			},
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.NotNil(t, res.Session)

				s, err := e.sessions.Load(t.Context(), res.Session.ID)
				require.NoError(t, err)
				callerOptionsUnderRecoveryOwn(t, s)
			},
		},
		{
			name: "a raw session option cannot set the recovery session's user",
			opts: func(*completeEnv) []recovery.Option {
				return []recovery.Option{recovery.WithCredentialIssuer(userBlindIssuer)}
			},
			req: func(e *completeEnv) recovery.Request {
				req := savedAndIssuedReq(e)
				req.SessionOptions = []session.CreateOption{rawUserOption}

				return req
			},
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.NotNil(t, res.Session)

				s, err := e.sessions.Load(t.Context(), res.Session.ID)
				require.NoError(t, err)
				userIsRecovered(t, s)
			},
		},
		{
			name: "a raw session option cannot preset the confinement marker past the maximum lifetime",
			req: func(e *completeEnv) recovery.Request {
				req := savedAndIssuedReq(e)
				req.SessionOptions = []session.CreateOption{rawConfinementOption}

				return req
			},
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.NotNil(t, res.Session)

				s, err := e.sessions.Load(t.Context(), res.Session.ID)
				require.NoError(t, err)
				e.deadlineIsOwn(t, s)
			},
		},
		{
			name: "the recovery session expires after the default 15 minutes",
			req:  savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)

				e.clock.Advance(14 * time.Minute)
				assert.True(t, e.loads(t, res.Session.ID), "alive at 14 minutes")

				e.clock.Advance(2 * time.Minute)
				_, err = e.sessions.Load(t.Context(), res.Session.ID)
				require.ErrorIs(t, err, session.ErrExpired, "expired at 16 minutes")
			},
		},
		{
			name: "a configured session lifetime replaces the default",
			opts: func(*completeEnv) []recovery.Option {
				return []recovery.Option{recovery.WithPendingSessionLifetime(5 * time.Minute)}
			},
			req: savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)

				e.clock.Advance(6 * time.Minute)
				_, err = e.sessions.Load(t.Context(), res.Session.ID)
				require.ErrorIs(t, err, session.ErrExpired)
			},
		},
		{
			name: "the notice goes to the contact address and carries no code",
			req:  savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)

				assert.Equal(t, []recovery.Notice{{
					At:            monday1000,
					Removed:       []recovery.AuthenticatorRef{refTOTP, refEmail},
					CodesReplaced: true,
					Repudiation:   repudiation,
				}}, e.out.recoveredNotices())

				sent := e.out.messages()
				require.Len(t, sent, 1)
				assert.Equal(t, anaUsername, sent[0].To)
				assert.NotEmpty(t, sent[0].Subject)
				assert.Contains(t, sent[0].TextBody, "mfa:totp")
				assert.Contains(t, sent[0].TextBody, "mfa:email-code")
				assert.Contains(t, sent[0].TextBody, repudiation)
				assert.Contains(t, sent[0].TextBody, "28 September 2026 10:00 UTC")

				for _, code := range append(append([]string{e.issued}, e.saved...), res.Codes...) {
					assert.NotContains(t, sent[0].TextBody, code)
				}
			},
		},
		{
			name: "a consumer's contact resolver chooses the address",
			opts: func(*completeEnv) []recovery.Option {
				return []recovery.Option{recovery.WithContactResolver(func(context.Context, *identity.Details) (string, error) {
					return "ana.home@example.net", nil
				})}
			},
			req: savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, _ *recovery.Result, err error) {
				require.NoError(t, err)

				sent := e.out.messages()
				require.Len(t, sent, 1)
				assert.Equal(t, "ana.home@example.net", sent[0].To)
			},
		},
		{
			name: "a proven method is kept, and the notice names only what was removed",
			setup: func(_ *testing.T, e *completeEnv) {
				e.totp.EXPECT().Enrolled(gomock.Any(), anaID).Return(true, nil).AnyTimes()
				e.totp.EXPECT().Verify(gomock.Any(), anaID, []byte("123456")).Return(nil)
			},
			req: func(e *completeEnv) recovery.Request {
				return recovery.Request{Username: anaUsername, Saved: e.saved[0], MFAMethod: "totp", MFACode: "123456"}
			},
			assert: func(t *testing.T, e *completeEnv, _ *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, []recovery.AuthenticatorRef{refTOTP}, e.held.snapshot())

				notices := e.out.recoveredNotices()
				require.Len(t, notices, 1)
				assert.Equal(t, []recovery.AuthenticatorRef{refEmail}, notices[0].Removed)
			},
		},
		{
			name: "the result names what the default reset removed",
			req:  savedAndIssuedReq,
			assert: func(t *testing.T, _ *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, []recovery.AuthenticatorRef{refTOTP, refEmail}, res.Removed)
			},
		},
		{
			name: "the result leaves out a proven method, as the notice does",
			setup: func(_ *testing.T, e *completeEnv) {
				e.totp.EXPECT().Enrolled(gomock.Any(), anaID).Return(true, nil).AnyTimes()
				e.totp.EXPECT().Verify(gomock.Any(), anaID, []byte("123456")).Return(nil)
			},
			req: func(e *completeEnv) recovery.Request {
				return recovery.Request{Username: anaUsername, Saved: e.saved[0], MFAMethod: "totp", MFACode: "123456"}
			},
			assert: func(t *testing.T, _ *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, []recovery.AuthenticatorRef{refEmail}, res.Removed)
			},
		},
		{
			name: "the result names what a consumer's reset policy removed, and nothing when it keeps all",
			opts: func(*completeEnv) []recovery.Option {
				return []recovery.Option{recovery.WithResetPolicy(
					func(context.Context, recovery.ResetInput) ([]recovery.AuthenticatorRef, error) {
						return []recovery.AuthenticatorRef{refTOTP}, nil
					})}
			},
			req: savedAndIssuedReq,
			assert: func(t *testing.T, _ *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, []recovery.AuthenticatorRef{refTOTP}, res.Removed)
			},
		},
		{
			name: "a reset policy that keeps everything leaves the result's removed list empty",
			opts: func(*completeEnv) []recovery.Option {
				return []recovery.Option{recovery.WithResetPolicy(
					func(context.Context, recovery.ResetInput) ([]recovery.AuthenticatorRef, error) { return nil, nil })}
			},
			req: savedAndIssuedReq,
			assert: func(t *testing.T, _ *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Empty(t, res.Removed)
			},
		},
		{
			name: "a held recovery names nothing removed, and its finish names what it removed",
			opts: func(*completeEnv) []recovery.Option { return holdFor(time.Hour) },
			act: func(ctx context.Context, t *testing.T, e *completeEnv, r *recovery.Recoverer) (*recovery.Result, error) {
				held, err := r.Recover(ctx, savedAndIssuedReq(e))
				require.NoError(t, err)
				require.NotNil(t, held.Held)
				assert.Empty(t, held.Removed, "nothing is removed at the hold")

				e.clock.Advance(time.Hour)

				return r.Finish(ctx, held.Held.CompletionToken)
			},
			assert: func(t *testing.T, _ *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, []recovery.AuthenticatorRef{refTOTP, refEmail}, res.Removed)
			},
		},
		{
			name: "a reset failure is returned, with no session and nothing revoked",
			setup: func(t *testing.T, e *completeEnv) {
				e.prior = e.priorSessions(t, 2)
				e.held.removeErr = errRemove
			},
			req: savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.ErrorIs(t, err, errRemove)
				assert.Nil(t, res)

				for _, sid := range e.prior {
					assert.True(t, e.loads(t, sid), "an earlier session still loads")
				}
				n, err := e.sessions.CountActiveByUser(t.Context(), anaID)
				require.NoError(t, err)
				assert.Equal(t, 2, n, "no recovery session was created")

				assert.True(t, e.savedUsable(t.Context(), t, e.saved[1]), "the set is not replaced after a failed reset")
				assert.Empty(t, e.out.messages(), "no notice")
			},
		},
		{
			// Failure provoked: a consumer's MFA method reports its enrolment
			// removed, and still reports the user enrolled.
			name: "an enrolment the MFA method reports removed but still holds fails the reset, with no session, no second grant revocation and no notice",
			opts: func(e *completeEnv) []recovery.Option {
				m := declaredMethod(e.ctrl, "sms", factor.Channel("phone"))
				m.EXPECT().Enrolled(gomock.Any(), anaID).Return(true, nil).AnyTimes()
				m.EXPECT().RemoveEnrolment(gomock.Any(), anaID).Return(nil).Times(1)
				kind, err := recovery.MFAEnrolments(m)
				require.NoError(t, err)

				grants := NewMockGrantRevoker(e.ctrl)
				grants.EXPECT().RevokeUserGrants(gomock.Any(), anaID, "recovery").DoAndReturn(
					func(context.Context, identity.UserID, string) error {
						grantCalls.Add(1)
						return nil
					}).AnyTimes()

				return []recovery.Option{recovery.WithAuthenticatorKinds(kind), recovery.WithGrantRevoker(grants)}
			},
			setup: func(t *testing.T, e *completeEnv) { e.prior = e.priorSessions(t, 2) },
			req:   savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.ErrorIs(t, err, mfa.ErrEnrolmentNotRemoved)
				assert.Nil(t, res)

				for _, sid := range e.prior {
					assert.True(t, e.loads(t, sid), "an earlier session still loads")
				}
				n, err := e.sessions.CountActiveByUser(t.Context(), anaID)
				require.NoError(t, err)
				assert.Equal(t, 2, n, "no recovery session was created")

				assert.Equal(t, int32(1), grantCalls.Load(),
					"only the revocation before anything is spent ran, none after the reset")
				assert.Empty(t, e.out.messages(), "no notice")
			},
		},
		{
			name: "a record store that cannot insert fails before the reset",
			deps: func(e *completeEnv, d *recovery.Deps) {
				records := NewMockRecordStore(e.ctrl)
				records.EXPECT().Insert(gomock.Any(), gomock.Any()).Return(errInsert)
				d.Records = records
			},
			setup: func(t *testing.T, e *completeEnv) { e.prior = e.priorSessions(t, 1) },
			req:   savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.ErrorIs(t, err, errInsert)
				assert.NotContains(t, err.Error(), "unreachable", "the store's text is not returned")
				assert.Nil(t, res)
				assert.Zero(t, e.held.removals(), "nothing is removed")
				assert.True(t, e.loads(t, e.prior[0]))
			},
		},
		{
			name:  "a refused queue is logged and the recovery stands",
			setup: func(_ *testing.T, e *completeEnv) { e.out.sendErr = errors.New("queue full") },
			req:   savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.NotNil(t, res.Session)
				assert.True(t, e.loads(t, res.Session.ID))
				assert.Contains(t, e.logs.String(), "recovery: the recovery notice could not be sent")
			},
		},
		{
			name: "a completed record is kept",
			req:  savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, _ *recovery.Result, err error) {
				require.NoError(t, err)

				at, ok, err := e.records.LatestCompletion(t.Context(), anaID)
				require.NoError(t, err)
				assert.True(t, ok)
				assert.True(t, at.Equal(monday1000), "completed at %s", at)
			},
		},
		{
			name: "two recoveries back to back: the second revokes the first's session",
			act: func(ctx context.Context, t *testing.T, e *completeEnv, r *recovery.Recoverer) (*recovery.Result, error) {
				first, err := r.Recover(ctx, savedAndIssuedReq(e))
				require.NoError(t, err)

				issued, _, err := e.mint.Issue(ctx, string(anaID))
				require.NoError(t, err)

				second, err := r.Recover(ctx, recovery.Request{Username: anaUsername, Saved: first.Codes[0], Issued: issued})
				require.NoError(t, err)

				e.prior = []string{first.Session.ID}

				return second, nil
			},
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				assert.False(t, e.loads(t, e.prior[0]), "the first recovery's session no longer loads")
				assert.True(t, e.loads(t, res.Session.ID), "only the latest loads")
			},
		},
		{
			name: "a client hanging up mid-completion does not leave it half done",
			ctx: func(ctx context.Context, e *completeEnv) context.Context {
				ctx, cancel := context.WithCancel(ctx)
				e.held.onRemove = cancel

				return ctx
			},
			req: savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.NoError(t, err)
				require.NotNil(t, res.Session)
				assert.Len(t, res.Codes, 10)
				assert.Len(t, e.out.messages(), 1, "the notice is still sent")
				assert.Empty(t, e.out.ctxErrs)
			},
		},
		{
			name: "a refused recovery completes nothing",
			setup: func(t *testing.T, e *completeEnv) {
				e.prior = e.priorSessions(t, 1)
			},
			req: func(e *completeEnv) recovery.Request {
				return recovery.Request{Username: anaUsername, Saved: e.saved[0], Issued: e.issuedU2}
			},
			assert: func(t *testing.T, e *completeEnv, res *recovery.Result, err error) {
				require.ErrorIs(t, err, recovery.ErrRefused)
				assert.Nil(t, res)
				assert.True(t, e.loads(t, e.prior[0]))
				assert.Len(t, e.held.snapshot(), 2)
				assert.Empty(t, e.out.messages())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newCompleteEnv(t)

			var extra []recovery.Option
			if tc.opts != nil {
				extra = tc.opts(e)
			}

			d := e.completeDeps()
			if tc.deps != nil {
				tc.deps(e, &d)
			}

			r, err := recovery.NewRecoverer(d, e.recovererOpts(extra...)...)
			require.NoError(t, err)

			if tc.setup != nil {
				tc.setup(t, e)
			}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx, e)
			}

			var res *recovery.Result
			if tc.act != nil {
				res, err = tc.act(ctx, t, e, r)
			} else {
				res, err = r.Recover(ctx, tc.req(e))
			}

			tc.assert(t, e, res, err)
			assertCleanLogs(t, e, res)
		})
	}
}

// TestRecoverer_CompleteFailures pins D7's rule that a failure at any step
// from the record to the stored session is returned, with the proofs spent and
// the earlier steps done, and that no notice is sent for a recovery that did
// not complete.
func TestRecoverer_CompleteFailures(t *testing.T) {
	t.Parallel()

	errStore := errors.New("store unreachable")

	type testCase struct {
		name  string
		fault string
		req   func(e *completeEnv) recovery.Request
		// assert checks what the steps before the failure left behind.
		assert func(t *testing.T, e *completeEnv)
	}

	sessionsLeft := func(t *testing.T, e *completeEnv, want int, msg string) {
		t.Helper()

		n, err := e.sessions.CountActiveByUser(t.Context(), anaID)
		require.NoError(t, err)
		assert.Equal(t, want, n, msg)
	}

	cases := []testCase{
		{
			name:  "a revocation failure is returned after the reset, creating no session",
			fault: faultSessionsDelete,
			req:   savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv) {
				assert.Empty(t, e.held.snapshot(), "the reset ran")
				sessionsLeft(t, e, 2, "the earlier sessions stay, and no recovery session was created")
				assert.True(t, e.savedUsable(t.Context(), t, e.saved[1]), "the set was not replaced")
			},
		},
		{
			name:  "a reissue failure is returned after the revocation, creating no session",
			fault: faultCodesReplaceSet,
			req:   savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv) {
				assert.Empty(t, e.held.snapshot(), "the reset ran")
				sessionsLeft(t, e, 0, "the earlier sessions were revoked, and no recovery session was created")
				assert.True(t, e.savedUsable(t.Context(), t, e.saved[1]), "a failed replacement leaves the set whole")
			},
		},
		{
			name:  "a count failure is returned after the revocation, creating no session",
			fault: faultCodesRemaining,
			req:   issuedAndPasswordReq,
			assert: func(t *testing.T, e *completeEnv) {
				assert.Empty(t, e.held.snapshot(), "the reset ran")
				sessionsLeft(t, e, 0, "the earlier sessions were revoked, and no recovery session was created")
			},
		},
		{
			name:  "a failure of the session's one write is returned after the reissue, discarding the credential",
			fault: faultSessionsCreate,
			req:   savedAndIssuedReq,
			assert: func(t *testing.T, e *completeEnv) {
				assert.Empty(t, e.held.snapshot(), "the reset ran")
				sessionsLeft(t, e, 0, "no session was stored")
				assert.False(t, e.savedUsable(t.Context(), t, e.saved[1]), "the set was replaced")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newCompleteEnv(t)
			r := e.recoverer(t)
			e.prior = e.priorSessions(t, 2)
			e.faults.arm(tc.fault, errStore)

			res, err := r.Recover(t.Context(), tc.req(e))

			require.ErrorIs(t, err, errStore)
			assert.Nil(t, res, "no session or code is handed out")
			assert.False(t, e.issuedUsable(t.Context(), t, r, anaID, e.issued), "the proofs stay spent")
			assert.Empty(t, e.out.messages(), "no notice for a recovery that did not complete")

			at, ok, lerr := e.records.LatestCompletion(t.Context(), anaID)
			require.NoError(t, lerr)
			assert.True(t, ok, "the completed record was written first")
			assert.True(t, at.Equal(monday1000))

			tc.assert(t, e)
			assertCleanLogs(t, e, res)
		})
	}
}

// TestRecoverer_IDGenerator pins that a consumer's generator names a record
// that completes at once, as well as a held one.
//
// It stands apart from TestRecoverer_Complete because the assertion needs the
// generator's ID and the run is not held to assertCleanLogs.
func TestRecoverer_IDGenerator(t *testing.T) {
	t.Parallel()

	e := newCompleteEnv(t)
	rid := newRecordID(t)
	r := e.recoverer(t, recovery.WithIDGenerator(fixedIDs{rid}))

	_, err := r.Recover(t.Context(), savedAndIssuedReq(e))
	require.NoError(t, err)

	rec, err := e.records.Find(t.Context(), rid)
	require.NoError(t, err)
	assert.Equal(t, anaID, rec.User)
	assert.True(t, rec.CompletedAt.Equal(monday1000))
}

// TestRecoverer_IDGeneratorNilIdentifier pins that a generator answering the
// nil identifier with no error is a failing generator, answered exactly as a
// plain generator error is, and that no record is stored under it.
func TestRecoverer_IDGeneratorNilIdentifier(t *testing.T) {
	t.Parallel()

	errGen := errors.New("generator down")

	type testCase struct {
		name   string
		answer func(t *testing.T) (id.ID, error)
		assert func(t *testing.T, e *completeEnv, err error)
	}

	run := func(t *testing.T, answer func(t *testing.T) (id.ID, error)) (*completeEnv, error) {
		t.Helper()

		e := newCompleteEnv(t)
		gen := NewMockGenerator(gomock.NewController(t))
		gen.EXPECT().NewID().DoAndReturn(func() (id.ID, error) { return answer(t) })

		_, err := e.recoverer(t, recovery.WithIDGenerator(gen)).Recover(t.Context(), savedAndIssuedReq(e))

		return e, err
	}

	// The outcome a plain generator error gives, to compare the nil answer to.
	_, plainErr := run(t, func(*testing.T) (id.ID, error) { return id.Nil, errGen })
	require.Error(t, plainErr)

	cases := []testCase{
		{
			name:   "nil id",
			answer: func(*testing.T) (id.ID, error) { return id.Nil, nil },
			assert: func(t *testing.T, e *completeEnv, err error) {
				require.Error(t, err)
				assert.Equal(t, plainErr.Error(), err.Error(), "the same outcome as a plain generator error")

				_, found, lerr := e.records.LatestCompletion(t.Context(), anaID)
				require.NoError(t, lerr)
				assert.False(t, found, "a record was stored under the nil identifier")

				rec, ferr := e.records.Find(t.Context(), id.Nil)
				assert.Nil(t, rec)
				assert.Error(t, ferr, "the nil identifier names a record")
			},
		},
		{
			name:   "good id",
			answer: func(t *testing.T) (id.ID, error) { return newRecordID(t), nil },
			assert: func(t *testing.T, e *completeEnv, err error) {
				require.NoError(t, err)

				_, found, lerr := e.records.LatestCompletion(t.Context(), anaID)
				require.NoError(t, lerr)
				assert.True(t, found)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e, err := run(t, tc.answer)
			tc.assert(t, e, err)
		})
	}
}

// TestRecoverer_IssueFailureSpendsAndEndsNothing pins that a recovery
// completing at once issues its session's credential after every check and
// before anything is spent: a credential that cannot be issued spends no
// proof, removes no authenticator, ends no session, replaces no code, writes
// no record and sends no notice, and is a dependency failure counted against
// nobody. The same request then recovers once the issuer is healthy.
func TestRecoverer_IssueFailureSpendsAndEndsNothing(t *testing.T) {
	t.Parallel()

	errKeys := errors.New("key source unreachable")

	type testCase struct {
		name  string
		setup func(e *completeEnv)
		req   func(e *completeEnv) recovery.Request
		ctx   func(ctx context.Context) context.Context
		// issueErr is what the issuer fails with.
		issueErr error
		// loggedAtDebug is set when the failure is the caller's own hang-up,
		// which writes a DEBUG record instead of an ERROR one.
		loggedAtDebug bool
		assert        func(t *testing.T, e *completeEnv, r *recovery.Recoverer, err error)
	}

	cases := []testCase{
		{
			name: "a saved code and the password",
			req: func(e *completeEnv) recovery.Request {
				return recovery.Request{Username: anaUsername, Saved: e.saved[0], Password: []byte(anaPassword)}
			},
			issueErr: errKeys,
			assert: func(t *testing.T, _ *completeEnv, _ *recovery.Recoverer, err error) {
				require.ErrorIs(t, err, errKeys)
				assert.NotContains(t, err.Error(), "unreachable", "the issuer's text is not returned")
			},
		},
		{
			name:     "a saved and an issued code",
			req:      savedAndIssuedReq,
			issueErr: errKeys,
			assert: func(t *testing.T, e *completeEnv, r *recovery.Recoverer, err error) {
				require.ErrorIs(t, err, errKeys)
				assert.True(t, e.issuedUsable(t.Context(), t, r, anaID, e.issued), "the issued code is not consumed")
			},
		},
		{
			name: "a saved code and an MFA code, whose time step is not recorded",
			setup: func(e *completeEnv) {
				e.totp.EXPECT().Enrolled(gomock.Any(), anaID).Return(true, nil).AnyTimes()
				// Once only: by the recovery that succeeds after the outage.
				e.totp.EXPECT().Verify(gomock.Any(), anaID, []byte("123456")).Return(nil).Times(1)
			},
			req: func(e *completeEnv) recovery.Request {
				return recovery.Request{Username: anaUsername, Saved: e.saved[0], MFAMethod: "totp", MFACode: "123456"}
			},
			issueErr: errKeys,
			assert: func(t *testing.T, _ *completeEnv, _ *recovery.Recoverer, err error) {
				require.ErrorIs(t, err, errKeys)
			},
		},
		{
			name: "a client that leaves while the credential is issued",
			req:  savedAndIssuedReq,
			ctx: func(ctx context.Context) context.Context {
				ctx, cancel := context.WithCancel(ctx)
				cancel()

				return ctx
			},
			issueErr:      context.Canceled,
			loggedAtDebug: true,
			assert: func(t *testing.T, _ *completeEnv, _ *recovery.Recoverer, err error) {
				require.ErrorIs(t, err, context.Canceled)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newCompleteEnv(t)
			if tc.setup != nil {
				tc.setup(e)
			}

			r := e.recoverer(t)
			e.prior = e.priorSessions(t, 2)
			req := tc.req(e)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			e.failIssue(tc.issueErr)
			res, err := r.Recover(ctx, req)

			require.Error(t, err)
			assert.Nil(t, res, "no session, credential or code is handed out")
			require.NotErrorIs(t, err, recovery.ErrRefused, "an issuing failure is not a refusal")
			assert.False(t, recovery.RefusedAfterValidCode(err), "nor a refusal after a valid code")
			tc.assert(t, e, r, err)

			for _, sid := range e.prior {
				assert.True(t, e.loads(t, sid), "the user's earlier sessions still load")
			}

			n, cerr := e.sessions.CountActiveByUser(t.Context(), anaID)
			require.NoError(t, cerr)
			assert.Equal(t, 2, n, "no recovery session was stored")

			for _, code := range e.saved {
				assert.True(t, e.savedUsable(t.Context(), t, code), "every saved code still confirms")
			}

			assert.Equal(t, []recovery.AuthenticatorRef{refTOTP, refEmail}, e.held.snapshot(), "nothing is reset")
			assert.Empty(t, e.out.messages(), "no notice is queued")
			assert.Zero(t, e.failures.Load(), "nothing is recorded against the user")

			_, ok, lerr := e.records.LatestCompletion(t.Context(), anaID)
			require.NoError(t, lerr)
			assert.False(t, ok, "no recovery record is written")

			assertCleanLogs(t, e, res)

			const issueFailed = "the recovery session's credential could not be issued"

			var atError, atDebug int

			for line := range strings.SplitSeq(e.logs.String(), "\n") {
				if !strings.Contains(line, issueFailed) {
					continue
				}

				switch {
				case strings.Contains(line, "level=ERROR"):
					atError++
				case strings.Contains(line, "level=DEBUG"):
					atDebug++
				}
			}

			if tc.loggedAtDebug {
				assert.Zero(t, atError, "a client's own hang-up is not an ERROR record")
				assert.Equal(t, 1, atDebug, "it is one DEBUG record")
			} else {
				assert.Equal(t, 1, atError, "an issuing failure is one ERROR record")
				assert.Zero(t, atDebug)
			}

			e.failIssue(nil)

			again, err := r.Recover(t.Context(), req)
			require.NoError(t, err, "the same proofs recover once the issuer is healthy")
			require.NotNil(t, again.Session)
			assert.Equal(t, issuedForPrefix+again.Session.ID, again.Credential)
		})
	}
}

// provedJKT is the key a recovery's caller proved the client holds, and
// claimedJKT another one a caller's own session option names.
const (
	provedJKT  = "jkt-proved"
	claimedJKT = "jkt-claimed"
)

// callerSessionOptions are a caller's own attributes for a recovery session:
// a CSRF token it may set, and a first factor, a second factor met at login
// and a key binding the recovery's own attributes must win over.
func callerSessionOptions() []session.CreateOption {
	return []session.CreateOption{
		session.WithCSRFToken(),
		session.WithFirstFactor(factor.Password),
		session.WithSecondFactorAtLogin(),
		session.WithKeyBinding(session.KeyBinding{JKT: claimedJKT}),
	}
}

// callerOptionsUnderRecoveryOwn asserts s, stored by a recovery given
// callerSessionOptions and bound to provedJKT, holds the caller's CSRF token
// and the recovery's own first factor, binding and recovery-pending state.
func callerOptionsUnderRecoveryOwn(t *testing.T, s *session.Session) {
	t.Helper()

	assert.NotEmpty(t, s.CSRFToken, "the caller's CSRF token is written with the session")
	assert.Equal(t, factor.Recovery, s.FirstFactor, "the recovery's first factor wins")
	assert.Equal(t, session.KeyBinding{JKT: provedJKT}, s.KeyBinding, "the recovery's binding wins")
	assert.Equal(t, session.MFARecoveryPending, s.MFA)
	assert.False(t, s.MFAAtFirstFactor, "no second factor was met at the first")
	assert.True(t, s.MFASatisfiedAt.IsZero(), "no second factor was met")
}

// otherUser is a user a caller's raw session option names in place of the one
// the recovery is for.
const otherUser = identity.UserID("u-other")

// userBlindIssuer is a credential issuer that names the session and never
// compares its user with the recovered one, as a consumer's may not.
func userBlindIssuer(_ context.Context, s *session.Session, _ *identity.Details) (string, error) {
	return issuedForPrefix + s.ID, nil
}

// rawUserOption is a hand-written create option, which session.CreateOption
// being a plain func allows, setting the session's user to otherUser.
func rawUserOption(s *session.Session) { s.UserID = otherUser }

// rawConfinementOption is a hand-written create option presetting the
// confinement marker to ten years past the recovery.
func rawConfinementOption(s *session.Session) {
	s.EnrolmentOriginDeadline = monday1000.Add(10 * 365 * 24 * time.Hour)
}

// userIsRecovered asserts s, stored by a recovery of anaID that was given
// rawUserOption, belongs to anaID.
func userIsRecovered(t *testing.T, s *session.Session) {
	t.Helper()

	assert.Equal(t, anaID, s.UserID, "the recovery session is the recovered user's, whatever an option set")
}

// deadlineIsOwn asserts s, stored by a recovery that was given
// rawConfinementOption, records the deadline it held before it was confined,
// the manager's own, and gives exactly that back when it is restored.
func (e *completeEnv) deadlineIsOwn(t *testing.T, s *session.Session) {
	t.Helper()

	own, err := e.sessions.Prepare(anaID)
	require.NoError(t, err)

	assert.True(t, s.EnrolmentOriginDeadline.Equal(own.Session().AbsoluteExpiresAt),
		"the marker is the deadline the session held before it was confined, not %s", s.EnrolmentOriginDeadline)

	require.NoError(t, e.sessions.RestoreEnrolmentDeadlines(s))
	assert.False(t, s.AbsoluteExpiresAt.After(own.Session().AbsoluteExpiresAt),
		"restored, the session does not outlive the manager's maximum lifetime, %s", s.AbsoluteExpiresAt)
}
