package passwordreset_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/errwalk"
	"github.com/kartaladev/scrty/notify"
)

// heldKey marks a context as holding a slot of slotLog.
type heldKey struct{}

// slotLog stands behind the VerificationSlots double: it counts acquisitions
// and releases, and records them in order with what the other ports did.
type slotLog struct {
	mu       sync.Mutex
	events   []string
	acquired int
	released int
	holding  int
	maxHeld  int
	// ruleHeld holds, per call of the recording rule, whether it ran under a
	// context that holds a slot.
	ruleHeld []bool
}

// recordRule notes whether ctx holds a slot, for a policy rule to call.
func (l *slotLog) recordRule(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.ruleHeld = append(l.ruleHeld, ctx.Value(heldKey{}) != nil)
}

// ruleCalls returns what recordRule noted, in order.
func (l *slotLog) ruleCalls() []bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return append([]bool(nil), l.ruleHeld...)
}

// recordRuleOpts is the policy option that makes the policy run a rule noting
// the context it runs under, once in the check and once in the change.
func recordRuleOpts(l *slotLog) []password.PolicyOption {
	return []password.PolicyOption{
		password.WithRule("record", func(ctx context.Context, _ string, _ *identity.Details) (bool, error) {
			l.recordRule(ctx)

			return true, nil
		}),
	}
}

func (l *slotLog) record(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.events = append(l.events, event)
}

// grant takes a slot: it returns ctx marked as holding it, and a release that
// is not idempotent, so a second call shows in the counts.
func (l *slotLog) grant(ctx context.Context) (context.Context, func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.events = append(l.events, "acquire")
	l.acquired++
	l.holding++
	l.maxHeld = max(l.maxHeld, l.holding)

	return context.WithValue(ctx, heldKey{}, true), l.release, nil
}

func (l *slotLog) release() {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.events = append(l.events, "release")
	l.released++
	l.holding--
}

// counts returns how many slots were taken and released.
func (l *slotLog) counts() (acquired, released int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.acquired, l.released
}

func (l *slotLog) order() []string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return append([]string(nil), l.events...)
}

// onCallersContext is event, marked as held when ctx holds a slot: ending
// sign-ins and the notice must run on the caller's context, so a marked event
// shows in the recorded order.
func onCallersContext(ctx context.Context, event string) string {
	if ctx.Value(heldKey{}) != nil {
		return event + " (held)"
	}

	return event
}

// slotEnv is one redemption with a slots double.
type slotEnv struct {
	*redeemEnv
	slots *MockVerificationSlots
	log   *slotLog
	// cancel ends the context Redeem is called with, when a row made one.
	cancel context.CancelFunc
}

// withSlots is the option that passes the env's double.
func (e *slotEnv) withSlots() []passwordreset.RedeemOption {
	return []passwordreset.RedeemOption{passwordreset.WithVerificationSlots(e.slots)}
}

// granted makes the double grant n acquisitions and returns the option.
func granted(n int) func(t *testing.T, e *slotEnv) []passwordreset.RedeemOption {
	return func(_ *testing.T, e *slotEnv) []passwordreset.RedeemOption {
		e.slots.EXPECT().AcquireVerification(gomock.Any()).DoAndReturn(e.log.grant).Times(n)

		return e.withSlots()
	}
}

// acquiredOnce asserts one slot was taken and released exactly once.
func acquiredOnce(t *testing.T, e *slotEnv) {
	t.Helper()

	acquired, released := e.log.counts()
	assert.Equal(t, 1, acquired, "one slot taken")
	assert.Equal(t, 1, released, "the slot released exactly once")
}

// redeemsLater asserts the env's token still redeems, with no slots.
func redeemsLater(t *testing.T, e *slotEnv) {
	t.Helper()

	assert.False(t, e.consumed(t, e.token), "the token is unspent")
	_, err := e.r.Redeem(t.Context(), e.token, goodPassword)
	require.NoError(t, err, "the token still redeems")
}

// newSlotEnv builds a Resets over ada, with the manager options opts returns
// for the env (none when opts is nil).
// policy, when given, returns the policy options for the env's log.
func newSlotEnv(t *testing.T, opts func(e *slotEnv) []passwordreset.Option,
	policy ...func(l *slotLog) []password.PolicyOption,
) *slotEnv {
	t.Helper()

	log := &slotLog{}

	var policyOpts []password.PolicyOption
	for _, p := range policy {
		policyOpts = append(policyOpts, p(log)...)
	}

	f := newFixture(t, policyOpts...)
	e := &slotEnv{
		redeemEnv: &redeemEnv{f: f, sent: &capture{}},
		slots:     NewMockVerificationSlots(f.ctrl),
		log:       log,
	}
	e.row = f.storeUser(ada(t))

	var extra []passwordreset.Option
	if opts != nil {
		extra = opts(e)
	}
	e.r = f.resets(t, extra...)

	return e
}

// issuedReset mints a reset token for ada directly, for rows whose consumer
// check would refuse or disturb a Request.
func issuedReset(t *testing.T, e *slotEnv) string {
	t.Helper()

	return e.f.issue(t, passwordreset.PurposeReset, adaID)
}

// managerOpts returns opts whatever the env.
func managerOpts(opts ...passwordreset.Option) func(*slotEnv) []passwordreset.Option {
	return func(*slotEnv) []passwordreset.Option { return opts }
}

// cyclicCause is an error whose chain loops back to itself, as a hostile
// caller can hand to context.WithCancelCause.
type cyclicCause struct{}

func (c *cyclicCause) Error() string { return "cyclic cause" }
func (c *cyclicCause) Unwrap() error { return c }

func TestRedeem_TakesSlotForALiveToken(t *testing.T) {
	t.Parallel()

	never := func(_ *testing.T, e *slotEnv) []passwordreset.RedeemOption {
		e.slots.EXPECT().AcquireVerification(gomock.Any()).Times(0)

		return e.withSlots()
	}
	// refused makes the double refuse once with err, handing back a release
	// that counts, then grant once.
	refused := func(err func(ctx context.Context) error) func(t *testing.T, e *slotEnv) []passwordreset.RedeemOption {
		return func(_ *testing.T, e *slotEnv) []passwordreset.RedeemOption {
			gomock.InOrder(
				e.slots.EXPECT().AcquireVerification(gomock.Any()).
					DoAndReturn(func(ctx context.Context) (context.Context, func(), error) {
						e.log.record("refuse")

						return ctx, e.log.release, err(ctx)
					}),
				e.slots.EXPECT().AcquireVerification(gomock.Any()).DoAndReturn(e.log.grant).AnyTimes(),
			)

			return e.withSlots()
		}
	}
	// busyThenFree asserts a busy refusal spent and wrote nothing, and the
	// token then redeems with a free slot.
	busyThenFree := func(t *testing.T, e *slotEnv, res passwordreset.Result, err error) {
		t.Helper()

		require.ErrorIs(t, err, authenticate.ErrVerificationBusy)
		assert.NotErrorIs(t, err, passwordreset.ErrInvalidReset)
		assert.Zero(t, res)
		assert.False(t, e.consumed(t, e.token), "a busy refusal leaves the token unspent")
		assert.Zero(t, e.row.writes, "nothing written")

		_, err = e.r.Redeem(t.Context(), e.token, goodPassword, e.withSlots()...)
		require.NoError(t, err, "the same token redeems once a slot is free")
		assert.True(t, e.consumed(t, e.token))
	}

	type testCase struct {
		name   string
		opts   func(e *slotEnv) []passwordreset.Option
		policy func(l *slotLog) []password.PolicyOption
		token  func(t *testing.T, e *slotEnv) string
		slots  func(t *testing.T, e *slotEnv) []passwordreset.RedeemOption
		ctx    func(ctx context.Context, e *slotEnv) context.Context
		assert func(t *testing.T, e *slotEnv, res passwordreset.Result, err error)
	}

	cases := []testCase{
		{
			name:  "live token takes one slot and releases it once",
			slots: granted(1),
			assert: func(t *testing.T, e *slotEnv, res passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.Result{User: adaID, Username: adaName}, res)
				assert.True(t, e.consumed(t, e.token))
				assert.Equal(t, 1, e.row.writes)
				acquiredOnce(t, e)
			},
		},
		{
			name:  "the checks run under the held context",
			token: issuedReset,
			opts: managerOpts(passwordreset.WithChecks(func(ctx context.Context, _ *identity.Details) error {
				if ctx.Value(heldKey{}) == nil {
					return errors.New("not under the held context")
				}

				return nil
			})),
			slots: granted(1),
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err, "the consumer's check saw the held context")
				acquiredOnce(t, e)
			},
		},
		{
			name:   "the password change runs under the held context",
			policy: recordRuleOpts,
			slots:  granted(1),
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.Equal(t, []bool{true, true}, e.log.ruleCalls(),
					"the policy's rules ran in the check and again in the change, both under the held context")
				acquiredOnce(t, e)
			},
		},
		{
			name: "unknown token takes no slot",
			token: func(t *testing.T, _ *slotEnv) string {
				return newFixture(t).issue(t, passwordreset.PurposeReset, adaID)
			},
			slots: never,
			assert: func(t *testing.T, _ *slotEnv, _ passwordreset.Result, err error) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
			},
		},
		{
			name:  "empty token takes no slot",
			token: func(*testing.T, *slotEnv) string { return "" },
			slots: never,
			assert: func(t *testing.T, _ *slotEnv, _ passwordreset.Result, err error) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
			},
		},
		{
			name: "expired token takes no slot",
			token: func(t *testing.T, e *slotEnv) string {
				tok := e.requestToken(t)
				e.f.clock.Advance(31 * time.Minute)

				return tok
			},
			slots: never,
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
				assert.False(t, e.consumed(t, e.token))
			},
		},
		{
			name: "token expiring between the route and the consume releases the slot",
			slots: func(_ *testing.T, e *slotEnv) []passwordreset.RedeemOption {
				e.slots.EXPECT().AcquireVerification(gomock.Any()).
					DoAndReturn(func(ctx context.Context) (context.Context, func(), error) {
						e.f.clock.Advance(31 * time.Minute)

						return e.log.grant(ctx)
					})

				return e.withSlots()
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
				assert.False(t, e.consumed(t, e.token))
				assert.Zero(t, e.row.writes)
				acquiredOnce(t, e)
			},
		},
		{
			name: "busy slots leave the token usable",
			slots: refused(func(context.Context) error {
				return authenticate.ErrVerificationBusy
			}),
			assert: func(t *testing.T, e *slotEnv, res passwordreset.Result, err error) {
				busyThenFree(t, e, res, err)

				acquired, released := e.log.counts()
				assert.Equal(t, 1, acquired, "only the second attempt took a slot")
				assert.Equal(t, 2, released, "the refusal's release and the slot's, once each")
			},
		},
		{
			name: "caller hanging up while waiting is busy and the context's error",
			ctx: func(ctx context.Context, e *slotEnv) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				e.cancel = cancel

				return cctx
			},
			slots: func(_ *testing.T, e *slotEnv) []passwordreset.RedeemOption {
				e.slots.EXPECT().AcquireVerification(gomock.Any()).
					DoAndReturn(func(ctx context.Context) (context.Context, func(), error) {
						e.cancel()
						<-ctx.Done()

						return ctx, func() {}, errors.Join(authenticate.ErrVerificationBusy, ctx.Err())
					})

				return e.withSlots()
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				require.ErrorIs(t, err, authenticate.ErrVerificationBusy)
				require.ErrorIs(t, err, context.Canceled)
				assert.Zero(t, e.row.writes)
				redeemsLater(t, e)
			},
		},
		{
			name: "caller hanging up with a cyclic cause is busy and the walk stays bounded",
			ctx: func(ctx context.Context, e *slotEnv) context.Context {
				cctx, cancel := context.WithCancelCause(ctx)
				e.cancel = func() { cancel(&cyclicCause{}) }

				return cctx
			},
			slots: func(_ *testing.T, e *slotEnv) []passwordreset.RedeemOption {
				e.slots.EXPECT().AcquireVerification(gomock.Any()).
					DoAndReturn(func(ctx context.Context) (context.Context, func(), error) {
						e.cancel()
						<-ctx.Done()

						return ctx, func() {}, authenticate.ErrVerificationBusy
					})

				return e.withSlots()
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				_, abort := errwalk.Flatten(err)
				require.NoError(t, abort, "the refusal's chain is walkable: the cyclic cause is not joined")
				require.ErrorIs(t, err, authenticate.ErrVerificationBusy)
				require.ErrorIs(t, err, context.Canceled)
				assert.Zero(t, e.row.writes)
			},
		},
		{
			name: "a foreign port error is busy and its text is not passed on",
			slots: refused(func(context.Context) error {
				return errors.New("slot backend 10.0.0.7 refused the lease")
			}),
			assert: func(t *testing.T, e *slotEnv, res passwordreset.Result, err error) {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "10.0.0.7")
				assert.NotErrorIs(t, err, context.Canceled)
				busyThenFree(t, e, res, err)
			},
		},
		{
			name: "a busy error with the port's own text is answered with the library's",
			slots: refused(func(context.Context) error {
				return errors.Join(errors.New("pool 10.0.0.7 exhausted"), authenticate.ErrVerificationBusy)
			}),
			assert: func(t *testing.T, e *slotEnv, res passwordreset.Result, err error) {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "10.0.0.7")
				busyThenFree(t, e, res, err)
			},
		},
		{
			name: "a port that grants with no held context and no release",
			slots: func(_ *testing.T, e *slotEnv) []passwordreset.RedeemOption {
				e.slots.EXPECT().AcquireVerification(gomock.Any()).Return(nil, nil, nil) //nolint:staticcheck // a port breaking its contract is the case under test

				return e.withSlots()
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.True(t, e.consumed(t, e.token))
			},
		},
		{
			name: "no option takes no slot",
			slots: func(_ *testing.T, e *slotEnv) []passwordreset.RedeemOption {
				e.slots.EXPECT().AcquireVerification(gomock.Any()).Times(0)

				return nil
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.True(t, e.consumed(t, e.token))
			},
		},
		{
			name: "a typed-nil slots value takes no slot",
			slots: func(*testing.T, *slotEnv) []passwordreset.RedeemOption {
				return []passwordreset.RedeemOption{passwordreset.WithVerificationSlots((*MockVerificationSlots)(nil))}
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.True(t, e.consumed(t, e.token))
			},
		},
		{
			name: "nil slots and a nil option take no slot",
			slots: func(*testing.T, *slotEnv) []passwordreset.RedeemOption {
				return []passwordreset.RedeemOption{passwordreset.WithVerificationSlots(nil), nil}
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error) {
				require.NoError(t, err)
				assert.True(t, e.consumed(t, e.token))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var policy []func(l *slotLog) []password.PolicyOption
			if tc.policy != nil {
				policy = append(policy, tc.policy)
			}

			e := newSlotEnv(t, tc.opts, policy...)
			e.f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).Return(nil).AnyTimes()
			e.f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(e.sent.send).AnyTimes()

			tokenOf := tc.token
			if tokenOf == nil {
				tokenOf = func(t *testing.T, e *slotEnv) string { return e.requestToken(t) }
			}
			e.token = tokenOf(t, e)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx, e)
			}

			res, err := e.r.Redeem(ctx, e.token, goodPassword, tc.slots(t, e)...)
			tc.assert(t, e, res, err)
		})
	}
}

// TestRedeem_RacingRedemptionsShareOneSlot runs two redemptions of one token
// concurrently against a single slot. Its shape (goroutines and a semaphore)
// differs from the tables above, so it stands alone.
func TestRedeem_RacingRedemptionsShareOneSlot(t *testing.T) {
	t.Parallel()

	e := newSlotEnv(t, nil)
	e.f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).Return(nil).AnyTimes()
	e.f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(e.sent.send).AnyTimes()
	e.token = e.requestToken(t)

	// One slot: a second acquisition waits until the first is released. The
	// holder keeps it until both redemptions have asked, so one truly waits.
	slot := make(chan struct{}, 1)

	var arrived sync.WaitGroup
	arrived.Add(2)

	bothArrived := make(chan struct{})
	go func() {
		arrived.Wait()
		close(bothArrived)
	}()

	e.slots.EXPECT().AcquireVerification(gomock.Any()).
		DoAndReturn(func(ctx context.Context) (context.Context, func(), error) {
			arrived.Done()

			select {
			case slot <- struct{}{}:
			case <-ctx.Done():
				return ctx, func() {}, errors.Join(authenticate.ErrVerificationBusy, ctx.Err())
			}

			select {
			case <-bothArrived:
			case <-time.After(5 * time.Second):
				t.Error("the second redemption never asked for the slot")
			}

			held, release, err := e.log.grant(ctx)

			return held, func() {
				release()
				<-slot
			}, err
		}).Times(2)

	passwords := []string{goodPassword, "another correct horse battery"}
	errs := make([]error, len(passwords))

	var wg sync.WaitGroup
	for i, pw := range passwords {
		wg.Go(func() {
			_, errs[i] = e.r.Redeem(t.Context(), e.token, pw, e.withSlots()...)
		})
	}
	wg.Wait()

	var won int
	for _, err := range errs {
		if err == nil {
			won++

			continue
		}

		assert.Same(t, passwordreset.ErrInvalidReset, err, "the loser is refused as an invalid reset")
	}

	assert.Equal(t, 1, won, "exactly one redemption succeeds")
	assert.Equal(t, 1, e.row.writes, "one password written")

	acquired, released := e.log.counts()
	assert.Equal(t, 2, acquired)
	assert.Equal(t, 2, released, "both slots released, once each")
	assert.Equal(t, 1, e.log.maxHeld, "never more than the one slot held")
}

func TestRedeem_ReleasesSlotBeforeEndingSignIns(t *testing.T) {
	t.Parallel()

	// endsSessions records when the user's sessions end.
	endsSessions := func(e *slotEnv) {
		e.f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).
			DoAndReturn(func(ctx context.Context, _ identity.UserID) error {
				e.log.record(onCallersContext(ctx, "end sessions"))

				return nil
			})
	}
	// notices records when the notice is sent.
	notices := func(e *slotEnv) {
		e.f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).
			DoAndReturn(func(ctx context.Context, msg notify.Message) error {
				if msg.Subject == "Your password was changed" {
					e.log.record(onCallersContext(ctx, "notice"))
				}

				return e.sent.send(ctx, msg)
			}).AnyTimes()
	}
	// quiet ends sessions and sends notices without recording them.
	quiet := func(e *slotEnv) {
		e.f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).Return(nil).AnyTimes()
		e.f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(e.sent.send).AnyTimes()
	}

	type testCase struct {
		name     string
		opts     func(e *slotEnv) []passwordreset.Option
		ports    func(e *slotEnv)
		token    func(t *testing.T, e *slotEnv) string
		release  func(e *slotEnv) func()
		password string
		assert   func(t *testing.T, e *slotEnv, res passwordreset.Result, err error, panicked any)
	}

	cases := []testCase{
		{
			name: "released before the sessions end and the notice is sent",
			ports: func(e *slotEnv) {
				endsSessions(e)
				notices(e)
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error, _ any) {
				require.NoError(t, err)
				assert.Equal(t, []string{"acquire", "release", "end sessions", "notice"}, e.log.order())
				acquiredOnce(t, e)
			},
		},
		{
			name:  "released before the notice when sessions are kept",
			opts:  managerOpts(passwordreset.WithoutSessionRevocation()),
			ports: notices,
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error, _ any) {
				require.NoError(t, err)
				assert.Equal(t, []string{"acquire", "release", "notice"}, e.log.order())
				acquiredOnce(t, e)
			},
		},
		{
			name:     "a policy refusal releases and keeps the token",
			ports:    quiet,
			password: "short",
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error, _ any) {
				require.ErrorIs(t, err, password.ErrPasswordRejected)
				acquiredOnce(t, e)
				redeemsLater(t, e)
			},
		},
		{
			name:  "a deactivated user releases and keeps the token",
			ports: quiet,
			token: func(t *testing.T, e *slotEnv) string {
				tok := e.requestToken(t)
				e.row.set(func(d *identity.Details) { d.Active = false })

				return tok
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error, _ any) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
				acquiredOnce(t, e)

				e.row.set(func(d *identity.Details) { d.Active = true })
				redeemsLater(t, e)
			},
		},
		{
			name:  "a consumer check refusal releases and keeps the token",
			token: issuedReset,
			opts: managerOpts(passwordreset.WithChecks(func(context.Context, *identity.Details) error {
				return errors.New("account under review")
			})),
			ports: quiet,
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error, _ any) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
				acquiredOnce(t, e)
				assert.False(t, e.consumed(t, e.token), "the token is unspent")
			},
		},
		{
			name:  "an invitation for a user who has a password releases and keeps the token",
			ports: quiet,
			token: func(t *testing.T, e *slotEnv) string {
				return e.f.issue(t, passwordreset.PurposeInvitation, adaID)
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error, _ any) {
				assert.Same(t, passwordreset.ErrInvalidReset, err)
				acquiredOnce(t, e)

				e.row.set(func(d *identity.Details) { d.Password = nil })
				redeemsLater(t, e)
			},
		},
		{
			name: "a change failing after the consume releases and the error is unchanged",
			// The stored hash changes once the user is loaded, so the
			// conditional write after the consume fails.
			token: issuedReset,
			opts: func(e *slotEnv) []passwordreset.Option {
				return []passwordreset.Option{passwordreset.WithChecks(func(context.Context, *identity.Details) error {
					e.row.set(func(d *identity.Details) { d.Password = []byte("$changed-meanwhile") })

					return nil
				})}
			},
			ports: quiet,
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error, _ any) {
				var spent passwordreset.SpentError
				require.ErrorAs(t, err, &spent)
				assert.Equal(t, adaID, spent.User)
				require.ErrorIs(t, err, identity.ErrNotUpdated)
				assert.True(t, e.consumed(t, e.token))
				acquiredOnce(t, e)
			},
		},
		{
			name:  "a panicking consumer check releases through the deferred call",
			token: issuedReset,
			opts: managerOpts(passwordreset.WithChecks(func(context.Context, *identity.Details) error {
				panic("consumer check failed")
			})),
			ports: quiet,
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, _ error, panicked any) {
				assert.Equal(t, "consumer check failed", panicked, "the panic is not swallowed")
				acquiredOnce(t, e)
			},
		},
		{
			name:  "a release that is not idempotent is called once",
			ports: quiet,
			release: func(e *slotEnv) func() {
				var once sync.Mutex

				calls := 0

				return func() {
					once.Lock()
					defer once.Unlock()

					calls++
					if calls > 1 {
						panic("released twice: another holder's slot freed")
					}

					e.log.release()
				}
			},
			assert: func(t *testing.T, e *slotEnv, _ passwordreset.Result, err error, panicked any) {
				require.Nil(t, panicked)
				require.NoError(t, err)
				acquiredOnce(t, e)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newSlotEnv(t, tc.opts)
			tc.ports(e)

			release := e.log.release
			if tc.release != nil {
				release = tc.release(e)
			}
			e.slots.EXPECT().AcquireVerification(gomock.Any()).
				DoAndReturn(func(ctx context.Context) (context.Context, func(), error) {
					held, _, err := e.log.grant(ctx)

					return held, release, err
				})

			tokenOf := tc.token
			if tokenOf == nil {
				tokenOf = func(t *testing.T, e *slotEnv) string { return e.requestToken(t) }
			}
			e.token = tokenOf(t, e)

			candidate := goodPassword
			if tc.password != "" {
				candidate = tc.password
			}

			var (
				res      passwordreset.Result
				err      error
				panicked any
			)
			func() {
				defer func() { panicked = recover() }()

				res, err = e.r.Redeem(t.Context(), e.token, candidate, e.withSlots()...)
			}()

			tc.assert(t, e, res, err, panicked)
		})
	}
}
