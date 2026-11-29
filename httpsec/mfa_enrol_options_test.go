package httpsec_test

import (
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store/seal"
)

// pathlessEnroller is a consumer's mfa.Enroller named name that reports it
// cannot serve the enrolment path. No path operation is expected of it.
func pathlessEnroller(t *testing.T, name string) *MockEnroller {
	t.Helper()

	m := NewMockEnroller(gomock.NewController(t))
	m.EXPECT().Name().Return(name).AnyTimes()
	m.EXPECT().Response().Return(mfa.FormField("code", 4<<10)).AnyTimes()
	m.EXPECT().Channel().Return(factor.AuthenticatorApp).AnyTimes()
	m.EXPECT().SupportsEnrolmentPath().Return(false).AnyTimes()

	return m
}

// consumerEnrolmentStore is a consumer's own enrolment store type, here over
// the in-memory store, as an application's store wraps its database.
type consumerEnrolmentStore struct{ *mfa.MemoryEnrolmentStore }

// TestEnableMFAEnrolmentConstruction pins what the enrolment path refuses to be
// built with. Each is a wiring mistake that would otherwise surface as a
// session confined to a path that cannot complete, or as a path nobody can
// reach — both far from their cause.
func TestEnableMFAEnrolmentConstruction(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// options builds the chain's options from the harness; nil means
		// the harness's own, unchanged.
		options func(t *testing.T, h *enrolHarness) []httpsec.Option

		// prepare changes the harness before the options are built.
		prepare func(t *testing.T, h *enrolHarness)

		assert func(t *testing.T, h *enrolHarness, c *httpsec.Chain, err error)
	}

	refused := func(names ...string) func(*testing.T, *enrolHarness, *httpsec.Chain, error) {
		return func(t *testing.T, _ *enrolHarness, c *httpsec.Chain, err error) {
			t.Helper()

			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.Nil(t, c)

			for _, n := range names {
				assert.ErrorContains(t, err, n, "the error names what is at fault")
			}
		}
	}

	assembles := func(t *testing.T, _ *enrolHarness, c *httpsec.Chain, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.NotNil(t, c)
	}

	// without drops the option at index i of the harness's own options: 0
	// the engine, 2 EnableMFA, 3 EnableMFAEnrolment.
	without := func(i int) func(t *testing.T, h *enrolHarness) []httpsec.Option {
		return func(t *testing.T, h *enrolHarness) []httpsec.Option {
			t.Helper()

			opts := h.options(t, nil)

			return append(opts[:i:i], opts[i+1:]...)
		}
	}

	cases := []testCase{
		{
			name:   "every default satisfied",
			assert: assembles,
		},
		{
			name: "no registered policy can raise the enrolment challenge",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				return append(without(0)(t, h), httpsec.WithPolicyEngine(engineOf(t)))
			},
			assert: refused("EnableMFAEnrolment", "ChallengeMFAEnrolment", "WithMFAEnrolmentPath"),
		},
		{
			name:    "no policy engine at all",
			options: without(0),
			assert:  refused("EnableMFAEnrolment", "ChallengeMFAEnrolment"),
		},
		{
			// The requirement policy also declares the second-factor
			// challenge, so it is replaced by one declaring only the
			// enrolment challenge: what is pinned is this option's own check.
			name: "no MFA method enabled",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				opts := without(2)(t, h)
				opts[0] = httpsec.WithPolicyEngine(engineOf(t,
					raisingDeclared{kind: policy.ChallengeMFAEnrolment, phase: policy.PerRequest}))

				return opts
			},
			assert: refused("EnableMFAEnrolment", "EnableMFA"),
		},
		{
			name: "an MFA method that cannot enrol",
			prepare: func(t *testing.T, h *enrolHarness) {
				t.Helper()

				h.method = mfaMethod(t, factor.AuthenticatorApp)
			},
			assert: refused("EnableMFAEnrolment", "mfa.Enroller"),
		},
		{
			name: "an MFA method that reports it cannot serve the path",
			prepare: func(t *testing.T, h *enrolHarness) {
				t.Helper()

				h.method = pathlessEnroller(t, "totp")
			},
			assert: refused("EnableMFAEnrolment", "SupportsEnrolmentPath", "does not support the enrolment path"),
		},
		{
			name: "a nil begin limiter",
			prepare: func(_ *testing.T, h *enrolHarness) {
				h.enrolOpts = []httpsec.EnrolmentOption{httpsec.WithEnrolmentBeginLimiter(nil)}
			},
			assert: refused("WithEnrolmentBeginLimiter"),
		},
		{
			name: "a typed-nil confirmation limiter",
			prepare: func(_ *testing.T, h *enrolHarness) {
				h.enrolOpts = []httpsec.EnrolmentOption{
					httpsec.WithEnrolmentConfirmLimiter((*ratelimit.MemoryLimiter)(nil)),
				}
			},
			assert: refused("WithEnrolmentConfirmLimiter"),
		},
		{
			name: "no sender with the defaults on",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				return append(without(3)(t, h),
					httpsec.EnableMFAEnrolment(httpsec.EnrolmentDeps{Users: h.users}))
			},
			assert: refused("EnableMFAEnrolment", "Sender"),
		},
		{
			name: "no sender with email confirmation alone off",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				return append(without(3)(t, h),
					httpsec.EnableMFAEnrolment(httpsec.EnrolmentDeps{Users: h.users},
						httpsec.WithoutEnrolmentEmailConfirmation()))
			},
			assert: refused("EnableMFAEnrolment", "Sender", "WithoutEnrolmentNotification"),
		},
		{
			name: "no sender with both email confirmation and notification off",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				return append(without(3)(t, h),
					httpsec.EnableMFAEnrolment(httpsec.EnrolmentDeps{Users: h.users},
						httpsec.WithoutEnrolmentEmailConfirmation(), httpsec.WithoutEnrolmentNotification()))
			},
			assert: assembles,
		},
		{
			name: "a synchronous sender without accepting it",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				return append(without(3)(t, h),
					httpsec.EnableMFAEnrolment(httpsec.EnrolmentDeps{Users: h.users, Sender: h.sender}))
			},
			assert: refused("EnableMFAEnrolment", "WithEnrolmentSynchronousDelivery"),
		},
		{
			name: "a synchronous sender, accepted",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				return append(without(3)(t, h),
					httpsec.EnableMFAEnrolment(httpsec.EnrolmentDeps{Users: h.users, Sender: h.sender},
						httpsec.WithEnrolmentSynchronousDelivery()))
			},
			assert: assembles,
		},
		{
			name: "a lifetime of zero",
			prepare: func(_ *testing.T, h *enrolHarness) {
				h.enrolOpts = []httpsec.EnrolmentOption{httpsec.WithEnrolmentSessionLifetime(0)}
			},
			assert: refused("WithEnrolmentSessionLifetime"),
		},
		{
			name: "a lifetime longer than the session manager's absolute timeout",
			prepare: func(_ *testing.T, h *enrolHarness) {
				h.enrolOpts = []httpsec.EnrolmentOption{
					httpsec.WithEnrolmentSessionLifetime(h.sessions.AbsoluteTimeout() + time.Minute),
				}
			},
			assert: refused("WithEnrolmentSessionLifetime", "absolute timeout"),
		},
		{
			name: "a lifetime equal to the absolute timeout",
			prepare: func(_ *testing.T, h *enrolHarness) {
				h.enrolOpts = []httpsec.EnrolmentOption{
					httpsec.WithEnrolmentSessionLifetime(h.sessions.AbsoluteTimeout()),
				}
			},
			assert: assembles,
		},
		{
			name: "no user loader",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				return append(without(3)(t, h),
					httpsec.EnableMFAEnrolment(httpsec.EnrolmentDeps{Sender: queuedSender{h.sender}}))
			},
			assert: refused("EnableMFAEnrolment", "user loader"),
		},
		{
			// Only TOTP can enrol through the path; the other method is
			// verified, and simply not offered here.
			name: "TOTP beside a method that cannot enrol",
			prepare: func(t *testing.T, h *enrolHarness) {
				t.Helper()

				h.extraMethods = []mfa.Method{emailCodeMethod(t)}
			},
			assert: assembles,
		},
		{
			name: "TOTP beside a method that reports it cannot serve the path",
			prepare: func(t *testing.T, h *enrolHarness) {
				t.Helper()

				h.extraMethods = []mfa.Method{pathlessEnroller(t, "totp-legacy")}
			},
			assert: assembles,
		},
		{
			name: "the consumer names TOTP",
			prepare: func(t *testing.T, h *enrolHarness) {
				t.Helper()

				h.extraMethods = []mfa.Method{emailCodeMethod(t)}
				h.enrolOpts = []httpsec.EnrolmentOption{httpsec.WithEnrolmentMethods("totp")}
			},
			assert: assembles,
		},
		{
			name: "the consumer names a method that cannot enrol",
			prepare: func(t *testing.T, h *enrolHarness) {
				t.Helper()

				h.extraMethods = []mfa.Method{emailCodeMethod(t)}
				h.enrolOpts = []httpsec.EnrolmentOption{httpsec.WithEnrolmentMethods("email-code")}
			},
			assert: refused("WithEnrolmentMethods", "email-code", "mfa.Enroller"),
		},
		{
			name: "the consumer names a method that reports it cannot serve the path",
			prepare: func(t *testing.T, h *enrolHarness) {
				t.Helper()

				h.extraMethods = []mfa.Method{pathlessEnroller(t, "totp-legacy")}
				h.enrolOpts = []httpsec.EnrolmentOption{httpsec.WithEnrolmentMethods("totp", "totp-legacy")}
			},
			assert: refused("WithEnrolmentMethods", "totp-legacy", "does not support the enrolment path"),
		},
		{
			name: "the consumer names a method EnableMFA was not given",
			prepare: func(_ *testing.T, h *enrolHarness) {
				h.enrolOpts = []httpsec.EnrolmentOption{httpsec.WithEnrolmentMethods("sms")}
			},
			assert: refused("WithEnrolmentMethods", "sms"),
		},
		{
			name: "the consumer names a method twice",
			prepare: func(_ *testing.T, h *enrolHarness) {
				h.enrolOpts = []httpsec.EnrolmentOption{httpsec.WithEnrolmentMethods("totp", "totp")}
			},
			assert: refused("WithEnrolmentMethods", "totp"),
		},
		{
			name: "the consumer names no method",
			prepare: func(_ *testing.T, h *enrolHarness) {
				h.enrolOpts = []httpsec.EnrolmentOption{httpsec.WithEnrolmentMethods()}
			},
			assert: refused("WithEnrolmentMethods"),
		},
		{
			name: "the path enabled twice",
			options: func(t *testing.T, h *enrolHarness) []httpsec.Option {
				t.Helper()

				return append(h.options(t, nil), httpsec.EnableMFAEnrolment(h.deps()))
			},
			assert: refused("EnableMFAEnrolment", "twice"),
		},
		{
			// The other half of the pairing is not a check of this option's:
			// the requirement policy declares the enrolment challenge, and the
			// chain's enforcer check refuses it with nothing to enforce it.
			name:    "the policy side on and no enrolment path",
			options: without(3),
			assert:  refused("ChallengeMFAEnrolment", "EnableMFAEnrolment"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newEnrolHarness(t)
			h.tokens.EXPECT().Generate(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)

			if tc.prepare != nil {
				tc.prepare(t, h)
			}

			opts := h.options(t, nil)
			if tc.options != nil {
				opts = tc.options(t, h)
			}

			c, err := httpsec.New(opts...)
			tc.assert(t, h, c, err)
		})
	}
}

// TestEnrolmentPath_OverSealedConsumerStore pins the spec scenario "Store that
// cannot record a device proof": the enrolment interceptor over TOTP whose
// store is a consumer's, sealed by seal.NewEnrolmentStore, assembles, and that
// store records the device proof (its emailed code sealed) of an enrolment the
// path then completes.
// Standalone: one end-to-end flow (assemble, begin, prove, redeem) with no varying input.
func TestEnrolmentPath_OverSealedConsumerStore(t *testing.T) {
	t.Parallel()

	h := newEnrolHarness(t)

	kr := must.Must(seal.NewKeyring(seal.WithKeyringEncryptionKey("k1", make([]byte, 32))))
	sealed, err := seal.NewEnrolmentStore(consumerEnrolmentStore{h.store}, nil,
		must.Must(seal.NewAEADCipher(kr)), seal.WithResealOnRead(false))
	require.NoError(t, err)

	h.totp, err = mfa.NewTOTP(sealed, enrolIssuer, mfa.WithClock(h.clock))
	require.NoError(t, err)
	h.method = h.totp

	o := &outbox{}
	o.accepting(h, nil)

	s := h.enrolmentOnly(t, factor.Password)
	c := h.chain(t, s) // fails the test unless the chain assembles

	emailed := h.prove(t, c, o, h.beginDoc(t, c).Secret)

	atRest, ok := h.enrolment(t)
	require.True(t, ok)
	assert.False(t, atRest.DeviceProvenAt.IsZero(), "the consumer's store recorded the device proof")
	require.NotEmpty(t, atRest.EmailCode)
	assert.NotContains(t, string(atRest.EmailCode), emailed, "the emailed code reaches the consumer's store sealed")

	out := serve(t, c, emailCodeRequest(t.Context(), emailed))
	require.NoError(t, out.err)

	assert.True(t, h.enrolled(t), "the enrolment completed through the path")
	assert.Equal(t, session.MFAPending, h.stored(t, s.ID).MFA, "the session moves on to verification")
}

// renamedTOTPMethod is a TOTP method under another name, over its own store,
// so one chain can hold two TOTP methods whose enrolments are kept apart.
type renamedTOTPMethod struct {
	*mfa.TOTP
	name string

	// store is the method's own store, for a test to read back.
	store mfa.EnrolmentStore
}

func (m renamedTOTPMethod) Name() string { return m.name }

// renamedTOTP is a TOTP method named name over store, on the harness's clock.
func renamedTOTP(t *testing.T, h *enrolHarness, name string, store mfa.EnrolmentStore) renamedTOTPMethod {
	t.Helper()

	m, err := mfa.NewTOTP(store, enrolIssuer, mfa.WithClock(h.clock))
	require.NoError(t, err)

	return renamedTOTPMethod{TOTP: m, name: name, store: store}
}

// compile-time proof that the doubles are what the path is wired to.
var (
	_ mfa.Enroller = (*MockEnroller)(nil)
	_ mfa.Enroller = (*mfa.TOTP)(nil)
	_ mfa.Enroller = renamedTOTPMethod{}
)

// TestEnrolmentSessionTTLOption pins that WithEnrolmentSessionLifetime's value is
// what a real login actually lowers an enrolment-only session's deadline to,
// not only what enrolmentInterceptor.lifetime holds in memory. EnableMFAEnrolment
// carries the option into the chain's shared enrolment lifetime
// (config.enrolmentLifetime), which the login tail reads when it marks a
// session enrolment-pending; a chain built without that wiring would silently
// keep every session on the 15-minute default regardless of the option.
//
// Each case drives a real magic-link login through a fully assembled chain,
// then loads the session the login tail saved at a later instant, moving only
// the session manager's injected clock between the two steps.
//
// Not rows of TestEnableMFAEnrolmentConstruction: its rows log in by magic link
// on a fake clock, without the enrolment harness.
func TestEnrolmentSessionTTLOption(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 9, 26, 9, 0, 0, 0, time.UTC)

	type testCase struct {
		name      string
		enrolOpts []httpsec.EnrolmentOption
		at        time.Time
		assert    func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name:      "default lifetime: no longer loads at 09:16",
			enrolOpts: nil,
			at:        start.Add(16 * time.Minute),
			assert: func(t *testing.T, err error) {
				t.Helper()
				require.ErrorIs(t, err, session.ErrExpired)
			},
		},
		{
			name:      "consumer lifetime: still loads at 09:20",
			enrolOpts: []httpsec.EnrolmentOption{httpsec.WithEnrolmentSessionLifetime(30 * time.Minute)},
			at:        start.Add(20 * time.Minute),
			assert: func(t *testing.T, err error) {
				t.Helper()
				require.NoError(t, err)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clk := clockwork.NewFakeClockAt(start)

			h := newMagicLinkHarness(t)

			store := must.Must(session.NewMemoryStore(session.WithMemoryStoreClock(clk)))
			mgr, err := session.New(
				session.WithStore(store),
				session.WithClock(clk))
			require.NoError(t, err)
			h.sessions = mgr

			enrolStore := mfa.NewMemoryEnrolmentStore()
			totp, err := mfa.NewTOTP(enrolStore, enrolIssuer, mfa.WithClock(clk))
			require.NoError(t, err)

			ctrl := gomock.NewController(t)
			lookup := NewMockMFAMethodLookup(ctrl)
			lookup.EXPECT().Name().Return("totp").AnyTimes()
			lookup.EXPECT().Enrolled(gomock.Any(), gomock.Any()).Return(false, nil).AnyTimes()
			lookup.EXPECT().Channel().Return(factor.AuthenticatorApp).AnyTimes()

			requirement, err := policy.NewMFARequirement(everyoneRequired{}, []policy.MFAMethodLookup{enrollableLookup{lookup}},
				policy.WithMFAEnrolmentPath())
			require.NoError(t, err)

			mfaTokens := newMockGenerator(ctrl)

			chain, err := httpsec.New(
				httpsec.EnableMagicLink(h.manager, h.options()...),
				httpsec.WithPolicyEngine(engineOf(t, requirement)),
				httpsec.EnableMFA([]mfa.Method{totp}, httpsec.WithMFATokens(mfaTokens)),
				httpsec.EnableMFAEnrolment(
					httpsec.EnrolmentDeps{Users: h.users, Sender: h.sender}, tc.enrolOpts...),
			)
			require.NoError(t, err)

			tok, nonce := h.link(t, chain)
			out := h.redeem(t, chain, tok, nonce)

			var ch *httpsec.ChallengeError
			require.ErrorAs(t, out.err, &ch)
			require.Equal(t, policy.ChallengeMFAEnrolment, ch.Kind)

			id, ok := h.sessionID.Load().(string)
			require.True(t, ok, "no access token was issued for the enrolment-only session")
			require.NotEmpty(t, id)

			clk.Advance(tc.at.Sub(clk.Now()))

			_, err = mgr.Load(t.Context(), id)
			tc.assert(t, err)
		})
	}
}
