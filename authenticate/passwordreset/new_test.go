package passwordreset_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/ratelimit"
)

// blockingNonBlocking is a sender that implements notify.NonBlocking and
// admits that it waits.
type blockingNonBlocking struct {
	*MockSender
}

func (blockingNonBlocking) NonBlocking() bool { return false }

func TestNew(t *testing.T) {
	t.Parallel()

	refused := func(t *testing.T, r *passwordreset.Resets, err error) {
		t.Helper()

		require.ErrorIs(t, err, passwordreset.ErrConfig)
		assert.Nil(t, r)
	}
	built := func(t *testing.T, r *passwordreset.Resets, err error) {
		t.Helper()

		require.NoError(t, err)
		require.NotNil(t, r)
	}

	type testCase struct {
		name   string
		deps   func(f *fixture, d *passwordreset.Deps)
		opts   func(f *fixture) []passwordreset.Option
		assert func(t *testing.T, r *passwordreset.Resets, err error)
	}

	cases := []testCase{
		{
			name: "every dependency given",
			assert: func(t *testing.T, r *passwordreset.Resets, err error) {
				built(t, r, err)
				assert.False(t, r.GrantsDecided(), "grants are undecided by default")
			},
		},
		{name: "no users", deps: func(_ *fixture, d *passwordreset.Deps) { d.Users = nil }, assert: refused},
		{
			name:   "typed-nil users",
			deps:   func(_ *fixture, d *passwordreset.Deps) { d.Users = (*MockUsers)(nil) },
			assert: refused,
		},
		{name: "no policy", deps: func(_ *fixture, d *passwordreset.Deps) { d.Policy = nil }, assert: refused},
		{name: "no token store", deps: func(_ *fixture, d *passwordreset.Deps) { d.Tokens = nil }, assert: refused},
		{name: "no sender", deps: func(_ *fixture, d *passwordreset.Deps) { d.Sender = nil }, assert: refused},
		{name: "no link origin", deps: func(_ *fixture, d *passwordreset.Deps) { d.LinkOrigin = "" }, assert: refused},
		{
			name:   "no sessions without opting out",
			deps:   func(_ *fixture, d *passwordreset.Deps) { d.Sessions = nil },
			assert: refused,
		},
		{
			name: "no sessions with WithoutSessionRevocation",
			deps: func(_ *fixture, d *passwordreset.Deps) { d.Sessions = nil },
			opts: func(*fixture) []passwordreset.Option {
				return []passwordreset.Option{passwordreset.WithoutSessionRevocation()}
			},
			assert: built,
		},
		{
			name:   "cleartext origin",
			deps:   func(_ *fixture, d *passwordreset.Deps) { d.LinkOrigin = "http://app.example" },
			assert: refused,
		},
		{
			name:   "origin with a path",
			deps:   func(_ *fixture, d *passwordreset.Deps) { d.LinkOrigin = "https://app.example/app" },
			assert: refused,
		},
		{
			name:   "origin with a fragment",
			deps:   func(_ *fixture, d *passwordreset.Deps) { d.LinkOrigin = "https://app.example#x" },
			assert: refused,
		},
		{
			name:   "relative origin",
			deps:   func(_ *fixture, d *passwordreset.Deps) { d.LinkOrigin = "app.example" },
			assert: refused,
		},
		{
			name:   "loopback cleartext origin",
			deps:   func(_ *fixture, d *passwordreset.Deps) { d.LinkOrigin = "http://localhost:8080" },
			assert: built,
		},
		{
			name:   "blocking sender",
			deps:   func(f *fixture, d *passwordreset.Deps) { d.Sender = f.sender.MockSender },
			assert: refused,
		},
		{
			name: "sender declaring it blocks",
			deps: func(f *fixture, d *passwordreset.Deps) {
				d.Sender = blockingNonBlocking{MockSender: f.sender.MockSender}
			},
			assert: refused,
		},
		{
			name: "blocking sender with WithSynchronousDelivery",
			deps: func(f *fixture, d *passwordreset.Deps) { d.Sender = f.sender.MockSender },
			opts: func(*fixture) []passwordreset.Option {
				return []passwordreset.Option{passwordreset.WithSynchronousDelivery()}
			},
			assert: built,
		},
		{name: "zero reset lifetime", opts: opt(passwordreset.WithResetLifetime(0)), assert: refused},
		{name: "negative reset lifetime", opts: opt(passwordreset.WithResetLifetime(-time.Minute)), assert: refused},
		{name: "zero invitation lifetime", opts: opt(passwordreset.WithInvitationLifetime(0)), assert: refused},
		{name: "zero issuance limit", opts: opt(passwordreset.WithIssuanceLimit(0)), assert: refused},
		{name: "zero request timeout", opts: opt(passwordreset.WithRequestTimeout(0)), assert: refused},
		{name: "negative request timeout", opts: opt(passwordreset.WithRequestTimeout(-time.Second)), assert: refused},
		{name: "consumer request timeout", opts: opt(passwordreset.WithRequestTimeout(time.Second)), assert: built},
		{name: "negative issuance limit", opts: opt(passwordreset.WithIssuanceLimit(-1)), assert: refused},
		{name: "consumer lifetimes and limit", opts: opt(
			passwordreset.WithResetLifetime(10*time.Minute),
			passwordreset.WithInvitationLifetime(24*time.Hour),
			passwordreset.WithIssuanceLimit(1),
		), assert: built},
		{name: "relative page path", opts: opt(passwordreset.WithPagePath("reset")), assert: refused},
		{name: "empty page path", opts: opt(passwordreset.WithPagePath("")), assert: refused},
		{name: "protocol-relative page path", opts: opt(passwordreset.WithPagePath("//evil.example/x")), assert: refused},
		{name: "backslash page path", opts: opt(passwordreset.WithPagePath(`/\evil.example`)), assert: refused},
		{name: "page path with a fragment", opts: opt(passwordreset.WithPagePath("/reset#x")), assert: refused},
		{name: "page path with a space", opts: opt(passwordreset.WithPagePath("/re set")), assert: refused},
		{name: "consumer page path", opts: opt(passwordreset.WithPagePath("/auth/forgot/confirm")), assert: built},
		{name: "nil grant revoker", opts: opt(passwordreset.WithGrantRevoker(nil)), assert: refused},
		{
			name: "both grant decisions",
			opts: func(f *fixture) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithGrantRevoker(f.grants), passwordreset.WithoutGrantRevocation(),
				}
			},
			assert: refused,
		},
		{
			name: "grant revoker decides",
			opts: func(f *fixture) []passwordreset.Option {
				return []passwordreset.Option{passwordreset.WithGrantRevoker(f.grants)}
			},
			assert: func(t *testing.T, r *passwordreset.Resets, err error) {
				built(t, r, err)
				assert.True(t, r.GrantsDecided())
			},
		},
		{
			name: "keeping grants decides",
			opts: opt(passwordreset.WithoutGrantRevocation()),
			assert: func(t *testing.T, r *passwordreset.Resets, err error) {
				built(t, r, err)
				assert.True(t, r.GrantsDecided())
			},
		},
		{name: "nil reset renderer", opts: opt(passwordreset.WithResetRenderer(nil)), assert: refused},
		{name: "nil invitation renderer", opts: opt(passwordreset.WithInvitationRenderer(nil)), assert: refused},
		{name: "nil notice renderer", opts: opt(passwordreset.WithChangedNoticeRenderer(nil)), assert: refused},
		{
			name:   "nil email-change notice renderer",
			opts:   opt(passwordreset.WithEmailChangeNoticeRenderer(nil)),
			assert: refused,
		},
		{name: "nil logger", opts: opt(passwordreset.WithLogger(nil)), assert: refused},
		{name: "nil clock", opts: opt(passwordreset.WithClock(nil)), assert: refused},
		{name: "typed-nil clock", opts: opt(passwordreset.WithClock((*nilClock)(nil))), assert: refused},
		{name: "zero email-change cool-down", opts: opt(passwordreset.WithEmailChangeCooldown(0)), assert: refused},
		{
			name:   "negative email-change cool-down",
			opts:   opt(passwordreset.WithEmailChangeCooldown(-time.Hour)),
			assert: refused,
		},
		{
			name:   "cool-down given and turned off",
			opts:   opt(passwordreset.WithEmailChangeCooldown(time.Hour), passwordreset.WithoutEmailChangeCooldown()),
			assert: refused,
		},
		{
			name:   "cool-down turned off and given",
			opts:   opt(passwordreset.WithoutEmailChangeCooldown(), passwordreset.WithEmailChangeCooldown(time.Hour)),
			assert: refused,
		},
		{
			name:   "consumer email-change cool-down",
			opts:   opt(passwordreset.WithEmailChangeCooldown(72 * time.Hour)),
			assert: built,
		},
		{
			name:   "email-change cool-down turned off",
			opts:   opt(passwordreset.WithoutEmailChangeCooldown()),
			assert: built,
		},
		{
			name:   "nil actor budget charger",
			opts:   opt(passwordreset.WithTriggerActorLimit(nil, time.Hour)),
			assert: refused,
		},
		{
			name:   "typed-nil actor budget charger",
			opts:   opt(passwordreset.WithTriggerActorLimit((*MockCharger)(nil), time.Hour)),
			assert: refused,
		},
		{
			name: "actor budget window below a second",
			opts: func(f *fixture) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(NewMockCharger(f.ctrl), time.Second-time.Nanosecond),
				}
			},
			assert: refused,
		},
		{
			name:   "nil target budget charger",
			opts:   opt(passwordreset.WithTriggerTargetLimit(nil, time.Hour)),
			assert: refused,
		},
		{
			name:   "typed-nil target budget charger",
			opts:   opt(passwordreset.WithTriggerTargetLimit((*MockCharger)(nil), time.Hour)),
			assert: refused,
		},
		{
			name: "memory limiter budgets with the window they were given",
			opts: func(f *fixture) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(policyLimiter(f, 10, 2*time.Hour), 2*time.Hour),
					passwordreset.WithTriggerTargetLimit(policyLimiter(f, 2, 30*time.Minute), 30*time.Minute),
				}
			},
			assert: built,
		},
		{
			name: "actor limiter reporting another window than the one given",
			opts: func(f *fixture) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(policyLimiter(f, 10, time.Hour), 2*time.Hour),
				}
			},
			assert: refused,
		},
		{
			name: "target limiter reporting another window than the one given",
			opts: func(f *fixture) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithTriggerTargetLimit(policyLimiter(f, 3, time.Hour), time.Minute),
				}
			},
			assert: refused,
		},
		{
			name: "target budget window of zero",
			opts: func(f *fixture) []passwordreset.Option {
				return []passwordreset.Option{passwordreset.WithTriggerTargetLimit(NewMockCharger(f.ctrl), 0)}
			},
			assert: refused,
		},
		{
			name: "consumer budgets with a window of one second",
			opts: func(f *fixture) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(NewMockCharger(f.ctrl), time.Second),
					passwordreset.WithTriggerTargetLimit(NewMockCharger(f.ctrl), time.Second),
				}
			},
			assert: built,
		},
		{
			name: "nil check and nil option are ignored",
			opts: func(*fixture) []passwordreset.Option {
				return []passwordreset.Option{nil, passwordreset.WithChecks(nil)}
			},
			assert: built,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			deps := f.deps()
			if tc.deps != nil {
				tc.deps(f, &deps)
			}

			var opts []passwordreset.Option
			if tc.opts != nil {
				opts = tc.opts(f)
			}

			r, err := passwordreset.New(deps, opts...)
			tc.assert(t, r, err)
		})
	}
}

// opt returns the given options, for a table row that needs no fixture.
func opt(opts ...passwordreset.Option) func(*fixture) []passwordreset.Option {
	return func(*fixture) []passwordreset.Option { return opts }
}

// nilClock is a clock type whose nil pointer is a typed-nil clock.Clock.
type nilClock struct{}

func (*nilClock) Now() time.Time { return time.Time{} }

var (
	_ clock.Clock         = (*nilClock)(nil)
	_ notify.Sender       = blockingNonBlocking{}
	_ identity.UserLoader = (*MockUsers)(nil)
)

// policyLimiter returns an in-memory limiter of limit per window, which
// reports that policy.
func policyLimiter(f *fixture, limit int, window time.Duration) *ratelimit.MemoryLimiter {
	l, err := ratelimit.NewMemoryLimiter(limit, window, ratelimit.WithMemoryLimiterClock(f.clock))
	if err != nil {
		panic(err) // the arguments are constants of the table
	}

	return l
}
