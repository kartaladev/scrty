package httpsec_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// TestNew_RefusesLockoutAttemptsWithoutCharger pins that a chain with a
// registered account-lockout policy refuses, at New, a password login whose
// attempt store offers no lockout.Charger: a bare store, or a consumer's
// wrapper around the view that does not forward it. Such a login could only
// record after the password check, which lets every guess racing at a lapse be
// checked. The policy's own view builds, and so does any store on a chain
// with no lockout policy, which keeps recording after the check.
func TestNew_RefusesLockoutAttemptsWithoutCharger(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// options builds the chain's options over h, with lock registered
		// in its engine when the row registers one.
		options func(h *authHarness, lock *lockout.Policy) []httpsec.Option
		assert  func(t *testing.T, err error)
	}

	refusedNaming := func(field string) func(t *testing.T, err error) {
		return func(t *testing.T, err error) {
			t.Helper()

			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.ErrorContains(t, err, field)
			assert.ErrorContains(t, err, "lockout.Charger")
		}
	}
	builds := func(t *testing.T, err error) {
		t.Helper()

		require.NoError(t, err)
	}

	formWith := func(attempts func(lock *lockout.Policy) policy.AttemptStore, register bool) func(*authHarness, *lockout.Policy) []httpsec.Option {
		return func(h *authHarness, lock *lockout.Policy) []httpsec.Option {
			deps := h.formLoginDeps()
			deps.Attempts = attempts(lock)

			opts := []httpsec.Option{httpsec.EnableFormLogin(deps)}
			if register {
				opts = append(opts, httpsec.WithPolicyEngine(must.Must(policy.NewEngine(lock))))
			}

			return opts
		}
	}

	bare := func(*lockout.Policy) policy.AttemptStore { return must.Must(lockout.NewMemoryAttemptStore()) }
	view := func(lock *lockout.Policy) policy.AttemptStore { return lock.Attempts() }
	wrapped := func(lock *lockout.Policy) policy.AttemptStore {
		return unchargedAttempts{AttemptStore: lock.Attempts()}
	}

	cases := []testCase{
		{name: "form login with a bare store", options: formWith(bare, true), assert: refusedNaming("FormLoginDeps.Attempts")},
		{
			name: "Basic with a bare store",
			options: func(h *authHarness, lock *lockout.Policy) []httpsec.Option {
				deps := h.basicAuthDeps()
				deps.Attempts = must.Must(lockout.NewMemoryAttemptStore())

				return []httpsec.Option{
					httpsec.EnableBasicAuth(deps), httpsec.WithPolicyEngine(must.Must(policy.NewEngine(lock))),
				}
			},
			assert: refusedNaming("BasicAuthDeps.Attempts"),
		},
		{
			name:    "form login with a wrapper that does not forward the charge",
			options: formWith(wrapped, true),
			assert:  refusedNaming("FormLoginDeps.Attempts"),
		},
		{name: "form login with the policy's view", options: formWith(view, true), assert: builds},
		{name: "a chain with no lockout policy keeps a bare store", options: formWith(bare, false), assert: builds},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := httpsec.New(tc.options(newAuthHarness(t), must.Must(lockout.New()))...)
			tc.assert(t, err)
		})
	}
}
