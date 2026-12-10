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

// chargingAttempts is a consumer's wrapper around a lockout policy's view that
// forwards lockout.Charger, as the policy's godoc asks a wrapper to.
type chargingAttempts struct {
	policy.AttemptStore
	lockout.Charger
}

// TestNew_RefusesLockoutAttemptsWithoutCharger pins that a chain with a
// registered account-lockout policy refuses, at New, a password login whose
// attempt store offers no lockout.Charger: a bare store, or a consumer's
// wrapper around the view that does not forward it. Such a login could only
// record after the password check, which lets every guess racing at a lapse be
// checked. The view of a lockout policy the chain does not register is refused
// too: its charges are counted by a policy that judges no request. The
// registered policy's own view builds, and so does a consumer's wrapper that
// forwards the charge, and any store on a chain with no lockout policy, which
// keeps recording after the check.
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

	// with builds the chain's options with a password login, form or Basic,
	// given attempts, and registers lock in the engine when register is set.
	with := func(basic bool, attempts func(lock *lockout.Policy) policy.AttemptStore, register bool) func(*authHarness, *lockout.Policy) []httpsec.Option {
		return func(h *authHarness, lock *lockout.Policy) []httpsec.Option {
			var opts []httpsec.Option

			if basic {
				deps := h.basicAuthDeps()
				deps.Attempts = attempts(lock)
				opts = append(opts, httpsec.EnableBasicAuth(deps))
			} else {
				deps := h.formLoginDeps()
				deps.Attempts = attempts(lock)
				opts = append(opts, httpsec.EnableFormLogin(deps))
			}

			if register {
				opts = append(opts, httpsec.WithPolicyEngine(must.Must(policy.NewEngine(lock))))
			}

			return opts
		}
	}
	formWith := func(attempts func(lock *lockout.Policy) policy.AttemptStore, register bool) func(*authHarness, *lockout.Policy) []httpsec.Option {
		return with(false, attempts, register)
	}
	basicWith := func(attempts func(lock *lockout.Policy) policy.AttemptStore, register bool) func(*authHarness, *lockout.Policy) []httpsec.Option {
		return with(true, attempts, register)
	}

	bare := func(*lockout.Policy) policy.AttemptStore { return must.Must(lockout.NewMemoryAttemptStore()) }
	view := func(lock *lockout.Policy) policy.AttemptStore { return lock.Attempts() }
	wrapped := func(lock *lockout.Policy) policy.AttemptStore {
		return unchargedAttempts{AttemptStore: lock.Attempts()}
	}
	forwarding := func(lock *lockout.Policy) policy.AttemptStore {
		return chargingAttempts{AttemptStore: lock.Attempts(), Charger: lock.Attempts().(lockout.Charger)}
	}
	// another is the view of a lockout policy the chain does not register.
	another := func(*lockout.Policy) policy.AttemptStore { return must.Must(lockout.New()).Attempts() }

	refusedAnother := func(field string) func(t *testing.T, err error) {
		return func(t *testing.T, err error) {
			t.Helper()

			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.ErrorContains(t, err, field)
			assert.ErrorContains(t, err, "not registered")
		}
	}

	cases := []testCase{
		{name: "form login with a bare store", options: formWith(bare, true), assert: refusedNaming("FormLoginDeps.Attempts")},
		{name: "Basic with a bare store", options: basicWith(bare, true), assert: refusedNaming("BasicAuthDeps.Attempts")},
		{
			name:    "form login with a wrapper that does not forward the charge",
			options: formWith(wrapped, true),
			assert:  refusedNaming("FormLoginDeps.Attempts"),
		},
		{name: "form login with the policy's view", options: formWith(view, true), assert: builds},
		{name: "Basic with the policy's view", options: basicWith(view, true), assert: builds},
		{
			name: "form login and Basic both given the view of a policy without a cap",
			options: func(h *authHarness, lock *lockout.Policy) []httpsec.Option {
				return append(formWith(view, false)(h, lock), basicWith(view, true)(h, lock)...)
			},
			assert: builds,
		},
		{name: "form login with a wrapper that forwards the charge", options: formWith(forwarding, true), assert: builds},
		{name: "Basic with a wrapper that forwards the charge", options: basicWith(forwarding, true), assert: builds},
		{
			name:    "form login with another policy's view",
			options: formWith(another, true),
			assert:  refusedAnother("FormLoginDeps.Attempts"),
		},
		{
			name:    "Basic with another policy's view",
			options: basicWith(another, true),
			assert:  refusedAnother("BasicAuthDeps.Attempts"),
		},
		{name: "a chain with no lockout policy keeps a bare store", options: formWith(bare, false), assert: builds},
		{name: "Basic on a chain with no lockout policy keeps a bare store", options: basicWith(bare, false), assert: builds},
		{
			name:    "a chain with no lockout policy keeps another policy's view",
			options: formWith(another, false),
			assert:  builds,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := httpsec.New(tc.options(newAuthHarness(t), must.Must(lockout.New()))...)
			tc.assert(t, err)
		})
	}
}
