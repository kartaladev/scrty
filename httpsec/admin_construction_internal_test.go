package httpsec

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/ratelimit"
)

// TestExemptionMeetsTemplate pins how a CSRF exemption is judged against an
// administration path: segment by segment, each literal as it decodes, since
// the fixed routes match the decoded path, and the router a consumer puts
// behind the chain may decode as well. A literal that does not decode cannot be
// judged, and is an error rather than a guess either way. WithCSRFExemption
// already refuses such a literal, so the error is reached only by an
// exemption built inside the package.
func TestExemptionMeetsTemplate(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		e      csrfExemption
		path   string
		assert func(t *testing.T, meets bool, err error)
	}

	meets := func(t *testing.T, got bool, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.True(t, got)
	}

	misses := func(t *testing.T, got bool, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.False(t, got)
	}

	exact := func(pattern string) csrfExemption {
		e, err := parseCSRFExemption(http.MethodPost, pattern)
		require.NoError(t, err)

		return e
	}

	cases := []testCase{
		{name: "the plain spelling", e: exact("/admin/users"), path: "/admin/users", assert: meets},
		{name: "an escaped letter", e: exact("/admin/%75sers"), path: "/admin/users", assert: meets},
		{name: "an escaped letter in upper-case hex", e: exact("/a%64%6Din/users"), path: "/admin/users", assert: meets},
		{name: "an escaped prefix before a wildcard", e: exact("/%61dmin/*"), path: "/admin/users", assert: meets},
		{name: "an escaped literal against a parameter", e: exact("/admin/users/%34%32"), path: "/admin/users/{id}", assert: meets},
		{name: "an escaped star is a literal, not a wildcard", e: exact("/admin/%2A"), path: "/admin/users", assert: misses},
		{name: "an escaped star against a parameter", e: exact("/admin/users/%2A"), path: "/admin/users/{id}", assert: meets},
		{name: "another case", e: exact("/ADMIN/users"), path: "/admin/users", assert: misses},
		{name: "decoded once only", e: exact("/admin/%2575sers"), path: "/admin/users", assert: misses},
		{name: "another shape", e: exact("/admin/%75sers/x"), path: "/admin/users", assert: misses},
		{name: "an empty last segment against a parameter", e: exact("/admin/users/"), path: "/admin/users/{id}", assert: misses},
		{
			name: "a literal that does not decode",
			e:    csrfExemption{method: http.MethodPost, pattern: "/admin/%zz"},
			path: "/admin/users",
			assert: func(t *testing.T, got bool, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrConfig)
				assert.ErrorContains(t, err, "/admin/%zz")
				assert.False(t, got)
			},
		},
		{
			name: "a literal that does not decode beside a wildcard",
			e:    csrfExemption{method: http.MethodPost, pattern: "/%zz/*", segments: []string{"%zz", csrfWildcard}},
			path: "/admin/users",
			assert: func(t *testing.T, _ bool, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrConfig)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := exemptionMeetsTemplate(tc.e, tc.path)
			tc.assert(t, got, err)
		})
	}
}

// TestCheckListBudget_WrapsLimiterError pins that the default listing budget's
// construction error stays matchable: the refusal is ErrConfig, and the
// limiter's own error is still in the chain. The default limiter fails only on
// a clock WithClock already refuses, so the config is built here directly.
func TestCheckListBudget_WrapsLimiterError(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		clock  clock.Clock
		assert func(t *testing.T, a *adminFeature, err error)
	}

	cases := []testCase{
		{
			name:  "a clock settles the default limiter",
			clock: clock.System(),
			assert: func(t *testing.T, a *adminFeature, err error) {
				t.Helper()

				require.NoError(t, err)
				assert.NotNil(t, a.list)
			},
		},
		{
			name: "a limiter that cannot be built is ErrConfig wrapping its cause",
			assert: func(t *testing.T, a *adminFeature, err error) {
				t.Helper()

				require.ErrorIs(t, err, ErrConfig)
				require.ErrorIs(t, err, ratelimit.ErrConfig)
				assert.Nil(t, a.list)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := &adminFeature{cfg: newAdminConfig()}
			err := a.checkListBudget(&config{clock: tc.clock})
			tc.assert(t, a, err)
		})
	}
}
