package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

// TestCSPDirective_ConsumerSliceChangedAfterNewDoesNotChangeThePolicy pins
// that a policy keeps its own copy of the sources it was given. A slice the
// consumer passed with "..." and changed afterwards would otherwise change the
// policy after construction checked it: lifting frame-ancestors past the
// framing check, or smuggling a second directive past the separator check.
func TestCSPDirective_ConsumerSliceChangedAfterNewDoesNotChangeThePolicy(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// sources is the consumer's slice: build makes the policy from it,
		// and change edits it after New.
		sources []string
		build   func(sources []string) httpsec.CSPPolicy
		change  func(sources []string)
		assert  func(t *testing.T, csp string)
	}

	frameAncestors := func(sources []string) httpsec.CSPPolicy {
		return httpsec.StrictCSP(httpsec.CSPDirective("frame-ancestors", sources...))
	}

	cases := []testCase{
		{
			name:    "frame-ancestors widened after New",
			sources: []string{"'none'"},
			build:   frameAncestors,
			change:  func(sources []string) { sources[0] = "*" },
			assert: func(t *testing.T, csp string) {
				assert.Contains(t, csp, "frame-ancestors 'none'")
				assert.NotContains(t, csp, "frame-ancestors *")
			},
		},
		{
			name:    "a second directive smuggled through a source after New",
			sources: []string{"'none'"},
			build:   frameAncestors,
			change:  func(sources []string) { sources[0] = "'none'; script-src *" },
			assert: func(t *testing.T, csp string) {
				assert.NotContains(t, csp, "script-src *")
				assert.Equal(t, 1, strings.Count(csp, "script-src"))
			},
		},
		{
			name:    "a newline smuggled through a source after New",
			sources: []string{"'none'"},
			build:   frameAncestors,
			change:  func(sources []string) { sources[0] = "'none'\r\nX-Injected: 1" },
			assert: func(t *testing.T, csp string) {
				assert.NotContains(t, csp, "X-Injected")
			},
		},
		{
			name:    "a policy built With another does not share its sources",
			sources: []string{"'self'"},
			build: func(sources []string) httpsec.CSPPolicy {
				base := httpsec.StrictCSP(httpsec.CSPDirective("img-src", sources...))

				// A derived policy, whose later edits must not reach base.
				_ = base.With(httpsec.CSPDirective("img-src", "https://evil.example"))

				return base
			},
			change: func(sources []string) { sources[0] = "https://evil.example" },
			assert: func(t *testing.T, csp string) {
				assert.Contains(t, csp, "img-src 'self'")
				assert.NotContains(t, csp, "evil.example")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sources := tc.sources
			policy := tc.build(sources)

			chain, err := httpsec.New(httpsec.EnableSecurityHeaders(httpsec.WithCSP(policy)))
			require.NoError(t, err)

			tc.change(sources)

			rec := httptest.NewRecorder()
			chain.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(rec, getRequest(t, "/"))

			tc.assert(t, rec.Header().Get("Content-Security-Policy"))
		})
	}
}
