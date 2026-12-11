package httpsec_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

// TestCORS_AllowedMethodsInBrowserSpelling pins that AllowedMethods is read in
// the spelling a browser sends. Fetch upper-cases DELETE, GET, HEAD, OPTIONS,
// POST and PUT in any spelling before it asks, so a policy listing "put" would
// never allow the PUT a page asks for: that wiring mistake is refused at New.
// Every other method is sent as written and compared case-sensitively, so
// "patch" is kept and allows only "patch".
func TestCORS_AllowedMethodsInBrowserSpelling(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		methods []string
		assert  func(t *testing.T, chain *httpsec.Chain, err error)
	}

	refused := func(spelling, upper string) func(t *testing.T, _ *httpsec.Chain, err error) {
		return func(t *testing.T, _ *httpsec.Chain, err error) {
			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.ErrorContains(t, err, "AllowedMethods")
			assert.ErrorContains(t, err, `"`+spelling+`"`)
			assert.ErrorContains(t, err, upper)
		}
	}

	// allows requires a preflight asking for method to be answered with the
	// policy's methods, and one asking for each of denied to be answered bare.
	allows := func(method string, denied ...string) func(t *testing.T, chain *httpsec.Chain, err error) {
		return func(t *testing.T, chain *httpsec.Chain, err error) {
			require.NoError(t, err)

			run := serveCORS(t, chain, preflightFor(t, method))
			assert.Equal(t, allowedOrigin, run.rec.Header().Get("Access-Control-Allow-Origin"),
				"a preflight for %q is allowed", method)

			for _, m := range denied {
				run := serveCORS(t, chain, preflightFor(t, m))
				assert.Empty(t, run.rec.Header().Get("Access-Control-Allow-Origin"),
					"a preflight for %q is not allowed", m)
			}
		}
	}

	cases := []testCase{
		{name: "put", methods: []string{"put"}, assert: refused("put", "PUT")},
		{name: "Delete", methods: []string{"GET", "Delete"}, assert: refused("Delete", "DELETE")},
		{name: "get", methods: []string{"get"}, assert: refused("get", "GET")},
		{name: "hEAD", methods: []string{"hEAD"}, assert: refused("hEAD", "HEAD")},
		{name: "options", methods: []string{"options"}, assert: refused("options", "OPTIONS")},
		{name: "Post", methods: []string{"Post"}, assert: refused("Post", "POST")},
		{name: "upper-case PUT is kept", methods: []string{"PUT"}, assert: allows("PUT", "put")},
		{name: "patch is not normalised and is kept", methods: []string{"patch"}, assert: allows("patch", "PATCH")},
		{name: "PATCH allows only PATCH", methods: []string{"PATCH"}, assert: allows("PATCH", "patch")},
		{name: "a repeated method is harmless", methods: []string{"PUT", "PUT"}, assert: allows("PUT")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New(httpsec.EnableCORS(httpsec.CORSPolicy{
				AllowedOrigins: []string{allowedOrigin},
				AllowedMethods: tc.methods,
			}))

			tc.assert(t, chain, err)
		})
	}
}

// preflightFor is a preflight from the allowed origin asking for method.
func preflightFor(t *testing.T, method string) *http.Request {
	t.Helper()

	req := corsRequest(t, http.MethodOptions, allowedOrigin)
	req.Header.Set("Access-Control-Request-Method", method)

	return req
}
