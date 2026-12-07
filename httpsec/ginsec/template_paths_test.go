package ginsec_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
)

// templateSeen is what one request looked like to the exchange the chain built.
type templateSeen struct {
	path    string
	escaped string
	reached bool
}

// templateRecorder returns an interceptor that records the exchange's paths
// into out, then hands the request on.
func templateRecorder(out *templateSeen) httpsec.Interceptor {
	return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		out.path = ex.Request.Path()
		out.escaped = ex.Request.EscapedPath()
		out.reached = true

		return next(ex)
	})
}

// TestTemplatePaths pins the property the endpoint template matcher depends
// on: gin's exchange hands the chain the request's escaped path unchanged,
// Path decodes it, and the chain does not refuse these requests before
// dispatch, since none has an empty or dot segment.
func TestTemplatePaths(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		target string
		assert func(t *testing.T, seen templateSeen, status int)
	}

	sees := func(escaped, decoded string) func(t *testing.T, seen templateSeen, status int) {
		return func(t *testing.T, seen templateSeen, status int) {
			t.Helper()
			assert.Equal(t, http.StatusOK, status, "the chain refused the request")
			assert.True(t, seen.reached, "the request did not reach the chain's interceptors")
			assert.Equal(t, escaped, seen.escaped, "EscapedPath is not the path as sent")
			assert.Equal(t, decoded, seen.path, "Path is not the decoded path")
		}
	}

	cases := []testCase{
		{"plain path", "/things/42/archive", sees("/things/42/archive", "/things/42/archive")},
		{"encoded slash in the last segment", "/things/x%2Farchive",
			sees("/things/x%2Farchive", "/things/x/archive")},
		{"encoded slash inside a parameter segment", "/things/a%2Fb/archive",
			sees("/things/a%2Fb/archive", "/things/a/b/archive")},
		{"lower-case encoded slash", "/things/a%2fb/archive",
			sees("/things/a%2fb/archive", "/things/a/b/archive")},
		{"encoded space", "/things/a%20b/archive", sees("/things/a%20b/archive", "/things/a b/archive")},
		{"encoded slash after a raw quote", "/things/x\"%2Farchive",
			sees("/things/x\"%2Farchive", "/things/x\"/archive")},
		{"encoded slash after a raw UTF-8 byte", "/things/x\xc3\xa9%2Farchive",
			sees("/things/x\xc3\xa9%2Farchive", "/things/x\u00e9/archive")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var seen templateSeen

			recorder := httpsec.RegisterInterceptor(templateRecorder(&seen), httpsec.After(httpsec.OrderLogout))
			chain := newChain(t, recorder)

			e := gin.New()
			e.Use(ginsec.Middleware(chain))
			e.POST("/*path", func(c *gin.Context) { c.Status(http.StatusOK) })

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.target, nil)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)

			tc.assert(t, seen, rec.Code)
		})
	}
}
