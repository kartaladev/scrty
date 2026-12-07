package fibersec_test

import (
	"cmp"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// templateSeen is what one request looked like to the exchange the chain built.
type templateSeen struct {
	path    string
	escaped string
	reached bool
}

// templateRecorder returns an interceptor that stores what the exchange saw in
// out, then hands the request on. Fiber runs it on the server's goroutine, so
// out is atomic for the test goroutine that reads it.
func templateRecorder(out *atomic.Pointer[templateSeen]) httpsec.Interceptor {
	return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		out.Store(&templateSeen{
			path:    ex.Request.Path(),
			escaped: ex.Request.EscapedPath(),
			reached: true,
		})

		return next(ex)
	})
}

// TestTemplatePaths pins the property the endpoint template matcher depends
// on: fiber's exchange hands the chain the request's escaped path unchanged,
// Path decodes it, and the chain does not refuse these requests before
// dispatch, since none has an empty or dot segment. Each target is sent as
// written over a real connection, so neither a client nor App.Test cleans it.
func TestTemplatePaths(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		target string
		assert func(t *testing.T, seen *templateSeen, status int)
	}

	sees := func(escaped, decoded string) func(t *testing.T, seen *templateSeen, status int) {
		return func(t *testing.T, seen *templateSeen, status int) {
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

			var seen atomic.Pointer[templateSeen]

			recorder := httpsec.RegisterInterceptor(templateRecorder(&seen), httpsec.After(httpsec.OrderLogout))
			chain := newChain(t, recorder)

			app := fiber.New()
			app.Use(fibersec.Middleware(chain))
			app.All("/*", func(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) })

			// The helper reports whether a handler ran; these cases read the
			// recorder instead, so the flag is only handed through.
			var handlerRan atomic.Bool

			res := sendRawTarget(t, app, &handlerRan, http.MethodPost, tc.target, "")

			// A request the chain refused leaves the recorder empty.
			tc.assert(t, cmp.Or(seen.Load(), &templateSeen{}), res.status)
		})
	}
}
