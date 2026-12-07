package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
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
// on: the net/http exchange hands the chain the request's escaped path
// unchanged, Path decodes it, and the chain does not refuse these requests
// before dispatch, since none has an empty or dot segment.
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
		{"encoded slash in the last segment", "/things/x%2Farchive", sees("/things/x%2Farchive", "/things/x/archive")},
		{"encoded slash inside a parameter segment", "/things/a%2Fb/archive", sees("/things/a%2Fb/archive", "/things/a/b/archive")},
		{"lower-case encoded slash", "/things/a%2fb/archive", sees("/things/a%2fb/archive", "/things/a/b/archive")},
		{"encoded space", "/things/a%20b/archive", sees("/things/a%20b/archive", "/things/a b/archive")},
		{"encoded slash after a raw quote", "/things/x\"%2Farchive", sees("/things/x\"%2Farchive", "/things/x\"/archive")},
		{"encoded slash after a raw UTF-8 byte", "/things/x\xc3\xa9%2Farchive",
			sees("/things/x\xc3\xa9%2Farchive", "/things/x\u00e9/archive")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var seen templateSeen

			chain, err := httpsec.New(httpsec.RegisterInterceptor(templateRecorder(&seen), httpsec.After(httpsec.OrderLogout)))
			require.NoError(t, err)

			handler := chain.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.target, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			tc.assert(t, seen, rec.Code)
		})
	}
}

// TestNetHTTPEscapedPath pins where the net/http adapter takes the escaped
// path from: the request-target as sent, which net/http keeps in RequestURI,
// so a path whose URL.RawPath net/http dropped still keeps its spelling. A
// request built by a client, with no RequestURI, or a target that is neither
// origin- nor absolute-form, falls back to URL.EscapedPath.
func TestNetHTTPEscapedPath(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(t *testing.T) *http.Request
		assert func(t *testing.T, escaped string)
	}

	// served parses target the way the server does, RequestURI included.
	served := func(target string) func(t *testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			t.Helper()

			return httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil)
		}
	}

	// withRequestURI builds a request for url, then sets RequestURI as a
	// server that read uri would.
	withRequestURI := func(url, uri string) func(t *testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			t.Helper()

			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, nil)
			require.NoError(t, err)

			r.RequestURI = uri

			return r
		}
	}

	// stripped serves target through http.StripPrefix, which rewrites
	// URL.Path and URL.RawPath but leaves RequestURI as sent.
	stripped := func(prefix, target string) func(t *testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			t.Helper()

			var got *http.Request

			http.StripPrefix(prefix, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r
			})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil))
			require.NotNil(t, got, "StripPrefix did not hand the request on")

			return got
		}
	}

	// rewritten serves target through a handler that puts prefix in front of
	// URL.Path, the way a mounting router might, dropping RawPath.
	rewritten := func(target, prefix string) func(t *testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			t.Helper()

			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil)
			r.URL.Path = prefix + r.URL.Path
			r.URL.RawPath = ""

			return r
		}
	}

	// rewrite serves target through a handler that sets URL.Path and
	// URL.RawPath to path and raw.
	rewrite := func(target, path, raw string) func(t *testing.T) *http.Request {
		return func(t *testing.T) *http.Request {
			t.Helper()

			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil)
			r.URL.Path = path
			r.URL.RawPath = raw

			return r
		}
	}

	is := func(want string) func(t *testing.T, escaped string) {
		return func(t *testing.T, escaped string) {
			t.Helper()
			assert.Equal(t, want, escaped)
		}
	}

	cases := []testCase{
		{"plain path", served("/things/42/archive"), is("/things/42/archive")},
		{"query is not part of the path", served("/things/x%2Farchive?a=%2F&b"), is("/things/x%2Farchive")},
		{"empty query", served("/things/42/archive?"), is("/things/42/archive")},
		{"raw quote keeps its encoded slash", served("/things/x\"%2Farchive?q=1"), is("/things/x\"%2Farchive")},
		{"raw UTF-8 byte keeps its encoded slash", served("/things/x\xc3\xa9%2Farchive"),
			is("/things/x\xc3\xa9%2Farchive")},
		{"absolute-form target", served("http://example.com/things/x\"%2Farchive?q=1"), is("/things/x\"%2Farchive")},
		// net/http leaves URL.Path empty for these, so the escaped path is
		// empty too rather than a "/" that Path would not decode to.
		{"absolute-form target with no path falls back", served("http://example.com"), is("")},
		{"absolute-form target with only a query falls back", served("http://example.com?q=1"), is("")},
		{"path rewritten in front of the chain", stripped("/api", "/api/things/x%2Farchive"), is("/things/x%2Farchive")},
		{"path rewritten in front of the chain, raw quote", stripped("/api", "/api/things/x\"%2Farchive"),
			is("/things/x\"%2Farchive")},
		{"path rewritten in front of the chain, raw UTF-8 byte", stripped("/api", "/api/things/x\xc3\xa9%2Farchive"),
			is("/things/x\xc3\xa9%2Farchive")},
		{"path rewritten in front of the chain, plain path", stripped("/api", "/api/things/42/archive"),
			is("/things/42/archive")},
		{"path rewritten in front of the chain, longer prefix", stripped("/a/b/c", "/a/b/c/things/x\"%2Farchive"),
			is("/things/x\"%2Farchive")},
		// A suffix repeating the stripped prefix is matched as a whole.
		{"stripped prefix repeated in the rest of the path", stripped("/api", "/api/api/x\"%2Fy"),
			is("/api/x\"%2Fy")},
		{"query is not part of the stripped path", stripped("/api", "/api/things/x\"%2Farchive?q=%2F"),
			is("/things/x\"%2Farchive")},
		// StripPrefix trims RawPath too, so a rewritten path with no leading
		// slash still keeps its spelling; with RawPath dropped there is no
		// suffix as sent that starts at a slash, and it falls back.
		{"prefix stripped with its trailing slash", stripped("/api/", "/api/things/x\"%2Farchive"),
			is("things/x\"%2Farchive")},
		{"prefix stripped with its trailing slash dropping RawPath falls back",
			rewrite("/api/things/x\"%2Farchive", "things/x\"/archive", ""), is("things/x%22/archive")},
		{"whole path stripped falls back", stripped("/api", "/api"), is("")},
		{"path rewritten other than by stripping a prefix falls back",
			rewritten("/things/x\"%2Farchive", "/v1"), is("/v1/things/x%22/archive")},
		{"path replaced in front of the chain falls back",
			rewrite("/things/x\"%2Farchive", "/other/y", ""), is("/other/y")},
		// A handler that rewrites the URL other than by stripping a prefix,
		// and keeps RawPath consistent, has its RawPath read as sent.
		{"path rewritten keeping a RawPath that decodes to it",
			rewrite("/things/x\"%2Farchive", "/v1/things/x\"/archive", "/v1/things/x\"%2Farchive"),
			is("/v1/things/x\"%2Farchive")},
		{"path rewritten keeping a raw UTF-8 RawPath that decodes to it",
			rewrite("/T/x\xc3\xa9%2Fa", "/t/x\xc3\xa9/a", "/t/x\xc3\xa9%2Fa"), is("/t/x\xc3\xa9%2Fa")},
		{"stale RawPath that does not decode to the rewritten path is ignored",
			rewrite("/things/x\"%2Farchive", "/other/y", "/things/x\"%2Farchive"), is("/other/y")},
		// The request-target is the path as sent only while the URL is
		// untouched: a handler that changes URL.RawPath alone is obeyed.
		{"RawPath cleared in front of the chain makes the encoded slash a separator",
			rewrite("/things/x%2Farchive", "/things/x/archive", ""), is("/things/x/archive")},
		{"RawPath set in front of the chain keeps the encoded slash",
			rewrite("/things/x/archive", "/things/x/archive", "/things/x%2Farchive"), is("/things/x%2Farchive")},
		{"RawPath cleared in front of the chain, plain path", rewrite("/things/42", "/things/42", ""), is("/things/42")},
		{"RawPath added encoding in front of the chain", rewrite("/ab", "/ab", "/%61b"), is("/%61b")},
		{"malformed RawPath is ignored", rewrite("/x", "/b", "/%zz"), is("/b")},
		// A prefix stripped from URL.Path alone, with RawPath dropped, has its
		// suffix as sent recovered from the request-target.
		{"prefix stripped dropping RawPath, raw quote",
			rewrite("/api/things/x\"%2Farchive", "/things/x\"/archive", ""), is("/things/x\"%2Farchive")},
		{"prefix stripped dropping RawPath, raw UTF-8 byte",
			rewrite("/api/things/x\xc3\xa9%2Farchive", "/things/x\xc3\xa9/archive", ""),
			is("/things/x\xc3\xa9%2Farchive")},
		{"prefix stripped dropping RawPath, encoded prefix",
			rewrite("/%61pi/things/x\"%2Farchive", "/things/x\"/archive", ""), is("/things/x\"%2Farchive")},
		{"prefix stripped dropping RawPath, encoded slash in the prefix is not a boundary",
			rewrite("/a%2Fthings/x\"%2Fy", "/things/x\"/y", ""), is("/things/x%22/y")},
		{"malformed escape in the target falls back", withRequestURI("http://example.com/a%25zz", "/a%zz"),
			is("/a%25zz")},
		{"truncated escape in the target falls back", withRequestURI("http://example.com/a%252", "/a%2"),
			is("/a%252")},
		{"asterisk falls back", withRequestURI("http://example.com/x%2Fy", "*"), is("/x%2Fy")},
		{"client-built request falls back", withRequestURI("http://example.com/things/x%2Farchive", ""),
			is("/things/x%2Farchive")},
		{"authority-form falls back", withRequestURI("http://example.com/a", "example.com:443"), is("/a")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, httpsec.NewHTTPRequest(tc.build(t)).EscapedPath())
		})
	}
}

// TestNetHTTPEscapedPathAllocatesNothing pins that taking the path from the
// request-target costs nothing on a request the server parsed.
func TestNetHTTPEscapedPathAllocatesNothing(t *testing.T) {
	for _, target := range []string{"/things/42/archive", "/things/a%20b/archive?q=1", "/things/x\"%2Farchive",
		"/things/x%2Farchive", "/things/x\xc3\xa9/archive", "/things/x\xc3\xa9%2Farchive", "/", "/a%2fb"} {
		req := httpsec.NewHTTPRequest(httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil))

		allocs := testing.AllocsPerRun(100, func() { _ = req.EscapedPath() })
		assert.Zero(t, allocs, "EscapedPath allocated on %q", target)
	}

	// Recovering the suffix of a path a handler in front of the chain
	// stripped costs nothing either.
	for _, target := range []string{"/api/things/42/archive", "/api/things/x\"%2Farchive", "/api/things/x\xc3\xa9%2Fa"} {
		var got *http.Request

		http.StripPrefix("/api", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got = r
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil))
		require.NotNil(t, got, "StripPrefix did not hand %q on", target)

		req := httpsec.NewHTTPRequest(got)

		allocs := testing.AllocsPerRun(100, func() { _ = req.EscapedPath() })
		assert.Zero(t, allocs, "EscapedPath allocated on %q behind StripPrefix", target)
	}

	// So does recovering it when the handler dropped RawPath.
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/things/x\"%2Farchive", nil)
	r.URL.Path, r.URL.RawPath = "/things/x\"/archive", ""

	req := httpsec.NewHTTPRequest(r)

	allocs := testing.AllocsPerRun(100, func() { _ = req.EscapedPath() })
	assert.Zero(t, allocs, "EscapedPath allocated recovering a suffix with RawPath dropped")
}
