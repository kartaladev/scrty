package httpsec_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

func TestHTTPRequest(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(t *testing.T) *http.Request
		assert func(t *testing.T, r httpsec.Request)
	}

	cases := []testCase{
		{
			name: "method, path, header and query",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/sign-in/password?next=/home", nil)
				req.Header.Set("Authorization", "Bearer abc")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, http.MethodPost, r.Method())
				assert.Equal(t, "/sign-in/password", r.Path())
				assert.Equal(t, "Bearer abc", r.Header("Authorization"))
				assert.Equal(t, "/home", r.Query("next"))
			},
		},
		{
			name: "every value of a repeated query parameter, in order",
			build: func(t *testing.T) *http.Request {
				return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/cb?state=a&code=c&state=b", nil)
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, []string{"a", "b"}, r.QueryValues("state"))
				assert.Equal(t, []string{"c"}, r.QueryValues("code"))
				assert.Nil(t, r.QueryValues("error"), "an absent parameter has no values")
			},
		},
		{
			name: "the raw query is as sent, a pair Go cannot parse included",
			build: func(t *testing.T) *http.Request {
				return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/cb?client%5Fsecret=%zz;a=1&b=%41", nil)
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "client%5Fsecret=%zz;a=1&b=%41", r.RawQuery())
			},
		},
		{
			name: "no query is an empty raw query",
			build: func(t *testing.T) *http.Request {
				return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/cb", nil)
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Empty(t, r.RawQuery())
			},
		},
		{
			name: "a present cookie is reported present",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.AddCookie(&http.Cookie{
					Name: "sid", Value: "abc",
					HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
				})
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				v, ok := r.Cookie("sid")
				assert.True(t, ok)
				assert.Equal(t, "abc", v)
			},
		},
		{
			name: "absent cookie is reported absent, not empty",
			build: func(t *testing.T) *http.Request {
				return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			},
			assert: func(t *testing.T, r httpsec.Request) {
				v, ok := r.Cookie("sid")
				assert.False(t, ok)
				assert.Empty(t, v)
			},
		},
		{
			name: "form value",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpsec.DefaultLoginPath,
					strings.NewReader("username=alice&password=s3cret"))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "alice", r.FormValue("username"))
			},
		},
		{
			// The posted form wins over the same field in the query, on every
			// adapter the library provides.
			name: "a URL-encoded posted field wins over the same field in the query",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/sign-in/password?x=query",
					strings.NewReader("x=body"))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "body", r.FormValue("x"))
			},
		},
		{
			// net/http's own FormValue appends the posted form's values after the
			// query's, so this is the row that would catch a regression back to
			// that order for a multipart body.
			name: "a multipart posted field wins over the same field in the query",
			build: func(t *testing.T) *http.Request {
				body, contentType := multipartField(t, "x", "body")
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/sign-in/password?x=query",
					strings.NewReader(body))
				req.Header.Set("Content-Type", contentType)
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "body", r.FormValue("x"))
			},
		},
		{
			name: "a field only in the query is read",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/sign-in/password?x=query", nil)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "query", r.FormValue("x"))
			},
		},
		{
			// A posted field present with an empty value still counts as present,
			// so it must answer the same as fiber's own FormValue, which returns
			// the empty posted value rather than falling through to the query.
			name: "an empty posted value still wins over a non-empty query value, matching fiber",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/sign-in/password?x=query",
					strings.NewReader("x="))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Empty(t, r.FormValue("x"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, httpsec.NewHTTPRequest(tc.build(t)))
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
			})).ServeHTTP(
				httptest.NewRecorder(),
				httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil),
			)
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
		{"path rewritten in front of the chain", stripped("/api", "/api/things/x%2Farchive"),
			is("/things/x%2Farchive")},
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
		{"RawPath cleared in front of the chain, plain path", rewrite("/things/42", "/things/42", ""),
			is("/things/42")},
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
	stripped := []string{"/api/things/42/archive", "/api/things/x\"%2Farchive", "/api/things/x\xc3\xa9%2Fa"}
	for _, target := range stripped {
		var got *http.Request

		http.StripPrefix("/api", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got = r
		})).ServeHTTP(
			httptest.NewRecorder(),
			httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil),
		)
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

// TestHTTPRequestFormValueBodyOrder pins that FormValue and Body see the same
// bytes whichever runs first, and that a GET carrying a body still answers
// from the query alone, on either order.
func TestHTTPRequestFormValueBodyOrder(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(t *testing.T) *http.Request
		assert func(t *testing.T, r httpsec.Request)
	}

	cases := []testCase{
		{
			name: "Body after FormValue still reads the full posted body",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpsec.DefaultLoginPath,
					strings.NewReader("x=body"))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "body", r.FormValue("x"))

				body, err := r.Body(64 << 10)
				require.NoError(t, err)
				assert.Equal(t, "x=body", string(body))
			},
		},
		{
			name: "FormValue after Body still reads the posted field",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpsec.DefaultLoginPath,
					strings.NewReader("x=body"))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				body, err := r.Body(64 << 10)
				require.NoError(t, err)
				assert.Equal(t, "x=body", string(body))

				assert.Equal(t, "body", r.FormValue("x"))
			},
		},
		{
			name: "a GET with a body reads the query, and the body stays readable",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/sign-in/password?x=query",
					strings.NewReader("x=body"))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "query", r.FormValue("x"))

				body, err := r.Body(64 << 10)
				require.NoError(t, err)
				assert.Equal(t, "x=body", string(body))
			},
		},
		{
			name: "multipart FormValue after Body still reads the posted field",
			build: func(t *testing.T) *http.Request {
				body, contentType := multipartField(t, "x", "body")
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpsec.DefaultLoginPath, strings.NewReader(body))
				req.Header.Set("Content-Type", contentType)
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				b, err := r.Body(64 << 10)
				require.NoError(t, err)
				assert.NotEmpty(t, b)

				assert.Equal(t, "body", r.FormValue("x"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, httpsec.NewHTTPRequest(tc.build(t)))
		})
	}
}

// TestHTTPRequestFormValueEdges holds the rows on which the adapters once
// disagreed, or on which a field read once changed what a later body read
// sees. fibersec's TestFiberRequestFormValueEdges carries the same rows with
// the same answers: a row changed here is changed there.
func TestHTTPRequestFormValueEdges(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		request func() (body, contentType string)
		act     func(r httpsec.Request) formRead
		assert  func(t *testing.T, got formRead)
	}

	cases := []testCase{
		{
			name:    "an upper-case form media type is a form",
			request: fixedBody("x=body", "APPLICATION/X-WWW-FORM-URLENCODED"),
			act:     readFieldX,
			assert:  answers("body"),
		},
		{
			name:    "a form media type with parameters is a form",
			request: fixedBody("x=body", "application/x-www-form-urlencoded; charset=UTF-8"),
			act:     readFieldX,
			assert:  answers("body"),
		},
		{
			name:    "a media type that only begins with the form's is not a form",
			request: fixedBody("x=body", "application/x-www-form-urlencodedX"),
			act:     readFieldX,
			assert:  answers("query"),
		},
		{
			name:    "a content type that does not parse is not a form",
			request: fixedBody("x=body", "application/x-www-form-urlencoded; bad"),
			act:     readFieldX,
			assert:  answers("query"),
		},
		{
			name:    "a malformed escape in the field answers the query",
			request: fixedBody("x=%zz", "application/x-www-form-urlencoded"),
			act:     readFieldX,
			assert:  answers("query"),
		},
		{
			name:    "a malformed escape anywhere in the body answers the query",
			request: fixedBody("y=%zz&x=body", "application/x-www-form-urlencoded"),
			act:     readFieldX,
			assert:  answers("query"),
		},
		{
			name:    "a semicolon separator answers the query",
			request: fixedBody("x=body;y=1", "application/x-www-form-urlencoded"),
			act:     readFieldX,
			assert:  answers("query"),
		},
		{
			name: "an upper-case multipart media type is a form",
			request: func() (string, string) {
				body, contentType := multipartBody("x", "body", 0)
				return body, strings.Replace(contentType, "multipart/form-data", "MULTIPART/FORM-DATA", 1)
			},
			act:    readFieldX,
			assert: answers("body"),
		},
		{
			name: "a multipart body without a boundary answers the query",
			request: func() (string, string) {
				body, _ := multipartBody("x", "body", 0)
				return body, "multipart/form-data"
			},
			act:    readFieldX,
			assert: answers("query"),
		},
		{
			name:    "a field read after a refused body read still reads the field",
			request: fixedBody("x=body&pad=aaaaaaaaaa", "application/x-www-form-urlencoded"),
			act: func(r httpsec.Request) formRead {
				_, err := r.Body(8)
				return formRead{value: r.FormValue("x"), bodyErr: err}
			},
			assert: func(t *testing.T, got formRead) {
				require.ErrorIs(t, got.bodyErr, httpsec.ErrRequestTooLarge)
				assert.Equal(t, "body", got.value)
			},
		},
		{
			name:    "a field read does not widen a later body limit",
			request: fixedBody("x=body&pad="+strings.Repeat("a", 8<<10), "application/x-www-form-urlencoded"),
			act:     fieldThenBody(4 << 10),
			assert: func(t *testing.T, got formRead) {
				assert.Equal(t, "body", got.value)
				require.ErrorIs(t, got.bodyErr, httpsec.ErrRequestTooLarge)
				assert.Empty(t, got.body)
			},
		},
		{
			name:    "a larger body read then a smaller one is refused",
			request: fixedBody("x=body&pad="+strings.Repeat("a", 8<<10), "application/x-www-form-urlencoded"),
			act:     bodyTwice(false, 64<<10, 4<<10),
			assert: func(t *testing.T, got formRead) {
				require.NoError(t, got.firstBodyErr)
				require.ErrorIs(t, got.bodyErr, httpsec.ErrRequestTooLarge)
				assert.Empty(t, got.body)
			},
		},
		{
			name:    "a refused smaller body read then a larger one is read",
			request: fixedBody("x=body&pad=aaaaaaaaaa", "application/x-www-form-urlencoded"),
			act:     bodyTwice(false, 8, 1<<20),
			assert: func(t *testing.T, got formRead) {
				require.ErrorIs(t, got.firstBodyErr, httpsec.ErrRequestTooLarge)
				require.NoError(t, got.bodyErr)
				assert.Equal(t, "x=body&pad=aaaaaaaaaa", string(got.body))
			},
		},
		{
			name:    "a field read, a larger body read, then a smaller one is refused",
			request: fixedBody("x=body&pad="+strings.Repeat("a", 8<<10), "application/x-www-form-urlencoded"),
			act:     bodyTwice(true, 64<<10, 4<<10),
			assert: func(t *testing.T, got formRead) {
				assert.Equal(t, "body", got.value)
				require.NoError(t, got.firstBodyErr)
				require.ErrorIs(t, got.bodyErr, httpsec.ErrRequestTooLarge)
				assert.Empty(t, got.body)
			},
		},
		{
			name:    "a URL-encoded body of exactly 10 MiB is read",
			request: fixedBody(paddedForm(10<<20), "application/x-www-form-urlencoded"),
			act:     fieldThenBody(64 << 20),
			assert: func(t *testing.T, got formRead) {
				assert.Equal(t, "body", got.value)
				require.NoError(t, got.bodyErr)
				assert.Len(t, got.body, 10<<20)
			},
		},
		{
			name:    "a URL-encoded body over 10 MiB answers the query and stays whole",
			request: fixedBody(paddedForm(10<<20+1), "application/x-www-form-urlencoded"),
			act:     fieldThenBody(64 << 20),
			assert: func(t *testing.T, got formRead) {
				assert.Equal(t, "query", got.value)
				require.NoError(t, got.bodyErr)
				assert.Len(t, got.body, 10<<20+1)
			},
		},
		{
			name: "a multipart body over 32 MiB answers the query and stays whole",
			request: func() (string, string) {
				return multipartBody("x", "body", 32<<20)
			},
			act: fieldThenBody(64 << 20),
			assert: func(t *testing.T, got formRead) {
				assert.Equal(t, "query", got.value)
				require.NoError(t, got.bodyErr)
				assert.Greater(t, len(got.body), 32<<20)
				assert.True(t, bytes.HasSuffix(got.body, []byte("--\r\n")), "the upload's closing boundary was read")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body, contentType := tc.request()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/form?x=query", strings.NewReader(body))
			req.Header.Set("Content-Type", contentType)

			tc.assert(t, tc.act(httpsec.NewHTTPRequest(req)))
		})
	}
}

// TestHTTPRequestFormValueReadCap pins how far a field read reads a body over
// its form cap. The rows are net/http's alone: the fiber adapter holds the
// body in memory before the chain runs, so it has no read to count.
func TestHTTPRequestFormValueReadCap(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		request func() (body, contentType string)
		assert  func(t *testing.T, value string, read int64)
	}

	cases := []testCase{
		{
			name:    "a URL-encoded body over 10 MiB is read no further than 10 MiB and one byte",
			request: fixedBody(paddedForm(11<<20), "application/x-www-form-urlencoded"),
			assert: func(t *testing.T, value string, read int64) {
				assert.Equal(t, "query", value)
				assert.LessOrEqual(t, read, int64(10<<20+1))
			},
		},
		{
			name: "a multipart body over 32 MiB is read no further than 32 MiB and one byte",
			request: func() (string, string) {
				return multipartBody("x", "body", 33<<20)
			},
			assert: func(t *testing.T, value string, read int64) {
				assert.Equal(t, "query", value)
				assert.LessOrEqual(t, read, int64(32<<20+1))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body, contentType := tc.request()
			counter := &countingReader{r: strings.NewReader(body)}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/form?x=query", counter)
			req.Header.Set("Content-Type", contentType)

			value := httpsec.NewHTTPRequest(req).FormValue("x")
			tc.assert(t, value, counter.n.Load())
		})
	}
}

func TestHTTPRequestClientIP(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(t *testing.T) *http.Request
		assert func(t *testing.T, r httpsec.Request)
	}

	cases := []testCase{
		{
			name: "peer host is the client address and the forwarding header is ignored",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.RemoteAddr = "198.51.100.7:51234"
				req.Header.Set("X-Forwarded-For", "203.0.113.9")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "198.51.100.7", r.ClientIP())
			},
		},
		{
			name: "X-Real-IP is ignored too",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.RemoteAddr = "198.51.100.7:51234"
				req.Header.Set("X-Real-Ip", "203.0.113.9")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "198.51.100.7", r.ClientIP())
			},
		},
		{
			name: "peer without a port yields no client address",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.RemoteAddr = "@"
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Empty(t, r.ClientIP())
			},
		},
		{
			name: "IPv6 peer keeps its host only",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.RemoteAddr = "[2001:db8::1]:443"
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "2001:db8::1", r.ClientIP())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, httpsec.NewHTTPRequest(tc.build(t)))
		})
	}
}

func TestHTTPRequest_HostAndSecure(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(t *testing.T) *http.Request
		assert func(t *testing.T, r httpsec.Request)
	}

	cases := []testCase{
		{
			name: "a TLS request is secure and keeps its Host",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.Host = "app.example.com"
				req.TLS = &tls.ConnectionState{}
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "app.example.com", r.Host())
				assert.True(t, r.Secure())
			},
		},
		{
			name: "a plain request is not secure, whatever its forwarded headers say",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.Host = "app.example.com:8080"
				req.Header.Set("X-Forwarded-Proto", "https")
				req.Header.Set("X-Forwarded-Host", "evil.example")
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Equal(t, "app.example.com:8080", r.Host())
				assert.False(t, r.Secure())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, httpsec.NewHTTPRequest(tc.build(t)))
		})
	}
}

func TestHTTPRequest_ClientCertificate(t *testing.T) {
	t.Parallel()

	leaf := newClientCert(t, "leaf")
	issuer := newClientCert(t, "issuer")

	type testCase struct {
		name   string
		build  func(t *testing.T) *http.Request
		assert func(t *testing.T, r httpsec.Request)
	}

	cases := []testCase{
		{
			name: "a TLS request answers the leaf the client sent first",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf.cert, issuer.cert}}
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Same(t, leaf.cert, r.ClientCertificate())
			},
		},
		{
			name: "a TLS request without a client certificate answers nil",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.TLS = &tls.ConnectionState{}
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Nil(t, r.ClientCertificate())
			},
		},
		{
			name: "a plain request answers nil, whatever its headers carry",
			build: func(t *testing.T) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.Header.Set("X-Client-Cert", leaf.escaped())
				return req
			},
			assert: func(t *testing.T, r httpsec.Request) {
				assert.Nil(t, r.ClientCertificate())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, httpsec.NewHTTPRequest(tc.build(t)))
		})
	}
}

func TestHTTPRequestBody(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		body   string
		assert func(t *testing.T, req *http.Request, r httpsec.Request)
	}

	cases := []testCase{
		{
			name: "within the limit and readable twice",
			body: `{"username":"alice"}`,
			assert: func(t *testing.T, req *http.Request, r httpsec.Request) {
				first, err := r.Body(64 << 10)
				require.NoError(t, err)
				assert.JSONEq(t, `{"username":"alice"}`, string(first))

				// The downstream handler must still see the body.
				rest, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				assert.JSONEq(t, `{"username":"alice"}`, string(rest))
			},
		},
		{
			name: "one byte over the limit is refused unparsed",
			body: strings.Repeat("a", 65),
			assert: func(t *testing.T, _ *http.Request, r httpsec.Request) {
				b, err := r.Body(64)
				require.ErrorIs(t, err, httpsec.ErrRequestTooLarge)
				assert.Empty(t, b)
			},
		},
		{
			name: "exactly at the limit is accepted",
			body: strings.Repeat("a", 64),
			assert: func(t *testing.T, _ *http.Request, r httpsec.Request) {
				b, err := r.Body(64)
				require.NoError(t, err)
				assert.Len(t, b, 64)
			},
		},
		{
			name: "buffered once: a second call does not re-read",
			body: "hello",
			assert: func(t *testing.T, _ *http.Request, r httpsec.Request) {
				first, err := r.Body(64)
				require.NoError(t, err)
				second, err := r.Body(64)
				require.NoError(t, err)
				assert.Equal(t, first, second)
				assert.Equal(t, "hello", string(second))
			},
		},
		{
			name: "a refusal leaves the whole body for the handler",
			body: strings.Repeat("a", 65),
			assert: func(t *testing.T, req *http.Request, r httpsec.Request) {
				_, err := r.Body(64)
				require.ErrorIs(t, err, httpsec.ErrRequestTooLarge)

				rest, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				assert.Equal(t, strings.Repeat("a", 65), string(rest))
			},
		},
		{
			name: "each call judges its own limit, and the handler still reads the whole body",
			body: strings.Repeat("a", 65),
			assert: func(t *testing.T, req *http.Request, r httpsec.Request) {
				_, err := r.Body(64)
				require.ErrorIs(t, err, httpsec.ErrRequestTooLarge)

				b, err := r.Body(1 << 20)
				require.NoError(t, err)
				assert.Equal(t, strings.Repeat("a", 65), string(b))

				_, err = r.Body(64)
				require.ErrorIs(t, err, httpsec.ErrRequestTooLarge)

				rest, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				assert.Equal(t, strings.Repeat("a", 65), string(rest))
			},
		},
		{
			name: "closing the body after a read closes the original body",
			body: "hello",
			assert: func(t *testing.T, req *http.Request, r httpsec.Request) {
				original := &closeRecorder{Reader: strings.NewReader("hello")}
				req.Body = original

				_, err := r.Body(64)
				require.NoError(t, err)

				require.NoError(t, req.Body.Close())
				assert.True(t, original.closed, "the original body was closed")
			},
		},
		{
			name: "a truncated body is refused on every read",
			body: "code=12",
			assert: func(t *testing.T, req *http.Request, r httpsec.Request) {
				original := &closeRecorder{Reader: &truncatedBody{data: []byte("code=12")}}
				req.Body = original

				b, err := r.Body(64)
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				assert.Empty(t, b)

				b, err = r.Body(64)
				require.ErrorIs(t, err, io.ErrUnexpectedEOF, "the partial body must not be accepted as complete")
				assert.Empty(t, b)

				assert.Equal(t, "", r.FormValue("code"), "no field is read from a partial body")

				rest, err := io.ReadAll(req.Body)
				require.ErrorIs(t, err, io.ErrUnexpectedEOF, "the handler sees the transport failure too")
				assert.Equal(t, "code=12", string(rest), "the handler gets the bytes that arrived before the failure")

				require.NoError(t, req.Body.Close())
				assert.True(t, original.closed, "closing the body after a transport failure closes the original body")
			},
		},
		{
			name: "a limit at the largest integer reads the whole body",
			body: "hello",
			assert: func(t *testing.T, req *http.Request, r httpsec.Request) {
				b, err := r.Body(math.MaxInt64)
				require.NoError(t, err)
				assert.Equal(t, "hello", string(b))

				rest, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				assert.Equal(t, "hello", string(rest))
			},
		},
		{
			name: "the returned bytes are a copy",
			body: "hello",
			assert: func(t *testing.T, req *http.Request, r httpsec.Request) {
				b, err := r.Body(64)
				require.NoError(t, err)
				b[0] = 'X'

				again, err := r.Body(64)
				require.NoError(t, err)
				assert.Equal(t, "hello", string(again))

				rest, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				assert.Equal(t, "hello", string(rest))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpsec.DefaultLoginPath, strings.NewReader(tc.body))
			tc.assert(t, req, httpsec.NewHTTPRequest(req))
		})
	}
}

func TestHTTPResponseWriter(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		act    func(w httpsec.ResponseWriter)
		assert func(t *testing.T, rec *httptest.ResponseRecorder, w httpsec.ResponseWriter)
	}

	cases := []testCase{
		{
			name: "header and status",
			act: func(w httpsec.ResponseWriter) {
				w.SetHeader("WWW-Authenticate", `Basic realm="Restricted"`)
				w.WriteHeader(http.StatusUnauthorized)
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Equal(t, http.StatusUnauthorized, rec.Code)
				assert.Equal(t, `Basic realm="Restricted"`, rec.Header().Get("WWW-Authenticate"))
				assert.Empty(t, rec.Body.String())
			},
		},
		{
			name: "body",
			act: func(w httpsec.ResponseWriter) {
				w.SetHeader("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Equal(t, http.StatusOK, rec.Code)
				assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
				assert.JSONEq(t, `{"access_token":"t"}`, rec.Body.String())
			},
		},
		{
			name: "an added header keeps the value already set",
			act: func(w httpsec.ResponseWriter) {
				w.SetHeader("Vary", "Accept-Encoding")
				w.AddHeader("Vary", "Origin")
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Equal(t, []string{"Accept-Encoding", "Origin"}, rec.Result().Header.Values("Vary"))
			},
		},
		{
			name: "cookie",
			act: func(w httpsec.ResponseWriter) {
				w.SetCookie(&httpsec.Cookie{Name: "sid", Value: "abc", HttpOnly: true})
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Contains(t, rec.Header().Get("Set-Cookie"), "sid=abc")
				assert.Contains(t, rec.Header().Get("Set-Cookie"), "HttpOnly")
			},
		},
		{
			name: "a second status does not overwrite the first",
			act: func(w httpsec.ResponseWriter) {
				w.WriteHeader(http.StatusUnauthorized)
				w.WriteHeader(http.StatusInternalServerError)
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Equal(t, http.StatusUnauthorized, rec.Code)
			},
		},
		{
			name: "a header set after the status changes nothing",
			act: func(w httpsec.ResponseWriter) {
				w.SetHeader("Content-Type", "text/plain")
				w.WriteHeader(http.StatusServiceUnavailable)
				w.SetHeader("Content-Type", "text/event-stream")
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Equal(t, "text/plain", rec.Header().Get("Content-Type"))
			},
		},
		{
			name: "a header added after the status changes nothing",
			act: func(w httpsec.ResponseWriter) {
				w.AddHeader("Vary", "Origin")
				w.WriteHeader(http.StatusNoContent)
				w.AddHeader("Vary", "Accept-Encoding")
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Equal(t, []string{"Origin"}, rec.Header().Values("Vary"))
			},
		},
		{
			name: "a cookie set after the status changes nothing",
			act: func(w httpsec.ResponseWriter) {
				w.WriteHeader(http.StatusNoContent)
				w.SetCookie(&httpsec.Cookie{Name: "sid", Value: "abc"})
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Empty(t, rec.Header().Values("Set-Cookie"))
			},
		},
		{
			name: "a header set after a body with no explicit status changes nothing",
			act: func(w httpsec.ResponseWriter) {
				_, _ = w.Write([]byte("hi"))
				w.SetHeader("X-Too-Late", "yes")
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ httpsec.ResponseWriter) {
				assert.Empty(t, rec.Header().Get("X-Too-Late"))
			},
		},
		{
			name: "nothing written is not committed",
			act:  func(httpsec.ResponseWriter) {},
			assert: func(t *testing.T, _ *httptest.ResponseRecorder, w httpsec.ResponseWriter) {
				assert.False(t, httpsec.Committed(w))
			},
		},
		{
			name: "a status commits the response",
			act:  func(w httpsec.ResponseWriter) { w.WriteHeader(http.StatusNoContent) },
			assert: func(t *testing.T, _ *httptest.ResponseRecorder, w httpsec.ResponseWriter) {
				assert.True(t, httpsec.Committed(w))
			},
		},
		{
			name: "a body commits the response even with no explicit status",
			act:  func(w httpsec.ResponseWriter) { _, _ = w.Write([]byte("hi")) },
			assert: func(t *testing.T, _ *httptest.ResponseRecorder, w httpsec.ResponseWriter) {
				assert.True(t, httpsec.Committed(w))
			},
		},
		{
			name: "a header alone does not commit the response",
			act:  func(w httpsec.ResponseWriter) { w.SetHeader("WWW-Authenticate", "Basic") },
			assert: func(t *testing.T, _ *httptest.ResponseRecorder, w httpsec.ResponseWriter) {
				assert.False(t, httpsec.Committed(w))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := httptest.NewRecorder()
			w := httpsec.NewHTTPResponseWriter(rec)
			tc.act(w)
			tc.assert(t, rec, w)
		})
	}
}

// multipartField builds a one-field multipart body and the content type that
// names its boundary.
func multipartField(t *testing.T, name, value string) (body, contentType string) {
	t.Helper()

	var buf bytes.Buffer

	w := multipart.NewWriter(&buf)
	require.NoError(t, w.WriteField(name, value))
	require.NoError(t, w.Close())

	return buf.String(), w.FormDataContentType()
}

// formRead is what one edge row read through the abstraction. It is recorded
// inside the request and asserted after it, so the same rows run unchanged on
// an adapter whose request is released when the request ends.
type formRead struct {
	value        string
	body         []byte
	bodyErr      error
	firstBodyErr error
}

// bodyTwice reads field "x" when readField is set, then the body under first,
// then under second, and reports the second read with the first's error.
func bodyTwice(readField bool, first, second int64) func(r httpsec.Request) formRead {
	return func(r httpsec.Request) formRead {
		var value string
		if readField {
			value = r.FormValue("x")
		}

		_, firstErr := r.Body(first)
		body, err := r.Body(second)

		return formRead{value: value, body: body, bodyErr: err, firstBodyErr: firstErr}
	}
}

// readFieldX reads field "x" and nothing else.
func readFieldX(r httpsec.Request) formRead { return formRead{value: r.FormValue("x")} }

// fieldThenBody reads field "x", then the body under limit.
func fieldThenBody(limit int64) func(r httpsec.Request) formRead {
	return func(r httpsec.Request) formRead {
		value := r.FormValue("x")
		body, err := r.Body(limit)

		return formRead{value: value, body: body, bodyErr: err}
	}
}

// answers asserts the field read answered want.
func answers(want string) func(t *testing.T, got formRead) {
	return func(t *testing.T, got formRead) {
		t.Helper()
		assert.Equal(t, want, got.value)
	}
}

// fixedBody is a request body and content type given as they are.
func fixedBody(body, contentType string) func() (string, string) {
	return func() (string, string) { return body, contentType }
}

// paddedForm is a URL-encoded body of exactly size bytes whose first field is
// x=body.
func paddedForm(size int) string {
	const head = "x=body&pad="

	return head + strings.Repeat("a", size-len(head))
}

// multipartBody is a multipart body carrying field name=value and, when
// fileSize is positive, a file part of fileSize bytes after it.
func multipartBody(name, value string, fileSize int) (body, contentType string) {
	var buf bytes.Buffer

	w := multipart.NewWriter(&buf)
	if err := w.WriteField(name, value); err != nil {
		panic(err)
	}

	if fileSize > 0 {
		part, err := w.CreateFormFile("upload", "upload.bin")
		if err != nil {
			panic(err)
		}

		if _, err := part.Write(bytes.Repeat([]byte("a"), fileSize)); err != nil {
			panic(err)
		}
	}

	if err := w.Close(); err != nil {
		panic(err)
	}

	return buf.String(), w.FormDataContentType()
}

// closeRecorder is a request body that records whether it was closed.
type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true

	return nil
}

// truncatedBody reports an early end of body the way net/http's request body
// does: the bytes that arrived, then io.ErrUnexpectedEOF once, then io.EOF on
// every later read.
type truncatedBody struct {
	data     []byte
	reported bool
}

func (b *truncatedBody) Read(p []byte) (int, error) {
	if len(b.data) > 0 {
		n := copy(p, b.data)
		b.data = b.data[n:]

		return n, nil
	}

	if !b.reported {
		b.reported = true

		return 0, io.ErrUnexpectedEOF
	}

	return 0, io.EOF
}

// errLookupFailed is the internal fault a refusal must not repeat to a client.
// Its text names a host and a port on purpose: that is what leaks.
var errLookupFailed = errors.New("connection refused to db-primary:5432")

// upstreamKey is what a middleware outside the chain put on the request before
// the chain ever saw it.
type upstreamKey struct{}

// mounted is what serving one request through a chain's middleware produced.
type mounted struct {
	rec *httptest.ResponseRecorder

	handlerRan bool

	// handlerCtx is the context the downstream handler read through
	// r.Context(), and nil when the handler was never reached.
	handlerCtx context.Context //nolint:containedctx // captured for assertions, never used to call anything
}

// publishing is an interceptor that resolves a request the way an
// authenticating one would, so a test can pin what the handler behind the
// middleware reads without standing up a whole first factor.
func publishing(p *identity.Principal, s *session.Session) httpsec.Interceptor {
	return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		ctx := ex.Context()
		if p != nil {
			ctx = identity.WithPrincipal(ctx, p)
		}
		if s != nil {
			ctx = httpsec.WithSession(ctx, s)
			ex.Session = s
		}
		ex.SetContext(ctx)

		return next(ex)
	})
}

// refusing is an interceptor that refuses every request with err, after running
// act so a test can have it commit headers or a status first.
func refusing(err error, act func(ex *httpsec.Exchange)) httpsec.Interceptor {
	return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, _ httpsec.Next) error {
		if act != nil {
			act(ex)
		}

		return err
	})
}

// mount runs req through chain.Middleware in front of a handler that records
// that it was reached and what context it read.
func mount(t *testing.T, chain *httpsec.Chain, req *http.Request) mounted {
	t.Helper()

	out := mounted{rec: httptest.NewRecorder()}
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		out.handlerRan = true
		out.handlerCtx = r.Context()
	})

	chain.Middleware()(handler).ServeHTTP(out.rec, req)

	return out
}

// TestMiddleware pins what the net/http entrypoint hands the handler: what the
// chain resolved, what was already on the request, and the client's own
// cancellation.
func TestMiddleware(t *testing.T) {
	t.Parallel()

	principal := testPrincipal()
	live := touchableSession()

	type testCase struct {
		name string

		// chain builds what the request is mounted behind, and nil means the
		// stand-in interceptor that publishes principal and live directly.
		chain func(t *testing.T) *httpsec.Chain

		// request is what is sent, and nil means a plain GET of a route.
		request func(ctx context.Context) *http.Request

		ctx    func(ctx context.Context) context.Context // nil means identity
		assert func(t *testing.T, out mounted)
	}

	cases := []testCase{
		{
			name: "the principal and the session reach the handler",
			assert: func(t *testing.T, out mounted) {
				require.True(t, out.handlerRan)

				p, ok := identity.PrincipalFromContext(out.handlerCtx)
				require.True(t, ok, "the handler reads the caller through r.Context()")
				assert.Same(t, principal, p)

				s, ok := httpsec.SessionFromContext(out.handlerCtx)
				require.True(t, ok)
				assert.Same(t, live, s)
			},
		},
		{
			name: "a first factor's own principal reaches the handler",
			chain: func(t *testing.T) *httpsec.Chain {
				t.Helper()

				h := newAuthHarness(t)
				h.expectAuthenticated(testPrincipal())
				h.attempts.EXPECT().Reset(gomock.Any(), identKey("ada")).Return(nil)

				chain, err := httpsec.New(
					httpsec.WithLogger(h.logger()),
					httpsec.EnableBasicAuth(h.basicAuthDeps()))
				require.NoError(t, err)

				return chain
			},
			request: func(ctx context.Context) *http.Request {
				return basicRequest(ctx, "ada", "s3cret")
			},
			assert: func(t *testing.T, out mounted) {
				require.True(t, out.handlerRan)

				p, ok := identity.PrincipalFromContext(out.handlerCtx)
				require.True(t, ok,
					"a handler behind a first factor reads the caller, not only the event")
				assert.Equal(t, identity.UserID("u-1"), p.ID)

				auth, ok := authenticate.AuthenticationFromContext(out.handlerCtx)
				require.True(t, ok)
				assert.Same(t, p, auth.Principal,
					"the two answer different questions about one caller, so they agree")
			},
		},
		{
			name: "an upstream request identifier survives the chain",
			ctx: func(ctx context.Context) context.Context {
				return context.WithValue(ctx, upstreamKey{}, "r-1")
			},
			assert: func(t *testing.T, out mounted) {
				require.True(t, out.handlerRan)
				assert.Equal(t, "r-1", out.handlerCtx.Value(upstreamKey{}),
					"the chain derives the context it was seeded with, never replaces it")
			},
		},
		{
			name: "the client's cancellation reaches the handler",
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, out mounted) {
				require.True(t, out.handlerRan)
				require.ErrorIs(t, out.handlerCtx.Err(), context.Canceled)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain := tc.chain
			if chain == nil {
				chain = func(t *testing.T) *httpsec.Chain {
					t.Helper()

					c, err := httpsec.New(httpsec.RegisterInterceptor(
						publishing(principal, live), httpsec.OrderBearerToken))
					require.NoError(t, err)

					return c
				}
			}

			request := tc.request
			if request == nil {
				request = func(ctx context.Context) *http.Request {
					return httptest.NewRequestWithContext(ctx, http.MethodGet, "/records", nil)
				}
			}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			tc.assert(t, mount(t, chain(t), request(ctx)))
		})
	}
}

// TestDefaultErrorResponse pins the fail-closed default: the mapped status,
// nothing in the body, and whatever the refusing interceptor had already set.
func TestDefaultErrorResponse(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		stage  httpsec.Interceptor
		assert func(t *testing.T, out mounted)
	}

	cases := []testCase{
		{
			name:  "an unauthenticated request",
			stage: refusing(httpsec.ErrAuthenticationRequired, nil),
			assert: func(t *testing.T, out mounted) {
				assert.Equal(t, http.StatusUnauthorized, out.rec.Code)
				assert.Empty(t, out.rec.Body.String())
				assert.False(t, out.handlerRan)
			},
		},
		{
			name:  "internal error text is withheld",
			stage: refusing(errLookupFailed, nil),
			assert: func(t *testing.T, out mounted) {
				assert.Equal(t, http.StatusInternalServerError, out.rec.Code)
				assert.Empty(t, out.rec.Body.String())
				assert.NotContains(t, out.rec.Body.String(), "connection refused")
				assert.NotContains(t, out.rec.Body.String(), "db-primary")
				assert.False(t, out.handlerRan)
			},
		},
		{
			name: "a challenge header set before refusing is kept",
			stage: refusing(httpsec.ErrAuthenticationRequired, func(ex *httpsec.Exchange) {
				ex.Writer.SetHeader("WWW-Authenticate", `Basic realm="Restricted"`)
			}),
			assert: func(t *testing.T, out mounted) {
				assert.Equal(t, http.StatusUnauthorized, out.rec.Code)
				assert.Equal(t, `Basic realm="Restricted"`,
					out.rec.Header().Get("WWW-Authenticate"))
				assert.Empty(t, out.rec.Body.String())
			},
		},
		{
			name: "an interceptor that already answered is not overwritten",
			stage: refusing(errLookupFailed, func(ex *httpsec.Exchange) {
				ex.Writer.WriteHeader(http.StatusTeapot)
			}),
			assert: func(t *testing.T, out mounted) {
				assert.Equal(t, http.StatusTeapot, out.rec.Code,
					"the status an interceptor chose survives the refusal behind it")
				assert.Empty(t, out.rec.Body.String())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New(
				httpsec.RegisterInterceptor(tc.stage, httpsec.OrderBearerToken))
			require.NoError(t, err)

			tc.assert(t, mount(t, chain,
				httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/records", nil)))
		})
	}
}

// TestConsumerErrorHandler pins that a consumer's handler replaces the default
// outright, rather than being written over it.
func TestConsumerErrorHandler(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		refuse error
		render func(w http.ResponseWriter, r *http.Request, err error)
		assert func(t *testing.T, out mounted, seen error)
	}

	cases := []testCase{
		{
			name:   "a consumer renders a JSON body",
			refuse: authorize.ErrAccessDenied,
			render: func(w http.ResponseWriter, _ *http.Request, err error) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(httpsec.StatusForError(err))
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			},
			assert: func(t *testing.T, out mounted, seen error) {
				require.ErrorIs(t, seen, authorize.ErrAccessDenied,
					"the propagated refusal reaches the consumer's handler")
				assert.Equal(t, http.StatusForbidden, out.rec.Code)
				assert.JSONEq(t, `{"error":"forbidden"}`, out.rec.Body.String())
			},
		},
		{
			name:   "the default is not also written",
			refuse: authorize.ErrAccessDenied,
			render: func(w http.ResponseWriter, _ *http.Request, _ error) {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte("mine"))
			},
			assert: func(t *testing.T, out mounted, _ error) {
				assert.Equal(t, http.StatusConflict, out.rec.Code,
					"the library's own status was not written over the consumer's")
				assert.Equal(t, "mine", out.rec.Body.String())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var seen error

			chain, err := httpsec.New(
				httpsec.RegisterInterceptor(refusing(tc.refuse, nil), httpsec.OrderBearerToken),
				httpsec.WithErrorHandler(func(w http.ResponseWriter, r *http.Request, err error) {
					seen = err
					tc.render(w, r, err)
				}),
			)
			require.NoError(t, err)

			out := mount(t, chain,
				httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/records", nil))

			assert.False(t, out.handlerRan)
			tc.assert(t, out, seen)
		})
	}
}

// TestGuardErrorHandler pins the same contract at a guard: the consumer's
// handler replaces the default, and the default agrees with the public table.
func TestGuardErrorHandler(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   func(seen *error) []httpsec.GuardOption
		assert func(t *testing.T, run guardRun, seen error)
	}

	cases := []testCase{
		{
			name: "a consumer handler receives the guard's refusal",
			opts: func(seen *error) []httpsec.GuardOption {
				return []httpsec.GuardOption{
					httpsec.WithGuardErrorHandler(
						func(w http.ResponseWriter, _ *http.Request, err error) {
							*seen = err
							w.WriteHeader(http.StatusConflict)
						}),
				}
			},
			assert: func(t *testing.T, run guardRun, seen error) {
				require.ErrorIs(t, seen, authorize.ErrInvalidAttributes)
				assert.Equal(t, http.StatusConflict, run.rec.Code,
					"the guard's own default was not written over the consumer's")
			},
		},
		{
			name: "a guard with no handler agrees with the table",
			opts: func(*error) []httpsec.GuardOption { return nil },
			assert: func(t *testing.T, run guardRun, _ error) {
				// Deliberate: invalid attributes come from a misbuilt guard, not
				// from the client, so the table's 500 stands and the guard does
				// not answer 400 from a switch of its own.
				assert.Equal(t, http.StatusInternalServerError, run.rec.Code)
				assert.Empty(t, run.rec.Body.String())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var seen error

			misbuilt := refusingAuthorizer(t, authorize.ErrInvalidAttributes)
			g := mustGuards(t, misbuilt, tc.opts(&seen)...)

			run := runGuard(t, g.ResourcePrivileges("admin", "user").RequireOne("read"),
				guardRequest(t, testPrincipal(), nil))

			assert.False(t, run.routeRan)
			tc.assert(t, run, seen)
		})
	}
}

// TestNewRefusesRefusalPathWiring pins that the two ways a chain can be left
// unable to judge or to answer a refusal are faults at construction, not
// surprises at the first request.
func TestNewRefusesRefusalPathWiring(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []httpsec.Option
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "authorization with no authorizer",
			opts: []httpsec.Option{httpsec.EnableAuthorization(nil)},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.Contains(t, err.Error(), "EnableAuthorization")
				assert.Contains(t, err.Error(), "authorizer")
			},
		},
		{
			name: "an error handler that is not there",
			opts: []httpsec.Option{httpsec.WithErrorHandler(nil)},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.Contains(t, err.Error(), "WithErrorHandler")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New(tc.opts...)
			assert.Nil(t, chain, "a chain that cannot answer a refusal must not exist")
			tc.assert(t, err)
		})
	}
}
