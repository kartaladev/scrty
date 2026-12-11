package hostreq_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/hostreq"
)

func TestNormalise(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		request func(t *testing.T) *http.Request
		assert  func(t *testing.T, in, out *http.Request)
	}

	cases := []testCase{
		{
			name: "a normal host is handed on as the same request",
			request: func(t *testing.T) *http.Request {
				return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://docs.example/x", nil)
			},
			assert: func(t *testing.T, in, out *http.Request) {
				assert.Same(t, in, out)
			},
		},
		{
			name: "Host and URL.Host are normalised on a copy, the caller's request and URL unchanged",
			request: func(t *testing.T) *http.Request {
				return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://Docs.Example..:8443/x", nil)
			},
			assert: func(t *testing.T, in, out *http.Request) {
				require.NotSame(t, in, out)
				assert.Equal(t, "docs.example:8443", out.Host)
				assert.Equal(t, "docs.example:8443", out.URL.Host)
				assert.NotSame(t, in.URL, out.URL)
				assert.Equal(t, "Docs.Example..:8443", in.Host)
				assert.Equal(t, "Docs.Example..:8443", in.URL.Host)
			},
		},
		{
			name: "an empty URL.Host stays empty while Host is normalised",
			request: func(t *testing.T) *http.Request {
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
				r.Host = "DOCS.example."

				return r
			},
			assert: func(t *testing.T, in, out *http.Request) {
				require.NotSame(t, in, out)
				assert.Equal(t, "docs.example", out.Host)
				assert.Empty(t, out.URL.Host)
			},
		},
		{
			name: "a nil URL is kept nil",
			request: func(t *testing.T) *http.Request {
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
				r.Host, r.URL = "DOCS.example", nil

				return r
			},
			assert: func(t *testing.T, in, out *http.Request) {
				require.NotSame(t, in, out)
				assert.Equal(t, "docs.example", out.Host)
				assert.Nil(t, out.URL)
			},
		},
		{
			name: "a Kelvin-sign host is left as it is",
			request: func(t *testing.T) *http.Request {
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
				r.Host, r.URL = "Key.example", &url.URL{Path: "/x"}

				return r
			},
			assert: func(t *testing.T, in, out *http.Request) {
				assert.Same(t, in, out)
				assert.Equal(t, "Key.example", out.Host)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := tc.request(t)
			tc.assert(t, in, hostreq.Normalise(in))
		})
	}
}
