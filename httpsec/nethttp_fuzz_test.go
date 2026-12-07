package httpsec_test

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/kartaladev/scrty/httpsec"
)

// FuzzNetHTTPEscapedPath fuzzes the net/http adapter's escaped path over
// request lines the server's own parser accepts, read as sent and again behind
// http.StripPrefix. Whatever the request-target, EscapedPath never panics, and
// it either decodes byte for byte to URL.Path, so the chain judges the path the
// request has, or is URL.EscapedPath, net/url's own encoding of it.
func FuzzNetHTTPEscapedPath(f *testing.F) {
	for _, target := range []string{
		"/things/42/archive", "/things/x%2Farchive?a=%2F&b", "/things/42/archive?", "/things/x\"%2Farchive?q=1",
		"/things/x\xc3\xa9%2Farchive", "http://example.com/things/x\"%2Farchive?q=1", "http://example.com",
		"http://example.com?q=1", "/api/things/x\"%2Farchive", "/api/api/x\"%2Fy", "/%61pi/things/x\"%2Farchive",
		"/a%2Fthings/x\"%2Fy", "/a%zz", "/a%2", "*", "example.com:443", "/", "/a%2fb", "/things/%2E%2E/archive",
	} {
		f.Add(target, "")
		f.Add(target, "/api")
	}

	f.Fuzz(func(t *testing.T, target, prefix string) {
		raw := "GET " + target + " HTTP/1.1\r\nHost: example.com\r\n\r\n"

		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Skip("the server's parser refuses the request line")
		}

		judgeEscapedPath(t, r)

		if prefix == "" {
			return
		}

		http.StripPrefix(prefix, http.HandlerFunc(func(_ http.ResponseWriter, stripped *http.Request) {
			judgeEscapedPath(t, stripped)
		})).ServeHTTP(httptest.NewRecorder(), r)
	})
}

// judgeEscapedPath fails t unless the escaped path of r decodes byte for byte to
// URL.Path or is URL.EscapedPath.
func judgeEscapedPath(t *testing.T, r *http.Request) {
	t.Helper()

	escaped := httpsec.NewHTTPRequest(r).EscapedPath()
	if escaped == r.URL.EscapedPath() {
		return
	}

	decoded, err := url.PathUnescape(escaped)
	if err != nil || decoded != r.URL.Path {
		t.Fatalf("EscapedPath %q decodes to %q (%v), not to URL.Path %q, and is not URL.EscapedPath %q",
			escaped, decoded, err, r.URL.Path, r.URL.EscapedPath())
	}
}
