package httpsecconformance

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

const (
	// requestReadPath is the route behind the interceptor that reads the request.
	requestReadPath = "/request-read"

	// cookieReadHeader and bodyReadHeader carry what the interceptor read to the
	// assertion, on the response, because the interceptor has no other way to
	// report to a row that runs on three frameworks at once.
	cookieReadHeader = "X-Cookie-Read"
	bodyReadHeader   = "X-Body-Read"

	// absentCookie is what cookieReadHeader says when the cookie read as absent.
	absentCookie = "absent"
	// presentCookie prefixes the value of a cookie that read as present.
	presentCookie = "present:"
)

// readsCookie is a consumer interceptor that reads cookie name, as a stage that
// looks at a session or a flag cookie would, and reports the answer on the
// response before the route runs.
func readsCookie(name string) httpsec.Option {
	return httpsec.RegisterInterceptor(
		httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
			if v, ok := ex.Request.Cookie(name); ok {
				ex.Writer.SetHeader(cookieReadHeader, presentCookie+v)
			} else {
				ex.Writer.SetHeader(cookieReadHeader, absentCookie)
			}

			return next(ex)
		}),
		httpsec.OrderJWKS,
	)
}

// readsBody is a consumer interceptor that reads the request body with a limit
// and reports the bytes, base64 encoded, on the response before the route runs.
func readsBody() httpsec.Option {
	return httpsec.RegisterInterceptor(
		httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
			b, err := ex.Request.Body(1 << 20)
			if err != nil {
				return err
			}

			ex.Writer.SetHeader(bodyReadHeader, base64.StdEncoding.EncodeToString(b))

			return next(ex)
		}),
		httpsec.OrderJWKS,
	)
}

func requestReadSpec(t *testing.T, option httpsec.Option) ChainSpec {
	t.Helper()

	return ChainSpec{
		Options: []httpsec.Option{option},
		Effects: newEffects(t),
		Routes:  []Route{{Method: http.MethodGet, Path: requestReadPath, Status: http.StatusOK}},
	}
}

// cookieReadScenario is one request, carrying the given Cookie lines (none when
// lines is nil), that a consumer interceptor reads cookie name from.
func cookieReadScenario(name, cookie string, lines []string, assert func(*testing.T, Result)) Scenario {
	return Scenario{
		Name:  name,
		Build: func(t *testing.T) ChainSpec { return requestReadSpec(t, readsCookie(cookie)) },
		Request: sending(RequestSpec{
			Method:        http.MethodGet,
			Path:          requestReadPath,
			HeaderLines:   map[string][]string{"Cookie": lines},
			ClientAddress: ClientAddress,
		}),
		Assert: assert,
	}
}

func cookieReadScenarios() []Scenario {
	return []Scenario{
		cookieReadScenario(
			"a cookie read by an interceptor leaves the Cookie lines the route reads as they were sent",
			"b", []string{`a="x y"`, `b=2`},
			func(t *testing.T, res Result) {
				require.NoError(t, res.Refusal)
				require.True(t, res.RouteRan)
				assert.Equal(t, presentCookie+"2", res.Header.Get(cookieReadHeader))
				assert.Equal(t, []string{`a="x y"`, `b=2`}, res.RouteHeader.Values("Cookie"))
			}),
		cookieReadScenario(
			"a quoted cookie value reads without its quotes",
			"a", []string{`a="x y"`},
			func(t *testing.T, res Result) {
				require.NoError(t, res.Refusal)
				assert.Equal(t, presentCookie+"x y", res.Header.Get(cookieReadHeader))
			}),
		cookieReadScenario(
			"a cookie value net/http refuses reads as absent",
			"a", []string{"a=é"},
			func(t *testing.T, res Result) {
				require.NoError(t, res.Refusal)
				assert.Equal(t, absentCookie, res.Header.Get(cookieReadHeader))
			}),
		cookieReadScenario(
			"an empty cookie value reads as present and empty",
			"a", []string{"a="},
			func(t *testing.T, res Result) {
				require.NoError(t, res.Refusal)
				assert.Equal(t, presentCookie, res.Header.Get(cookieReadHeader))
			}),
		cookieReadScenario(
			"a cookie named on two Cookie lines reads the first",
			"a", []string{"a=1", "a=2"},
			func(t *testing.T, res Result) {
				require.NoError(t, res.Refusal)
				assert.Equal(t, presentCookie+"1", res.Header.Get(cookieReadHeader))
			}),
		cookieReadScenario(
			"a request with no Cookie header reads the cookie as absent",
			"a", nil,
			func(t *testing.T, res Result) {
				require.NoError(t, res.Refusal)
				require.True(t, res.RouteRan)
				assert.Equal(t, absentCookie, res.Header.Get(cookieReadHeader))
				assert.Empty(t, res.RouteHeader.Values("Cookie"), "the read added no Cookie line")
			}),
		compressedBodyReadsAsSent(),
	}
}

func compressedBodyReadsAsSent() Scenario {
	var buf bytes.Buffer

	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte("a body that was compressed by the client"))
	_ = zw.Close()

	compressed := buf.String()

	return Scenario{
		Name:  "a body sent with Content-Encoding gzip is read by an interceptor as the compressed bytes sent",
		Build: func(t *testing.T) ChainSpec { return requestReadSpec(t, readsBody()) },
		Request: sending(RequestSpec{
			Method:        http.MethodGet,
			Path:          requestReadPath,
			Header:        map[string]string{"Content-Encoding": "gzip"},
			Body:          compressed,
			ClientAddress: ClientAddress,
		}),
		Assert: func(t *testing.T, res Result) {
			require.NoError(t, res.Refusal)
			require.True(t, res.RouteRan)

			got, err := base64.StdEncoding.DecodeString(res.Header.Get(bodyReadHeader))
			require.NoError(t, err)
			assert.Equal(t, []byte(compressed), got)
		},
	}
}
