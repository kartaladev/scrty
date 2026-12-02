package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
)

// removableFoldingRequest is a foldingRequest that can also remove headers, so
// the chain wraps it in the wrapper that offers DelHeaders.
type removableFoldingRequest struct {
	foldingRequest
}

func (r removableFoldingRequest) DelHeaders(match func(name string) bool) {
	r.Request.(interface{ DelHeaders(func(string) bool) }).DelHeaders(match)
}

// TestChain_KeepsRouteFoldingAcrossClientResolution pins that the request the
// chain wraps to resolve the client still declares the adapter's folding, so a
// deny rule on the prefix /admin refuses /ADMIN/users behind a trusted proxy
// or under an HTTPS deployment as it does without either.
func TestChain_KeepsRouteFoldingAcrossClientResolution(t *testing.T) {
	t.Parallel()

	loopback := httpsec.EnableTrustedProxies(httpsec.TrustedProxies{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Headers:  httpsec.XForwarded(httpsec.ForwardedProto),
	})

	type testCase struct {
		name      string
		opts      []httpsec.Option
		peer      string
		removable bool
		exact     bool // the adapter's request declares no folding
		assert    func(t *testing.T, err error, handlerRan bool)
	}

	denied := func(t *testing.T, err error, handlerRan bool) {
		t.Helper()

		require.ErrorIs(t, err, authorize.ErrAccessDenied)
		require.False(t, handlerRan, "the handler must not run for a denied request")
	}

	permitted := func(t *testing.T, err error, handlerRan bool) {
		t.Helper()

		require.NoError(t, err)
		require.True(t, handlerRan, "an exact request for another spelling is not the rule's")
	}

	cases := []testCase{
		{name: "no client resolution", peer: "198.51.100.7:51000", assert: denied},
		{name: "HTTPS deployment", opts: []httpsec.Option{httpsec.WithHTTPSDeployment()}, peer: "198.51.100.7:51000", assert: denied},
		{name: "HTTPS deployment over a request that removes headers", opts: []httpsec.Option{httpsec.WithHTTPSDeployment()}, peer: "198.51.100.7:51000", removable: true, assert: denied},
		{name: "trusted proxies, from a trusted peer", opts: []httpsec.Option{loopback}, peer: "127.0.0.1:51000", assert: denied},
		{name: "trusted proxies, from an untrusted peer", opts: []httpsec.Option{loopback}, peer: "198.51.100.7:51000", assert: denied},
		{name: "trusted proxies over a request that removes headers", opts: []httpsec.Option{loopback}, peer: "127.0.0.1:51000", removable: true, assert: denied},
		{name: "HTTPS deployment over a request declaring nothing stays exact", opts: []httpsec.Option{httpsec.WithHTTPSDeployment()}, peer: "198.51.100.7:51000", exact: true, assert: permitted},
		{name: "trusted proxies over a request declaring nothing stays exact", opts: []httpsec.Option{loopback}, peer: "127.0.0.1:51000", exact: true, assert: permitted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rules := []authorize.Rule[httpsec.Request]{
				{Match: httpsec.RequestWithPathPrefix("/admin"), Require: authorize.DenyAll()},
				{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
			}

			az := NewMockAuthorizer(gomock.NewController(t))

			chain, err := httpsec.New(slices.Concat(tc.opts, []httpsec.Option{httpsec.EnableAuthorization(az, rules...)})...)
			require.NoError(t, err)

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ADMIN/users", nil)
			r.RemoteAddr = tc.peer

			folding := foldingRequest{Request: httpsec.NewHTTPRequest(r), caseFold: true}

			var req httpsec.Request = folding

			switch {
			case tc.exact:
				req = folding.Request
			case tc.removable:
				req = removableFoldingRequest{foldingRequest: folding}
			}

			handlerRan := false
			run := chain.Assemble(func(*httpsec.Exchange) error { handlerRan = true; return nil }) //nolint:contextcheck // the exchange carries the request context
			ex := httpsec.NewExchange(t.Context(), req, httpsec.NewHTTPResponseWriter(httptest.NewRecorder()))

			err = run(ex)
			tc.assert(t, err, handlerRan)
		})
	}
}
