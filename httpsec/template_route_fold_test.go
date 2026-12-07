package httpsec

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// routeFoldedRequest is a Request whose router declares fold, standing in for
// an adapter such as fibersec's under its default CaseSensitive false.
type routeFoldedRequest struct {
	Request

	fold RouteFold
}

func (r routeFoldedRequest) FoldsRoutes() RouteFold { return r.fold }

// serveTemplateFolded is serveTemplate for a request whose router declares
// fold: it serves one request through the chain the way Middleware does, with
// the request wrapped so it declares RouteFolding.
func serveTemplateFolded(t *testing.T, f *templateTestFeature, eps []Endpoint, opts []Option, fold RouteFold,
	method, target string,
) templateOutcome {
	t.Helper()

	c, err := New(append([]Option{withTestFeature(OrderFormLogin, f, eps...)}, opts...)...)
	require.NoError(t, err)

	var out templateOutcome

	rec := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), method, target, nil)
	req := routeFoldedRequest{Request: NewHTTPRequest(r), fold: fold}
	ex := NewExchange(r.Context(), req, NewHTTPResponseWriter(rec))

	run := c.Assemble(func(*Exchange) error {
		out.consumer = true

		rec.WriteHeader(http.StatusOK)

		return nil
	})

	if err := run(ex); err != nil {
		c.handleError(ex, rec, r, err)
	}

	out.status = rec.Code
	out.calls = f.recorded()

	return out
}
