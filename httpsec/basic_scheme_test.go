package httpsec_test

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
)

// schemeOutcome is what one Authorization header made of a Basic chain.
type schemeOutcome struct {
	err error
	// ran is whether the handler ran, and caller whether it ran with a
	// caller published.
	ran, caller bool
	challenge   string
}

// TestBasicAuth_AcceptsCredentialsInRFC9110Shapes pins that Basic matches its
// scheme as RFC 9110 §11.1 and §11.4 define it: case-insensitively, followed
// by one or more spaces. A header in another shape names no Basic credential
// and passes through for whoever claims it; a claimed credential that does
// not decode is a failed authentication, challenged.
func TestBasicAuth_AcceptsCredentialsInRFC9110Shapes(t *testing.T) {
	t.Parallel()

	cred := base64.StdEncoding.EncodeToString([]byte(chargeUsername + ":" + chargePassword))

	accepted := func(t *testing.T, got schemeOutcome) {
		t.Helper()

		require.NoError(t, got.err)
		assert.True(t, got.caller, "the handler runs with the caller")
	}
	passedThrough := func(t *testing.T, got schemeOutcome) {
		t.Helper()

		require.NoError(t, got.err)
		assert.True(t, got.ran, "a header that names no Basic credential passes through")
		assert.False(t, got.caller, "and authenticates nobody")
	}

	type testCase struct {
		name   string
		header string
		assert func(t *testing.T, got schemeOutcome)
	}

	cases := []testCase{
		{name: "the scheme as registered", header: "Basic " + cred, assert: accepted},
		{name: "the scheme in upper case", header: "BASIC " + cred, assert: accepted},
		{name: "the scheme in mixed case", header: "bAsIc " + cred, assert: accepted},
		{name: "two spaces after the scheme", header: "Basic  " + cred, assert: accepted},
		{name: "a tab after the scheme is not the separator", header: "Basic\t" + cred, assert: passedThrough},
		{name: "the scheme with no credential", header: "Basic", assert: passedThrough},
		{name: "the scheme and a space with no credential", header: "Basic ", assert: passedThrough},
		{name: "a scheme that only starts like Basic", header: "Basically " + cred, assert: passedThrough},
		// U+017F (long s) folds to "s" under Unicode case folding, which RFC
		// 9110's ASCII-only scheme comparison does not do.
		{name: "a look-alike scheme with a long s", header: "Ba\u017fic " + cred, assert: passedThrough},
		// U+00A0 is no separator: only SP is (1*SP).
		{name: "a no-break space after the scheme", header: "Basic\u00a0" + cred, assert: passedThrough},
		{
			name:   "a credential that is not base64",
			header: "BASIC not-base64!!",
			assert: func(t *testing.T, got schemeOutcome) {
				t.Helper()

				require.ErrorIs(t, got.err, authenticate.ErrAuthenticationFailed)
				assert.False(t, got.ran)
				assert.Equal(t, `Basic realm="Restricted"`, got.challenge)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newChargeRig(t, chargeRigSpec{})

			var got schemeOutcome

			run := r.chain.Assemble(func(ex *httpsec.Exchange) error {
				got.ran = true
				_, got.caller = authenticate.AuthenticationFromContext(ex.Context())

				return nil
			})

			rec := httptest.NewRecorder()
			req := rawBasicRequest(t.Context(), "")
			req.Header.Set("Authorization", tc.header)
			got.err = run(httpsec.NewExchange(context.WithoutCancel(t.Context()),
				httpsec.NewHTTPRequest(req), httpsec.NewHTTPResponseWriter(rec)))
			got.challenge = rec.Header().Get("WWW-Authenticate")

			tc.assert(t, got)
		})
	}
}
