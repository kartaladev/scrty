package oidc_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/oidc"
)

// TestAuthorize_HandoffChallenge pins that a handoff challenge given at the
// login start travels through the flow to the callback's result, and that a
// malformed one refuses the start before any flow is stored.
func TestAuthorize_HandoffChallenge(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)

	type testCase struct {
		name   string
		opts   []oidc.AuthorizeOption
		assert func(t *testing.T, e *callbackEnv, auth oidc.Authorization, err error)
	}

	// completesWith requires a stored flow holding want, and a callback whose
	// result carries it.
	completesWith := func(want string) func(*testing.T, *callbackEnv, oidc.Authorization, error) {
		return func(t *testing.T, e *callbackEnv, auth oidc.Authorization, err error) {
			t.Helper()
			require.NoError(t, err)
			e.auth = auth
			e.flow = authorizeFlow(t, e.m, auth.Handle)
			assert.Equal(t, want, e.flow.HandoffChallenge)

			e.reissue(t, nil)
			e.expectBroker(1)
			res, err := e.genuine(t)
			require.NoError(t, err)
			assert.Equal(t, want, res.HandoffChallenge, "the callback hands the challenge on for the handoff's binding")
		}
	}
	refused := func(t *testing.T, e *callbackEnv, auth oidc.Authorization, err error) {
		t.Helper()
		require.ErrorIs(t, err, oidc.ErrInvalidHandoffChallenge)
		assert.NotErrorIs(t, err, oidc.ErrConfig, "a malformed challenge is the request's, not a wiring error")
		assert.Zero(t, auth)
		store, ok := oidc.WiringOf(e.m).Flows.(*oidc.MemoryFlowStore)
		require.True(t, ok)
		assert.Equal(t, 1, oidc.FlowCountForTest(store), "only the env's own flow is stored; the refused start stored none")
	}

	cases := []testCase{
		{
			name:   "a well-formed challenge reaches the callback result",
			opts:   []oidc.AuthorizeOption{oidc.WithAuthorizeHandoffChallenge(rfc7636Challenge)},
			assert: completesWith(rfc7636Challenge),
		},
		{
			name:   "a start without a challenge carries none",
			assert: completesWith(""),
		},
		{
			name:   "a nil option is ignored",
			opts:   []oidc.AuthorizeOption{nil},
			assert: completesWith(""),
		},
		{
			name:   "a malformed challenge refuses the start and stores no flow",
			opts:   []oidc.AuthorizeOption{oidc.WithAuthorizeHandoffChallenge(rfc7636Challenge + "=")},
			assert: refused,
		},
		{
			name:   "an empty challenge given explicitly is malformed",
			opts:   []oidc.AuthorizeOption{oidc.WithAuthorizeHandoffChallenge("")},
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newCallbackEnv(t, now, nil)
			auth, err := e.m.Authorize(t.Context(), "corp", "/after", tc.opts...)
			tc.assert(t, e, auth, err)
		})
	}
}
