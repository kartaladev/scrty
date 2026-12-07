package httpsec

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/session"
)

// TestAdminJudgeAccessTokenCaller pins how the administration checks judge an
// access-token caller as a resource server publishes it, for the publications
// no provider in this module issues end to end: a provider token whose
// sign-in recorded no time (the provider refuses such a sign-in), one
// declared external, and a caller published as an access token with no token
// beside it. Each is the safe refusal: 401, with max_age for a write that
// cannot be judged recent.
func TestAdminJudgeAccessTokenCaller(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		op       string
		kind     factor.Kind
		external bool
		authTime time.Duration // before now; negative for none
		noToken  bool
		assert   func(t *testing.T, err error)
	}

	unauthenticated := func(t *testing.T, err error) {
		t.Helper()

		require.ErrorIs(t, err, ErrAuthenticationRequired)
		assert.Equal(t, http.StatusUnauthorized, StatusForError(err))
	}

	notRecent := func(t *testing.T, err error) {
		t.Helper()

		var stale *InsufficientUserAuthenticationError
		require.ErrorAs(t, err, &stale)
		assert.Equal(t, DefaultAdminRecency, stale.Window)
		assert.Equal(t, http.StatusUnauthorized, StatusForError(err))
	}

	admitted := func(t *testing.T, err error) {
		t.Helper()

		require.NoError(t, err)
	}

	cases := []testCase{
		{name: "no authentication time, write", op: OperationAdminUsersDeactivate, kind: factor.AccessToken, authTime: -1, assert: notRecent},
		{name: "no authentication time, read", op: OperationAdminUsersList, kind: factor.AccessToken, authTime: -1, assert: admitted},
		{name: "recent authentication time, write", op: OperationAdminUsersDeactivate, kind: factor.AccessToken, authTime: time.Minute, assert: admitted},
		{name: "a provider token declared external", op: OperationAdminUsersList, kind: factor.AccessToken, external: true, assert: unauthenticated},
		{name: "an external token", op: OperationAdminUsersList, kind: factor.ExternalAccessToken, assert: unauthenticated},
		{name: "an unnamed kind", op: OperationAdminUsersList, kind: "", assert: unauthenticated},
		{name: "a caller with no token beside it", op: OperationAdminUsersList, kind: factor.AccessToken, noToken: true, assert: unauthenticated},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := &adminFeature{cfg: newAdminConfig()}
			require.NoError(t, a.settleGate(&config{clock: clock.System()}))

			i := slices.IndexFunc(adminOperations[:], func(op adminOperation) bool { return op.id == tc.op })
			require.GreaterOrEqual(t, i, 0)

			tok := &AccessToken{Scopes: []string{DefaultAdminTokenScope}}
			if tc.authTime >= 0 {
				tok.AuthTime = time.Now().Add(-tc.authTime)
			}

			root := &identity.AssignedRole{ID: "g-root", Name: "root", Primary: true, SuperRole: true}
			auth := &authenticate.Authentication{
				Principal:   &identity.Principal{ID: "u-admin", Roles: []*identity.AssignedRole{root}, ActiveRole: root},
				Credentials: accessTokenCredentials{kind: tc.kind, external: tc.external},
				Time:        time.Now(),
			}

			ex := newScopeExchange(t)

			ctx := WithCaller(ex.Context(), auth)
			if !tc.noToken {
				ctx = withAccessToken(ctx, tok)
			}

			ex.Authentication = auth
			ex.SetContext(withAccessTokenCaller(ctx, true))
			ex.accessTokenClaimed = true

			tc.assert(t, a.judge(ex, adminCall{op: &adminOperations[i]}))
		})
	}
}

// TestAdminAdmitSessionBearer pins the session-bearer caller inside the
// endpoints. Only the session a built-in bearer published and marked
// (Exchange.bearerSession) is one, and only with the opt-in; a credential a
// consumer's own bearer recorded (RecordPresentedToken) admits nothing, and a
// request that presented one is not judged as a cookie caller either, though
// a checked cookie session stands. On a chain that confines session
// references a session bearer is refused even where the opt-in admits one
// (decision C): construction refuses that wiring already
// (TestAdminEndpointsConstruction); this holds the line should it ever be
// built, since confinement itself admits every built-in endpoint.
func TestAdminAdmitSessionBearer(t *testing.T) {
	t.Parallel()

	// The mark a request's bearer left.
	type bearerMark int

	const (
		markBuiltIn bearerMark = iota // a built-in bearer marked the session it published
		markNone                      // a credential was recorded, no built-in bearer marked anything
		markOther                     // a built-in bearer marked another session
	)

	type testCase struct {
		name      string
		optIn     bool
		confining bool
		blankUser bool // the session and its principal name no user
		mark      bearerMark

		// cookie makes the chain a cookie chain whose cookie authentication
		// checked the request's session (Exchange.csrfChecked).
		cookie bool

		assert func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()

		require.ErrorIs(t, err, ErrAuthenticationRequired)
	}

	cases := []testCase{
		{name: "opted in, references not confined", optIn: true, mark: markBuiltIn, assert: func(t *testing.T, err error) { t.Helper(); require.NoError(t, err) }},
		{name: "opted in, references confined", optIn: true, confining: true, assert: refused},
		{name: "not opted in", assert: refused},
		{name: "opted in, a session naming no user", optIn: true, blankUser: true, assert: refused},
		{name: "opted in, a credential no built-in bearer marked", optIn: true, mark: markNone, assert: refused},
		{name: "opted in, the mark names another session", optIn: true, mark: markOther, assert: refused},
		{name: "not opted in, a credential no built-in bearer marked", mark: markNone, assert: refused},
		{
			name: "opted in, a credential no built-in bearer marked, beside a checked cookie session", optIn: true,
			mark: markNone, cookie: true, assert: refused,
		},
		{
			name: "not opted in, a credential no built-in bearer marked, beside a checked cookie session",
			mark: markNone, cookie: true, assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a := &adminFeature{cfg: newAdminConfig()}
			a.cfg.sessionBearer = tc.optIn
			a.gate.confining = tc.confining
			a.gate.cookieChain = tc.cookie

			user := identity.UserID("u-admin")
			if tc.blankUser {
				user = " "
			}

			root := &identity.AssignedRole{ID: "g-root", Name: "root", Primary: true, SuperRole: true}
			auth := &authenticate.Authentication{
				Principal: &identity.Principal{ID: user, Roles: []*identity.AssignedRole{root}, ActiveRole: root},
				Time:      time.Now(),
			}

			ex := newScopeExchange(t)
			ex.Authentication = auth
			ex.Session = &session.Session{ID: "s-1", UserID: user, AuthenticatedAt: time.Now()}
			ex.SetContext(WithSession(WithCaller(ex.Context(), auth), ex.Session))
			ex.RecordPresentedToken("s-1")

			switch tc.mark {
			case markBuiltIn:
				ex.bearerSession = ex.Session
			case markOther:
				ex.bearerSession = &session.Session{ID: "s-other", UserID: user, AuthenticatedAt: time.Now()}
			case markNone:
			}

			if tc.cookie {
				ex.csrfChecked = ex.Session
			}

			_, err := a.admitCaller(ex)
			tc.assert(t, err)
		})
	}
}
