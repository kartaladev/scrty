package httpsec_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/apikey"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/magiclink"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/authenticate/passkey"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/recovery"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store"
	"github.com/kartaladev/scrty/token/onetime"
)

// wantStatus asserts the HTTP status StatusForError mapped an error to.
func wantStatus(want int) func(*testing.T, int) {
	return func(t *testing.T, got int) {
		t.Helper()
		assert.Equal(t, want, got)
	}
}

func TestStatusForError(t *testing.T) {
	t.Parallel()

	// A source guard's refusal of a check its shared limiter could not make
	// because the backend is down, exactly as the guard builds it.
	outage := guardRefusalOver(t, fmt.Errorf("dial: %w", ratelimit.ErrBackendUnavailable))

	type testCase struct {
		name   string
		err    error
		assert func(t *testing.T, got int)
	}

	cases := []testCase{
		{name: "authentication required", err: httpsec.ErrAuthenticationRequired, assert: wantStatus(401)},
		{name: "authorize's authentication required", err: authorize.ErrAuthenticationRequired, assert: wantStatus(401)},
		{
			name:   "the stage's wrap matches both identities",
			err:    fmt.Errorf("%w: %w", httpsec.ErrAuthenticationRequired, authorize.ErrAuthenticationRequired),
			assert: wantStatus(401),
		},
		{
			name:   "a session reference outside the requests confinement accepts",
			err:    httpsec.ErrSessionReferenceNotAccepted,
			assert: wantStatus(401),
		},
		{
			name:   "a session cookie presented more than once",
			err:    httpsec.ErrDuplicateSessionCookie,
			assert: wantStatus(401),
		},
		{name: "authentication failed", err: authenticate.ErrAuthenticationFailed, assert: wantStatus(401)},
		{name: "a role switch to a role not held is a denial", err: httpsec.ErrRoleNotHeld, assert: wantStatus(403)},
		{name: "role switching not enabled is not a refusal", err: httpsec.ErrRoleSwitchingDisabled, assert: wantStatus(500)},
		{
			name:   "user store unavailable",
			err:    fmt.Errorf("login: %w", authenticate.ErrUnavailable),
			assert: wantStatus(401),
		},
		{
			name:   "password verification busy",
			err:    fmt.Errorf("login: %w", authenticate.ErrVerificationBusy),
			assert: wantStatus(503),
		},
		{
			name:   "password verification busy, joined with the context that ended the wait",
			err:    errors.Join(authenticate.ErrVerificationBusy, context.DeadlineExceeded),
			assert: wantStatus(503),
		},
		{name: "session idle", err: policy.ErrSessionIdle, assert: wantStatus(401)},
		{name: "throttled source", err: ratelimit.ErrThrottled, assert: wantStatus(401)},
		{
			name:   "a source-guard refusal wrapping a backend outage reads as throttled",
			err:    outage,
			assert: wantStatus(401),
		},
		{name: "access denied", err: authorize.ErrAccessDenied, assert: wantStatus(403)},
		{name: "reasonless policy deny", err: policy.ErrDenied, assert: wantStatus(403)},
		{name: "second factor required", err: policy.ErrMFARequired, assert: wantStatus(403)},
		{name: "second factor unsatisfiable", err: policy.ErrMFARequirementUnsatisfiable, assert: wantStatus(403)},
		{name: "second factor enrolment required", err: policy.ErrMFAEnrolmentRequired, assert: wantStatus(403)},
		{name: "second factor on the first factor's channel", err: policy.ErrSecondFactorSameChannel, assert: wantStatus(403)},
		{name: "provider assurance not met", err: policy.ErrFederatedAssuranceNotMet, assert: wantStatus(403)},
		{name: "access token's sign-in too weak", err: policy.ErrInsufficientUserAuthentication, assert: wantStatus(401)},
		{name: "invalid second-factor code", err: mfa.ErrInvalidCode, assert: wantStatus(401)},
		{name: "throttled second-factor verification", err: mfa.ErrVerifyThrottled, assert: wantStatus(401)},
		{name: "exhausted second-factor attempts", err: mfa.ErrVerifyAttemptsExhausted, assert: wantStatus(401)},
		{name: "second-factor method on the first factor's channel", err: mfa.ErrSameChannel, assert: wantStatus(403)},
		{name: "already enrolled", err: mfa.ErrAlreadyEnrolled, assert: wantStatus(403)},
		{
			name:   "authenticator itself refused",
			err:    fmt.Errorf("%w: suspected clone", mfa.ErrAuthenticatorRefused),
			assert: wantStatus(403),
		},
		{
			name:   "an invalid, expired or voided emailed code, answered by the invalid-code row",
			err:    mfa.ErrEmailCodeInvalid,
			assert: wantStatus(401),
		},
		{name: "throttled enrolment", err: mfa.ErrEnrolmentThrottled, assert: wantStatus(401)},
		{name: "wrapped invalid code", err: fmt.Errorf("verifying: %w", mfa.ErrInvalidCode), assert: wantStatus(401)},
		{name: "malformed login", err: httpsec.ErrCredentialsMissing, assert: wantStatus(400)},
		{name: "host not allowed", err: fmt.Errorf("resolve: %w", httpsec.ErrHostNotAllowed), assert: wantStatus(400)},
		{name: "invalid DPoP proof", err: fmt.Errorf("bearer: %w", httpsec.ErrInvalidDPoPProof), assert: wantStatus(401)},
		{name: "DPoP nonce required", err: fmt.Errorf("bearer: %w", httpsec.ErrDPoPNonceRequired), assert: wantStatus(401)},
		{name: "certificate binding", err: fmt.Errorf("bearer: %w", httpsec.ErrCertificateBinding), assert: wantStatus(401)},
		{name: "cross-site request", err: fmt.Errorf("csrf: %w", httpsec.ErrCrossSiteRequest), assert: wantStatus(403)},
		{name: "cross-site signal stream", err: fmt.Errorf("stream: %w", httpsec.ErrCrossSiteStream), assert: wantStatus(403)},
		{name: "a writer that cannot stream", err: fmt.Errorf("stream: %w", httpsec.ErrStreamingUnsupported), assert: wantStatus(501)},
		{name: "an interceptor that wrote before a stream started", err: fmt.Errorf("stream: %w", httpsec.ErrStreamingStarted), assert: wantStatus(500)},
		{name: "automation challenge refused", err: fmt.Errorf("login: %w", httpsec.ErrChallengeRequired), assert: wantStatus(403)},
		{
			name:   "automation challenge verifier outage",
			err:    fmt.Errorf("%w: %w", httpsec.ErrChallengeUnavailable, errors.New("dial: connection refused")),
			assert: wantStatus(500),
		},
		{
			name:   "a challenge verifier outage whose cause wraps a refusal is still a dependency failure",
			err:    fmt.Errorf("%w: %w", httpsec.ErrChallengeUnavailable, authenticate.ErrAuthenticationFailed),
			assert: wantStatus(500),
		},
		{name: "sign-in handle not found", err: fmt.Errorf("ending: %w", httpsec.ErrSessionHandleNotFound), assert: wantStatus(404)},
		{name: "sign-in listing outage", err: fmt.Errorf("listing: %w", session.ErrListUnavailable), assert: wantStatus(500)},
		{name: "request too large", err: httpsec.ErrRequestTooLarge, assert: wantStatus(413)},
		{name: "reused password", err: password.ErrReused, assert: wantStatus(422)},
		{
			name:   "wrapped reused password",
			err:    fmt.Errorf("change: %w", password.ErrReused),
			assert: wantStatus(422),
		},
		{name: "a rejected password", err: password.ErrPasswordRejected, assert: wantStatus(422)},
		{
			name:   "a rejected password naming a rule",
			err:    fmt.Errorf("change: %w", password.RejectedError{Rule: password.RuleCommon}),
			assert: wantStatus(422),
		},
		{name: "the reused refusal is also a rejected password", err: password.ErrReused, assert: wantStatus(422)},
		{name: "a breach lookup that could not answer is a dependency failure", err: password.ErrLookupUnavailable, assert: wantStatus(500)},
		{name: "password history unavailable is a dependency failure", err: password.ErrHistoryUnavailable, assert: wantStatus(500)},
		{
			name:   "password history unavailable wrapping a database error is a dependency failure",
			err:    fmt.Errorf("%w: %w", password.ErrHistoryUnavailable, errors.New("db down")),
			assert: wantStatus(500),
		},
		{name: "account locked", err: lockout.ErrAccountLocked, assert: wantStatus(429)},
		{name: "account held", err: lockout.ErrAccountHeld, assert: wantStatus(429)},
		{
			name:   "concealed account lock answers as the authentication failure",
			err:    errors.Join(authenticate.ErrAuthenticationFailed, lockout.ErrAccountLocked),
			assert: wantStatus(401),
		},
		{name: "disclosed inactive account", err: authenticate.ErrAccountInactive, assert: wantStatus(403)},
		{name: "wrapped invalid access token", err: fmt.Errorf("x: %w", httpsec.ErrInvalidToken), assert: wantStatus(401)},
		{name: "insufficient user authentication, ahead of reauthentication required", err: fmt.Errorf("x: %w", httpsec.ErrInsufficientUserAuthentication), assert: wantStatus(401)},
		{name: "a recency guard's stale access token, ahead of reauthentication required", err: fmt.Errorf("x: %w", &httpsec.InsufficientUserAuthenticationError{Window: time.Minute}), assert: wantStatus(401)},
		{name: "insufficient scope of an access-token caller", err: fmt.Errorf("x: %w", httpsec.ErrInsufficientScope), assert: wantStatus(403)},
		{
			name:   "concealed inactive account answers as the authentication failure",
			err:    errors.Join(authenticate.ErrAuthenticationFailed, authenticate.ErrAccountInactive),
			assert: wantStatus(401),
		},
		{name: "too many sessions", err: policy.ErrTooManySessions, assert: wantStatus(429)},
		{
			name:   "wrapped renewal conflict",
			err:    fmt.Errorf("renewing: %w", httpsec.ErrSessionRenewalConflict),
			assert: wantStatus(409),
		},
		{
			name:   "the session core's renewal conflict, unwrapped by the chain",
			err:    fmt.Errorf("rotating: %w", session.ErrRenewalConflict),
			assert: wantStatus(409),
		},
		{name: "renewal throttled", err: fmt.Errorf("renewing: %w", httpsec.ErrRenewalThrottled), assert: wantStatus(429)},
		{
			name:   "reused session joined with authentication required",
			err:    errors.Join(httpsec.ErrAuthenticationRequired, session.ErrReused),
			assert: wantStatus(401),
		},
		{name: "unknown identity provider", err: oidc.ErrUnknownProvider, assert: wantStatus(404)},
		{name: "unknown MFA method", err: httpsec.ErrUnknownMFAMethod, assert: wantStatus(404)},
		{name: "MFA method not usable", err: fmt.Errorf("x: %w", httpsec.ErrMFAMethodNotUsable), assert: wantStatus(403)},
		{name: "no MFA challenge pending", err: fmt.Errorf("x: %w", httpsec.ErrNoMFAChallengePending), assert: wantStatus(403)},
		{name: "invalid logout token", err: oidc.ErrInvalidLogoutToken, assert: wantStatus(400)},
		{name: "invalid handoff is an authentication failure with no row", err: oidc.ErrInvalidHandoff, assert: wantStatus(401)},
		{name: "issuer mismatch is an authentication failure with no row", err: oidc.ErrIssuerMismatch, assert: wantStatus(401)},
		{name: "issuer missing is an authentication failure with no row", err: oidc.ErrIssuerMissing, assert: wantStatus(401)},
		{name: "wrapped invalid ID token", err: fmt.Errorf("x: %w", oidc.ErrInvalidIDToken), assert: wantStatus(401)},

		{
			name:   "wrapped sentinel keeps its status",
			err:    fmt.Errorf("evaluating the rule set: %w", authorize.ErrAccessDenied),
			assert: wantStatus(403),
		},
		{
			name:   "joined verification failure keeps its status",
			err:    errors.Join(authenticate.ErrAuthenticationFailed, errors.New("token: signature invalid")),
			assert: wantStatus(401),
		},
		{
			name:   "second-factor challenge",
			err:    &httpsec.ChallengeError{Kind: policy.ChallengeMFA},
			assert: wantStatus(401),
		},
		{
			name:   "password-change challenge",
			err:    &httpsec.ChallengeError{Kind: policy.ChallengePasswordChange},
			assert: wantStatus(403),
		},
		{
			name:   "enrolment challenge",
			err:    &httpsec.ChallengeError{Kind: policy.ChallengeMFAEnrolment},
			assert: wantStatus(403),
		},
		{
			name:   "account-recovery challenge",
			err:    &httpsec.ChallengeError{Kind: policy.ChallengeAccountRecovery},
			assert: wantStatus(403),
		},
		{name: "refused recovery", err: recovery.ErrRefused, assert: wantStatus(401)},
		{name: "wrapped refused recovery", err: fmt.Errorf("completing: %w", recovery.ErrRefused), assert: wantStatus(401)},
		{name: "malformed recovery", err: recovery.ErrMalformed, assert: wantStatus(400)},
		{name: "recovery not yet completable", err: recovery.ErrNotYetCompletable, assert: wantStatus(409)},
		{name: "recovery cool-down", err: recovery.ErrCooldown, assert: wantStatus(403)},
		{name: "reauthentication required", err: recovery.ErrReauthenticationRequired, assert: wantStatus(403)},
		{name: "one-time token issuance limit", err: onetime.ErrIssueLimitReached, assert: wantStatus(429)},
		{
			name:   "wrapped one-time token issuance limit",
			err:    fmt.Errorf("issuing: %w", onetime.ErrIssueLimitReached),
			assert: wantStatus(429),
		},
		{name: "API key naming no key of the caller", err: apikey.ErrKeyNotFound, assert: wantStatus(404)},
		{name: "wrapped API key naming no key", err: fmt.Errorf("revoking: %w", apikey.ErrKeyNotFound), assert: wantStatus(404)},
		{name: "refused magic-link redemption", err: magiclink.ErrInvalidLink, assert: wantStatus(401)},
		{name: "wrapped refused magic-link redemption", err: fmt.Errorf("redeeming: %w", magiclink.ErrInvalidLink), assert: wantStatus(401)},
		{name: "refused password reset", err: passwordreset.ErrInvalidReset, assert: wantStatus(400)},
		{name: "wrapped refused password reset", err: fmt.Errorf("redeeming: %w", passwordreset.ErrInvalidReset), assert: wantStatus(400)},
		{name: "admin reset trigger not allowed", err: passwordreset.ErrTriggerNotAllowed, assert: wantStatus(409)},
		{name: "wrapped admin reset trigger refusal", err: fmt.Errorf("triggering: %w", &passwordreset.TriggerRefusal{}), assert: wantStatus(409)},
		{name: "admin reset trigger limited", err: passwordreset.ErrTriggerLimited, assert: wantStatus(429)},
		{name: "wrapped admin reset trigger limit", err: fmt.Errorf("triggering: %w", &passwordreset.TriggerLimited{}), assert: wantStatus(429)},
		{name: "admin reset trigger unavailable", err: passwordreset.ErrTriggerUnavailable, assert: wantStatus(503)},
		{name: "wrapped admin reset trigger unavailable", err: fmt.Errorf("triggering: %w", passwordreset.ErrTriggerUnavailable), assert: wantStatus(503)},
		{name: "a password changed between load and write", err: identity.ErrNotUpdated, assert: wantStatus(409)},
		{name: "wrapped password changed between load and write", err: fmt.Errorf("writing: %w", identity.ErrNotUpdated), assert: wantStatus(409)},
		{name: "refused API key rotation", err: apikey.ErrRotationRefused, assert: wantStatus(409)},
		{name: "wrapped refused API key rotation", err: fmt.Errorf("rotating: %w", apikey.ErrRotationRefused), assert: wantStatus(409)},
		{name: "throttled saved-code presentation", err: recovery.ErrCodeThrottled, assert: wantStatus(401)},
		{name: "suspected passkey clone", err: passkey.ErrCloneSuspected, assert: wantStatus(403)},
		{name: "suspended passkey", err: passkey.ErrSuspended, assert: wantStatus(403)},
		{name: "pending passkey", err: passkey.ErrPending, assert: wantStatus(403)},
		{name: "passkey attestation refused", err: passkey.ErrAttestationRefused, assert: wantStatus(403)},
		{name: "passkey limit reached", err: passkey.ErrPerUserLimitReached, assert: wantStatus(403)},
		{name: "passkey reauthentication required", err: passkey.ErrReauthenticationRequired, assert: wantStatus(403)},
		{name: "recency reauthentication required", err: httpsec.ErrReauthenticationRequired, assert: wantStatus(403)},
		{name: "reauthentication method not usable", err: httpsec.ErrReauthenticationMethodNotUsable, assert: wantStatus(403)},
		{
			name:   "recency refusal carrying its window",
			err:    fmt.Errorf("guard: %w", &httpsec.ReauthenticationRequiredError{Window: 5 * time.Minute}),
			assert: wantStatus(403),
		},
		{name: "passkey not found", err: passkey.ErrNotFound, assert: wantStatus(404)},
		{name: "wrapped passkey not found", err: fmt.Errorf("removing: %w", passkey.ErrNotFound), assert: wantStatus(404)},
		{name: "throttled passkey registration begin", err: passkey.ErrRegistrationThrottled, assert: wantStatus(401)},
		{
			// The chain answers an unreadable ceremony response as the
			// missing-credentials refusal, keeping the core's reachable.
			name: "unreadable passkey response", err: passkey.ErrMalformedResponse, assert: wantStatus(400),
		},
		{
			name:   "a consumer's own challenge kind",
			err:    &httpsec.ChallengeError{Kind: policy.ChallengeKind(100)},
			assert: wantStatus(401),
		},
		{
			name: "a challenge reached through a wrap is still a challenge",
			err: fmt.Errorf("completing the login: %w",
				&httpsec.ChallengeError{Kind: policy.ChallengePasswordChange}),
			assert: wantStatus(403),
		},
		{
			name: "a challenge outranks a sentinel it wraps",
			err: fmt.Errorf("%w: %w",
				&httpsec.ChallengeError{Kind: policy.ChallengeMFA}, authorize.ErrAccessDenied),
			assert: wantStatus(401),
		},
		{name: "an invalid authorization request", err: httpsec.ErrOIDCInvalidAuthorization, assert: wantStatus(400)},
		{name: "the provider's invalid authorization request", err: oidcprovider.ErrInvalidAuthorization, assert: wantStatus(400)},
		{name: "an unknown handle", err: httpsec.ErrOIDCUnknownHandle, assert: wantStatus(400)},
		{name: "the provider's unknown handle", err: oidcprovider.ErrUnknownHandle, assert: wantStatus(400)},
		{name: "a malformed consent", err: httpsec.ErrOIDCConsentMalformed, assert: wantStatus(400)},
		{name: "the provider's malformed consent", err: oidcprovider.ErrConsentMalformed, assert: wantStatus(400)},
		{name: "a sign-in needing re-authentication", err: httpsec.ErrOIDCReauthenticate, assert: wantStatus(401)},
		{name: "the provider's re-authentication", err: oidcprovider.ErrReauthenticate, assert: wantStatus(401)},
		{name: "another user's consent", err: httpsec.ErrOIDCForeignConsent, assert: wantStatus(404)},
		{name: "an end-session request ending nothing", err: httpsec.ErrOIDCInvalidEndSession, assert: wantStatus(400)},
		{name: "the provider's end-session request ending nothing", err: oidcprovider.ErrInvalidEndSession, assert: wantStatus(400)},
		{name: "a throttled browser endpoint", err: httpsec.ErrOIDCThrottled, assert: wantStatus(429)},
		{
			name:   "a throttled browser endpoint, joined with the throttle it wraps",
			err:    fmt.Errorf("%w: %w", httpsec.ErrOIDCThrottled, ratelimit.ErrThrottled),
			assert: wantStatus(429),
		},
		{name: "the provider's foreign consent", err: oidcprovider.ErrForeignConsent, assert: wantStatus(404)},
		{name: "the provider's invalid user code", err: oidcprovider.ErrInvalidUserCode, assert: wantStatus(400)},
		{name: "the provider's throttled user-code entry", err: oidcprovider.ErrUserCodeThrottled, assert: wantStatus(429)},
		{
			name:   "the provider's throttled user-code entry, joined with the throttle it matches",
			err:    errors.Join(oidcprovider.ErrUserCodeThrottled, ratelimit.ErrThrottled),
			assert: wantStatus(429),
		},
		{name: "a provider dependency failure", err: oidcprovider.ErrDependency, assert: wantStatus(500)},
		{name: "a recovery's dependency failure", err: recovery.ErrDependency, assert: wantStatus(500)},
		{
			name:   "a recovery's dependency failure is 500 whatever its cause wraps",
			err:    fmt.Errorf("%w: %w", recovery.ErrDependency, authenticate.ErrAuthenticationFailed),
			assert: wantStatus(500),
		},
		{
			name:   "a provider dependency failure outranks a refusal its cause wraps",
			err:    fmt.Errorf("%w: %w", oidcprovider.ErrDependency, authenticate.ErrAuthenticationFailed),
			assert: wantStatus(500),
		},
		{
			name:   "a provider dependency failure outranks a challenge it arrives with",
			err:    errors.Join(&httpsec.ChallengeError{Kind: policy.ChallengePasswordChange}, oidcprovider.ErrDependency),
			assert: wantStatus(500),
		},
		{
			name:   "sessions not revoked is 500 whatever the revoker's error wraps",
			err:    fmt.Errorf("%w: %w", admin.ErrSessionsNotRevoked, fmt.Errorf("session backend: %w", admin.ErrNotFound)),
			assert: wantStatus(500),
		},
		{
			name:   "sessions not revoked outranks a stale update its cause wraps",
			err:    fmt.Errorf("%w: %w", admin.ErrSessionsNotRevoked, fmt.Errorf("session backend: %w", admin.ErrStaleUpdate)),
			assert: wantStatus(500),
		},
		{
			name:   "sessions not revoked outranks an escalation its cause wraps",
			err:    fmt.Errorf("%w: %w", admin.ErrSessionsNotRevoked, fmt.Errorf("session backend: %w", admin.ErrEscalation)),
			assert: wantStatus(500),
		},
		{
			name:   "sessions not revoked joined with a refusal it does not wrap is still 500",
			err:    errors.Join(admin.EscalationError{Rule: admin.RuleSelf}, admin.ErrSessionsNotRevoked),
			assert: wantStatus(500),
		},
		{
			name:   "an unrecognised error is a server fault",
			err:    errors.New("connection refused to db-primary:5432"),
			assert: wantStatus(500),
		},
		{name: "nil is a server fault", err: nil, assert: wantStatus(500)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, httpsec.StatusForError(tc.err))
		})
	}
}

// TestStatusForError_OIDCDependencyFailureHasNoBody pins that a provider
// dependency failure reaching the default handling writes the status and no text.
func TestStatusForError_OIDCDependencyFailureHasNoBody(t *testing.T) {
	t.Parallel()

	const secret = "connection refused to db-primary:5432"

	failing := httpsec.InterceptorFunc(func(*httpsec.Exchange, httpsec.Next) error {
		return fmt.Errorf("%w: %s", oidcprovider.ErrDependency, secret)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(failing, httpsec.OrderOIDCProvider))
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	chain.Middleware()(http.NotFoundHandler()).ServeHTTP(rec,
		httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/token", nil))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Empty(t, rec.Body.String())
}

// TestOIDCRefusalsWrapTheProvidersOwn pins that a consumer matching either
// identity reaches each refusal.
func TestOIDCRefusalsWrapTheProvidersOwn(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		err    error
		assert func(t *testing.T, err error)
	}

	wraps := func(counterpart error) func(*testing.T, error) {
		return func(t *testing.T, err error) {
			t.Helper()
			require.ErrorIs(t, err, counterpart)
			assert.Contains(t, err.Error(), "httpsec: ")
		}
	}

	cases := []testCase{
		{name: "invalid authorization", err: httpsec.ErrOIDCInvalidAuthorization, assert: wraps(oidcprovider.ErrInvalidAuthorization)},
		{name: "unknown handle", err: httpsec.ErrOIDCUnknownHandle, assert: wraps(oidcprovider.ErrUnknownHandle)},
		{name: "malformed consent", err: httpsec.ErrOIDCConsentMalformed, assert: wraps(oidcprovider.ErrConsentMalformed)},
		{name: "re-authentication", err: httpsec.ErrOIDCReauthenticate, assert: wraps(oidcprovider.ErrReauthenticate)},
		{name: "foreign consent", err: httpsec.ErrOIDCForeignConsent, assert: wraps(oidcprovider.ErrForeignConsent)},
		{name: "invalid end session", err: httpsec.ErrOIDCInvalidEndSession, assert: wraps(oidcprovider.ErrInvalidEndSession)},
		{name: "throttled", err: httpsec.ErrOIDCThrottled, assert: wraps(ratelimit.ErrThrottled)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, tc.err)
		})
	}
}

func TestPolicyDenyReason(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		phase  policy.Phase
		assert func(t *testing.T, reason error)
	}

	cases := []testCase{
		{
			name:  "a reasonless deny at login refuses with the engine's substituted sentinel",
			phase: policy.PostAuthentication,
			assert: func(t *testing.T, reason error) {
				require.ErrorIs(t, reason, policy.ErrDenied)
				assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(reason))
				assert.NotEqual(t, http.StatusOK, httpsec.StatusForError(reason))
				assert.False(t, errors.Is(reason, authenticate.ErrAuthenticationFailed),
					"a policy deny must never read as a failed credential")
			},
		},
		{
			name:  "a reasonless deny per request refuses the same way",
			phase: policy.PerRequest,
			assert: func(t *testing.T, reason error) {
				require.ErrorIs(t, reason, policy.ErrDenied)
				assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(reason))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			engine, err := policy.NewEngine(denyPolicy{phase: tc.phase})
			require.NoError(t, err)

			d := engine.EvaluatePhase(t.Context(), tc.phase, &policy.Input{Now: time.Now()})
			require.Equal(t, policy.Deny, d.Outcome)

			reason := httpsec.PolicyDenyReason(d)
			require.Error(t, reason, "a deny the engine reduced always carries a reason")
			tc.assert(t, reason)
		})
	}
}

// sentinelRegistry lists every exported refusal sentinel of the packages whose
// refusals reach a client through this chain. It is written out because
// reflection cannot enumerate package-level variables; declaredErrVars keeps it
// honest by failing when a package exports one that is not listed here.
var sentinelRegistry = map[string]map[string]error{
	"github.com/kartaladev/scrty/authenticate/apikey": {
		"apikey.ErrConfig":             apikey.ErrConfig,
		"apikey.ErrKeyNotFound":        apikey.ErrKeyNotFound,
		"apikey.ErrRotationRefused":    apikey.ErrRotationRefused,
		"apikey.ErrVerificationFailed": apikey.ErrVerificationFailed,
	},
	"github.com/kartaladev/scrty/authenticate/magiclink": {
		"magiclink.ErrConfig":      magiclink.ErrConfig,
		"magiclink.ErrInvalidLink": magiclink.ErrInvalidLink,
	},
	"github.com/kartaladev/scrty/token/onetime": {
		"onetime.ErrConfig":              onetime.ErrConfig,
		"onetime.ErrInvalidToken":        onetime.ErrInvalidToken,
		"onetime.ErrIssueLimitReached":   onetime.ErrIssueLimitReached,
		"onetime.ErrReapUnsupported":     onetime.ErrReapUnsupported,
		"onetime.ErrRetainSinceRequired": onetime.ErrRetainSinceRequired,
		"onetime.ErrSubjectRequired":     onetime.ErrSubjectRequired,
		"onetime.ErrTokenNotFound":       onetime.ErrTokenNotFound,
	},
	"github.com/kartaladev/scrty/authenticate": {
		"authenticate.ErrAuthenticationFailed":    authenticate.ErrAuthenticationFailed,
		"authenticate.ErrAccountInactive":         authenticate.ErrAccountInactive,
		"authenticate.ErrConfig":                  authenticate.ErrConfig,
		"authenticate.ErrNoEligibleAuthenticator": authenticate.ErrNoEligibleAuthenticator,
		"authenticate.ErrUnavailable":             authenticate.ErrUnavailable,
		"authenticate.ErrUnsupportedCredentials":  authenticate.ErrUnsupportedCredentials,
		"authenticate.ErrVerificationBusy":        authenticate.ErrVerificationBusy,
	},
	"github.com/kartaladev/scrty/authorize": {
		"authorize.ErrAccessDenied":           authorize.ErrAccessDenied,
		"authorize.ErrAuthenticationRequired": authorize.ErrAuthenticationRequired,
		"authorize.ErrConfig":                 authorize.ErrConfig,
		"authorize.ErrInvalidAttributes":      authorize.ErrInvalidAttributes,
		"authorize.ErrUnsupportedAttributes":  authorize.ErrUnsupportedAttributes,
		"authorize.ErrNoSubject":              authorize.ErrNoSubject,
		"authorize.ErrNoActiveRole":           authorize.ErrNoActiveRole,
		"authorize.ErrNotGranted":             authorize.ErrNotGranted,
		"authorize.ErrWrongScope":             authorize.ErrWrongScope,
		"authorize.ErrNotOwner":               authorize.ErrNotOwner,
		"authorize.ErrInspectionUnsupported":  authorize.ErrInspectionUnsupported,
	},
	"github.com/kartaladev/scrty/authenticate/mfa": {
		"mfa.ErrAlreadyEnrolled":         mfa.ErrAlreadyEnrolled,
		"mfa.ErrAuthenticatorRefused":    mfa.ErrAuthenticatorRefused,
		"mfa.ErrConfig":                  mfa.ErrConfig,
		"mfa.ErrEmailCodeInvalid":        mfa.ErrEmailCodeInvalid,
		"mfa.ErrEnrolmentThrottled":      mfa.ErrEnrolmentThrottled,
		"mfa.ErrEnrolmentNotRemoved":     mfa.ErrEnrolmentNotRemoved,
		"mfa.ErrInvalidCode":             mfa.ErrInvalidCode,
		"mfa.ErrSameChannel":             mfa.ErrSameChannel,
		"mfa.ErrVerifyAttemptsExhausted": mfa.ErrVerifyAttemptsExhausted,
		"mfa.ErrVerifyThrottled":         mfa.ErrVerifyThrottled,
	},
	"github.com/kartaladev/scrty/authenticate/oidc": {
		"oidc.ErrConfig":                  oidc.ErrConfig,
		"oidc.ErrDiscoveryFailed":         oidc.ErrDiscoveryFailed,
		"oidc.ErrExchangeFailed":          oidc.ErrExchangeFailed,
		"oidc.ErrUserInfoFailed":          oidc.ErrUserInfoFailed,
		"oidc.ErrFlowStoreFull":           oidc.ErrFlowStoreFull,
		"oidc.ErrFlowUnspent":             oidc.ErrFlowUnspent,
		"oidc.ErrHandoffNotFound":         oidc.ErrHandoffNotFound,
		"oidc.ErrHandoffUnbound":          oidc.ErrHandoffUnbound,
		"oidc.ErrInvalidHandoff":          oidc.ErrInvalidHandoff,
		"oidc.ErrInvalidHandoffChallenge": oidc.ErrInvalidHandoffChallenge,
		"oidc.ErrInvalidIDToken":          oidc.ErrInvalidIDToken,
		"oidc.ErrInvalidLogoutToken":      oidc.ErrInvalidLogoutToken,
		"oidc.ErrInvalidState":            oidc.ErrInvalidState,
		"oidc.ErrIssuerMismatch":          oidc.ErrIssuerMismatch,
		"oidc.ErrIssuerMissing":           oidc.ErrIssuerMissing,
		"oidc.ErrLinkExists":              oidc.ErrLinkExists,
		"oidc.ErrLinkNotFound":            oidc.ErrLinkNotFound,
		"oidc.ErrNoLinkedAccount":         oidc.ErrNoLinkedAccount,
		"oidc.ErrProvisioningRefused":     oidc.ErrProvisioningRefused,
		"oidc.ErrRetainSinceRequired":     oidc.ErrRetainSinceRequired,
		"oidc.ErrUnknownProvider":         oidc.ErrUnknownProvider,
		"oidc.ErrUpstreamRequired":        oidc.ErrUpstreamRequired,
	},
	"github.com/kartaladev/scrty/authenticate/passwordreset": {
		"passwordreset.ErrConfig":               passwordreset.ErrConfig,
		"passwordreset.ErrInvalidReset":         passwordreset.ErrInvalidReset,
		"passwordreset.ErrInvitationNotAllowed": passwordreset.ErrInvitationNotAllowed,
		"passwordreset.ErrTriggerNotAllowed":    passwordreset.ErrTriggerNotAllowed,
		"passwordreset.ErrTriggerLimited":       passwordreset.ErrTriggerLimited,
		"passwordreset.ErrTriggerUnavailable":   passwordreset.ErrTriggerUnavailable,
	},
	"github.com/kartaladev/scrty/identity": {
		"identity.ErrUserNotFound":       identity.ErrUserNotFound,
		"identity.ErrNotUpdated":         identity.ErrNotUpdated,
		"identity.ErrUserExists":         identity.ErrUserExists,
		"identity.ErrPrivilegesNotFound": identity.ErrPrivilegesNotFound,
		"identity.ErrNoPrincipal":        identity.ErrNoPrincipal,
		"identity.ErrMissingPort":        identity.ErrMissingPort,
	},
	"github.com/kartaladev/scrty/authenticate/passkey": {
		"passkey.ErrAttestationRefused":       passkey.ErrAttestationRefused,
		"passkey.ErrCloneSuspected":           passkey.ErrCloneSuspected,
		"passkey.ErrConfig":                   passkey.ErrConfig,
		"passkey.ErrDuplicateCredential":      passkey.ErrDuplicateCredential,
		"passkey.ErrPerUserLimitReached":      passkey.ErrPerUserLimitReached,
		"passkey.ErrMalformedResponse":        passkey.ErrMalformedResponse,
		"passkey.ErrNotFound":                 passkey.ErrNotFound,
		"passkey.ErrPending":                  passkey.ErrPending,
		"passkey.ErrReauthenticationRequired": passkey.ErrReauthenticationRequired,
		"passkey.ErrRegistrationThrottled":    passkey.ErrRegistrationThrottled,
		"passkey.ErrSuspended":                passkey.ErrSuspended,
	},
	"github.com/kartaladev/scrty/authenticate/password": {
		"password.ErrConfig":             password.ErrConfig,
		"password.ErrHistoryUnavailable": password.ErrHistoryUnavailable,
		"password.ErrInvalidParameters":  password.ErrInvalidParameters,
		"password.ErrNoRandomSource":     password.ErrNoRandomSource,
		"password.ErrReused":             password.ErrReused,
		"password.ErrPasswordRejected":   password.ErrPasswordRejected,
		"password.ErrLookupUnavailable":  password.ErrLookupUnavailable,
		"password.ErrRuleFailed":         password.ErrRuleFailed,
		"password.ErrTooLong":            password.ErrTooLong,
		"password.ErrContainsNUL":        password.ErrContainsNUL,
		"password.ErrWeakParameters":     password.ErrWeakParameters,
	},
	"github.com/kartaladev/scrty/policy": {
		"policy.ErrConfig":                         policy.ErrConfig,
		"policy.ErrFederatedAssuranceNotMet":       policy.ErrFederatedAssuranceNotMet,
		"policy.ErrMFAEnrolmentRequired":           policy.ErrMFAEnrolmentRequired,
		"policy.ErrMFARequired":                    policy.ErrMFARequired,
		"policy.ErrInsufficientUserAuthentication": policy.ErrInsufficientUserAuthentication,
		"policy.ErrMFARequirementLookupMissing":    policy.ErrMFARequirementLookupMissing,
		"policy.ErrMFARequirementUnsatisfiable":    policy.ErrMFARequirementUnsatisfiable,
		"policy.ErrDenied":                         policy.ErrDenied,
		"policy.ErrSecondFactorSameChannel":        policy.ErrSecondFactorSameChannel,
		"policy.ErrSessionIdle":                    policy.ErrSessionIdle,
		"policy.ErrTooManySessions":                policy.ErrTooManySessions,
	},
	"github.com/kartaladev/scrty/policy/lockout": {
		"lockout.ErrAccountLocked":        lockout.ErrAccountLocked,
		"lockout.ErrAccountHeld":          lockout.ErrAccountHeld,
		"lockout.ErrInvalidAttemptKey":    lockout.ErrInvalidAttemptKey,
		"lockout.ErrAttemptStoreFull":     lockout.ErrAttemptStoreFull,
		"lockout.ErrTypedRecordNotStored": lockout.ErrTypedRecordNotStored,
		"lockout.ErrReapUnsupported":      lockout.ErrReapUnsupported,
		"lockout.ErrRetainSinceRequired":  lockout.ErrRetainSinceRequired,
	},
	"github.com/kartaladev/scrty/ratelimit": {
		"ratelimit.ErrBackendUnavailable":   ratelimit.ErrBackendUnavailable,
		"ratelimit.ErrConfig":               ratelimit.ErrConfig,
		"ratelimit.ErrLimiterFull":          ratelimit.ErrLimiterFull,
		"ratelimit.ErrSourceEmpty":          ratelimit.ErrSourceEmpty,
		"ratelimit.ErrSourceNotAnIP":        ratelimit.ErrSourceNotAnIP,
		"ratelimit.ErrSourceUnattributable": ratelimit.ErrSourceUnattributable,
		"ratelimit.ErrSourceUnspecified":    ratelimit.ErrSourceUnspecified,
		"ratelimit.ErrThrottled":            ratelimit.ErrThrottled,
	},
	"github.com/kartaladev/scrty/recovery": {
		"recovery.ErrCodeThrottled":            recovery.ErrCodeThrottled,
		"recovery.ErrConfig":                   recovery.ErrConfig,
		"recovery.ErrCooldown":                 recovery.ErrCooldown,
		"recovery.ErrDependency":               recovery.ErrDependency,
		"recovery.ErrMalformed":                recovery.ErrMalformed,
		"recovery.ErrNotYetCompletable":        recovery.ErrNotYetCompletable,
		"recovery.ErrReauthenticationRequired": recovery.ErrReauthenticationRequired,
		"recovery.ErrRecordNotFound":           recovery.ErrRecordNotFound,
		"recovery.ErrRefused":                  recovery.ErrRefused,
	},
	"github.com/kartaladev/scrty/httpsec": {
		"httpsec.ErrAuthenticationRequired":          httpsec.ErrAuthenticationRequired,
		"httpsec.ErrSessionReferenceNotAccepted":     httpsec.ErrSessionReferenceNotAccepted,
		"httpsec.ErrDuplicateSessionCookie":          httpsec.ErrDuplicateSessionCookie,
		"httpsec.ErrConfig":                          httpsec.ErrConfig,
		"httpsec.ErrStreamingStarted":                httpsec.ErrStreamingStarted,
		"httpsec.ErrStreamingUnsupported":            httpsec.ErrStreamingUnsupported,
		"httpsec.ErrSessionSignalsDisabled":          httpsec.ErrSessionSignalsDisabled,
		"httpsec.ErrInvalidSignal":                   httpsec.ErrInvalidSignal,
		"httpsec.ErrTooManyStreams":                  httpsec.ErrTooManyStreams,
		"httpsec.ErrCrossSiteStream":                 httpsec.ErrCrossSiteStream,
		"httpsec.ErrSignalsBusy":                     httpsec.ErrSignalsBusy,
		"httpsec.ErrCredentialsMissing":              httpsec.ErrCredentialsMissing,
		"httpsec.ErrMalformedRequest":                httpsec.ErrMalformedRequest,
		"httpsec.ErrHostNotAllowed":                  httpsec.ErrHostNotAllowed,
		"httpsec.ErrInvalidDPoPProof":                httpsec.ErrInvalidDPoPProof,
		"httpsec.ErrDPoPNonceRequired":               httpsec.ErrDPoPNonceRequired,
		"httpsec.ErrCertificateBinding":              httpsec.ErrCertificateBinding,
		"httpsec.ErrInvalidToken":                    httpsec.ErrInvalidToken,
		"httpsec.ErrInsufficientUserAuthentication":  httpsec.ErrInsufficientUserAuthentication,
		"httpsec.ErrInsufficientScope":               httpsec.ErrInsufficientScope,
		"httpsec.ErrCrossSiteRequest":                httpsec.ErrCrossSiteRequest,
		"httpsec.ErrChallengeRequired":               httpsec.ErrChallengeRequired,
		"httpsec.ErrChallengeUnavailable":            httpsec.ErrChallengeUnavailable,
		"httpsec.ErrMFAMethodNotUsable":              httpsec.ErrMFAMethodNotUsable,
		"httpsec.ErrNoMFAChallengePending":           httpsec.ErrNoMFAChallengePending,
		"httpsec.ErrRenewalThrottled":                httpsec.ErrRenewalThrottled,
		"httpsec.ErrReauthenticationRequired":        httpsec.ErrReauthenticationRequired,
		"httpsec.ErrReauthenticationMethodNotUsable": httpsec.ErrReauthenticationMethodNotUsable,
		"httpsec.ErrRequestTooLarge":                 httpsec.ErrRequestTooLarge,
		"httpsec.ErrSessionRenewalConflict":          httpsec.ErrSessionRenewalConflict,
		"httpsec.ErrSessionHandleNotFound":           httpsec.ErrSessionHandleNotFound,
		"httpsec.ErrUnknownMFAMethod":                httpsec.ErrUnknownMFAMethod,
		"httpsec.ErrOIDCInvalidAuthorization":        httpsec.ErrOIDCInvalidAuthorization,
		"httpsec.ErrOIDCUnknownHandle":               httpsec.ErrOIDCUnknownHandle,
		"httpsec.ErrOIDCConsentMalformed":            httpsec.ErrOIDCConsentMalformed,
		"httpsec.ErrOIDCReauthenticate":              httpsec.ErrOIDCReauthenticate,
		"httpsec.ErrOIDCForeignConsent":              httpsec.ErrOIDCForeignConsent,
		"httpsec.ErrOIDCInvalidEndSession":           httpsec.ErrOIDCInvalidEndSession,
		"httpsec.ErrOIDCThrottled":                   httpsec.ErrOIDCThrottled,
		"httpsec.ErrOIDCLoginStartUnavailable":       httpsec.ErrOIDCLoginStartUnavailable,
		"httpsec.ErrAdminPreconditionRequired":       httpsec.ErrAdminPreconditionRequired,
		"httpsec.ErrAdminFieldRefused":               httpsec.ErrAdminFieldRefused,
		"httpsec.ErrAdminMalformed":                  httpsec.ErrAdminMalformed,
		"httpsec.ErrAdminBodyTooLarge":               httpsec.ErrAdminBodyTooLarge,
		"httpsec.ErrAdminMediaType":                  httpsec.ErrAdminMediaType,
		"httpsec.ErrAdminListThrottled":              httpsec.ErrAdminListThrottled,
		"httpsec.ErrAdminListUnavailable":            httpsec.ErrAdminListUnavailable,
		"httpsec.ErrRoleSwitchingDisabled":           httpsec.ErrRoleSwitchingDisabled,
		"httpsec.ErrRoleNotHeld":                     httpsec.ErrRoleNotHeld,
	},
	"github.com/kartaladev/scrty/session": {
		"session.ErrConfig":             session.ErrConfig,
		"session.ErrExpired":            session.ErrExpired,
		"session.ErrReused":             session.ErrReused,
		"session.ErrNotFound":           session.ErrNotFound,
		"session.ErrUnreadable":         session.ErrUnreadable,
		"session.ErrCipherUnavailable":  session.ErrCipherUnavailable,
		"session.ErrStoreContract":      session.ErrStoreContract,
		"session.ErrAlreadyCommitted":   session.ErrAlreadyCommitted,
		"session.ErrRenewalConflict":    session.ErrRenewalConflict,
		"session.ErrRenewalRequired":    session.ErrRenewalRequired,
		"session.ErrSuperseded":         session.ErrSuperseded,
		"session.ErrSuccessorAdvanced":  session.ErrSuccessorAdvanced,
		"session.ErrDeleteDidNotSettle": session.ErrDeleteDidNotSettle,
		"session.ErrListUnavailable":    session.ErrListUnavailable,
		"session.ErrAlreadyStarted":     session.ErrAlreadyStarted,
		"session.ErrAlreadyShutdown":    session.ErrAlreadyShutdown,
	},
	"github.com/kartaladev/scrty/store": {
		"store.ErrIsolationTooStrong": store.ErrIsolationTooStrong,
	},
}

// TestStatusForErrorCoversEverySentinel fails when a mapped package exports a
// refusal sentinel StatusForError does not recognise. A new sentinel is then a
// deliberate decision about its status, not an accidental 500.
func TestStatusForErrorCoversEverySentinel(t *testing.T) {
	t.Parallel()

	// Sentinels that are deliberately unmapped, each with the reason. A
	// configuration error is a wiring fault the consumer sees at construction,
	// never a refusal a client is answered with.
	unmapped := map[string]string{ //nolint:gosec // G101 false positive: keys are sentinel names such as "password.ErrConfig", values are reasons, none is a credential.
		"authenticate.ErrConfig":                  "a wiring fault, refused at construction",
		"authenticate.ErrNoEligibleAuthenticator": "a wiring fault: nothing was configured to judge the credentials",
		"authenticate.ErrUnsupportedCredentials":  "internal dispatch between providers, never returned to a client",
		"authorize.ErrConfig":                     "a wiring fault, refused at construction",
		"httpsec.ErrConfig":                       "a wiring fault, refused at construction",
		"httpsec.ErrStreamingStarted":             "a writer's answer to an interceptor's misuse, never a refusal",
		"httpsec.ErrSessionSignalsDisabled":       "returned to a consumer's own call on a chain with no stream, never to a client",
		"httpsec.ErrInvalidSignal":                "returned to a consumer's own call refusing its signal, never to a client",
		"httpsec.ErrSignalsBusy":                  "returned to a consumer's own call when its bus has fallen behind, never to a client",
		"httpsec.ErrRoleSwitchingDisabled":        "returned to a consumer's own call on a chain built without switching, never to a client; a handler returning it is answered 500, as for any wiring fault",
		"httpsec.ErrTooManyStreams":               "internal to the stream, whose answer over a cap is 200 with only a longer retry, because a browser gives up on any other",
		"authorize.ErrUnsupportedAttributes":      "a misbuilt guard, deliberately 500 per design Decision 7",
		"authorize.ErrInvalidAttributes":          "a misbuilt guard, deliberately 500 per design Decision 7",
		"authorize.ErrInspectionUnsupported":      "a wiring fault: the authorizer cannot report held privileges, deliberately 500",
		"authorize.ErrNoSubject":                  "a denial reason, only ever returned wrapped with ErrAccessDenied, which answers it 403",
		"authorize.ErrNoActiveRole":               "a denial reason, only ever returned wrapped with ErrAccessDenied, which answers it 403",
		"authorize.ErrNotGranted":                 "a denial reason, only ever returned wrapped with ErrAccessDenied, which answers it 403",
		"authorize.ErrWrongScope":                 "a denial reason, only ever returned wrapped with ErrAccessDenied, which answers it 403",
		"authorize.ErrNotOwner":                   "a denial reason, only ever returned wrapped with ErrAccessDenied, which answers it 403",
		"session.ErrConfig":                       "a wiring fault, refused at construction",
		"session.ErrNotFound": "leaves the chain only joined with ErrAuthenticationRequired, " +
			"which answers it 401",
		"session.ErrExpired": "leaves the chain only joined with ErrAuthenticationRequired, " +
			"which answers it 401",
		"session.ErrReused": "leaves the chain only joined with ErrAuthenticationRequired, " +
			"which answers it 401",
		"session.ErrRenewalRequired": "leaves the chain only joined with ErrAuthenticationRequired, " +
			"which answers it 401",
		"session.ErrSuccessorAdvanced": "returned only by Store.Supersede and never leaves the session manager, " +
			"which turns it into ErrReused",
		"session.ErrSuperseded": "returned only by Store.MarkPresented and never leaves the session manager, " +
			"which re-loads the session and returns its verdict instead",
		"session.ErrUnreadable":         "converted to ErrAuthenticationRequired before it leaves the chain",
		"session.ErrDeleteDidNotSettle": "a store contract failure, answered 500 by default",
		"session.ErrCipherUnavailable":  "a cipher outage, a dependency failure answered 500 by default",
		"session.ErrStoreContract":      "a store breaking its contract, a dependency failure answered 500 by default",
		"session.ErrListUnavailable":    "a session store outage while listing sign-ins, a dependency failure answered 500 by default",
		"httpsec.ErrChallengeUnavailable": "an automation-challenge verifier outage, a dependency failure answered 500 " +
			"whatever its cause wraps",
		"session.ErrAlreadyCommitted": "a caller's programming fault (Prepared.Commit twice), never a refusal; 500 by default",
		"session.ErrAlreadyStarted":   "a lifecycle fault of the memory store's housekeeping, never returned by a request",
		"session.ErrAlreadyShutdown":  "a lifecycle fault of the memory store's housekeeping, never returned by a request",
		"store.ErrIsolationTooStrong": "a store contract failure, answered 500 by default",
		"ratelimit.ErrConfig":         "a wiring fault, refused at construction",
		"ratelimit.ErrBackendUnavailable": "returned by a limiter, never by a flow: every built-in caller wraps " +
			"or replaces it with a throttle sentinel before it leaves",
		"lockout.ErrAttemptStoreFull":     "returned by a full in-memory attempt store; the lockout policy denies with ErrDenied",
		"lockout.ErrTypedRecordNotStored": "returned by an attempt store's pair write and logged by the chain; the key's failure was recorded, never a refusal",
		"ratelimit.ErrLimiterFull": "returned by a full in-memory limiter, never by a flow: every built-in caller " +
			"wraps or replaces it with a throttle or refusal sentinel before it leaves",
		"ratelimit.ErrSourceUnattributable": "converted to authenticate.ErrAuthenticationFailed before it leaves the chain",
		"ratelimit.ErrSourceEmpty":          "converted to authenticate.ErrAuthenticationFailed before it leaves the chain",
		"ratelimit.ErrSourceNotAnIP":        "converted to authenticate.ErrAuthenticationFailed before it leaves the chain",
		"ratelimit.ErrSourceUnspecified":    "converted to authenticate.ErrAuthenticationFailed before it leaves the chain",
		"policy.ErrConfig":                  "a wiring fault, refused at construction",
		"lockout.ErrReapUnsupported":        "a maintenance-path fault, not a request refusal",
		"lockout.ErrInvalidAttemptKey": "a caller's programming fault on the lockout's record, reset or attempt view; " +
			"the chain only logs an attempt store's error, never answers with it",
		"lockout.ErrRetainSinceRequired":        "a maintenance-path fault, not a request refusal",
		"policy.ErrMFARequirementLookupMissing": "a wiring fault, refused at construction",
		"mfa.ErrConfig":                         "a wiring fault, refused at construction",
		"mfa.ErrEnrolmentNotRemoved":            "a reset failure (a method kept what it reported removed), deliberately 500",
		"oidc.ErrConfig":                        "a wiring fault, refused at construction",
		"oidc.ErrExchangeFailed":                "a provider failure, deliberately 500",
		"oidc.ErrDiscoveryFailed":               "a provider failure, deliberately 500",
		"oidc.ErrUserInfoFailed":                "a provider failure, deliberately 500",
		"oidc.ErrLinkNotFound":                  "a store outcome the library converts before it leaves oidc",
		"oidc.ErrLinkExists":                    "a store outcome the library converts before it leaves oidc",
		"oidc.ErrHandoffNotFound":               "a store outcome the library converts before it leaves oidc",
		"oidc.ErrHandoffUnbound": "a store refusing an unbound insert, which Issue never sends: " +
			"a store failure at issue, deliberately 500",
		"oidc.ErrRetainSinceRequired":           "a purge misuse, never a request outcome",
		"oidc.ErrFlowStoreFull":                 "capacity exhaustion, deliberately 500",
		"oidc.ErrUpstreamRequired":              "a broker failure (a hooked provider brokered without upstream access), deliberately 500",
		"oidc.ErrFlowUnspent":                   "a marker joined onto another refusal, never returned alone",
		"password.ErrConfig":                    "a wiring fault, refused at construction",
		"password.ErrInvalidParameters":         "a wiring fault, refused at construction",
		"password.ErrNoRandomSource":            "a wiring fault, refused at construction",
		"password.ErrWeakParameters":            "a wiring fault, refused at construction",
		"password.ErrHistoryUnavailable":        "a dependency failure, deliberately 500",
		"password.ErrLookupUnavailable":         "a dependency failure, deliberately 500",
		"password.ErrRuleFailed":                "a consumer rule that could not answer, a dependency failure deliberately 500",
		"password.ErrTooLong":                   "the encoder's error is returned as is, and the consumer decides",
		"password.ErrContainsNUL":               "the encoder's error is returned as is, and the consumer decides",
		"recovery.ErrConfig":                    "a wiring fault, refused at construction",
		"recovery.ErrDependency":                "a dependency failure, answered 500 whatever its cause wraps",
		"recovery.ErrRecordNotFound":            "a store outcome the recovery core converts to ErrRefused before it leaves the core",
		"passkey.ErrConfig":                     "a wiring fault, refused at construction",
		"passkey.ErrDuplicateCredential":        "a store outcome the passkey core converts to authenticate.ErrAuthenticationFailed before it leaves the core",
		"apikey.ErrConfig":                      "a wiring fault, refused at construction",
		"magiclink.ErrConfig":                   "a wiring fault, refused at construction",
		"passwordreset.ErrConfig":               "a wiring fault, refused at construction",
		"passwordreset.ErrInvitationNotAllowed": "returned to an administrator's own Invite call, never to a client",
		"identity.ErrUserNotFound": "a store outcome every built-in flow turns into its own uniform refusal; " +
			"a consumer handler returning it is answered 500",
		"identity.ErrUserExists":         "a provisioning outcome returned to the consumer's own call, never to a client",
		"identity.ErrPrivilegesNotFound": "a store outcome returned to the consumer's own call, never to a client",
		"identity.ErrNoPrincipal":        "a caller's programming fault reading a context with no principal, deliberately 500",
		"identity.ErrMissingPort":        "a wiring fault of a store, refused at construction",
		"apikey.ErrVerificationFailed":   "the verifier's one indistinguishable refusal; the consumer's authenticator answers it",
		"onetime.ErrConfig":              "a wiring fault, refused at construction",
		"onetime.ErrInvalidToken":        "the manager's one indistinguishable refusal; the consumer's flow answers it",
		"onetime.ErrReapUnsupported":     "a maintenance-path fault, not a request refusal",
		"onetime.ErrRetainSinceRequired": "a maintenance-path fault, not a request refusal",
		"onetime.ErrSubjectRequired":     "a programming error in the consumer's own Issue call",
		"onetime.ErrTokenNotFound":       "a store outcome the manager converts to ErrInvalidToken before it leaves the manager",
	}

	for _, pkg := range []string{
		"github.com/kartaladev/scrty/authenticate/apikey",
		"github.com/kartaladev/scrty/authenticate",
		"github.com/kartaladev/scrty/authorize",
		"github.com/kartaladev/scrty/httpsec",
		"github.com/kartaladev/scrty/authenticate/magiclink",
		"github.com/kartaladev/scrty/authenticate/passwordreset",
		"github.com/kartaladev/scrty/identity",
		"github.com/kartaladev/scrty/authenticate/mfa",
		"github.com/kartaladev/scrty/authenticate/oidc",
		"github.com/kartaladev/scrty/token/onetime",
		"github.com/kartaladev/scrty/authenticate/passkey",
		"github.com/kartaladev/scrty/authenticate/password",
		"github.com/kartaladev/scrty/policy",
		"github.com/kartaladev/scrty/policy/lockout",
		"github.com/kartaladev/scrty/ratelimit",
		"github.com/kartaladev/scrty/recovery",
		"github.com/kartaladev/scrty/session",
		"github.com/kartaladev/scrty/store",
	} {
		for name, err := range exportedSentinels(t, pkg) {
			if _, ok := unmapped[name]; ok {
				continue
			}
			t.Run(name, func(t *testing.T) {
				assert.NotEqual(t, http.StatusInternalServerError, httpsec.StatusForError(err),
					"%s is exported as a refusal but StatusForError does not recognise it; "+
						"add it to statusTable, or to this test's unmapped map with the reason", name)
			})
		}
	}
}

// guardRefusalOver returns the refusal a source guard answers a check with when
// its limiter fails with err.
func guardRefusalOver(t *testing.T, err error) error {
	t.Helper()

	l := newMockLimiter(gomock.NewController(t))
	l.EXPECT().Exceeded(gomock.Any(), gomock.Any()).Return(false, err)

	g, gErr := ratelimit.NewSourceGuard("status", l,
		ratelimit.WithSourceGuardLogger(slog.New(slog.DiscardHandler)))
	require.NoError(t, gErr)

	_, refusal := g.Check(t.Context(), "198.51.100.7")
	require.ErrorIs(t, refusal, ratelimit.ErrBackendUnavailable, "the outage stays reachable")

	return refusal
}

// exportedSentinels returns every exported Err* variable of pkg, keyed
// "<pkg>.<Name>". It cross-checks the registry against the package's source,
// so a sentinel added without being registered fails the test rather than
// being skipped.
func exportedSentinels(t *testing.T, pkg string) map[string]error {
	t.Helper()

	registered := sentinelRegistry[pkg]
	require.NotEmpty(t, registered, "no sentinels registered for %s", pkg)

	for _, name := range declaredErrVars(t, pkg) {
		_, ok := registered[path.Base(pkg)+"."+name]
		assert.True(t, ok, "%s.%s is exported but not registered in sentinelRegistry", pkg, name)
	}

	return registered
}

// declaredErrVars names the exported Err* package-level variables pkg declares,
// read from its source. It parses rather than reflecting because reflection
// cannot enumerate package-level variables, and it reads the files directly so
// this package gains no tooling dependency to do it.
func declaredErrVars(t *testing.T, pkg string) []string {
	t.Helper()

	const modulePrefix = "github.com/kartaladev/scrty/"
	require.True(t, strings.HasPrefix(pkg, modulePrefix), "%s is outside this module", pkg)
	dir := filepath.Join("..", filepath.FromSlash(strings.TrimPrefix(pkg, modulePrefix)))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err, "reading %s", dir)

	fset := token.NewFileSet()

	var names []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		require.NoError(t, err, "parsing %s", name)

		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, ident := range vs.Names {
					if strings.HasPrefix(ident.Name, "Err") && ident.IsExported() {
						names = append(names, ident.Name)
					}
				}
			}
		}
	}

	require.NotEmpty(t, names, "no exported Err* variables found in %s", dir)
	return names
}

func TestReauthenticationRequiredError(t *testing.T) {
	t.Parallel()

	const (
		sessionHandle = "sess-handle-0123456789"
		userID        = "user-42-fixture"
	)
	// The fixtures are values the text must never carry; the error has no
	// field for them, so the check pins that no future field leaks them.
	err := fmt.Errorf("guard: %w", &httpsec.ReauthenticationRequiredError{Window: 5 * time.Minute})

	type testCase struct {
		name   string
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "matches the sentinel through a wrap",
			assert: func(t *testing.T, err error) {
				assert.ErrorIs(t, err, httpsec.ErrReauthenticationRequired)
				assert.NotErrorIs(t, err, httpsec.ErrReauthenticationMethodNotUsable)
			},
		},
		{
			name: "exposes the window",
			assert: func(t *testing.T, err error) {
				var re *httpsec.ReauthenticationRequiredError
				require.ErrorAs(t, err, &re)
				assert.Equal(t, 5*time.Minute, re.Window)
			},
		},
		{
			name: "text names the window and no session or user",
			assert: func(t *testing.T, err error) {
				var re *httpsec.ReauthenticationRequiredError
				require.ErrorAs(t, err, &re)
				assert.Equal(t, "httpsec: reauthentication required within 5m0s", re.Error())
				assert.NotContains(t, err.Error(), sessionHandle)
				assert.NotContains(t, err.Error(), userID)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, err)
		})
	}
}

func TestChallengeError(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		err    *httpsec.ChallengeError
		assert func(t *testing.T, text string)
	}

	cases := []testCase{
		{
			name: "names the kind and hides the token and the session handle",
			err: &httpsec.ChallengeError{ //nolint:gosec // a fake token is the point of the case
				Kind:    policy.ChallengeMFA,
				Session: &session.Session{ID: "sess-handle-0123456789"},
				Token:   "eyJhbGciOiJFUzI1NiJ9.secret.sig",
			},
			assert: func(t *testing.T, text string) {
				assert.Contains(t, text, policy.ChallengeMFA.String())
				assert.NotContains(t, text, "eyJhbGciOiJFUzI1NiJ9.secret.sig")
				assert.NotContains(t, text, "sess-handle-0123456789")
			},
		},
		{
			// The methods are data for the consumer's handler to render, and
			// never text: a log of the refusal says a second factor was owed,
			// not which ones this user holds.
			name: "a second-factor challenge names none of its methods",
			err: &httpsec.ChallengeError{ //nolint:gosec // a fake token is the point of the case
				Kind:    policy.ChallengeMFA,
				Session: &session.Session{ID: "sess-handle-0123456789"},
				Token:   "eyJhbGciOiJFUzI1NiJ9.secret.sig",
				Methods: []httpsec.MFAMethod{
					{Name: "totp", Channel: factor.AuthenticatorApp},
					{Name: "passkey", Channel: "authenticator-device", Begins: true},
				},
			},
			assert: func(t *testing.T, text string) {
				assert.Contains(t, text, policy.ChallengeMFA.String())
				assert.NotContains(t, text, "eyJhbGciOiJFUzI1NiJ9.secret.sig")
				assert.NotContains(t, text, "sess-handle-0123456789")
				assert.NotContains(t, text, "totp")
				assert.NotContains(t, text, "passkey")
				assert.NotContains(t, text, string(factor.AuthenticatorApp))
			},
		},
		{
			name: "a gate challenge carries the session and no token",
			err: &httpsec.ChallengeError{
				Kind:    policy.ChallengePasswordChange,
				Session: &session.Session{ID: "sess-handle-0123456789"},
			},
			assert: func(t *testing.T, text string) {
				assert.Contains(t, text, policy.ChallengePasswordChange.String())
				assert.NotContains(t, text, "sess-handle-0123456789")
			},
		},
		{
			name: "a stateless challenge carries neither",
			err:  &httpsec.ChallengeError{Kind: policy.ChallengeMFA},
			assert: func(t *testing.T, text string) {
				assert.Contains(t, text, policy.ChallengeMFA.String())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, tc.err.Error())
		})
	}
}

func TestChallengeErrorIsReachableThroughAWrap(t *testing.T) {
	t.Parallel()

	pending := &session.Session{ID: "sess-handle-0123456789"}
	wrapped := fmt.Errorf("completing the login: %w",
		&httpsec.ChallengeError{Kind: policy.ChallengeMFA, Session: pending, Token: "t"})

	var ch *httpsec.ChallengeError
	require.ErrorAs(t, wrapped, &ch)
	assert.Equal(t, policy.ChallengeMFA, ch.Kind)
	assert.Same(t, pending, ch.Session)
	assert.Equal(t, "t", ch.Token)
}

func TestRefusalSentinelsAreDistinct(t *testing.T) {
	t.Parallel()

	sentinels := map[string]error{
		"ErrAuthenticationRequired": httpsec.ErrAuthenticationRequired,
		"ErrCredentialsMissing":     httpsec.ErrCredentialsMissing,
		"ErrRequestTooLarge":        httpsec.ErrRequestTooLarge,
	}

	for name, err := range sentinels {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "httpsec: ")

			for other, o := range sentinels {
				if other == name {
					continue
				}
				assert.False(t, errors.Is(err, o), "%s must not match %s", name, other)
			}
		})
	}
}

// TestSessionRenewalConflictIsTheSessionCoresRefusal pins that the chain's
// renewal-conflict refusal wraps the session core's, so a consumer matching
// either identity reaches both.
func TestSessionRenewalConflictIsTheSessionCoresRefusal(t *testing.T) {
	t.Parallel()

	require.ErrorIs(t, httpsec.ErrSessionRenewalConflict, session.ErrRenewalConflict)
	assert.Contains(t, httpsec.ErrSessionRenewalConflict.Error(), "httpsec: ")
}

// TestErrSessionReferenceNotAcceptedIsAnAuthenticationRefusal pins that the
// confinement refusal wraps ErrAuthenticationRequired, so a consumer matching
// the general refusal reaches it, and that the general refusal does not match
// it, so a consumer's error renderer can tell a confinement refusal apart.
func TestErrSessionReferenceNotAcceptedIsAnAuthenticationRefusal(t *testing.T) {
	t.Parallel()

	require.ErrorIs(t, httpsec.ErrSessionReferenceNotAccepted, httpsec.ErrAuthenticationRequired)
	assert.NotErrorIs(t, httpsec.ErrAuthenticationRequired, httpsec.ErrSessionReferenceNotAccepted)
	assert.Contains(t, httpsec.ErrSessionReferenceNotAccepted.Error(), "httpsec: ")
}

// TestErrDuplicateSessionCookieIsAnAuthenticationRefusal pins that the
// duplicated-cookie refusal wraps ErrAuthenticationRequired, so a consumer
// matching the general refusal reaches it, and that the general refusal does
// not match it, so a consumer can tell a planted twin from a signed-out caller.
func TestErrDuplicateSessionCookieIsAnAuthenticationRefusal(t *testing.T) {
	t.Parallel()

	require.ErrorIs(t, httpsec.ErrDuplicateSessionCookie, httpsec.ErrAuthenticationRequired)
	assert.NotErrorIs(t, httpsec.ErrAuthenticationRequired, httpsec.ErrDuplicateSessionCookie)
	assert.Contains(t, httpsec.ErrDuplicateSessionCookie.Error(), "httpsec: ")
}

// TestReuseRefusalIsDistinguishable pins the refusal a superseded session
// presented after its window is answered with: identifiable as the
// reused-session, the authentication-required and the session-expired
// refusal, and carrying no session identifier, the presented one or its
// successor's, in its text.
func TestReuseRefusalIsDistinguishable(t *testing.T) {
	t.Parallel()

	f := newResolveFixture(t)
	users := NewMockUserLoader(gomock.NewController(t))

	successor, _, err := f.sessions.RotateWithGrace(t.Context(), f.session, 30*time.Second)
	require.NoError(t, err)

	f.clk.Advance(31 * time.Second)

	chain, err := httpsec.New(
		httpsec.WithLogger(slog.New(slog.DiscardHandler)),
		httpsec.WithClock(f.clk),
		httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: f.sessions, Users: users}),
	)
	require.NoError(t, err)

	out := serve(t, chain, bearerRequest(t.Context(), "Bearer "+f.session.ID))

	require.ErrorIs(t, out.err, session.ErrReused)
	require.ErrorIs(t, out.err, httpsec.ErrAuthenticationRequired)
	require.ErrorIs(t, out.err, session.ErrExpired)

	text := out.err.Error()
	assert.NotContains(t, text, f.session.ID)
	assert.NotContains(t, text, successor.ID)

	for _, id := range []string{f.session.ID, successor.ID} {
		digest := sha256.Sum256([]byte(id))
		assert.NotContains(t, text, hex.EncodeToString(digest[:]))
		assert.NotContains(t, text, base64.RawURLEncoding.EncodeToString(digest[:]))
	}
}
