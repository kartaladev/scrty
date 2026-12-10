package httpsec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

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
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/errwalk"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/recovery"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store/seal"
	"github.com/kartaladev/scrty/token"
	"github.com/kartaladev/scrty/token/onetime"
)

// The OpenID Provider's refusals the protocol does not let its endpoints answer
// themselves. Each wraps the oidcprovider refusal it reports, so a consumer matching
// either identity reaches it, and StatusForError answers the two alike.
var (
	// ErrOIDCInvalidAuthorization refuses an authorization request naming an invalid
	// client or redirect URI, which cannot be answered by redirecting to the client.
	// It maps to 400.
	ErrOIDCInvalidAuthorization = fmt.Errorf("httpsec: invalid authorization request: %w",
		oidcprovider.ErrInvalidAuthorization)

	// ErrOIDCUnknownHandle refuses a pending-request handle that is unknown, expired,
	// spent or not bound to the browser presenting it. It maps to 400.
	ErrOIDCUnknownHandle = fmt.Errorf("httpsec: unknown pending request: %w", oidcprovider.ErrUnknownHandle)

	// ErrOIDCConsentMalformed refuses a consent answer that does not fit its request,
	// such as one granting scopes that were not requested. It maps to 400.
	ErrOIDCConsentMalformed = fmt.Errorf("httpsec: malformed consent answer: %w", oidcprovider.ErrConsentMalformed)

	// ErrOIDCReauthenticate refuses a resume whose sign-in is not fresh enough for the
	// request's prompt or max_age. It maps to 401: the user signs in again.
	ErrOIDCReauthenticate = fmt.Errorf("httpsec: the sign-in must be repeated: %w", oidcprovider.ErrReauthenticate)

	// ErrOIDCThrottled refuses a request to the authorization, resume, end-session,
	// logout confirmation or code-entry endpoint that the endpoint will not hear: its source
	// is over the limit, the limiter could not answer, or the source cannot be attributed.
	// It also refuses a federated login start (EnableOIDCLogin) whose source is over the
	// login-start limit or cannot be attributed; a login-start limiter that cannot answer
	// is ErrOIDCLoginStartUnavailable there.
	// It fails closed, as ratelimit.ErrThrottled does, and wraps it, so a consumer matching
	// either identity reaches it. At code entry the limit is the provider's
	// (oidcprovider.ErrUserCodeThrottled), which the refusal also matches.
	//
	// It maps to 429 (RFC 6585 section 4), where the chain's other throttled flows answer
	// 401. Those endpoints are visited by a browser, and a 401 there reads as "sign
	// the user in", which a page may answer by sending the browser back at once. The
	// token endpoints keep the 401 their clients are told to expect.
	ErrOIDCThrottled = fmt.Errorf("httpsec: too many requests: %w", ratelimit.ErrThrottled)

	// ErrOIDCLoginStartUnavailable refuses a federated login start
	// (EnableOIDCLogin) whose source the login-start limiter could not judge:
	// the limiter failed, or the request ended before it answered. The start
	// fails closed, before any flow is stored, as every source guard does. It
	// maps to 503: the limit was not reached, and the client may retry. A source
	// over the limit, or one that cannot be attributed, is ErrOIDCThrottled
	// instead.
	ErrOIDCLoginStartUnavailable = errors.New("httpsec: the login start cannot be admitted now")

	// ErrOIDCInvalidEndSession refuses an end-session request that must end nothing and
	// must not be redirected: an id_token_hint failing its checks under a key still
	// published, a hint whose audience is not client_id, or parameters that cannot be
	// read. It maps to 400.
	ErrOIDCInvalidEndSession = fmt.Errorf("httpsec: invalid end-session request: %w",
		oidcprovider.ErrInvalidEndSession)

	// ErrOIDCForeignConsent refuses a consent listing or revocation for a user other
	// than the signed-in one. It maps to 404, as another user's passkey does.
	ErrOIDCForeignConsent = fmt.Errorf("httpsec: no such consent: %w", oidcprovider.ErrForeignConsent)
)

// The refusals this package defines itself. Every other refusal a consumer
// sees comes from the core that decided it — authenticate, authorize, policy
// or session — and this package neither restates nor renames those.
var (
	// ErrAuthenticationRequired refuses a request that presented nothing to
	// authenticate with, or whose session no longer exists, expired, or could
	// not be read. It is deliberately the same refusal in all of those cases:
	// telling them apart would say whether a session ever existed.
	//
	// authorize exports a refusal of the same name for an anonymous request
	// that matched a rule requiring authentication. The authorization stage
	// wraps that one with this, so a consumer matching either identity reaches
	// both and does not have to know which stage refused.
	ErrAuthenticationRequired = errors.New("httpsec: authentication required")

	// ErrSessionReferenceNotAccepted refuses a session reference presented on
	// a request that confinement (WithSessionBearerRequests) does not accept
	// it on. It is returned before the reference is parsed or looked up, so
	// a live, an unknown and a malformed reference are refused alike, and it
	// is not counted against the source.
	//
	// It wraps ErrAuthenticationRequired and maps to 401, so a consumer
	// matching that refusal reaches it; a consumer that wants to tell a route
	// it forgot to admit from a signed-out caller matches this one.
	ErrSessionReferenceNotAccepted = fmt.Errorf("httpsec: session reference not accepted on this request: %w",
		ErrAuthenticationRequired)

	// ErrDuplicateSessionCookie refuses a request that carries the session
	// cookie (EnableSessionCookie) more than once. Neither value is judged:
	// taking either would let whoever planted the other choose the session.
	// It is returned before any lookup, the cookie is not expired, since an
	// expiry would delete the legitimate cookie and leave the planted one,
	// and the refusal is not counted against the source.
	//
	// It wraps ErrAuthenticationRequired and maps to 401, so a consumer
	// matching that refusal reaches it; a consumer that wants to tell a
	// planted twin from a signed-out caller matches this one.
	ErrDuplicateSessionCookie = fmt.Errorf("httpsec: session cookie presented more than once: %w",
		ErrAuthenticationRequired)

	// ErrCredentialsMissing refuses a login that carried no credentials, or a
	// JSON body that could not be decoded. It is the client's mistake, so it
	// maps to 400, and it says nothing about the account.
	ErrCredentialsMissing = errors.New("httpsec: missing or unreadable login credentials")

	// ErrMalformedRequest refuses a request whose fields are present but carry
	// a value the endpoint does not accept: an optional field given an
	// unknown value, an empty value, or more than once. Nothing has changed
	// when it is returned. It is the client's mistake, so it maps to 400.
	ErrMalformedRequest = errors.New("httpsec: malformed request")

	// ErrRequestTooLarge refuses a body over the configured bound before it is
	// parsed.
	ErrRequestTooLarge = errors.New("httpsec: request too large")

	// ErrUnknownMFAMethod refuses a second-factor request whose path names no
	// configured method: a segment naming nothing, an empty segment, or more
	// than one. The set of methods is configuration, not a secret, so it maps
	// to 404, as a federated-login path naming no provider does.
	ErrUnknownMFAMethod = errors.New("httpsec: unknown MFA method")

	// ErrMFAMethodNotUsable refuses a second factor on a configured method the
	// session's user may not use: one they are not enrolled on. It maps to
	// 403: the caller is known, and may not take this step.
	ErrMFAMethodNotUsable = errors.New("httpsec: MFA method not usable")

	// ErrNoMFAChallengePending refuses a method listing (WithMFAMethodListing)
	// asked for by a session that owes no second factor, a fully
	// authenticated one included. The endpoint exists only for the pending
	// state. It maps to 403: the caller is known, and has nothing to list
	// methods for.
	ErrNoMFAChallengePending = errors.New("httpsec: no MFA challenge pending")

	// ErrSessionRenewalConflict refuses a rotation of a session that a
	// concurrent renewal of the same session has already superseded, or that
	// a concurrent strict rotation (a second factor verified, or a re-proof)
	// has already rotated away, through this server or any other manager
	// sharing the session store, inside the winner's in-flight window: the
	// client lost a race with itself, or with whoever else holds the
	// credential. Nothing was written. It maps to 409, so the client retries
	// with the credential it now holds rather than signing in again.
	//
	// It wraps session.ErrRenewalConflict, so a consumer matching either
	// identity reaches both. Its text carries no session identifier.
	ErrSessionRenewalConflict = fmt.Errorf("httpsec: the session was renewed concurrently: %w",
		session.ErrRenewalConflict)

	// ErrRenewalThrottled refuses a renewal of a session family that has
	// renewed too often in the window, or whose renewal limiter could not
	// answer (the endpoint fails closed). Nothing was rotated. It maps to 429,
	// so the client backs off and retries with the credential it holds.
	//
	// Its text names neither the family nor the limiter's failure.
	ErrRenewalThrottled = errors.New("httpsec: too many renewals of this session family")

	// ErrReauthenticationRequired refuses a request to a route behind the
	// recency guard (Guards.RequireRecentAuthentication or
	// RequireAuthenticationWithin) whose session last proved the user's
	// identity longer ago than the guard allows. Nothing was changed. It maps
	// to 403: the caller is known and must prove identity again, which the
	// client does by calling a re-authentication endpoint.
	//
	// The guard returns it as a *ReauthenticationRequiredError, which carries
	// the window; errors.Is matches this sentinel through that type. A
	// consumer that wants "any re-authentication needed" matches this
	// together with recovery.ErrReauthenticationRequired and
	// passkey.ErrReauthenticationRequired. Its text names no session, user or
	// handle.
	ErrReauthenticationRequired = errors.New("httpsec: reauthentication required")

	// ErrReauthenticationMethodNotUsable refuses a re-authentication request
	// whose method the caller cannot use: the user has not enrolled it, it is
	// not among the methods the re-authentication endpoints
	// (EnableReauthentication) offer, or it is the password while the user
	// holds a usable second factor or a second factor is required for every
	// re-proof. Nothing was checked or counted. It maps to 403.
	// Its text names no method, session or user.
	ErrReauthenticationMethodNotUsable = errors.New("httpsec: reauthentication method not usable")

	// ErrHostNotAllowed refuses a request whose host a trusted proxy forwarded
	// (EnableTrustedProxies with ForwardedHost) and which is on none of the
	// allowed hosts. The chain refuses it before any interceptor runs. It maps
	// to 400. Its text never names the host.
	ErrHostNotAllowed = errors.New("httpsec: host not allowed")

	// ErrInvalidToken refuses an access token a resource server
	// (EnableResourceServer) recognised and would not accept: one no source
	// verified, whatever the reason (expired, wrong audience, untyped, unbound,
	// a grant revoked, a caller that could not be resolved), one too large to
	// read, and one that is unmistakably an access token on a path no resource
	// server covers. A failed binding is not it: that keeps the refusals of
	// sender-constrained tokens (ErrInvalidDPoPProof, ErrDPoPNonceRequired,
	// ErrCertificateBinding). It matches authenticate.ErrAuthenticationFailed,
	// and maps to 401 with a challenge naming error="invalid_token" (RFC 6750
	// section 3.1). Only a resource server returns it: a session token the
	// bearer refuses stays the plain authentication failure. Its text names no
	// token, issuer or reason.
	ErrInvalidToken = fmt.Errorf("httpsec: invalid access token: %w", authenticate.ErrAuthenticationFailed)

	// ErrInsufficientUserAuthentication refuses an access-token caller whose
	// sign-in is not strong enough for the request: the MFA requirement policy
	// denied it because the token's grant records no second factor the
	// library verified and no federated evidence the policy's assurance source
	// meets (or an external token's evidence is not met). It matches
	// ErrReauthenticationRequired, so existing handling keeps matching it, and
	// maps to 401, ahead of that sentinel's 403, with a challenge naming
	// error="insufficient_user_authentication" (RFC 9470), so the client
	// obtains a token from a stronger sign-in. Nothing is marked on any
	// session. Its text names no token, user or reason.
	ErrInsufficientUserAuthentication = fmt.Errorf("httpsec: insufficient user authentication: %w",
		ErrReauthenticationRequired)

	// ErrInsufficientScope marks the refusal of an access-token caller (one a
	// resource server, EnableResourceServer, authenticated) whose token lacks
	// a scope a chain rule or a guard requires. It matches
	// authorize.ErrAccessDenied, so it maps to 403, and the refusal it marks
	// still matches the requirement's *authorize.MissingScopesError, which
	// names the scopes. The chain's bearer challenge marks the refusal and
	// answers it with error="insufficient_scope" and those scopes (RFC 6750
	// section 3.1); a chain built WithoutBearerChallenge sets no challenge and
	// leaves the refusal unmarked, the plain access denial. A refusal of any
	// other caller is never marked. Its text names no scope, token or user.
	ErrInsufficientScope = fmt.Errorf("httpsec: insufficient scope: %w", authorize.ErrAccessDenied)
)

// ReauthenticationRequiredError is the recency guard's refusal. It carries the
// window the session's last proof of identity fell outside of, so a client
// can say how recent a proof is needed.
//
// The guard (Guards.RequireRecentAuthentication, RequireAuthenticationWithin)
// returns it. It matches ErrReauthenticationRequired through errors.Is and
// maps to 403. Its text names the window and nothing else: no session, user
// or handle.
type ReauthenticationRequiredError struct {
	// Window is how recently the identity must have been proved.
	Window time.Duration
}

// Error names the window and nothing else.
func (e *ReauthenticationRequiredError) Error() string {
	return fmt.Sprintf("httpsec: reauthentication required within %s", e.Window)
}

// Is reports whether target is ErrReauthenticationRequired.
func (e *ReauthenticationRequiredError) Is(target error) bool {
	return target == ErrReauthenticationRequired
}

// InsufficientUserAuthenticationError is a recency guard's refusal of an
// access-token caller (one a resource server, EnableResourceServer,
// authenticated) whose token's authentication time is older than the guard's
// window, or which carries none. It carries the window, so a client can say
// how recent a sign-in is needed.
//
// The guards (Guards.RequireRecentAuthentication, RequireAuthenticationWithin,
// and the gin and fiber guards) return it in place of
// *ReauthenticationRequiredError for such a caller. It matches both
// ErrInsufficientUserAuthentication and ErrReauthenticationRequired through
// errors.Is, so existing handling keeps matching, and maps to 401: the chain's
// bearer challenge answers it with error="insufficient_user_authentication"
// and max_age, the window in whole seconds (RFC 9470). A session caller's
// refusal stays *ReauthenticationRequiredError (403). Its text names the
// window and nothing else: no token, user or session.
type InsufficientUserAuthenticationError struct {
	// Window is how recently the caller's sign-in must have happened.
	Window time.Duration
}

// Error names the window and nothing else.
func (e *InsufficientUserAuthenticationError) Error() string {
	return fmt.Sprintf("httpsec: insufficient user authentication: sign-in required within %s", e.Window)
}

// Is reports whether target is ErrInsufficientUserAuthentication or
// ErrReauthenticationRequired, which the first wraps.
func (e *InsufficientUserAuthenticationError) Is(target error) bool {
	return target == ErrInsufficientUserAuthentication || target == ErrReauthenticationRequired
}

// ChallengeError refuses a request that must satisfy a challenge before it
// goes further.
//
// It carries what the consumer's error handling needs to prompt for: the kind
// asked for, the pending session when one was established, and the token
// issued alongside it when the challenge was raised at login. Its text names
// only the kind — a challenge is reported to a client, and a token or a
// session handle written into an error string reaches every log that records
// one.
type ChallengeError struct {
	// Kind is what the caller is being asked for.
	Kind policy.ChallengeKind

	// Session is the pending session the caller answers the challenge on, and
	// is nil for a stateless first factor that established none.
	Session *session.Session

	// Token is the access token issued alongside the pending session, and is
	// empty unless one was issued when the challenge was raised.
	//
	// Wherever the library raises a challenge with a Token, it first sets the
	// response's Cache-Control to no-store, replacing any cache policy an outer
	// middleware or an earlier interceptor set, so no cache keeps the
	// credential. The response must stay no-store: an error handler that sets
	// Cache-Control again after the challenge is raised overrides this, and
	// the library cannot prevent it. A challenge without a Token leaves the
	// consumer's cache policy as it is.
	Token string

	// TokenType is how Token is presented: TokenTypeDPoP for a token bound to
	// a DPoP key, TokenTypeBearer otherwise, as the login success document
	// would name it. The library sets it wherever it sets Token, and it is
	// empty when Token is. A ChallengeError built elsewhere with a Token and
	// no TokenType keeps it empty: the type is never guessed, since a token
	// may be bound.
	TokenType TokenType

	// Methods are the second-factor methods the session's user can answer a
	// challenge of kind policy.ChallengeMFA with, in the order EnableMFA was
	// given them, as policy.UsableMFAMethods decides — the same decision the
	// policies made. It is never a partial list: when that decision fails, the
	// request is refused with the failure instead of this challenge. It is
	// empty when the lookups succeeded and none is usable, which leaves the
	// caller only logout. It is nil for every other kind, and for a
	// second-factor challenge raised without a session.
	Methods []MFAMethod
}

// MFAMethod is one way the session's user can answer a second-factor
// challenge, for the consumer's handler to offer.
type MFAMethod struct {
	// Name is the method's name, the path segment its verify path, and its
	// begin path when it has one, end with.
	Name string

	// Channel is the medium the method's responses travel over.
	Channel factor.Channel

	// Begins reports that the method has a begin step: the client posts to its
	// begin path for a challenge before it can answer.
	Begins bool
}

// Error names the challenge kind and nothing else. The session handle and the
// token are fields, not text.
func (e *ChallengeError) Error() string {
	return fmt.Sprintf("httpsec: challenge required: %s", e.Kind)
}

// challengeTokenType is the TokenType of a challenge carrying token, issued
// for s: empty when no token was issued, so a challenge never names the type of
// a credential it does not carry.
func challengeTokenType(token string, s *session.Session) TokenType {
	if token == "" {
		return ""
	}

	return tokenTypeOf(s)
}

// statusRow is one refusal and the status it answers with. The table is
// ordered, and the first row whose sentinel the error matches decides, so two
// rows can never disagree about an error that wraps both.
type statusRow struct {
	err    error
	status int
}

var statusTable = []statusRow{
	// A session reference outside the requests confinement accepts. It wraps
	// ErrAuthenticationRequired, so the row below would answer it alike; it
	// has its own row because it is a stable contract of its own.
	{ErrSessionReferenceNotAccepted, http.StatusUnauthorized},
	// A session cookie presented more than once, refused unjudged. It wraps
	// ErrAuthenticationRequired too, and has its own row for the same reason.
	{ErrDuplicateSessionCookie, http.StatusUnauthorized},
	{ErrAuthenticationRequired, http.StatusUnauthorized},
	{authorize.ErrAuthenticationRequired, http.StatusUnauthorized},

	// The user store could not answer, so no credential was judged. It does
	// not match ErrAuthenticationFailed, so a consumer's handler can tell it
	// apart, but it is answered as that refusal is: an outage answered
	// otherwise would tell a held account from a free one, and a known user
	// from an unknown one, wherever the store fails for some rows only.
	{authenticate.ErrUnavailable, http.StatusUnauthorized},
	// Every password verification slot stayed busy, so the credentials were
	// never looked at: decided before anything account-specific ran, it is the
	// same for every account, and the client may retry. It matches neither
	// refusal above, and an outage joined with it stays the outage's 401.
	{authenticate.ErrVerificationBusy, http.StatusServiceUnavailable},
	// An access token a resource server refused. It wraps the authentication
	// failure, so the row below would answer it alike; it has its own row
	// because it is a stable contract of its own.
	{ErrInvalidToken, http.StatusUnauthorized},
	// An access-token caller whose sign-in is too weak. It wraps
	// ErrReauthenticationRequired, whose row (403) below means a session
	// caller, so it is judged here first.
	{ErrInsufficientUserAuthentication, http.StatusUnauthorized},
	{policy.ErrInsufficientUserAuthentication, http.StatusUnauthorized},
	{authenticate.ErrAuthenticationFailed, http.StatusUnauthorized},
	{policy.ErrSessionIdle, http.StatusUnauthorized},

	// The administration endpoints' refusals. They stand ahead of the general
	// rows: the list budget's error also matches ratelimit.ErrThrottled, whose
	// row below answers 401, and a spent budget must never read as an
	// authentication refusal.
	{ErrAdminListThrottled, http.StatusTooManyRequests},
	{admin.ErrNotFound, http.StatusNotFound},
	{admin.ErrEscalation, http.StatusForbidden},
	{admin.ErrLastHolder, http.StatusConflict},
	{admin.ErrStillAssigned, http.StatusConflict},
	{admin.ErrAlreadyExists, http.StatusConflict},
	// 412 here, where identity.ErrNotUpdated keeps 409: the administration
	// write carries the caller's If-Match, and RFC 9110 names 412 for a failed
	// precondition.
	{admin.ErrStaleUpdate, http.StatusPreconditionFailed},
	{ErrAdminPreconditionRequired, http.StatusPreconditionRequired},
	{admin.ErrInvalidInput, http.StatusUnprocessableEntity},
	{ErrAdminFieldRefused, http.StatusUnprocessableEntity},
	{ErrAdminMalformed, http.StatusBadRequest},
	{admin.ErrNoActor, http.StatusUnauthorized},
	{ErrAdminBodyTooLarge, http.StatusRequestEntityTooLarge},
	{ErrAdminMediaType, http.StatusUnsupportedMediaType},
	// The list limiter could not decide; the listing fails closed.
	{ErrAdminListUnavailable, http.StatusServiceUnavailable},

	// A browser endpoint of the OpenID Provider, or a federated login start, that will
	// not hear its source. It wraps ratelimit.ErrThrottled, so its row must stand ahead
	// of the one below.
	{ErrOIDCThrottled, http.StatusTooManyRequests},
	// A federated login start whose limiter could not answer: it fails closed, and the
	// client may retry.
	{ErrOIDCLoginStartUnavailable, http.StatusServiceUnavailable},
	// The provider's own user-code entry throttle, which matches ratelimit.ErrThrottled too,
	// reached unwrapped from a consumer's own code-entry handler: a browser endpoint's 429.
	{oidcprovider.ErrUserCodeThrottled, http.StatusTooManyRequests},
	{ratelimit.ErrThrottled, http.StatusUnauthorized},

	// A wrong second-factor code, at verification or enrolment, and the
	// per-user throttles in front of them. The caller is asked to try again
	// with a credential, which is what 401 says. An invalid, expired or voided
	// emailed code is the same refusal as a wrong device code: its sentinel
	// wraps mfa.ErrInvalidCode, so this row answers it too.
	{mfa.ErrInvalidCode, http.StatusUnauthorized},
	{mfa.ErrVerifyThrottled, http.StatusUnauthorized},
	{mfa.ErrEnrolmentThrottled, http.StatusUnauthorized},

	// A refused magic-link redemption: a wrong, spent or expired token and a
	// throttled source are one indistinguishable refusal, and the client is
	// asked to authenticate again.
	{magiclink.ErrInvalidLink, http.StatusUnauthorized},

	// A refused password-reset redemption: a wrong, spent, expired or
	// superseded token, a user who is gone or inactive, and a throttled source
	// are one indistinguishable refusal. The caller is not asked to
	// authenticate, which a reset never does, so it is a bad request, answered
	// with the invalid-request problem type.
	{passwordreset.ErrInvalidReset, http.StatusBadRequest},

	// An administrator's triggered reset or invitation that is refused. The
	// sentinels are returned to the admin route only, so the statuses name the
	// refusal without the address. A trigger the target cannot take (inactive,
	// a recent email change, no verified email, a consumer check) is a
	// conflict with the user's state; a spent actor or target budget is a rate
	// limit; a full queue, a failing sender or a budget that cannot decide is
	// an outage, so the administrator may try again.
	{passwordreset.ErrTriggerNotAllowed, http.StatusConflict},
	{passwordreset.ErrTriggerLimited, http.StatusTooManyRequests},
	{passwordreset.ErrTriggerUnavailable, http.StatusServiceUnavailable},

	// A DPoP proof that is missing, does not verify or does not fit its
	// token: the client is asked to present a credential with a valid proof.
	// A proof without a current server nonce is one of them, and is asked to
	// retry with the nonce the response carries.
	{ErrDPoPNonceRequired, http.StatusUnauthorized},
	{ErrInvalidDPoPProof, http.StatusUnauthorized},

	// A certificate-bound credential on a request that does not present its
	// certificate (RFC 8705): the client is asked to present the credential
	// over a connection with the certificate it was bound to.
	{ErrCertificateBinding, http.StatusUnauthorized},

	// A refused recovery (recovery.ErrRefused) and a throttled saved-code
	// presentation (recovery.ErrCodeThrottled) need no rows: they wrap
	// authenticate.ErrAuthenticationFailed and ratelimit.ErrThrottled, so the
	// rows above answer them 401, exactly as a failed login.

	{ErrCredentialsMissing, http.StatusBadRequest},
	{ErrMalformedRequest, http.StatusBadRequest},
	{ErrHostNotAllowed, http.StatusBadRequest},
	{ErrCrossSiteRequest, http.StatusForbidden},

	// A page on an untrusted origin asking for a signal stream. It has a row of its
	// own, because it is not reported as a CSRF attack.
	{ErrCrossSiteStream, http.StatusForbidden},

	// Any method but GET on the signal stream's path, and a writer that cannot stream
	// (a consumer's adapter, a wrapper with no Unwrap, http.TimeoutHandler), which is
	// the server's limit and not the client's mistake. ErrStreamingStarted has no row:
	// it is a consumer's interceptor having written first, which is a server fault.
	{errSignalsMethod, http.StatusMethodNotAllowed},
	{ErrStreamingUnsupported, http.StatusNotImplemented},

	// A request the automation-challenge verifier refused: the client must
	// pass the challenge, not present other credentials. A verifier that
	// could not answer (ErrChallengeUnavailable) is not here: it is answered
	// 500 before this table is read.
	{ErrChallengeRequired, http.StatusForbidden},

	// A passkey ceremony response the verifier could not read. The chain's
	// endpoints answer it as ErrCredentialsMissing, wrapping it; this row
	// answers it the same way where it reaches StatusForError alone.
	{passkey.ErrMalformedResponse, http.StatusBadRequest},
	{recovery.ErrMalformed, http.StatusBadRequest},
	{oidc.ErrInvalidLogoutToken, http.StatusBadRequest},
	// A login start whose handoff challenge is not the unpadded base64url
	// SHA-256 of a verifier (WithOIDCHandoffVerifier): a malformed start, with no
	// flow stored. It is no authentication failure and no configuration error.
	{oidc.ErrInvalidHandoffChallenge, http.StatusBadRequest},
	{ErrRequestTooLarge, http.StatusRequestEntityTooLarge},

	// A new password refused as reused: the request is well formed and the
	// value is refused, so a client can show a field-level message. A history
	// that could not be read or recorded is a dependency failure, not a
	// refusal of the caller's input, and carries no row here: it falls through
	// to the 500 below, where LookupStatus still recognises it as the library's.
	//
	// Every other refusal of a password policy ([password.ErrPasswordRejected],
	// which [password.ErrReused] also matches) answers the same way. A breach
	// lookup that could not answer ([password.ErrLookupUnavailable]) is a
	// dependency failure and falls through to the 500 below.
	{password.ErrReused, http.StatusUnprocessableEntity},
	{password.ErrPasswordRejected, http.StatusUnprocessableEntity},

	// An account lock is a client that has sent too many failed attempts in a
	// span (RFC 6585 §4), not a locked WebDAV resource (RFC 4918 §11.3), so it
	// answers 429 beside too many sessions. This row answers only a lock the
	// consumer chose to disclose: by default form login and Basic join the lock
	// to authenticate.ErrAuthenticationFailed, which the row above answers 401
	// first, so a lock reads as a wrong password.
	{lockout.ErrAccountLocked, http.StatusTooManyRequests},

	// An inactive account whose password was right. This row answers only a
	// refusal the consumer chose to disclose (WithInactiveDisclosure): by
	// default the password provider joins it to
	// authenticate.ErrAuthenticationFailed, which the row above answers 401
	// first, so it reads as a wrong password. 403, because the caller is
	// identified and refused, and a 401 would invite a retry.
	{authenticate.ErrAccountInactive, http.StatusForbidden},
	// A held identifier is also a locked one; it answers the same way.
	{lockout.ErrAccountHeld, http.StatusTooManyRequests},
	{policy.ErrTooManySessions, http.StatusTooManyRequests},

	// A held recovery presented before its hold ends: well formed and
	// authentic, but in conflict with the record's state. A client can retry
	// once the hold is over, which a 403 would not say.
	{recovery.ErrNotYetCompletable, http.StatusConflict},

	// A conditional password write that found the stored password changed
	// since it was loaded (identity.WithUserPasswordIf): the request was
	// valid, and lost to a concurrent change. A password reset answers it
	// with its token already spent.
	{identity.ErrNotUpdated, http.StatusConflict},

	// The OpenID Provider's refusals its endpoints do not answer themselves. The
	// provider's own sentinels are the rows, so the chain's, which wrap them, and
	// the provider's reaching here unwrapped answer alike.
	{oidcprovider.ErrInvalidAuthorization, http.StatusBadRequest},
	{oidcprovider.ErrUnknownHandle, http.StatusBadRequest},
	{oidcprovider.ErrConsentMalformed, http.StatusBadRequest},
	{oidcprovider.ErrInvalidEndSession, http.StatusBadRequest},
	{oidcprovider.ErrReauthenticate, http.StatusUnauthorized},
	{oidcprovider.ErrForeignConsent, http.StatusNotFound},
	{oidcprovider.ErrInvalidUserCode, http.StatusBadRequest},

	// A rotation that lost a concurrent renewal of the same session. The
	// session core's sentinel is the row, so the chain's own, which wraps it,
	// and the core's reaching here unwrapped answer alike: the client retries
	// with the credential it holds. A reused session needs no row: it leaves
	// the chain joined with ErrAuthenticationRequired, answered 401 above.
	{session.ErrRenewalConflict, http.StatusConflict},

	// A rotation of an API key that is revoked, expired or was ended by a
	// concurrent rotation or revocation: well formed, but in conflict with
	// the key's state, and a retry with the same key will not succeed.
	{apikey.ErrRotationRefused, http.StatusConflict},

	// A family that renewed too often in the window, or a renewal limiter that
	// could not answer: the client backs off, as for any other 429.
	{ErrRenewalThrottled, http.StatusTooManyRequests},

	// A subject that asked for more one-time tokens within the issuance
	// window than the limit allows: the client backs off, as for any other
	// 429.
	{onetime.ErrIssueLimitReached, http.StatusTooManyRequests},

	// A federated-login path segment naming no registered provider, and a
	// second-factor path segment naming no configured method. Which providers
	// and methods exist is configuration, not a secret.
	{oidc.ErrUnknownProvider, http.StatusNotFound},
	{ErrUnknownMFAMethod, http.StatusNotFound},

	// A passkey identifier naming no passkey of the session's user: another
	// user's and none at all are deliberately the same refusal.
	{passkey.ErrNotFound, http.StatusNotFound},

	// An API key identifier naming no key of the caller: another owner's and
	// none at all are the same refusal, as for a passkey.
	{apikey.ErrKeyNotFound, http.StatusNotFound},

	// A sign-in handle naming no live sign-in of the session's user: a
	// malformed handle, an unknown one and another user's are the same
	// refusal. A store failure while listing or ending sign-ins has no row: it
	// is a dependency failure answered 500 with fixed text.
	{ErrSessionHandleNotFound, http.StatusNotFound},

	{authorize.ErrAccessDenied, http.StatusForbidden},
	{policy.ErrDenied, http.StatusForbidden},
	{policy.ErrMFARequired, http.StatusForbidden},
	{policy.ErrMFARequirementUnsatisfiable, http.StatusForbidden},
	{policy.ErrMFAEnrolmentRequired, http.StatusForbidden},
	{policy.ErrSecondFactorSameChannel, http.StatusForbidden},
	{policy.ErrFederatedAssuranceNotMet, http.StatusForbidden},
	{mfa.ErrSameChannel, http.StatusForbidden},
	{ErrMFAMethodNotUsable, http.StatusForbidden},
	{ErrNoMFAChallengePending, http.StatusForbidden},
	{mfa.ErrAlreadyEnrolled, http.StatusForbidden},

	// A second factor whose authenticator itself is refused: suspected to be
	// a clone, or suspended. The response was not a wrong guess, and trying
	// again with the same authenticator will not succeed, which 403 says.
	{mfa.ErrAuthenticatorRefused, http.StatusForbidden},
	{recovery.ErrCooldown, http.StatusForbidden},
	{recovery.ErrReauthenticationRequired, http.StatusForbidden},

	// Passkey refusals of an authenticated caller who must act differently,
	// not present credentials again: a passkey still pending its
	// confirmation, an attestation the policy refuses, a user at the passkey
	// limit, and a session too old or under-assured to change its passkeys.
	// A suspected clone and a suspended passkey need no rows: they wrap
	// mfa.ErrAuthenticatorRefused, answered 403 above. A throttled
	// registration begin needs none either: it wraps ratelimit.ErrThrottled,
	// answered 401.
	{passkey.ErrPending, http.StatusForbidden},
	{passkey.ErrAttestationRefused, http.StatusForbidden},
	{passkey.ErrPerUserLimitReached, http.StatusForbidden},
	{passkey.ErrReauthenticationRequired, http.StatusForbidden},

	// The recency guard's refusal and an unusable re-authentication method.
	// The guard's *ReauthenticationRequiredError matches the first through
	// its Is method, so it needs no row of its own.
	{ErrReauthenticationRequired, http.StatusForbidden},
	{ErrReauthenticationMethodNotUsable, http.StatusForbidden},
}

// StatusForError maps a refusal to the status it is answered with.
//
// It is the whole mapping contract: every default response this library
// writes, and every helper the integrations offer, goes through it, so a
// consumer's own error handler can fall back to it and agree with the library
// on everything it does not handle itself. It recognises wrapped and joined
// errors, and an error it does not recognise is a server fault, never a
// silent success.
//
// A credential the chain could not issue is checked before anything else, and
// is 500 whatever the token generator's error wraps: an issuing failure is a
// dependency failure, never a refusal, so a generator whose error wraps a
// sentinel below that is answered 401 still does not send the client back to
// log in. It is 500 as well when a refusal is joined beside the issuing
// failure, not only when its cause wraps one: the failure decides. The
// generator's error stays reachable for a consumer's own handler. An
// automation-challenge verifier that could not answer (ErrChallengeUnavailable)
// is 500 in the same way, whatever its own error wraps, while a request the
// verifier refused (ErrChallengeRequired) is 403. So is a dependency of the
// OpenID Provider that failed (oidcprovider.ErrDependency), and a dependency that
// stopped a recovery before any code but an MFA one was spent (recovery.ErrDependency).
//
// A challenge is checked next, so a challenge that also wraps a refusal
// sentinel is answered as the challenge: the caller can still satisfy it. A
// password-change, enrolment or account-recovery challenge is 403, because the
// caller is authenticated and must act rather than present credentials again;
// every other kind, a consumer's own included, is 401.
//
// A new password a consumer's password-change function refused as reused
// ([password.ErrReused]) is 422: the request is well formed and the
// value is refused, not 400 (malformed), 401 (authentication) or 403 (the
// password-change challenge itself, which would make the client unable to
// tell "you still owe a change" from "that password was used recently"). A
// history that could not be read or recorded ([password.ErrHistoryUnavailable])
// is a dependency failure, not a refusal of the caller's input, and maps to
// 500; LookupStatus recognises it as the library's own.
//
// A user store that could not answer a login, a Basic request, a recovery's
// password proof or an API key's owner check ([authenticate.ErrUnavailable])
// is 401, the answer a wrong password gets. It still does not match
// [authenticate.ErrAuthenticationFailed], so a consumer's own error handler,
// which replaces the default response, can match it and answer 503 instead.
// That handler brings back two oracles the 401 closes: with locks concealed,
// a held or locked account answers 401 during an outage while a free one
// answers 503, revealing lock state; and in a partial outage, where a found
// user's load reads more than a miss does, known users answer 503 and unknown
// ones 401, revealing which usernames exist.
//
// The walk of the error chain is bounded, and it fails closed: a chain it
// cannot walk to the end, because it is cyclic, fans out past the budget of
// 1,000 entries, or has a link whose Unwrap, Is or As method panics, is answered
// 500 and is not recognised. A nil-pointer link is skipped without calling any
// of its methods. LookupStatus returns the same status and also reports whether
// the error was recognised; StatusForError is defined through it, and reports a
// classification that gave up as LookupStatus does, including the log record
// described there.
//
// The bound protects this function only. A consumer's own code that calls
// errors.Is or errors.As from the standard library on the same error is not
// protected: on a cyclic chain it can still loop, and on a panicking link it
// still panics.
func StatusForError(err error) int {
	status, _ := LookupStatus(err)

	return status
}

// LookupStatus is StatusForError with the comma-ok idiom: it returns the same
// status for every error, and reports whether the library recognised the
// error as one of its own. StatusForError is defined through it, so the two
// never disagree.
//
// An error is recognised when it is, wraps or joins:
//   - a refusal StatusForError answers with its own status;
//   - a *ChallengeError, of any kind, a consumer's own included;
//   - a dependency failure the library reported: a credential the chain could
//     not issue, ErrChallengeUnavailable, oidcprovider.ErrDependency,
//     recovery.ErrDependency, a failure the library wrapped behind fixed text
//     (whatever status that gives), or one of the library's named
//     dependency-unavailable sentinels:
//     [password.ErrHistoryUnavailable], [password.ErrLookupUnavailable],
//     [session.ErrListUnavailable], [session.ErrCipherUnavailable],
//     [session.ErrStoreContract],
//     [seal.ErrUnavailable], [ratelimit.ErrBackendUnavailable],
//     [oidc.ErrExchangeFailed], [oidc.ErrDiscoveryFailed],
//     [oidc.ErrUserInfoFailed] and [token.ErrNoVerificationKeys].
//
// Everything else, nil included, is not recognised and is reported as
// (500, false): the same 500 StatusForError answers, without claiming the error.
// An error handler that chains several mappers uses ok to tell a failure the
// library has already decided, which must keep its status, from an
// application's own error, which a later mapper may still answer: a dependency
// failure the library flattened to 500 is recognised, so a driver mapper never
// re-reads the connection error it wraps as another status.
//
// A nil *ChallengeError in the chain is treated as no challenge.
//
// The chain is walked once, under fixed rules, and every check reads that one
// walk: a nil-pointer link is skipped without calling any of its methods, and
// the walk gives up after examining 1,000 entries, repeats and nil entries
// included, or when a link's Unwrap, Is or As method panics. A walk that gives
// up, on a cyclic chain, a fan-out of joins or a panicking link, is reported
// as (500, false), unrecognised, and never as a guess at what the unreached
// link would have said. The bound covers this function's walk only: errors.Is
// and errors.As from the standard library, called by consumer code on the same
// error, are not bounded by it.
//
// Each walk that gives up writes one Error record with the message
// "httpsec: error classification aborted" and a reason attribute, "budget" or
// "panic"; a panic adds its Go type and where it happened, never its value.
// LookupStatus (and StatusForError, which calls it) takes no context, so it
// cannot find the logger of a chain: it writes the record to slog.Default() as
// that logger is at the moment the record is written. The record never
// carries the error's text, and no method of the error is called to write it. Called once per request by a consumer's
// error handler, it writes one record per aborted request, unsampled. The
// chain's own error dispatch does not call it: it writes the record to the
// chain's logger, sampled (WithLogger, WithRefusalLogInterval).
func LookupStatus(err error) (status int, ok bool) {
	status, ok, abort := lookup(err)
	if abort != nil {
		// It takes no context, so the record carries none and goes to
		// slog.Default() as it is when the record is written.
		porterr.ReportAbort(context.Background(), nil, abort)
	}

	return status, ok
}

// msgClassificationAborted is the record an aborted classification writes, and
// classificationAbortedKeyPrefix the start of every key the chain samples it
// under (classificationAbortedKey).
const (
	msgClassificationAborted       = "httpsec: error classification aborted"
	classificationAbortedKeyPrefix = "classification-aborted:"
)

// classificationAbortedKey is the sampling key of abort's record: one per
// reason, "classification-aborted:budget" or "classification-aborted:panic", so
// a budget abort never hides a panic abort in the same window. Several reports
// of one reason inside a window, from the dispatch and the quiet sites of one
// request or of many, write one record.
func classificationAbortedKey(abort error) string {
	return classificationAbortedKeyPrefix + errwalk.Reason(abort)
}

// statusQuietly is the status lookup gives err, for code inside a run that
// classifies a refusal for its own purposes: the refusal event, the Basic
// challenge, the OIDC sign-in challenge and the session-signals checks. An
// abort answers 500, as the dispatch does. c is the exchange's answering chain
// (Exchange.answeringChain), the one whose dispatch answers err, not the chain
// whose interceptor raised it: with one chain assembled inside another, that is
// the outer one.
//
// It reports an abort only when c has a consumer's error handler
// (WithErrorHandler): the chain's dispatch then classifies nothing, so without
// this report an abort the library met would go unseen. The record goes
// through c's logger and sampler under the dispatch's per-reason key, so the
// sites of one request, and the requests of one window, write one record. A
// handler that also calls LookupStatus or StatusForError writes a second
// record, to slog.Default(): over-reporting, never silence. Without a consumer
// handler it stays quiet, because the dispatch classifies the same refusal and
// reports it: one request, one record. A nil c, a site running outside any
// chain's interceptors, stays quiet too.
func (c *Chain) statusQuietly(ctx context.Context, err error) int {
	status, _, abort := lookup(err)
	if abort != nil && c != nil && c.errorHandler != nil {
		c.logClassificationAborted(ctx, abort)
	}

	return status
}

// lookup is LookupStatus without reporting: it also returns the abort that
// stopped the classification, nil when none did, and never logs. The status
// is 500 and ok false whenever abort is non-nil. abort is one of errwalk's own
// values, so errwalk.Reason names it; it must reach Reason unwrapped.
//
// The checks run in a fixed order, and the first that matches decides: an
// issuing failure, ErrChallengeUnavailable, the OpenID Provider's and a
// recovery's dependency failures, a challenge, the status table, a library
// fault, and the named dependency sentinels. Each list of sentinels is matched
// with one errwalk.Index scan, which answers exactly as one errwalk.Is per
// sentinel in the list's order would.
//
// A forced dependency may fix its own status (forcedStatus), as the
// administration session view's outage does with 503; every other forced
// dependency answers 500. The error itself is checked for it before the
// chain is walked, in constant time, so the outage answers 503 whatever the
// length of the chain it wraps.
func lookup(err error) (status int, ok bool, abort error) {
	unrecognised := func(stop error) (int, bool, error) {
		return http.StatusInternalServerError, false, stop
	}

	// A root that fixes its own status answers it without a walk, so a chain
	// longer than the walk budget never turns it into an aborted
	// classification.
	if fixed, ok := err.(forcedStatus); ok { //nolint:errorlint // the root only: the walk below reads the chain
		return fixed.forcedStatus(), true, nil
	}

	// The chain is walked into this frame's own array, so a chain of up to
	// walkBuffer nodes takes no heap allocation.
	var buf [walkBuffer]error

	chain, abort := errwalk.FlattenInto(buf[:], err)
	if abort != nil {
		return unrecognised(abort)
	}

	if len(chain) == 0 {
		// nil, or a nil pointer: nothing to recognise.
		return unrecognised(nil)
	}

	// An issuing failure is a dependency failure whatever its cause wraps,
	// so it is answered before the challenge and the refusal table are read.
	// So is a dependency a resource server's per-request policy consulted (*dependencyFailure): both
	// mark themselves, so one scan finds either.
	if forced, found, stop := errwalk.As[forcedDependency](chain); stop != nil {
		return unrecognised(stop)
	} else if found {
		// One that fixes its own status (adminSessionsOutage) answers it, before
		// any row or sentinel is read: what its cause wraps never changes it.
		if fixed, ok := forced.(forcedStatus); ok {
			return fixed.forcedStatus(), true, nil
		}

		return http.StatusInternalServerError, true, nil
	}

	// So is a challenge verifier that could not answer, whatever its own
	// error wraps: an outage never reads to the client as a refusal. And a
	// dependency of the OpenID Provider or of a recovery that failed, whatever
	// its own error wraps.
	if i, stop := errwalk.Index(chain, unavailableTargets); stop != nil {
		return unrecognised(stop)
	} else if i >= 0 {
		return http.StatusInternalServerError, true, nil
	}

	// A nil *ChallengeError carries no kind to answer: the walk skips it, and
	// the rest of the chain decides.
	if ch, found, stop := errwalk.As[*ChallengeError](chain); stop != nil {
		return unrecognised(stop)
	} else if found {
		switch ch.Kind {
		case policy.ChallengePasswordChange, policy.ChallengeMFAEnrolment, policy.ChallengeAccountRecovery:
			return http.StatusForbidden, true, nil
		default:
			return http.StatusUnauthorized, true, nil
		}
	}

	// The first row, in table order, that any node matches decides.
	if i, stop := errwalk.Index(chain, statusTargets); stop != nil {
		return unrecognised(stop)
	} else if i >= 0 {
		return statusTable[i].status, true, nil
	}

	// What remains matched no row, so a library dependency failure is 500
	// here, exactly as the fallback below answers it, but claimed as the
	// library's.
	if _, found, stop := errwalk.As[*diag.Fault](chain); stop != nil {
		return unrecognised(stop)
	} else if found {
		return http.StatusInternalServerError, true, nil
	}

	if i, stop := errwalk.Index(chain, dependencyTargets); stop != nil {
		return unrecognised(stop)
	} else if i >= 0 {
		return http.StatusInternalServerError, true, nil
	}

	return unrecognised(nil)
}

// unavailableSentinels are the failures answered 500 before a challenge or the
// status table is read, whatever their own errors wrap: a challenge verifier
// that could not answer, a failed dependency of the OpenID Provider or of a
// recovery, and an administration change that committed but whose sign-ins
// could not be ended (admin.ErrSessionsNotRevoked). The last wraps the
// revoker's own error, which may match a refusal the table answers (404, 412,
// 403); that refusal describes the revoker, not the change, which took effect.
var unavailableSentinels = []error{
	ErrChallengeUnavailable,
	oidcprovider.ErrDependency,
	recovery.ErrDependency,
	admin.ErrSessionsNotRevoked,
}

// unavailableTargets, statusTargets and dependencyTargets are the sentinel
// lists lookup matches, prepared once for errwalk.Index in their tables' own
// order, so a classification scans each list under one recover and allocates
// nothing for it. Index returns a position in the list it was given, so
// statusTargets[i] is statusTable[i].err.
var (
	unavailableTargets = errwalk.NewTargets(unavailableSentinels...)
	statusTargets      = errwalk.NewTargets(statusSentinels(statusTable)...)
	dependencyTargets  = errwalk.NewTargets(dependencySentinels...)
)

// statusSentinels are the sentinels of rows, in rows' order.
func statusSentinels(rows []statusRow) []error {
	out := make([]error, len(rows))
	for i, row := range rows {
		out[i] = row.err
	}

	return out
}

// walkBuffer is how many chain nodes lookup holds on its own stack. The
// error shapes a request raises are a handful of nodes; a longer chain still
// classifies, and only grows onto the heap.
const walkBuffer = 16

// dependencySentinels are the library's named dependency-unavailable
// failures that no row above answers: each is 500, and LookupStatus
// recognises it. A sentinel added to the library with that meaning belongs
// here, and in TestLookupStatus_DependencySentinelInventory.
var dependencySentinels = []error{
	password.ErrHistoryUnavailable,
	password.ErrLookupUnavailable,
	session.ErrListUnavailable,
	session.ErrCipherUnavailable,
	session.ErrStoreContract,
	seal.ErrUnavailable,
	ratelimit.ErrBackendUnavailable,
	oidc.ErrExchangeFailed,
	oidc.ErrDiscoveryFailed,
	oidc.ErrUserInfoFailed,
	token.ErrNoVerificationKeys,
}
