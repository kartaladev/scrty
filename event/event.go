package event

import (
	"context"
	"time"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/identity"
)

// Event is one security outcome scrty decided.
type Event struct {
	// Name is the event's name: one from the OWASP Logging Vocabulary, or one
	// under the scrty_ prefix. Names lists them all.
	Name string

	// At is when the outcome was decided, read from the deciding component's
	// time source.
	At time.Time

	// Outcome is OutcomeSuccess or OutcomeFailure.
	Outcome string

	// User is the user the outcome concerns, and empty when none is known: a
	// failed login names no user, so the event does not reveal whether the
	// submitted identifier is an account.
	User identity.UserID

	// ClientIP is the client address the chain resolved for the request,
	// through trusted proxies when the chain trusts them, and empty for an
	// outcome decided outside a request.
	ClientIP string

	// Factor is the first factor the outcome concerns, and empty where none
	// applies. On an AdminPasswordResetTriggered that queued a message, it
	// names what was queued instead: "reset" or "invitation".
	Factor factor.Kind

	// Session is the lower-case hexadecimal SHA-256 digest of the identifier
	// of the session the outcome concerns, and empty when it concerns none.
	// It is never the identifier itself, which is a credential.
	Session string

	// Client is the identifier of the OAuth client the outcome concerns, as
	// the OpenID provider registered it, and empty where none applies or none
	// is known: a client authentication refused for an identifier the
	// registry does not hold names no client, as a failed login names no user.
	// A client identifier is public, never a credential.
	Client string

	// Cause is why the outcome came about, in a fixed word, and empty where
	// the name says it all. It is the cause a grant was revoked for, the reason
	// a back-channel logout delivery failed, "password_change" on a
	// SignInEnded for the other sign-ins a password change ended, or
	// CauseGrantsNotRevoked on a
	// RecoveryCompleted whose grants could not be revoked, or the refusing
	// source of an AccessTokenRefused, named as the consumer configured it, or
	// the rule that refused an AdminAccessDenied, or the reason an
	// AdminPasswordResetTriggered was refused. It is never the text
	// of an error, and never a value a request supplied. The one exception to the
	// fixed word is a cause a consumer named when it revoked a user's grants:
	// that is the consumer's own, and is carried unchanged.
	Cause string

	// Actor is who made an administration change: the identifier of the
	// authenticated principal, or "system:" and the name of the system actor
	// a job attached; on AdminAccessDenied, the refused caller's identifier, and
	// on SessionsListedByAdmin, the administrator's. It is empty on the events
	// of every other component, except ActiveRoleSwitched, whose Actor is the
	// user, who changes their own session.
	Actor string

	// Target is what an administration change concerns: a user's, a group's
	// or an organization's identifier, or a role's name, on an AdminAccessDenied
	// too when the refused operation names one, and on a SessionsListedByAdmin
	// the listed user's identifier; on AccessTokenRefused, the resource server's
	// identifier, or empty when the token was refused off every covered path.
	// It is empty on the events of every other component, except ActiveRoleSwitched, whose Target is the role now active: the
	// role switched to, or, when the selection is cleared, the primary
	// grant's role name, empty when no primary grant is left. The user is
	// that event's User and Actor.
	Target string

	// Changed names the fields an administration change changed, such as
	// "email", or the resources a grant replacement replaced, as
	// group/resource. It never carries a field's value. It is nil on the
	// events of every other component, except ActiveRoleSwitched, which carries
	// "active_role", and where the name says it all: a user's creation and a
	// deletion. The slice is the sink's own.
	Changed []string

	// Operation is the identifier of the administration operation an
	// AdminAccessDenied refused, such as "scrty.admin.users.update", as the
	// endpoint names it. It is a fixed identifier, never a value a request
	// supplied. It is empty on every other event.
	Operation string
}

// CauseGrantsNotRevoked is the Cause of a RecoveryCompleted a chain reports for a
// recovery that completed with its second grant revocation failed
// (recovery.Result.GrantsNotRevoked). The GrantRevokeFailed beside it names the
// user.
const CauseGrantsNotRevoked = "grants_not_revoked"

// Sink receives security events.
//
// It is called synchronously, on the request that decided the outcome, with a
// context from which the request's cancellation has been removed, so a client
// that hangs up does not cut the delivery short. It cannot change the
// outcome: it returns nothing, and a panic in it is recovered and logged
// without the event's contents.
//
// A sink that blocks holds the request that is delivering to it. That is the
// consumer's to manage: a sink that does slow work, such as a network write,
// hands the event to its own queue and returns.
//
// A sink should do no work that depends on what the event says about an
// account, such as looking the user up only when the event names one. Some
// outcomes are reported alike whether or not the submitted identifier names an
// account, a recovery start above all, so that the response's latency does
// not tell them apart; a sink whose time depends on the account would tell
// them apart again.
//
// It may be called concurrently, from every request the chain serves at once.
type Sink func(ctx context.Context, event Event)

// The outcomes an event reports.
const (
	// OutcomeSuccess is an outcome the caller asked for and was granted.
	OutcomeSuccess = "success"

	// OutcomeFailure is a refusal or a failed attempt.
	OutcomeFailure = "failure"
)

// The names from the OWASP Logging Vocabulary.
const (
	// AuthnLoginSuccess is a first factor accepted and its sign-in stored:
	// reported once the session is stored and its credential handed out.
	AuthnLoginSuccess = "authn_login_success"

	// AuthnLoginSuccessAfterFail is AuthnLoginSuccess for a password login
	// whose identifier had recent failed attempts, reported in its place.
	AuthnLoginSuccessAfterFail = "authn_login_successafterfail"

	// AuthnLoginFail is a first factor refused for the credential presented:
	// a wrong password, an unknown user or a disabled account at form login
	// or Basic; an API key unknown, wrong, expired or revoked; a bearer token
	// the verifier refused, or a session reference the store does not hold;
	// a passkey assertion refused, for a disabled or unknown user included;
	// an OIDC callback whose ID token failed verification, whose identity is
	// linked to no account, or whose provisioning was refused.
	//
	// It is not reported for a dependency that failed (a user store, a key
	// store, a session store, a passkey challenge store, an identity provider
	// that could not be reached), nor for a request whose own context ended
	// before the verdict. That holds when the failure is answered as a
	// refusal: a challenge store that could not answer fails the assertion
	// like a wrong one, with the same status and text, and reports nothing. A
	// magic-link redemption and an OIDC handoff answer a refusal and an outage
	// with one error, by design, and so report no failure at all; nor does an
	// OIDC callback refused as an invalid state.
	AuthnLoginFail = "authn_login_fail"

	// AuthnLoginFailMax is the failed attempt that took its identifier to a
	// lock in the account-lockout policy: from allowed to locked by the
	// policy's own rule, to the window failure limit under the escalating
	// wait, or to a hold under a failure-streak limit. Under the default
	// escalating wait an identifier is allowed again once its wait has run
	// out, so the failure after that locks it again, for longer, and is
	// reported again. It is reported by the policy's view
	// (lockout.Policy.Attempts) where it records the failure, once per lock:
	// the failures that find the identifier still locked report no further
	// lock, except the one that sets a hold, which is a lock of its own and
	// reports even when the window already locked the identifier. A held
	// identifier stays locked whatever its window holds, so no failure while
	// the hold stands reports one, though it brings the window to the
	// threshold. It names no user, since the policy counts identifiers, and
	// carries the first factor that failed. Within one process concurrent
	// failures that lock together report it once; with an attempt store
	// several processes share, failures on different processes at the same
	// moment may each report it. A store that cannot say whether the
	// identifier was locked before the failure loses the event, never the
	// failure.
	AuthnLoginFailMax = "authn_login_fail_max"

	// AuthnLoginLock is the lock AuthnLoginFailMax reports, reported beside
	// it, after it, by the same failure: the identifier is now locked. The
	// lockout policy's observer is told of the same failure as before.
	AuthnLoginLock = "authn_login_lock"

	// AuthnPasswordChange is a password changed, by its user or by an
	// administrator's reset through the administration services.
	AuthnPasswordChange = "authn_password_change"

	// AuthnPasswordChangeFail is a password change refused: the current
	// password wrong, or the new one rejected by the password policy.
	AuthnPasswordChangeFail = "authn_password_change_fail"

	// AuthnTokenCreated is a credential handed out for a stored session.
	AuthnTokenCreated = "authn_token_created" //nolint:gosec // G101: an event name, not a credential

	// AuthnTokenRevoked is a sign-in's credentials revoked, at logout.
	AuthnTokenRevoked = "authn_token_revoked" //nolint:gosec // G101: an event name, not a credential

	// AuthnTokenReuse is a superseded session identifier presented again,
	// and its family revoked: reported by the session manager where it
	// detects the reuse, once the revocation is stored, naming the session's
	// user and first factor and the presented session's digest. The session
	// manager's reuse observer is called as before.
	AuthnTokenReuse = "authn_token_reuse" //nolint:gosec // G101: an event name, not a credential

	// SessionCreated is a session stored for a sign-in.
	SessionCreated = "session_created"

	// SessionRenewed is a session rotated to a successor, by renewal or by a
	// step-up that rotates it.
	SessionRenewed = "session_renewed"

	// SessionExpired is a session refused because it was idle for longer
	// than the idle timeout allows.
	SessionExpired = "session_expired"

	// SessionUseAfterExpire is a session presented after its lifetime ended.
	SessionUseAfterExpire = "session_use_after_expire"

	// SessionLogout is a sign-in ended by its own logout.
	SessionLogout = "session_logout"

	// AuthzFail is a request the authorization stage, a route guard or a
	// per-request policy denied.
	AuthzFail = "authz_fail"

	// ExcessRateLimitExceeded is a request refused because a rate limit the
	// library keeps was exceeded: a source over the login, recovery or renewal
	// limit, or a user over the second-factor verification throttle, the
	// second-factor challenge issue limit or the enrolment limit. A limiter
	// that could not answer refuses too, and is not reported: it decided
	// nothing.
	ExcessRateLimitExceeded = "excess_rate_limit_exceeded"

	// MaliciousCSRF is a request refused as cross-site by the CSRF
	// protection.
	MaliciousCSRF = "malicious_csrf"

	// UserCreated is a user created through the administration services. It
	// names the actor and, as Target and User, the new user.
	UserCreated = "user_created"

	// UserUpdated is a user's details changed through the administration
	// services. Changed names the fields, never their values.
	UserUpdated = "user_updated"

	// UserArchived is a user deactivated through the administration services.
	// Deactivating a user who is already inactive reports nothing.
	UserArchived = "user_archived"

	// UserDeleted is a user soft-deleted through the administration services.
	UserDeleted = "user_deleted"

	// PrivilegePermissionsChanged is a role's grants replaced through the
	// administration services. Target is the role, and Changed names each
	// replaced resource as group/resource.
	PrivilegePermissionsChanged = "privilege_permissions_changed"

	// AuthzChange is a user's role grants changed through the administration
	// services: a grant added or removed, or another made primary.
	AuthzChange = "authz_change"

	// AuthzAdmin is a role created, updated or deleted through the
	// administration services. Target is the role's name. Changed lists
	// "name" and the fields set for a creation, the fields changed for an
	// update (never "name", which cannot change), and nothing for a deletion.
	AuthzAdmin = "authz_admin"
)

// The names under the scrty_ prefix, for outcomes the OWASP Logging Vocabulary
// does not name.
const (
	// MFAVerified is a second factor verified.
	MFAVerified = "scrty_mfa_verified"

	// MFAVerifyFail is a second-factor response refused.
	MFAVerifyFail = "scrty_mfa_verify_fail"

	// MFAEnrolled is a second-factor method enrolled.
	MFAEnrolled = "scrty_mfa_enrolled"

	// MFARemoved is a user's second-factor enrolments removed.
	MFARemoved = "scrty_mfa_removed"

	// PasskeyRegistered is a passkey bound to an account.
	PasskeyRegistered = "scrty_passkey_registered" //nolint:gosec // G101: an event name, not a credential

	// PasskeyRemoved is a passkey removed from an account.
	PasskeyRemoved = "scrty_passkey_removed" //nolint:gosec // G101: an event name, not a credential

	// RecoveryStarted is an account recovery start posted. It is reported for
	// every start, for a username that names an account and for one that names
	// none alike, as the start's last step, carrying User only when the
	// username named an active account: the endpoint answers every start
	// alike, and a sink called only for real accounts would let the latency
	// tell them apart.
	RecoveryStarted = "scrty_recovery_started"

	// RecoveryCompleted is an account recovery completed, and its
	// recovery-pending session stored. Its Cause is CauseGrantsNotRevoked when
	// the chain reports a recovery whose second grant revocation failed, and
	// empty otherwise.
	RecoveryCompleted = "scrty_recovery_completed"

	// RecoveryRefused is an account recovery's completion refused for its
	// proofs (recovery.ErrRefused): a recovery code, an issued code, a
	// second-factor code or a completion token that is not good, a user at the
	// recovery limit, or a check that refused it. It names no user, as a
	// failed login does not. A recovery whose dependency failed, or whose
	// request ended before a verdict, is not reported, even when the failure
	// is answered as the same refusal (recovery.ErrRefused) a bad proof gets: a
	// store that could not answer, the user limiter that could not say, or a
	// risk hook that failed. The answer a caller sees is unchanged.
	RecoveryRefused = "scrty_recovery_refused"

	// Reauthenticated is a signed-in user who proved themselves again.
	Reauthenticated = "scrty_reauthenticated"

	// ReauthenticationFail is a re-authentication proof refused.
	ReauthenticationFail = "scrty_reauthentication_fail"

	// SignInEnded is a sign-in ended through session management, by its
	// handle, or one or more of the user's other sign-ins ended at once, or
	// the other sign-ins a successful password change at the chain's resolve
	// endpoint ended (Cause "password_change"; a failure to end them is
	// reported with OutcomeFailure and the same Cause); ending the others
	// when there are none is not reported. User is the
	// signed-in user, and Session the digest of the caller's own session, the
	// one that asked: an ended sign-in is named by a handle, which is not a
	// session identifier, and one request may end several.
	SignInEnded = "scrty_signin_ended"

	// HostRefused is a request whose forwarded host is on none of the
	// allowed hosts.
	HostRefused = "scrty_host_refused"

	// DPoPRefused is a request refused for an invalid DPoP proof. A request
	// asked only to retry with the server's nonce is not reported: that is
	// the protocol's normal first step.
	DPoPRefused = "scrty_dpop_refused"

	// CertificateBindingRefused is a certificate-bound token presented
	// without its certificate.
	CertificateBindingRefused = "scrty_certificate_binding_refused"

	// AccessTokenRefused is an access token a resource server refused as invalid: a bad signature,
	// type, audience or claim, an expired, inactive or unknown token, or one no source of the resource
	// server can take. Target is the resource server's identifier, empty when the token was refused off
	// every covered path, and Cause names the source that refused it, as configured (empty when no
	// source took the token); neither is ever a value the request supplied. It carries no token and no user. A refusal for the token's binding reports
	// DPoPRefused or CertificateBindingRefused instead, a throttled address reports
	// ExcessRateLimitExceeded, and a dependency that failed reports nothing.
	AccessTokenRefused = "scrty_access_token_refused" //nolint:gosec // G101: an event name, not a credential

	// ChallengeRefused is a request the automation challenge refused.
	ChallengeRefused = "scrty_challenge_refused"

	// SigningKeyRotated is a new signing key minted and stored by rotation.
	SigningKeyRotated = "scrty_signing_key_rotated"

	// GrantCreated is a grant stored for an authorization code exchanged, by
	// the OpenID provider, reported once everything the exchange answers with
	// is stored too, so that a failure handing out nothing reports nothing. It
	// names the client and the user.
	GrantCreated = "scrty_grant_created"

	// ConsentGiven is a user's consent to a client answered at the consent
	// stage, and the authorization code issued on it. It names the client and
	// the user.
	ConsentGiven = "scrty_consent_given"

	// ConsentDenied is a user's denial of a client at the consent stage, a
	// failure outcome as a refusal is. It names the client and the user.
	ConsentDenied = "scrty_consent_denied"

	// ConsentRevoked is a user's consent to a client withdrawn, reported
	// beside the revocation of the grants that came of it (GrantRevoked). It
	// names the client and the user.
	ConsentRevoked = "scrty_consent_revoked"

	// ClientAuthRefused is a client authentication the OpenID provider refused
	// as invalid_client: a wrong secret, an assertion that does not verify or
	// was replayed, a method the client did not register. It names the client
	// only when the registry holds the identifier presented, and no user. A
	// registry or store that failed, and a request refused as malformed
	// (invalid_request), are not reported.
	ClientAuthRefused = "scrty_client_auth_refused"

	// CodeReplayed is an authorization code presented after it was spent, by
	// the client it was issued to, reported once the grant it created stands
	// revoked. Each such presentation is one, and the one that revoked the
	// grant is reported beside GrantRevoked with the cause code_replay. It names
	// the client and the user.
	CodeReplayed = "scrty_code_replayed"

	// RefreshReused is a refresh token presented after its successor took
	// over and its grace window ended, reported once the grant stands revoked,
	// beside GrantRevoked with the cause reuse unless something else had
	// revoked it first. It names the client and the user, never the token. A
	// refresh token is no session, so it never reports AuthnTokenReuse too.
	RefreshReused = "scrty_refresh_reused"

	// GrantRevoked is a grant of the OpenID provider revoked, one event per
	// grant, by the first revocation alone, as a later one changes nothing,
	// with its cause in Cause: reuse, code_replay, sign_in_ended,
	// consent_revoked, revoked_by_client, user_disabled, or the cause a
	// consumer named when it revoked a user's grants, which it carries
	// unchanged. It names the client and the user.
	GrantRevoked = "scrty_grant_revoked"

	// LogoutDeliveryFailed is a back-channel logout token the OpenID provider
	// did not deliver to a client that registered a URI for it. Cause is
	// one of these fixed words:
	//   - client: the registry could not say who the client is;
	//   - sign: the keys could not sign the token;
	//   - post: the default delivery got no answer it could judge, or the
	//     outbound client refused the request on its URL (scheme, origin,
	//     redirect);
	//   - refused: the destination policy refused the address the URI resolved
	//     to: the provider's own policy, which
	//     oidcprovider.WithPrivateClientDestinations lifts, or the policy of a
	//     client given to WithOutbound, which that opt-out does not lift;
	//   - status: the default delivery got an answer that is no success;
	//   - delivery: a consumer's delivery returned an error, even one
	//     wrapping a refusal by that delivery's own destination policy;
	//   - timeout: the bound on one delivery ended it;
	//   - panic, goexit: a delivery panicked, or ended its goroutine;
	//   - busy: calls left behind take every place a new one could run in;
	//   - queue_full: nothing could take it, and the queue had no room;
	//   - shutdown: Shutdown came first.
	//
	// It names the client and the user, and never the logout token, the URI or the
	// error. A drop for a client with no URI to tell is not reported, and the
	// delivery's failure never undoes the logout.
	LogoutDeliveryFailed = "scrty_logout_delivery_failed"

	// GrantEndFailed is a sign-in's end the OpenID provider could not carry
	// through to its grants or browser sessions: the sign-in had already ended,
	// and the grants it should have ended may stand until a later end selects
	// them. It names the user when the end's report does, which an end of
	// one family does not, and carries no cause, as a store's error is
	// never reported. The failure never undoes or delays the sign-in's end.
	GrantEndFailed = "scrty_grant_end_failed"

	// GrantRevokeFailed is a user's application grants that could not be revoked
	// where nothing asks again. It names the user and carries no cause, as a
	// revoker's error is never reported, and the failure is logged either way.
	//
	// It reports three things. A suspected passkey clone: the credential is
	// suspended and the login refused, but the grants stand, and suspending
	// happens once. It is reported on a request a chain watches, as the passkey
	// manager has no sink of its own, and it never changes the refusal. And an
	// account recovery's second revocation, after its proofs were spent: the
	// recovery completes, and recovery.Result.GrantsNotRevoked says so. It is
	// reported through the recoverer's sink (recovery.WithSecurityEvents), or the
	// chain's when a chain runs it. A recovery's first revocation is not reported:
	// it spends nothing but an MFA code, if one was a proof, so the user can retry it.
	// And an administration change (admin.Users deactivating or deleting a user, or
	// setting a password) whose grant revocation failed after it committed: the
	// call returns admin.ErrSessionsNotRevoked, and the event goes to the Users'
	// own sink.
	GrantRevokeFailed = "scrty_grant_revoke_failed"

	// DeviceAuthorizationIssued is a device authorization the OpenID provider
	// stored and answered a device client with. It names the client, and no
	// user, as none is known yet. It never carries the device code or the user
	// code.
	DeviceAuthorizationIssued = "scrty_device_authorization_issued"

	// DeviceAuthorizationClaimed is a user code entered for the first time, by
	// the browser that now holds the authorization. A re-entry by the same
	// browser is not another claim. It names the client, and no user.
	DeviceAuthorizationClaimed = "scrty_device_authorization_claimed"

	// DeviceAuthorizationApproved is a user's approval of a device
	// authorization, reported right after the device record's decision is
	// stored, so a failure to store the consent stage afterwards does not
	// withdraw it. It names the client and the user.
	DeviceAuthorizationApproved = "scrty_device_authorization_approved"

	// DeviceAuthorizationDenied is a user's denial of a device authorization, a
	// failure outcome as a refusal is, reported right after the device record's
	// decision is stored. It names the client and the user.
	DeviceAuthorizationDenied = "scrty_device_authorization_denied"

	// DeviceCodeExchanged is a device code exchanged for tokens, reported once
	// the tokens are issued and only then: not for an exchange that lost the
	// spend, nor one whose grant stood revoked. It names the client and the
	// user.
	DeviceCodeExchanged = "scrty_device_code_exchanged"

	// DeviceCodeReplayed is a device code presented after it was spent, by the
	// client it was issued to and proving the binding its grant holds, reported
	// once the grant stands revoked. Each such presentation is one, and the one
	// that revoked the grant is reported beside GrantRevoked with the cause
	// code_replay. It names the client and the user.
	DeviceCodeReplayed = "scrty_device_code_replayed"

	// UserCodeEntryThrottled is a user-code entry refused because its source
	// reached the entry limit, or because the limiter could not decide. Each
	// such refused entry is one. An entry refused before any limit was asked,
	// for a source that cannot be attributed or a caller who left, is refused
	// the same way but is not reported. It names no client and no user, as nothing of the
	// code was read.
	UserCodeEntryThrottled = "scrty_user_code_entry_throttled"

	// UserReactivated is a user reactivated through the administration
	// services. Reactivating a user who is already active reports nothing.
	UserReactivated = "scrty_user_reactivated"

	// UserImported is a user created or changed by an administration import.
	// An import that found every value equal reports nothing. On an update,
	// Changed names the security-relevant fields it changed ("password",
	// "active", "username", "email"), never their values; a creation names
	// none.
	UserImported = "scrty_user_imported"

	// IdentifierConflict is an email login refused because the identifier
	// names two users. It names no user and never carries the identifier.
	IdentifierConflict = "scrty_identifier_conflict"

	// ActiveRoleSwitched is a user's active role switched to another role the
	// user holds, or a selection cleared. The user is its User and Actor, the
	// role now active its Target (see Event.Target), and Changed names
	// "active_role".
	ActiveRoleSwitched = "scrty_active_role_switched"

	// GroupCreated is a group created through the administration services.
	// Target is the group's identifier, and Changed lists "name", and
	// "internal" when the group is internal.
	GroupCreated = "scrty_group_created"

	// GroupUpdated is a group changed through the administration services.
	// Target is the group's identifier, and Changed names the fields whose
	// stored value changed, never their values: none when the update re-sent
	// the stored values, which still raised the version.
	GroupUpdated = "scrty_group_updated"

	// GroupDeleted is a group deleted through the administration services.
	// Target is the group's identifier.
	GroupDeleted = "scrty_group_deleted"

	// OrganizationCreated is an organization created through the
	// administration services. Target is the organization's identifier, and
	// Changed lists "name", and "group" when it names one.
	OrganizationCreated = "scrty_organization_created"

	// OrganizationUpdated is an organization changed through the
	// administration services, as GroupUpdated is a group.
	OrganizationUpdated = "scrty_organization_updated"

	// OrganizationDeleted is an organization deleted through the
	// administration services. Target is the organization's identifier.
	OrganizationDeleted = "scrty_organization_deleted"

	// SessionCookieConflict is a request refused because it carried the
	// session cookie more than once: a second party, such as a sibling host
	// sharing the cookie's domain, wrote a cookie of the session's name. It
	// names the client address only, never a cookie's value, and no user or
	// session, since neither cookie was judged.
	SessionCookieConflict = "scrty_session_cookie_conflict"

	// AdminAccessDenied is a request to an administration endpoint refused
	// for who may administer: the caller is not a super administrator, acts
	// on their own record, or a requirement the consumer added denied it.
	// Nothing was written. Actor is the caller's identifier; Target is the
	// user's identifier or the role's name when the operation names one, and
	// empty otherwise; Cause is the rule that refused it, a fixed word
	// ("super-actor", "self", "requirement" or "escalation", the last standing
	// for every store refusal that names neither library rule, whatever its
	// text: a rule of the consumer's own, a blank rule, or a bare
	// admin.ErrEscalation);
	// Operation is the operation's identifier. It never carries a username, an
	// email or a value.
	AdminAccessDenied = "scrty_admin_access_denied"

	// SessionsListedByAdmin is a super administrator's listing of a user's
	// sign-ins, reported by the administration session view once the session
	// store has returned the list and before the answer is written, and once
	// per listing, a user with no sign-in included. A listing whose answer
	// then fails, a consumer's responder's failure included, is still
	// reported; a refused or failed listing is not.
	// Actor is the administrator's identifier and Target the listed user's
	// identifier. It never carries a listed sign-in's handle, client address
	// or user agent, nor a count of the sign-ins, and no cause or operation.
	// User, ClientIP, Factor and Session describe the administrator's own
	// request, as on AdminAccessDenied: the administrator's identifier, the
	// address the request came from, the factor their session was signed in
	// with and a digest of that session.
	SessionsListedByAdmin = "scrty_sessions_listed_by_admin"
	// AdminPasswordResetTriggered is a super administrator's trigger of a
	// user's password reset through the administration endpoints, once the
	// caller was allowed to act on the user. Actor is the caller's
	// identifier, User the caller as on AdminAccessDenied, and Target the
	// user's identifier. When the message was queued, Outcome is
	// OutcomeSuccess and Factor names what was queued, "reset" or
	// "invitation". When the trigger was refused, Outcome is OutcomeFailure,
	// Factor is empty and Cause is a fixed word: the user's refusal reason
	// ("inactive", "email-recently-changed", "no-verified-email",
	// "refused-by-check"), "limited" for a spent budget, "unavailable" for a
	// message that could not be queued or a budget that could not decide,
	// or "refused" for a reason outside those words. It never carries the
	// link, the address or a username.
	AdminPasswordResetTriggered = "scrty_admin_password_reset_triggered" //nolint:gosec // G101: an event name, not a credential
)

// Names returns every event name the library reports: the OWASP Logging
// Vocabulary names first, then the scrty_ names, each in the order its
// constant is declared. The slice is the caller's own.
func Names() []string {
	return []string{
		AuthnLoginSuccess, AuthnLoginSuccessAfterFail, AuthnLoginFail, AuthnLoginFailMax,
		AuthnLoginLock, AuthnPasswordChange, AuthnPasswordChangeFail, AuthnTokenCreated,
		AuthnTokenRevoked, AuthnTokenReuse, SessionCreated, SessionRenewed, SessionExpired,
		SessionUseAfterExpire, SessionLogout, AuthzFail, ExcessRateLimitExceeded, MaliciousCSRF,
		UserCreated, UserUpdated, UserArchived, UserDeleted, PrivilegePermissionsChanged,
		AuthzChange, AuthzAdmin,

		MFAVerified, MFAVerifyFail, MFAEnrolled, MFARemoved, PasskeyRegistered, PasskeyRemoved,
		RecoveryStarted, RecoveryCompleted, RecoveryRefused, Reauthenticated, ReauthenticationFail,
		SignInEnded, HostRefused, DPoPRefused, CertificateBindingRefused, AccessTokenRefused, ChallengeRefused,
		SigningKeyRotated, GrantCreated, ConsentGiven, ConsentDenied, ConsentRevoked,
		ClientAuthRefused, CodeReplayed, RefreshReused, GrantRevoked, LogoutDeliveryFailed,
		GrantEndFailed, GrantRevokeFailed, DeviceAuthorizationIssued, DeviceAuthorizationClaimed,
		DeviceAuthorizationApproved, DeviceAuthorizationDenied, DeviceCodeExchanged, DeviceCodeReplayed,
		UserCodeEntryThrottled, UserReactivated, UserImported, IdentifierConflict, ActiveRoleSwitched,
		GroupCreated, GroupUpdated, GroupDeleted, OrganizationCreated, OrganizationUpdated, OrganizationDeleted,
		SessionCookieConflict, AdminAccessDenied, SessionsListedByAdmin, AdminPasswordResetTriggered,
	}
}
