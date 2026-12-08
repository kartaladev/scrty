package httpsec

import (
	"strings"
	"time"

	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
)

// The defaults of the administration endpoints (EnableAdminEndpoints), each
// replaced by the option its godoc names.
const (
	// DefaultAdminPrefix is where the administration endpoints answer, under
	// the base path, when the consumer names no prefix (WithAdminPrefix).
	DefaultAdminPrefix = "/admin"

	// DefaultAdminTokenScope is the scope an access token must carry to reach
	// an administration endpoint (WithAdminTokenScope).
	DefaultAdminTokenScope = "scrty:admin"

	// DefaultAdminRecency is how recently an administrator must have signed
	// in to write (WithAdminRecency): the recency guard's own default.
	DefaultAdminRecency = DefaultRecentAuthenticationWindow

	// DefaultAdminBodyLimit is the largest administration request body read,
	// in bytes (WithAdminBodyLimit).
	DefaultAdminBodyLimit int64 = 64 << 10

	// DefaultAdminListLimit is how many user and role listings one
	// administrator may make within DefaultAdminListWindow under the default
	// list budget, counted in this process (WithAdminListLimiter).
	DefaultAdminListLimit = 60

	// DefaultAdminListWindow is the window of the default list budget, and what
	// a spent budget's Retry-After states (WithAdminListLimiter).
	DefaultAdminListWindow = time.Minute
)

// minAdminWindow is the shortest recency or list window accepted: max_age and
// Retry-After are whole seconds, so a shorter one cannot be stated.
const minAdminWindow = time.Second

// AdminOption configures the administration endpoints (EnableAdminEndpoints).
// A nil AdminOption is skipped, as the chain's other option types are.
type AdminOption func(*adminConfig) error

// adminConfig is what the options set.
type adminConfig struct {
	// prefix is where the endpoints answer, without a trailing slash, and
	// under the base path once resolved.
	prefix endpointPath

	scope     string
	recency   time.Duration
	bodyLimit int64

	// listCharger and listWindow are WithAdminListLimiter's; listGiven
	// records it was given and listOff that WithoutAdminListLimit was, which
	// together are refused.
	listCharger ratelimit.Charger
	listWindow  time.Duration
	listGiven   bool
	listOff     bool

	sessionBearer bool
	auditRequired bool

	// sessions is WithAdminSessionView's session manager, nil when the view
	// is off; sessionList is WithAdminSessionListResponder's function, nil
	// for the default document.
	sessions    *session.Sessions
	sessionList AdminSessionListResponder

	// requirements holds the consumer's added requirements by operation
	// identifier, in the order given; every one must pass.
	requirements map[string][]authorize.Requirement

	// resets is WithAdminPasswordReset's manager, and nil when the reset
	// trigger is not served.
	resets *passwordreset.Resets
}

// newAdminConfig is the configuration with every default in place.
func newAdminConfig() adminConfig {
	return adminConfig{
		prefix:     defaultPath(DefaultAdminPrefix),
		scope:      DefaultAdminTokenScope,
		recency:    DefaultAdminRecency,
		bodyLimit:  DefaultAdminBodyLimit,
		listWindow: DefaultAdminListWindow,
	}
}

// WithAdminPrefix replaces the path prefix the administration endpoints
// answer under.
//
// Default: DefaultAdminPrefix, "/admin", under the base path (WithBasePath):
// with a base path of "/auth", user listing answers at "/auth/admin/users". The
// prefix must start with "/" and must not be "/" alone; one trailing slash is
// set aside, so "/admin" and "/admin/" are the same prefix. Anything else
// outside the endpoint path shape is refused with a configuration error, and
// so is a prefix whose routes collide with another endpoint of the chain.
// Given twice, the last one applies.
func WithAdminPrefix(prefix string) AdminOption {
	return func(c *adminConfig) error {
		if err := checkEndpointPath("WithAdminPrefix", prefix); err != nil {
			return err
		}

		c.prefix.giveAs("WithAdminPrefix", prefix, strings.TrimSuffix(prefix, "/"))

		return nil
	}
}

// WithAdminOperation adds requirement to the operation operationID, one of
// the OperationAdmin* identifiers. It is judged after the check that the
// caller's active role is a super role, so it can only narrow who is served,
// never widen it: a named super role, for example. Given more than once for
// one operation, every requirement must pass.
//
// On a chain with EnableAuthorization the requirement sees the chain's
// authorizer, so authorize.HasPrivilege and its kin judge as they do at the
// authorization stage; without it such a requirement refuses every caller.
// A denial (authorize.ErrAccessDenied) answers 403, and
// ErrAuthenticationRequired 401; any other error is an outage, answered 500.
// A denial that also wraps another sentinel StatusForError answers ahead of
// authorize.ErrAccessDenied (session.ErrRenewalConflict, for example) is still
// reported as a denial, and answers that sentinel's status, as it would at
// the authorization stage: the requirement is the consumer's code, and so is
// what it wraps.
//
// Default: no added requirement; every super administrator is served. An
// unknown operation identifier, or a nil requirement, is refused with a
// configuration error, and so is a requirement for an operation the chain
// does not serve (OperationAdminSessionsList without WithAdminSessionView,
// OperationAdminUsersPasswordReset without WithAdminPasswordReset).
func WithAdminOperation(operationID string, requirement authorize.Requirement) AdminOption {
	return func(c *adminConfig) error {
		if !isAdminOperation(operationID) {
			return newConfigError("WithAdminOperation was given %q, which is not an administration operation; "+
				"name one of the OperationAdmin identifiers", operationID)
		}

		if requirement == nil {
			return newConfigError("WithAdminOperation was given a nil requirement for %s; give a requirement, "+
				"or omit the option to serve every super administrator", operationID)
		}

		if c.requirements == nil {
			c.requirements = map[string][]authorize.Requirement{}
		}

		c.requirements[operationID] = append(c.requirements[operationID], requirement)

		return nil
	}
}

// isAdminOperation reports whether id is the identifier of an administration
// operation, one served by default or one an option serves
// (adminOptInOperations). Whether the chain serves it is judged at
// construction (checkRequirements).
func isAdminOperation(id string) bool {
	for i := range adminOperations {
		if adminOperations[i].id == id {
			return true
		}
	}

	// An opt-in operation is named here whether or not its option was given,
	// since options apply in order; construction refuses a requirement on an
	// operation the endpoints do not serve (checkRequirements).
	for _, op := range adminOptInOperations {
		if op.id == id {
			return true
		}
	}

	return false
}

// WithAdminTokenScope replaces the scope an access token must carry to reach
// an administration endpoint. A token without it is refused with an
// insufficient_scope challenge, 403.
//
// Default: DefaultAdminTokenScope, "scrty:admin". The scope is one scope
// token (RFC 6749 section 3.3): an empty scope, or one holding a space, a
// quote, a backslash or a character outside printable ASCII, is refused with a
// configuration error, since no token could carry it. Given twice, the last
// one applies.
//
// A token reaches the endpoints only through a resource server with a
// FromProvider source covering the administration prefix, and has no switched
// role: its active role is the user's primary grant. Who may obtain the scope
// is the provider's client registration, not checked here: register it on
// first-party administration clients only.
func WithAdminTokenScope(scope string) AdminOption {
	return func(c *adminConfig) error {
		if !validScopeToken(scope) {
			return newConfigError("WithAdminTokenScope was given %q, which is not one scope token: "+
				"it must be non-empty printable ASCII with no space, quote or backslash", scope)
		}

		c.scope = scope

		return nil
	}
}

// validScopeToken reports whether s is a scope-token: one or more of %x21,
// %x23-5B and %x5D-7E (RFC 6749 section 3.3).
func validScopeToken(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		b := s[i]
		if b < 0x21 || b > 0x7e || b == '"' || b == '\\' {
			return false
		}
	}

	return true
}

// WithAdminRecency replaces how recently an administrator must have signed in,
// or a token's auth_time must lie, for an administration write. Reads need no
// recent sign-in.
//
// Default: DefaultAdminRecency, 15 minutes. A window below one second is
// refused with a configuration error, since max_age is stated in whole
// seconds. Given twice, the last one applies.
func WithAdminRecency(window time.Duration) AdminOption {
	return func(c *adminConfig) error {
		if window < minAdminWindow {
			return newConfigError("WithAdminRecency needs a window of at least one second, got %s", window)
		}

		c.recency = window

		return nil
	}
}

// WithAdminBodyLimit replaces the largest administration request body read, in
// bytes. A larger body answers 413.
//
// Default: DefaultAdminBodyLimit, 64 KiB. A limit of zero or below is refused
// with a configuration error. Given twice, the last one applies. A body is
// read whole and then scanned a few times over (validated, its keys judged,
// then decoded), each pass linear in its size, so a large limit costs that
// much memory and those few scans on every write that sends a large body.
func WithAdminBodyLimit(limit int64) AdminOption {
	return func(c *adminConfig) error {
		if limit <= 0 {
			return newConfigError("WithAdminBodyLimit needs a limit above zero, got %d", limit)
		}

		c.bodyLimit = limit

		return nil
	}
}

// WithAdminListLimiter replaces the per-administrator budget the user and role
// listings, and the sign-in listing (WithAdminSessionView), are charged to:
// charger counts them by the administrator's identifier, and window is what a
// spent budget's Retry-After states. A charge is never refunded. A spent
// budget answers 429; a charger that cannot decide answers 503 and lists
// nothing.
//
// Default: an in-memory limiter of DefaultAdminListLimit (60) listings per
// DefaultAdminListWindow (one minute), on the chain's clock. It counts in this
// process only, so a deployment with several replicas passes a charger over a
// shared store. A nil charger, or a window below one second, is refused with a
// configuration error, and so is giving this option together with
// WithoutAdminListLimit. Given twice, the last one applies.
func WithAdminListLimiter(charger ratelimit.Charger, window time.Duration) AdminOption {
	return func(c *adminConfig) error {
		if nilcheck.IsNil(charger) {
			return newConfigError("WithAdminListLimiter was given a nil charger; give one, " +
				"or WithoutAdminListLimit to give up the listing budget")
		}

		if window < minAdminWindow {
			return newConfigError("WithAdminListLimiter needs a window of at least one second, got %s", window)
		}

		c.listCharger, c.listWindow, c.listGiven = charger, window, true

		return nil
	}
}

// WithoutAdminListLimit turns the listing budget off: an administrator may
// list users and roles as often as they ask. It gives up the bound the budget
// keeps on how fast one administrator's session can read the whole directory.
//
// Default: the budget of WithAdminListLimiter. Giving both is refused with a
// configuration error.
func WithoutAdminListLimit() AdminOption {
	return func(c *adminConfig) error {
		c.listOff = true

		return nil
	}
}

// WithAdminSessionBearer admits session bearers on the administration
// endpoints: a session reference (EnableSessionBearer) or a signed session
// bearer (EnableBearerToken), judged as a cookie session is, by the super-role
// check and the session's recency.
//
// Only the built-in bearers count. A consumer's own bearer interceptor is
// outside the option, though it records its credential with
// Exchange.RecordPresentedToken: a session it publishes is refused with 401,
// and so is a request that presented its credential beside a cookie session.
// The caller served is the very session the built-in bearer published; one a
// later interceptor put in its place is refused with 401 too. The mark is one
// per request, so in composed chains an inner chain admits the session an
// outer chain's built-in bearer authenticated.
//
// Default: off; a session bearer is refused with 401 on every administration
// endpoint. The option is refused with a configuration error on a chain with
// neither bearer mode, and on one that confines session references
// (WithSessionBearerRequests), where every reference stays refused on the
// administration endpoints, so the option could admit nothing.
func WithAdminSessionBearer() AdminOption {
	return func(c *adminConfig) error {
		c.sessionBearer = true

		return nil
	}
}

// WithAdminAuditRequired makes every administration write fail with 500, with
// nothing written, when the services' audit sink fails. It changes nothing
// itself: the services carry it, so all three must be built with
// admin.WithAuditRequired, and construction refuses this option otherwise.
// Construction also refuses it when a service's store reports, through
// admin.AuditTxOpener, that it cannot open its own audited transaction, as a
// sqlstore, pgxstore or gormstore identity store configured with a transaction
// resolver does: the administration endpoints never open a transaction for the
// store, so every audited write would fail.
//
// The delivery runs while the write's row and advisory locks are held, so
// it is bounded by admin.WithAuditTimeout on the services, 5 seconds by
// default and at least one second. The bound is hard: at the timeout the
// call stops waiting for the sink, rolls back and answers 500, even when the
// sink ignores its context. A sink that detaches its context
// (context.WithoutCancel) is outside it; see admin.WithAuditRequired.
//
// Default: audit is fail-open; an audit failure is logged and the write
// stands.
func WithAdminAuditRequired() AdminOption {
	return func(c *adminConfig) error {
		c.auditRequired = true

		return nil
	}
}

// WithAdminPasswordReset serves the reset trigger: POST
// <admin>/users/{id}/password-reset (OperationAdminUsersPasswordReset), with
// which a super administrator queues a user's password reset, or an
// invitation for a user with no password, through resets
// (passwordreset.Resets.Trigger). The administrator learns what was queued and
// when its link expires, never the link: the answer is 202 with
// {"queued":"reset"|"invitation","expires_at":"<RFC 3339, UTC>"}. 202 means
// queued, not delivered: a delivery that fails later is the sender's to log.
//
// The route is a write: it needs a super administrator and a recent sign-in,
// as every write does, and any requirement WithAdminOperation adds to it. It
// writes no versioned record, so it takes no If-Match and answers no ETag. It
// takes no body: any body, an empty JSON object included, is refused with
// ErrAdminFieldRefused (422). After the checks every route runs, it asks the
// store's rules whether the caller may act on the user (Users.CheckTarget):
// the caller's own account and a caller demoted since the HTTP check are 403,
// an unknown user 404. It then triggers, and answers:
//
//   - 409 for a user the trigger refuses (passwordreset.ErrTriggerNotAllowed):
//     inactive, an email changed within the cool-down, no verified email, or a
//     consumer check, the *passwordreset.TriggerRefusal naming the reason and
//     never the address;
//   - 429 for a spent budget (passwordreset.ErrTriggerLimited), with
//     Retry-After the budget's window in whole seconds, rounded up, at most a
//     day;
//   - 503 for a message that could not be queued or a budget that could not
//     decide (passwordreset.ErrTriggerUnavailable), returned bare: its cause
//     is logged, never answered;
//   - 500 for any other failure, behind fixed text: a failure of the user
//     loader or the token store is answered 500 whatever its error wraps,
//     so a consumer's error that wraps a refusal, a spent budget or a 401
//     never picks the status. Only the loader's own answer that the user is
//     unknown (identity.ErrUserNotFound) is 404.
//
// A queued, refused (409), limited (429) or unavailable (503) answer reports
// an event.AdminPasswordResetTriggered.
//
// Default: not served; a request to the path reaches the application. A nil
// resets is refused with a configuration error. Construction also refuses it
// when AdminDeps.Users sends no email-change notice
// (admin.WithEmailChangeNotice; resets.EmailChangeNotifier() is a ready
// notifier), since the cool-down protects an account only if its owner hears
// of the email change, and, on a chain with EnableOIDCProvider, when resets
// has not decided what a completed reset does to the user's grants, as
// EnablePasswordReset does. Given twice, the last one applies.
func WithAdminPasswordReset(resets *passwordreset.Resets) AdminOption {
	return func(c *adminConfig) error {
		if resets == nil {
			return newConfigError("WithAdminPasswordReset was given a nil reset manager; build one with " +
				"passwordreset.New, or omit the option to leave the route unserved")
		}

		c.resets = resets

		return nil
	}
}
