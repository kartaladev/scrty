package httpsec

import (
	"errors"
	"strings"
	"time"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
)

// SessionBearerDeps are the collaborators session-reference authentication is
// wired to.
//
// Both are required, and a missing or typed-nil field is refused when the
// chain is built.
type SessionBearerDeps struct {
	// Sessions loads the session the presented reference names. It looks the
	// session up by the reference's digest, and judges its deadlines and any
	// reuse of a superseded reference.
	Sessions *session.Sessions

	// Users reloads the session's user by the user reference the session
	// records (LoadByUserID), never by username, so the roles a request is
	// judged on are the ones the store holds now.
	Users identity.UserLoader
}

// sessionReferenceFlow names this flow's rate-limit buckets and sampler keys,
// so a source that exhausts its allowance of unknown references still has its
// own at every other endpoint.
const sessionReferenceFlow = "session-reference"

// The allowance a source gets before presented references stop being looked
// up. A live session spends nothing, and a client holding a stale reference
// retries a few times, so the count is generous and the window short.
const (
	defaultSessionReferenceFailureLimit  = 100
	defaultSessionReferenceFailureWindow = time.Minute
)

// SessionBearerOption configures session-reference authentication.
type SessionBearerOption func(*sessionBearer) error

// sessionBearer authenticates a session reference, the session's own
// identifier presented with no signed token around it, against a live session
// and a live user.
type sessionBearer struct {
	sessions *session.Sessions
	users    identity.UserLoader

	// ref is the session-reference pipeline the presented reference is
	// judged by, its resolution core built by wire.
	ref sessionReference

	scheme string

	// dpop is the chain's DPoP verifier, handed over at assembly, and nil
	// while DPoP is off.
	dpop *dpopVerifier

	// admitted is the consumer's matcher (WithSessionBearerRequests), and nil
	// while confinement is off.
	admitted RequestMatcher

	// accepts reports whether a request is one a presented reference is
	// accepted on: one the chain answers, or one admitted matches. It is built
	// at assembly, once the chain's endpoints are known, and nil while
	// confinement is off.
	accepts func(Request) bool
}

// wireSessionBearer settles the limiter and the source guard against the
// assembled configuration, once every option has been applied.
func (c *config) wireSessionBearer() error {
	return eachInterceptor(c, func(b *sessionBearer) error {
		guard, err := c.resolveSourceGuard("EnableSessionBearer", sessionReferenceFlow, b.ref.limiter,
			defaultSessionReferenceFailureLimit, defaultSessionReferenceFailureWindow, c.refusalInterval)
		if err != nil {
			return err
		}

		b.ref.guard = guard

		return nil
	})
}

// flushRefusalLogs reports what the source guard is holding back.
func (b *sessionBearer) flushRefusalLogs() error {
	if b.ref.guard != nil {
		b.ref.guard.Flush()
	}

	return nil
}

// wire takes the settings the chain resolved, once every option has been
// applied.
func (b *sessionBearer) wire(c *Chain) {
	b.confine(c)
	b.ref.sampler = c.sampler
	b.ref.log = c.logger
	b.ref.resolver = sessionResolver{
		sessions: b.sessions,
		users:    b.users,
		log:      c.logger,
		phase: perRequestPhase{
			engine:            c.engine,
			sessions:          b.sessions,
			enrolmentLifetime: c.enrolmentLifetime,
			enforced:          c.enforced,
			now:               b.ref.now,
		},
	}
}

// Intercept authenticates a session reference against a live session and a
// live user.
//
// The source is checked first, before the value is even parsed, so a throttled
// scanner costs one bucket read. A value that cannot be a session identifier is
// then refused before the store is asked, so a stream of junk credentials costs
// no lookup. Every refusal of the presented reference (format, load, user
// reload) is recorded against the source; a policy decision about a valid
// session is not, and neither is a dependency failure or a request whose own
// context ended, which reach no verdict and so do not match
// ErrAuthenticationRequired. A request with no claimed Authorization header
// never reaches the limiter. Everything after extraction is the
// session-reference pipeline (sessionReference.resolve), whose core the signed
// bearer also runs, so the modes refuse identically.
func (b *sessionBearer) Intercept(ex *Exchange, next Next) error {
	// A credential the resource server accepted as an access token is not
	// this mode's to judge again.
	if ex.accessTokenClaimed {
		return next(ex)
	}

	presented, underDPoP, ok := presentedBearer(ex.Request.Header("Authorization"), b.scheme, false, b.dpop)
	if !ok {
		return next(ex)
	}

	// Confinement is judged before anything about the reference: its source,
	// its shape, its session, its proof. So a refused reference costs no
	// lookup, is not charged to its source, and gets the same answer whether
	// it is live, unknown or malformed.
	if b.accepts != nil && !b.accepts(ex.Request) {
		b.notAccepted(ex)

		return ErrSessionReferenceNotAccepted
	}

	// The proof is checked before the session is loaded, its ath over the
	// reference, so a bad proof costs no store read. Its key is judged
	// against the session's binding once the session is loaded (admit).
	check := func(ex *Exchange) (func(*Exchange, *session.Session) (*identity.Details, error), error) {
		proof, err := presentedProof(ex.Context(), b.dpop, ex.Request, underDPoP, presented)
		if err != nil {
			return nil, err
		}

		return func(ex *Exchange, s *session.Session) (*identity.Details, error) {
			ctx := ex.Context()
			if err := admitBinding(ex, b.dpop, proof,
				keyBinding{jkt: s.KeyBinding.JKT, x5tS256: s.KeyBinding.X5TS256}); err != nil {
				return nil, refusedReference(err)
			}

			return nil, recordProof(ctx, b.dpop, proof)
		}, nil
	}

	// The renewal mark is noted first, so one an enclosing chain set for its
	// own late credential is not taken for this resolution's (markBearerSession).
	renewalBefore := ex.renewal
	if _, err := b.ref.resolve(ex, presented, transportHeader, check); err != nil {
		return err
	}

	ex.RecordPresentedToken(presented)
	// The administration endpoints' mark of a session-bearer caller: the
	// session just published for the credential, and nothing a consumer's
	// bearer could set.
	ex.markBearerSession(renewalBefore)

	return next(ex)
}

// EnableSessionBearer authenticates session references at the bearer slot: the
// session's own identifier, presented in the Authorization header with no
// signed token around it.
//
// It is the opaque alternative to EnableBearerToken, and occupies the same
// slot. A chain runs one bearer mode, so enabling both is a configuration error
// from New. With this mode on, every endpoint on the chain that issues a
// credential (form login, magic link, federated login redemption, passwordless
// passkey login, second-factor verification, recovery completion) issues the
// session's identifier, and giving any of them a token generator is
// a configuration error from New too: a token it minted would not be accepted
// here.
//
// Unknown references are throttled per source: each refused reference counts
// against the client address, and a source past its allowance (by default 100
// per minute) is refused with ErrAuthenticationRequired before any lookup.
// Only a refusal of the presented reference is counted: a malformed value, and
// the refusals of steps 2 and 3 below. A dependency failure, a request whose
// own context ended, and a policy decision about a valid session reached no
// verdict on the reference, and are not counted.
// WithSessionBearerLimiter replaces the limiter. A limiter that cannot answer
// refuses the request (fail closed), and behind a shared address every client
// counts against one allowance, so configure the framework's trusted-proxy
// setting so the real client address is used.
//
// A session reference authenticates on every request by default, which is what
// native clients and APIs need. A deployment that hands a reference to page
// scripts, such as an OpenID Provider's login page resuming a parked
// authorization request, must confine it with WithSessionBearerRequests, which
// documents the accepted requests (the chain's own endpoints by path and
// method, plus the consumer's matcher), the refusal, and the DPoP binding that
// protects the built-in account endpoints a confined reference still reaches.
// EnableSessionCookie is not confined by it.
//
// Default: off; the signed-token bearer is the library's default mode. When
// enabled, the scheme is DefaultBearerScheme, matched without regard to case,
// exactly as EnableBearerToken matches it (WithSessionBearerScheme replaces
// it). Requests carrying another scheme, or no Authorization header, pass
// through untouched.
//
// For a claimed request it:
//
//  1. refuses with ErrAuthenticationRequired a value that is not a
//     well-formed session identifier (session.ValidIdentifier), before any
//     store lookup;
//  2. loads the session, which the store looks up by digest, refusing a
//     missing, expired or undecryptable one with ErrAuthenticationRequired,
//     and a superseded one presented after its renewal window with
//     ErrAuthenticationRequired joined to session.ErrReused, by which
//     time the manager has revoked the session's family. Any other load
//     failure, a session store or cipher outage, is a dependency failure, not
//     a refusal: it fails the request with fixed library text, the manager's
//     error reachable through errors.Is and errors.As, which the default
//     status mapping answers with 500 and a consumer may answer otherwise
//     through WithErrorHandler;
//  3. reloads the user with LoadByUserID on the session's user reference,
//     never by username, refusing with ErrAuthenticationRequired a user who
//     no longer exists (identity.ErrUserNotFound), is not the user the session
//     records, or is not active. Any other reload failure, a user store
//     outage, is a dependency failure as in step 2, the loader's error
//     reachable;
//  4. publishes the caller and the session, and runs the per-request policy
//     phase as EnableBearerToken does.
//
// A request whose own context ended while its session loaded or its user
// reloaded fails with an error matching that context's error: it is neither
// refused nor reported as an outage, and nothing is counted against its source.
//
// Why opaque: revocation takes effect at the next request, because there is
// nothing to verify offline; it needs no signing keys; and the store keeps
// only a digest of the high-entropy identifier, so a digest lookup needs no
// constant-time comparison. The cost is one store read per request, which the
// signed-token bearer also pays.
func EnableSessionBearer(deps SessionBearerDeps, opts ...SessionBearerOption) Option {
	const option = "EnableSessionBearer"

	return func(c *config) error {
		b := &sessionBearer{
			sessions: deps.Sessions,
			users:    deps.Users,
			ref:      sessionReference{now: c.now, flow: sessionReferenceFlow},
			scheme:   DefaultBearerScheme,
		}

		for _, opt := range opts {
			if opt == nil {
				continue
			}
			if err := opt(b); err != nil {
				return err
			}
		}

		if c.sessionBearer {
			return newConfigError("%s was given twice; one chain has one bearer mode", option)
		}

		c.sessionBearer = true
		c.bindingVerifiers = append(c.bindingVerifiers, option)

		c.enable(option, func() error {
			if err := eachInterceptor(c, func(*bearerToken) error {
				return newConfigError("%s and EnableBearerToken are both enabled; one chain "+
					"has one bearer mode, and each would refuse the other's credentials", option)
			}); err != nil {
				return err
			}
			if err := requireDep(option, "session manager", deps.Sessions); err != nil {
				return err
			}

			return requireDep(option, "user loader", deps.Users)
		})

		c.useSessions(deps.Sessions)
		c.wire(b.wire)
		// The renewal endpoint may be enabled after this option, so it is
		// handed to the core once every option has been applied.
		c.wire(func(*Chain) { b.ref.resolver.renewal = c.renewal })
		// EnableDPoP may come after this option too.
		c.wire(func(*Chain) { b.dpop = c.dpop })
		c.register(b, OrderBearerToken)

		return nil
	}
}

// WithSessionBearerScheme presents session references under scheme instead.
//
// Default: DefaultBearerScheme. The scheme is matched without regard to case
// either way. An empty scheme is refused, because it would claim every
// Authorization header, including those of the schemes at neighbouring slots;
// so is a scheme holding a space, because a scheme is the one token before the
// credential.
func WithSessionBearerScheme(scheme string) SessionBearerOption {
	return func(b *sessionBearer) error {
		if strings.TrimSpace(scheme) == "" {
			return newConfigError("WithSessionBearerScheme was given no scheme, which would " +
				"claim every Authorization header")
		}

		if strings.ContainsAny(scheme, " \t") {
			return newConfigError("WithSessionBearerScheme was given %q, and a scheme is the one "+
				"token before the credential, so it can hold no space", scheme)
		}

		b.scheme = scheme

		return nil
	}
}

// checkTokenGenerator checks the token generator a credential-issuing endpoint
// was given against the chain's bearer mode. In the signed-token mode the
// generator is required, since it mints the only credential that mode
// accepts, it must write the subject the bearer reads (checkSubjectGenerator),
// and with EnableDPoP or EnableCertificateBinding on it must be able to bind the
// token it mints (checkBindingGenerator). In the session-reference mode it is
// refused, since a token it minted would not be accepted by this chain: the
// endpoint issues the session's identifier instead. field names where the
// generator was given.
func checkTokenGenerator(c *config, option, field string, g token.Generator) error {
	if !c.issuesSessionReference() {
		if err := requireDep(option, "token generator", g); err != nil {
			return err
		}

		return checkIssuingGenerator(c, option, field, g)
	}

	if nilcheck.IsNil(g) {
		return nil
	}

	if c.sessionCookie {
		return newConfigError("%s was given a token generator (%s), but EnableSessionCookie is "+
			"on, so the chain hands out only the session cookie and would refuse every token it "+
			"minted; leave the generator out, and the endpoint sets the session cookie", option, field)
	}

	return newConfigError("%s was given a token generator (%s), but EnableSessionBearer is "+
		"on, so the chain accepts only session references and would refuse every token it "+
		"minted; leave the generator out, and the endpoint issues the session reference", option, field)
}

// issuesSessionReference reports whether the chain's sessions are reached by
// their own identifier, in the Authorization header (EnableSessionBearer) or
// in the session cookie (EnableSessionCookie), rather than by a signed token:
// its issuing endpoints then take no token generator. New refuses the two
// together, so at most one is on.
func (c *config) issuesSessionReference() bool {
	return c.sessionBearer || c.sessionCookie
}

// WithSessionBearerLimiter counts the unknown session references each source
// presents in limiter.
//
// Default: the chain's rate-limiter factory (WithRateLimiterFactory) under
// namespace "session-reference", or else an in-memory limiter of 100 failures
// per source per minute, used by this flow alone. A deployment running more
// than one replica supplies a factory or a limiter its replicas share, or the
// limit is per process and a scanner simply spreads its guesses.
//
// A source over its limit is refused with ErrAuthenticationRequired before the
// reference is parsed or looked up, so a throttled scanner costs one bucket
// read. A limiter that cannot answer, or a client address that cannot be
// attributed, refuses the request as well (fail closed): admitting it would
// lift every limit exactly when something is wrong.
//
// It counts refused references and nothing else: a malformed value, an unknown,
// expired or reused session, or a missing user. A live session spends nothing,
// a policy refusal of a valid session is not recorded, and a request carrying
// no claimed Authorization header never reaches the limiter.
//
// The source is the client address the adapter reports, so behind a shared
// address (a proxy or NAT) every client counts against one allowance. Configure
// the framework's trusted-proxy setting (gin's SetTrustedProxies, fiber's
// TrustedProxies) so the real client address is the one used. The flow's IPv6
// aggregate (WithIPv6Aggregate) is sized from the policy limiter reports, as for
// WithAPIKeyLimiter.
//
// A nil limiter, including an interface holding a nil pointer, is refused.
func WithSessionBearerLimiter(limiter ratelimit.Limiter) SessionBearerOption {
	return func(b *sessionBearer) error {
		if err := requireDep("WithSessionBearerLimiter", "limiter", limiter); err != nil {
			return err
		}

		b.ref.limiter = limiter

		return nil
	}
}

// refusedReference is a binding refusal of a session reference that loaded:
// a valid credential presented by the wrong sender (as Bearer when it is
// bound, or with another key's proof). It also matches
// ErrAuthenticationRequired, so it is charged to the source as any refused
// reference is, and cannot be told apart from a missing session.
func refusedReference(err error) error {
	if errors.Is(err, ErrAuthenticationRequired) {
		return err
	}

	return errors.Join(ErrAuthenticationRequired, err)
}
