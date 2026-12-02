package httpsec

import (
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/ratelimit"
)

// PasswordResetOption configures the password-reset endpoints. Each replaces
// one of the defaults named on EnablePasswordReset.
type PasswordResetOption func(*passwordResetInterceptor) error

// EnablePasswordReset answers the two password-reset endpoints at
// OrderPasswordReset: the request endpoint, which asks for a reset link, and
// the redeem endpoint, which sets a new password with a reset or invitation
// token. Both are endpoints of the chain, so WithBasePath moves them. The page
// the emailed link opens is the consumer's own: it is not an endpoint of the
// chain, the base path does not move it (passwordreset.WithPagePath), and it
// posts the token from the link's fragment to the redeem endpoint.
//
// Both endpoints require nothing: a caller who forgot their password has no
// session, and a stale credential a client still sends is not read. Neither
// signs anybody in.
//
// Defaults:
//
//   - a reset is asked for by POST on DefaultPasswordResetRequestPath
//     (WithPasswordResetRequestPath), which reads "email" from a form body or a
//     JSON one and answers 202 with an empty body and Cache-Control: no-store,
//     whether or not the address has an account, and also for a body that is
//     malformed or cannot be read. Each request counts against its source,
//     10 per hour, through a limiter this flow alone uses
//     (WithPasswordResetRequestLimiter); a throttled source is answered the
//     same 202 and nothing is looked up. The manager's work is detached from
//     the client and bounded (passwordreset.WithRequestTimeout), so a stalled
//     dependency still ends in the 202. Two answers differ, and neither
//     depends on any account: a body above the bound is refused with
//     ErrRequestTooLarge (413), and with EnableAutomationChallenge
//     (ChallengeFlowPasswordResetRequest) a refused or failed challenge is
//     answered before any lookup;
//   - a token is redeemed by POST on DefaultPasswordResetRedeemPath
//     (WithPasswordResetRedeemPath), which reads "token" and "password" from
//     the body only, as a form or JSON as the Content-Type says, never from the
//     query string. It answers 204 on success; 400 (invalid-request) for
//     passwordreset.ErrInvalidReset; 422 for a password the policy refuses;
//     409 for identity.ErrNotUpdated, a password changed meanwhile; and 500
//     for a dependency failure. A 409, and some 500 and 422 answers, follow a
//     token already spent (passwordreset.SpentError): the password is
//     unchanged and the user asks for a new link. A token store that cannot be
//     reached is answered 400, as an invalid token, and counted: the token
//     manager cannot tell the two apart. Every answer carries Referrer-Policy:
//     no-referrer and Cache-Control: no-store;
//   - refused redemptions count against the source, 10 per 15 minutes,
//     through a limiter this flow alone uses (WithPasswordResetRedeemLimiter):
//     every ErrInvalidReset, and a password the policy refuses unless
//     WithPasswordResetCountRefusals(false). A dependency failure is never
//     counted. A throttled source is refused with ErrInvalidReset before any
//     token is read;
//   - a body is read up to 64 KiB (WithPasswordResetBodyLimit), and one above
//     that is refused with ErrRequestTooLarge (413).
//
// After a successful redemption the chain, using the passwordreset.Result:
// clears the user's lockout failures in the attempt stores of its form login
// and Basic authentication, as the password-change endpoint does; reports
// event.AuthnPasswordChange naming the user, with Cause "password_reset" or
// "invitation"; reports event.SignInEnded with OutcomeFailure and the same
// Cause when the user's sessions could not be ended, and
// event.GrantRevokeFailed when their grants could not be revoked; and, on a
// chain with EnableSessionSignals, raises credential_changed with kind
// "password". None of these can undo the password change. A redemption that
// fails after its token was spent is reported as
// event.AuthnPasswordChangeFail naming the user, with the same Cause.
//
// Redemption holds a verification slot. On a chain with form login, the
// redeem endpoint takes one of the form-login authenticator's slots (the count
// and wait of its WithPasswordVerificationLimit) once the token is found live,
// holds it from the policy's checks to the password write, and releases it
// before the user's sign-ins are ended and the notice is sent. A malformed,
// unknown, expired or spent token takes none. When no slot is free within the
// wait, the endpoint answers 503 with Retry-After: 1, the token stays unspent,
// and the refusal is neither counted against the source nor reported as a
// refused redemption. On by default wherever the chain has form login; it is
// sized by the form-login limit and has no switch of its own, since one would
// only reopen the unbounded path. A chain without form login, or with Basic
// authentication only, takes no slot. The slots are sized for form login's
// password encoder, while the reset manager's policy encodes the new password
// with its own: the bound on concurrent derivations holds either way, but the
// memory bound holds only when both encoders are configured alike, or when the
// slots are sized for the larger one.
//
// resets is required. A chain that runs EnableOIDCProvider refuses a manager
// that has not decided about grants (passwordreset.WithGrantRevoker or
// passwordreset.WithoutGrantRevocation); the chain never changes the manager,
// which may be shared by several chains. A chain enables password reset at
// most once: a second EnablePasswordReset is a configuration error.
func EnablePasswordReset(resets *passwordreset.Resets, opts ...PasswordResetOption) Option {
	const option = "EnablePasswordReset"

	return func(c *config) error {
		if resets == nil {
			return newConfigError("%s needs a password-reset manager", option)
		}

		i := &passwordResetInterceptor{
			resets:        resets,
			now:           c.now,
			requestPath:   defaultPath(DefaultPasswordResetRequestPath),
			redeemPath:    defaultPath(DefaultPasswordResetRedeemPath),
			bodyLimit:     defaultPasswordResetBodyLimit,
			countRefusals: true,
		}

		for _, opt := range opts {
			if opt == nil {
				continue
			}

			if err := opt(i); err != nil {
				return err
			}
		}

		c.enable(option, func() error { return i.check(c, option) })
		c.register(i, OrderPasswordReset)
		c.wire(i.wire)

		return nil
	}
}

// WithPasswordResetRequestPath answers reset requests on path instead.
//
// Default: DefaultPasswordResetRequestPath, "/password-reset". The path is
// within the base path (WithBasePath). An empty path is refused, and one any
// other endpoint of the chain answers is refused by the chain's collision
// check.
func WithPasswordResetRequestPath(path string) PasswordResetOption {
	return func(i *passwordResetInterceptor) error {
		if err := checkEndpointPath("WithPasswordResetRequestPath", path); err != nil {
			return err
		}

		i.requestPath.give("WithPasswordResetRequestPath", path)

		return nil
	}
}

// WithPasswordResetRedeemPath redeems reset and invitation tokens on path
// instead.
//
// Default: DefaultPasswordResetRedeemPath, "/password-reset/redeem". The path
// is within the base path (WithBasePath). It is the endpoint the consumer's
// page posts the token to, not that page, which is set with
// passwordreset.WithPagePath and does not move with the base path. An empty
// path is refused, and one any other endpoint of the chain answers is refused
// by the chain's collision check.
func WithPasswordResetRedeemPath(path string) PasswordResetOption {
	return func(i *passwordResetInterceptor) error {
		if err := checkEndpointPath("WithPasswordResetRedeemPath", path); err != nil {
			return err
		}

		i.redeemPath.give("WithPasswordResetRedeemPath", path)

		return nil
	}
}

// WithPasswordResetRequestLimiter counts reset requests through limiter.
//
// Default: the chain's rate-limiter factory (WithRateLimiterFactory) under
// namespace "password-reset-request", or else an in-memory limiter of 10
// requests per source per hour, used by this flow alone. Every request a
// source makes counts, whatever it asked for, because what the limit bounds
// is how often one source asks for mail to be sent. A deployment running more
// than one replica supplies a factory or a limiter its replicas share, or the
// limit is per process.
//
// A nil limiter, including an interface holding a nil pointer, is refused: it
// would read as "no limit" while the consumer believed they had replaced one.
func WithPasswordResetRequestLimiter(limiter ratelimit.Limiter) PasswordResetOption {
	return func(i *passwordResetInterceptor) error {
		if err := requireDep("WithPasswordResetRequestLimiter", "limiter", limiter); err != nil {
			return err
		}

		i.requestLimiter = limiter

		return nil
	}
}

// WithPasswordResetRedeemLimiter counts refused redemptions through limiter.
//
// Default: the chain's rate-limiter factory (WithRateLimiterFactory) under
// namespace "password-reset-redeem", or else an in-memory limiter of 10
// refusals per source per 15 minutes, used by this flow alone. A deployment
// running more than one replica supplies a factory or a limiter its replicas
// share.
//
// A nil limiter, including an interface holding a nil pointer, is refused.
func WithPasswordResetRedeemLimiter(limiter ratelimit.Limiter) PasswordResetOption {
	return func(i *passwordResetInterceptor) error {
		if err := requireDep("WithPasswordResetRedeemLimiter", "limiter", limiter); err != nil {
			return err
		}

		i.redeemLimiter = limiter

		return nil
	}
}

// WithPasswordResetCountRefusals decides whether a password the policy
// refuses at redemption counts against the source's allowance.
//
// Default: true. A source holding one valid token could otherwise probe the
// password history and the breach list without limit for as long as the token
// lives. Passing false exempts exactly that refusal: an invalid token
// (passwordreset.ErrInvalidReset) is always counted, and a dependency failure
// never is.
func WithPasswordResetCountRefusals(count bool) PasswordResetOption {
	return func(i *passwordResetInterceptor) error {
		i.countRefusals = count

		return nil
	}
}

// WithPasswordResetBodyLimit reads at most limit bytes of a request body at
// either endpoint.
//
// Default: 64 KiB. The bound applies before anything is parsed, because both
// endpoints are unauthenticated, and a body over it is refused with
// ErrRequestTooLarge (413), which says nothing about any account. A limit of
// zero or less is refused: it would refuse every body.
func WithPasswordResetBodyLimit(limit int64) PasswordResetOption {
	return func(i *passwordResetInterceptor) error {
		if limit <= 0 {
			return newConfigError("WithPasswordResetBodyLimit takes a positive bound, and %d would "+
				"refuse every body", limit)
		}

		i.bodyLimit = limit

		return nil
	}
}
