package httpsec

import (
	"slices"
	"time"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/ratelimit"
)

// defaultEnrolmentLifetime is how long a session marked for an enrolment
// challenge lives when nothing configured otherwise: long enough to scan a
// code and read an email, short enough that a first factor alone buys little.
const defaultEnrolmentLifetime = 15 * time.Minute

// The prefixes the enrolment endpoints answer POST requests under when the
// consumer names none. Each endpoint serves one method per path: the prefix,
// "/" and the method's name, so TOTP begins at "/mfa/enrol/begin/totp" by
// default. They are constants rather than bare literals so a client, a test or
// a proxy rule naming the same endpoint names the same thing this package
// does.
const (
	// DefaultEnrolmentBeginPrefix begins, or begins again, a pending
	// enrolment.
	DefaultEnrolmentBeginPrefix = "/mfa/enrol/begin"

	// DefaultEnrolmentConfirmPrefix proves the device with a code from it.
	DefaultEnrolmentConfirmPrefix = "/mfa/enrol/confirm"

	// DefaultEnrolmentEmailConfirmPrefix completes the enrolment with the code
	// emailed to the user once their device was proven.
	DefaultEnrolmentEmailConfirmPrefix = "/mfa/enrol/confirm-email"
)

// The limits the default in-memory enrolment limiters count against.
const (
	// Begins, every call counted: each one generates a secret and can lead to
	// an email, so this is what bounds the mail one user can be sent.
	defaultEnrolmentBeginLimit  = 5
	defaultEnrolmentBeginWindow = time.Hour

	// Failed confirmations, device codes and emailed codes alike.
	defaultEnrolmentConfirmLimit  = 5
	defaultEnrolmentConfirmWindow = 15 * time.Minute

	// The namespaces the enrolment limiters are built under by a limiter
	// factory (WithRateLimiterFactory).
	namespaceEnrolmentBegin   = "mfa-enrol-begin"
	namespaceEnrolmentConfirm = "mfa-enrol-confirm"
)

// defaultEnrolmentLogInterval is the window the enrolment path's own records
// are sampled over.
const defaultEnrolmentLogInterval = time.Minute

// enrolmentEmailCodeTTL is how long an emailed enrolment code is accepted after
// the device proof that issued it: long enough to switch to a mailbox and read
// it, short enough that a code lying in an inbox soon stops being worth taking.
const enrolmentEmailCodeTTL = 10 * time.Minute

// EnrolmentDeps are the collaborators the enrolment path is wired to.
//
// The MFA methods and the session manager are not among them: the methods are
// drawn from those EnableMFA was given, because the verify endpoint that
// completes the upgrade must verify the very factor that was enrolled, and the
// sessions are the chain's own.
type EnrolmentDeps struct {
	// Users loads the session user's details, which the label and contact
	// resolvers read. Required.
	Users identity.UserLoader

	// Sender delivers the emailed code and the notification. Required while
	// either is on, which is the default; it must not wait for delivery unless
	// WithEnrolmentSynchronousDelivery accepts one that does.
	Sender notify.Sender
}

// EnrolmentOption configures the enrolment path. Each replaces one of the
// defaults named on EnableMFAEnrolment.
type EnrolmentOption func(*enrolmentInterceptor) error

// EnableMFAEnrolment lets a user who must use a second factor, and has no
// usable enrolment, enrol one from a confined, short-lived session.
//
// It is one half of the path, and does nothing without the other: the MFA
// requirement policy must be built with policy.WithMFAEnrolmentPath, which is
// what raises the enrolment challenge that marks a session enrolment-only. Each
// half without the other is a configuration error from New. The path is off
// unless both are set, because it gives a password alone the power to begin
// binding a second factor.
//
// Each endpoint serves one method per path: its prefix, "/" and the method's
// name, so TOTP begins at "/mfa/enrol/begin/totp", proves its device at
// "/mfa/enrol/confirm/totp" and takes its emailed code at
// "/mfa/enrol/confirm-email/totp" by default. The method is read from the path
// and nowhere else. A POST under a prefix naming no enrollable method — an
// unknown, empty or extra segment, or the bare prefix — is refused with
// ErrUnknownMFAMethod (404) before anything is counted or stored. Begin
// refuses the named method when it is on the session's first-factor channel.
// The generation a begin records on the session belongs to the method that
// drew it: a confirmation naming another method is refused by that method's
// store as a stale generation is, and proves nothing.
//
// A session in the enrolment-pending state reaches only POST under the three
// enrolment prefixes, the chain's logout, and, when passkey registration
// serves the path, POST to the passkey registration begin, finish,
// saved-code confirm and emailed-code confirm endpoints. Every other request —
// the passkey listing, rename and remove endpoints included — the MFA
// verify, begin and method-listing endpoints, the password-change resolve
// endpoint, the authorizer, every consumer interceptor after OrderMFAEnrolment
// and the handler — is refused
// with a ChallengeError of kind policy.ChallengeMFAEnrolment carrying the
// session. There is no option to let further routes through. Consumer
// interceptors registered between the bearer slot and OrderMFAEnrolment do run
// for such a session, and see its principal.
//
// Defaults, each replaced by the option named:
//   - the methods enrolled are every method EnableMFA was given that
//     implements mfa.Enroller and reports SupportsEnrolmentPath, and the
//     passkey method (passkey.MFAMethod), which passkey registration enrols
//     (WithEnrolmentMethods);
//   - the endpoints answer POST under DefaultEnrolmentBeginPrefix,
//     DefaultEnrolmentConfirmPrefix and DefaultEnrolmentEmailConfirmPrefix
//     (WithEnrolmentBeginPrefix, WithEnrolmentConfirmPrefix,
//     WithEnrolmentEmailConfirmPrefix), and read only the "code" field of an
//     "application/x-www-form-urlencoded" POST body, never the URL query. This
//     is a limit, not a default: a body of any other type, multipart and JSON
//     included, one that does not parse, and one without the field are
//     refused with ErrCredentialsMissing (400), and are not counted as failed
//     confirmations;
//   - an enrolment-only session lives at most 15 minutes from the mark
//     (WithEnrolmentSessionLifetime);
//   - begins are limited to 5 per hour per user, every call counted
//     (WithEnrolmentBeginLimiter), and failed confirmations to 5 per 15
//     minutes per user (WithEnrolmentConfirmLimiter), each by a limiter of
//     this path's own from the chain's rate-limiter factory under namespace
//     "mfa-enrol-begin" or "mfa-enrol-confirm", or else in memory;
//   - a proven device completes only once a 6-digit code emailed to the user
//     is entered within 10 minutes (WithoutEnrolmentEmailConfirmation);
//   - the user is notified when an enrolment completes
//     (WithoutEnrolmentNotification);
//   - both messages are plain text from the library's renderer
//     (WithEnrolmentMessages), sent to the username as the address
//     (WithEnrolmentContactResolver), and the provisioning URI is labelled with the
//     username (WithEnrolmentLabelResolver);
//   - the sender must not wait for delivery
//     (WithEnrolmentSynchronousDelivery);
//   - every endpoint refusal is logged by a fixed reason, at most once per
//     reason per minute (WithEnrolmentLogInterval). A refusal a dependency
//     caused — the user loader, a resolver, the method's store, the session
//     manager, a limiter — also carries the error's Go type, never its own
//     text, which may quote the user's address or reference; a consumer who
//     wants that text logs it inside their own implementation of the
//     dependency. A refusal with no dependency behind it (a wrong code, an
//     enrolled user, the same channel twice) carries no type, since there is
//     no dependency error to name.
//
// The emailed code's bounds are fixed, not defaults: 6 digits, accepted for 10
// minutes after the device is proven, and for at most mfa.MaxEmailCodeAttempts
// (5) attempts. Together they set the chance of guessing a code, which is the
// guarantee the path makes, and an option could only weaken it, so there is
// none; the one override is turning the step off with
// WithoutEnrolmentEmailConfirmation. The expiry the code message names is read from the
// chain's clock; the one that decides is the one the method stored. A sender
// that refuses to queue the code fails the confirm request, and the code is
// voided (mfa.VoidEmailCode), so that proof can never complete and the user
// begins again. The exception is a store that fails while voiding: the code
// then keeps the attempts it has left, until it expires or a begin replaces
// it, and the failure is logged by the fixed reason "not-voided" and the
// error's Go type, never the store's own text.
//
// A method can enrol through the path when it implements mfa.Enroller and
// reports SupportsEnrolmentPath. mfa.TOTP reports it whatever its store,
// because every mfa.EnrolmentStore records device proofs.
//
// The passkey method is enrolled through the path by passkey registration
// rather than by the path's own endpoints: when it is among the enrolling
// methods, an enrolment-only session registers a passkey at EnablePasskeys'
// registration endpoints, under this path's email confirmation, contact
// resolver and confirmation limiter, and proves it at the MFA slot's verify
// endpoint like any other enrolment. New refuses the chain when the passkey
// method is among the enrolling methods and EnablePasskeys is not enabled,
// since the policy would then send users to a path that cannot enrol it.
//
// New refuses the chain when there is no
// EnableMFA, when none of its methods can enrol through the path, when
// WithEnrolmentMethods names a method EnableMFA was not given or one that
// cannot enrol, when an enrolment prefix overlaps another, the MFA verify or
// begin prefix, or claims the logout path, when there is no session manager,
// and when the lifetime is longer than that manager's absolute timeout.
//
// The MFA requirement policy admits a login to the path when one of its
// methods can enrol through the path on a channel other than the first
// factor's (policy.NewMFARequirement). Its methods must be the ones
// EnableMFA was given, through mfa.LookupsFor, and the enrolled set should
// hold every method the policy counts on for that admission, which New cannot
// check. If the policy admits a login on a method this path does not enrol,
// or one only a same-channel method here could serve, begin refuses what the
// user can reach, and that user stays confined until the enrolment-only
// session ends.
func EnableMFAEnrolment(deps EnrolmentDeps, opts ...EnrolmentOption) Option {
	const option = "EnableMFAEnrolment"

	return func(c *config) error {
		i := &enrolmentInterceptor{
			users:             deps.Users,
			sender:            deps.Sender,
			now:               c.now,
			beginPrefix:       defaultPath(DefaultEnrolmentBeginPrefix),
			confirmPrefix:     defaultPath(DefaultEnrolmentConfirmPrefix),
			emailPrefix:       defaultPath(DefaultEnrolmentEmailConfirmPrefix),
			lifetime:          defaultEnrolmentLifetime,
			logInterval:       defaultEnrolmentLogInterval,
			emailConfirmation: true,
			notification:      true,
			contact:           mfa.UsernameAsAddress,
			label:             mfa.UsernameAsAddress,
			messages:          plainEnrolmentMessages{},
		}

		for _, opt := range opts {
			if opt == nil {
				continue
			}
			if err := opt(i); err != nil {
				return err
			}
		}

		if err := eachInterceptor(c, func(*enrolmentInterceptor) error {
			return newConfigError("%s was given twice; one chain has one enrolment path", option)
		}); err != nil {
			return err
		}

		c.enable(option, func() error { return i.check(option) })

		c.enrolmentLifetime = i.lifetime

		c.register(i, OrderMFAEnrolment)
		c.enableGate(policy.ChallengeMFAEnrolment)
		c.wire(i.wire)

		return nil
	}
}

// WithEnrolmentBeginPrefix answers begins under prefix instead: a method's
// enrolment begins at prefix, "/" and its name.
//
// Default: DefaultEnrolmentBeginPrefix, "/mfa/enrol/begin". The prefix is within
// the base path (WithBasePath). Only POST under the prefix is a begin,
// and every POST under it is the endpoint's: one naming no enrollable method is
// refused with ErrUnknownMFAMethod. A trailing slash is dropped. An empty
// prefix is refused, as are one that does not start with "/" and the root
// "/". New also refuses a prefix that overlaps another enrolment endpoint's,
// the MFA verify or begin prefix, or claims the logout path: whichever
// matched first would swallow the other's requests.
func WithEnrolmentBeginPrefix(prefix string) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		p, err := mfaPrefix("WithEnrolmentBeginPrefix", prefix)
		if err != nil {
			return err
		}

		i.beginPrefix.give("WithEnrolmentBeginPrefix", p)

		return nil
	}
}

// WithEnrolmentConfirmPrefix answers device proofs under prefix instead: a
// method's device is proven at prefix, "/" and its name.
//
// Default: DefaultEnrolmentConfirmPrefix, "/mfa/enrol/confirm". The prefix is
// within the base path (WithBasePath). The same rules as
// WithEnrolmentBeginPrefix apply.
func WithEnrolmentConfirmPrefix(prefix string) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		p, err := mfaPrefix("WithEnrolmentConfirmPrefix", prefix)
		if err != nil {
			return err
		}

		i.confirmPrefix.give("WithEnrolmentConfirmPrefix", p)

		return nil
	}
}

// WithEnrolmentEmailConfirmPrefix answers emailed codes under prefix instead:
// a method's emailed code is entered at prefix, "/" and its name.
//
// Default: DefaultEnrolmentEmailConfirmPrefix, "/mfa/enrol/confirm-email". The
// prefix is within the base path (WithBasePath). The same rules as
// WithEnrolmentBeginPrefix apply. With WithoutEnrolmentEmailConfirmation the endpoint
// does not exist, and a request under prefix is refused like any other route.
func WithEnrolmentEmailConfirmPrefix(prefix string) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		p, err := mfaPrefix("WithEnrolmentEmailConfirmPrefix", prefix)
		if err != nil {
			return err
		}

		i.emailPrefix.give("WithEnrolmentEmailConfirmPrefix", p)

		return nil
	}
}

// WithEnrolmentMethods enrols only the methods named, by the names their paths
// end with.
//
// Default: every method EnableMFA was given that implements mfa.Enroller and
// reports SupportsEnrolmentPath, and the passkey method when EnableMFA was
// given it. Name "passkey" to keep the passkey method among them, which needs
// EnablePasskeys. A name is one of those or New refuses the chain: a name EnableMFA was not given, one whose method cannot enrol through
// the path, and a name given twice are each a configuration error. So is
// giving the option no names at all, which would leave a path nobody could
// enrol through; omit the option to keep the default.
func WithEnrolmentMethods(names ...string) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		if len(names) == 0 {
			return newConfigError("WithEnrolmentMethods was given no method; omit the option to " +
				"enrol every method that can enrol through the path")
		}

		i.names = slices.Clone(names)

		return nil
	}
}

// WithEnrolmentSessionLifetime lets an enrolment-only session live at most lifetime from
// the moment it is marked.
//
// Default: 15 minutes, long enough to install an authenticator app and read an
// email, short enough that a token for a session that reaches nothing but
// enrolment is worth little. The session's own absolute deadline is lowered to
// it, so every session store enforces it with no knowledge of enrolment; a
// successful verification gives the normal deadline back.
//
// A lifetime of zero or less is refused here, and one longer than the session
// manager's absolute timeout is refused by New: the first would end every
// enrolment-only session at once, and the second could not be what was meant,
// since the lowered deadline never rises above the one the session already
// has.
//
// # Stated limit
//
// An enrolment-only session is a session like any other to a
// policy.ConcurrentSessions: it counts against the same cap, so whoever
// holds a password can occupy a required user's cap slots by beginning
// enrolments that are never confirmed. Each occupied slot lasts at most lifetime, so
// the exposure is bounded, but not removed, by this option.
//
// The enrolment endpoints answer the request themselves, so the step that
// touches a session's idle deadline does not run for an enrolment-only
// session. With a session manager whose idle timeout is shorter than lifetime, a user
// who is actively enrolling can still idle out mid-enrolment, and must log in
// again; keep lifetime within the idle timeout, or accept that.
func WithEnrolmentSessionLifetime(lifetime time.Duration) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		if lifetime <= 0 {
			return newConfigError("WithEnrolmentSessionLifetime was given %s; an enrolment-only "+
				"session needs a lifetime greater than zero", lifetime)
		}

		i.lifetime = lifetime

		return nil
	}
}

// WithEnrolmentBeginLimiter counts begins through limiter, keyed by
// EnrolmentBeginThrottleKey.
//
// Default: the chain's rate-limiter factory (WithRateLimiterFactory) under
// namespace "mfa-enrol-begin", or else an in-memory limiter of 5 per hour, per
// replica. Unlike every other
// limiter the library wires, it counts every call rather than only failures:
// each begin generates a secret and can lead to an email, so a count of
// failures would not bound either. The trade-off is stated: whoever holds a
// user's password can spend that user's begin budget, locking them out of the
// path for an hour. A limiter that cannot decide refuses the begin.
//
// For this second-factor flow, a shared limiter in ratelimit.UnavailableFallbackToLocal
// mode is the recommended choice: during an outage of the shared store each
// replica still bounds guessing on its own, and users are not locked out.
//
// A nil limiter, including an interface holding a nil pointer, is refused: it
// would read as "no limit" while the consumer believed they had replaced one.
func WithEnrolmentBeginLimiter(limiter ratelimit.Limiter) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		if err := requireDep("WithEnrolmentBeginLimiter", "limiter", limiter); err != nil {
			return err
		}

		i.beginLimiter = limiter

		return nil
	}
}

// WithEnrolmentConfirmLimiter counts failed confirmations through limiter, keyed by
// EnrolmentConfirmThrottleKey.
//
// Default: the chain's rate-limiter factory (WithRateLimiterFactory) under
// namespace "mfa-enrol-confirm", or else an in-memory limiter of 5 failures per
// 15 minutes, per replica. It
// counts wrong device codes and wrong emailed codes, and is separate from the
// verification throttle of EnableMFA, so failing to enrol never locks a user
// out of verifying an enrolment they already have. A failure is recorded even
// when the caller has gone away, and a limiter that cannot decide refuses the
// confirmation.
//
// For this second-factor flow, a shared limiter in ratelimit.UnavailableFallbackToLocal
// mode is the recommended choice: during an outage of the shared store each
// replica still bounds guessing on its own, and users are not locked out.
//
// A nil limiter, including an interface holding a nil pointer, is refused.
func WithEnrolmentConfirmLimiter(limiter ratelimit.Limiter) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		if err := requireDep("WithEnrolmentConfirmLimiter", "limiter", limiter); err != nil {
			return err
		}

		i.confirmLimiter = limiter

		return nil
	}
}

// WithoutEnrolmentEmailConfirmation completes an enrolment as soon as its device is
// proven, replacing the default of requiring a code emailed to the user as
// well.
//
// What it gives up: the emailed code is what makes the mailbox owner take part
// in every binding. Without it, whoever holds the password alone binds a
// second factor of their choosing, and the notification — if it is still on —
// is the only signal the account's owner gets.
//
// What the default does not give: after a magic-link login, or a federated one
// admitted by the path's allowlist, the first factor already proved control of
// the mailbox (a provider account usually includes it), so the emailed code
// adds no assurance there. The step still runs; this is stated rather than
// skipped silently.
//
// Turning the step off is the only control over it. Its bounds — 6 digits, 10
// minutes after the device is proven, 5 attempts — are fixed and have no
// option, because each could only be loosened, and together they are the
// guessing bound the step exists to give.
//
// It covers passkeys too. When passkey registration serves the path (see
// EnablePasskeys), a passkey registered from an enrolment-only session waits
// for a code emailed to the user by default, and with this option it is
// active at once.
func WithoutEnrolmentEmailConfirmation() EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		i.emailConfirmation = false

		return nil
	}
}

// WithoutEnrolmentNotification sends nothing when an enrolment completes,
// replacing the default of notifying the user at their contact address.
//
// What it gives up: nothing then tells the user a second factor was bound to
// their account, so a binding they did not make goes unnoticed until it is
// used against them.
func WithoutEnrolmentNotification() EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		i.notification = false

		return nil
	}
}

// WithEnrolmentSynchronousDelivery accepts a sender that waits for delivery.
//
// The default is to refuse one, as magic links do. A sender that waits puts the
// mail server into the enrolment endpoints' response time, and a slow or
// unreachable server then holds a request, and a limiter slot, for as long as
// it likes. Wrapping the sender in notify.NewQueuedSender, which declares
// itself non-blocking, needs no option here.
func WithEnrolmentSynchronousDelivery() EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		i.acceptSync = true

		return nil
	}
}

// WithEnrolmentContactResolver sends the emailed code and the notification to the
// address resolver returns for the session's user.
//
// Default: mfa.UsernameAsAddress, the username unchanged, which is the
// convention magic links already rely on. A consumer whose usernames are not
// addresses reads the address from their own records here. The address is
// never written to a log. A nil resolver is refused.
func WithEnrolmentContactResolver(resolver mfa.ContactResolver) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		if resolver == nil {
			return newConfigError("WithEnrolmentContactResolver was given no resolver; omit the " +
				"option to keep the username as the address")
		}

		i.contact = resolver

		return nil
	}
}

// WithEnrolmentLabelResolver labels the provisioning URI with what resolver returns for the
// session's user. The label is never read from the request.
//
// Default: mfa.UsernameAsAddress. A username containing ':' is refused by the
// TOTP method as a label, and the begin then fails storing nothing; a
// deployment whose usernames may contain one supplies its own resolver. A nil
// resolver is refused.
func WithEnrolmentLabelResolver(resolver mfa.LabelResolver) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		if resolver == nil {
			return newConfigError("WithEnrolmentLabelResolver was given no resolver; omit the " +
				"option to keep the username as the label")
		}

		i.label = resolver

		return nil
	}
}

// WithEnrolmentMessages renders the emailed code and the notification with messages.
//
// Default: the library's own plain-text messages. The code message carries the
// code and when it stops being accepted; the notification names the method and
// the time, and carries no code, secret or provisioning URI. The library still
// sets the recipient, from the contact resolver, so a renderer cannot address
// a message elsewhere. A nil renderer is refused.
func WithEnrolmentMessages(messages EnrolmentMessages) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		if err := requireDep("WithEnrolmentMessages", "message renderer", messages); err != nil {
			return err
		}

		i.messages = messages

		return nil
	}
}

// WithEnrolmentLogInterval writes at most one record per enrolment refusal
// reason per interval.
//
// Default: one minute. It governs the records the enrolment path writes — its
// endpoints' refusals, a limiter that cannot record, a notification that could
// not be sent — and nothing else: MFA verification records keep the window
// WithMFALogInterval sets, and the chain's own refusal records the one
// WithRefusalLogInterval sets. What a window holds back is written as one
// summary record, naming the reason and the count, when the reason goes quiet.
//
// An interval of zero or less writes every record, which is the documented way
// to ask for the full stream: it is a choice about volume, not a fault. No
// record, sampled or not, carries a code, a secret, a provisioning URI, an
// address or the user reference.
func WithEnrolmentLogInterval(interval time.Duration) EnrolmentOption {
	return func(i *enrolmentInterceptor) error {
		i.logInterval = interval

		return nil
	}
}
