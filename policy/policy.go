package policy

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/assurance"
	"github.com/kartaladev/scrty/session"
)

//go:generate mockgen -source=policy.go -package=policy_test -destination=policy_mock_test.go -typed -exclude_interfaces=LoginAdmission

// ErrConfig is wrapped by every error a constructor in this package returns for
// a configuration it will not accept.
//
// A policy that cannot do what it was configured to do is a mistake in how the
// library was assembled, not a property of a request, so it is reported once at
// wiring time rather than on every evaluation. Matching this sentinel lets a
// consumer tell a contradictory configuration from a runtime failure without
// reading message text.
var ErrConfig = errors.New("policy: invalid configuration")

// ErrDenied is the reason an Engine substitutes when a policy denies
// without giving one.
//
// A caller that refuses a request by returning the decision's reason as its own
// error returns nil for a reasonless deny, and so completes the very request it
// was refusing. Every deny therefore leaves the engine carrying a reason, and
// this is the one used when the policy supplied none.
var ErrDenied = errors.New("policy: denied by policy")

// DefaultLogInterval is how long one written refusal record suppresses further
// records about the same thing, for the policies here that sample their logs.
//
// A minute is short enough that an attack shows up while it is happening, and
// long enough that the attacker cannot choose how much the defender's logging
// costs. Each policy samples under its own option, so replacing this window for
// one policy leaves every other policy — and every other part of the library
// that samples — on its own window; one window never governs two subsystems.
const DefaultLogInterval = time.Minute

// Phase is a point in a request's life at which policies are evaluated.
//
// A policy declares the phases it runs in and is asked in no other, so a rule
// written for the moment of login does not quietly start running on every
// request. The phases are fixed by this package: they name points the library
// itself reaches, and a consumer's policy chooses among them rather than
// inventing one.
type Phase int

const (
	// PreAuthentication is reached before credentials are checked, when the
	// submitted identifier is known and the caller is not. Rules that must
	// apply whether or not the secret is correct, such as account lockout,
	// belong here.
	PreAuthentication Phase = iota

	// PostAuthentication is reached once a login has succeeded and before the
	// session is established, which is where a login may still be turned into
	// a challenge.
	PostAuthentication

	// PerRequest is reached on every request carrying an established session,
	// and on every request a resource server accepted an access token for. The
	// latter carries no session: Input.Session is nil, and FirstFactor is
	// factor.AccessToken or factor.ExternalAccessToken. No session can hold a
	// challenge for it, so any challenge raised for such a caller, a consumer
	// policy's included, is refused as insufficient user authentication.
	PerRequest

	// PostHandler is reached after the application's handler has run, for
	// rules that judge what the request did rather than what it asked for.
	PostHandler

	// StatelessAuthentication is reached for a request that authenticates
	// itself and establishes no session, such as an API key or HTTP basic
	// credentials. There is no later phase in which such a request could
	// answer a challenge, so a rule here decides outright.
	StatelessAuthentication
)

// String returns the constant's own name, so a log line reads
// "PreAuthentication" rather than "0". A value that names no phase prints its
// number rather than passing itself off as one of the five.
func (p Phase) String() string {
	switch p {
	case PreAuthentication:
		return "PreAuthentication"
	case PostAuthentication:
		return "PostAuthentication"
	case PerRequest:
		return "PerRequest"
	case PostHandler:
		return "PostHandler"
	case StatelessAuthentication:
		return "StatelessAuthentication"
	default:
		return unnamed("Phase", int(p))
	}
}

// phaseContextKey is the unexported key the phase is carried under, so nothing
// outside this package can collide with it or overwrite it by accident.
type phaseContextKey struct{}

// contextWithPhase returns a copy of ctx carrying phase, for the policies that
// answer differently depending on where in a request's life they are asked.
//
// Input carries what is known about the request, not where the question came
// from, and Policy.Evaluate is handed only the two — so the phase travels in
// the context instead. Engine.EvaluatePhase sets it on every evaluation it
// makes, which is the only way the phase is ever published: a consumer names
// the phase by calling EvaluatePhase, and one whose call path cannot reach the
// context replaces how the policy learns it — see
// WithMFARequirementPhaseSource.
//
// It is safe to set in every phase, and policies that do not read it ignore it.
func contextWithPhase(ctx context.Context, phase Phase) context.Context {
	return context.WithValue(ctx, phaseContextKey{}, phase)
}

// phaseFromContext reports the phase ctx carries, and whether it carries one at
// all. A context that did not reach the policy through Engine.EvaluatePhase
// reports false, which a policy must treat as "not identified" rather than as
// the zero phase.
func phaseFromContext(ctx context.Context) (Phase, bool) {
	phase, ok := ctx.Value(phaseContextKey{}).(Phase)

	return phase, ok
}

// Outcome is what a policy, or a whole phase, decided.
//
// The zero value is Allow, which is what a phase with nothing registered
// evaluates to. That is safe only because a policy builds its Decision
// deliberately: a policy that means to refuse says so, and one that has nothing
// to say allows.
//
// An Allow is only an Allow: the engine denies an Allow that carries a Reason
// or a Challenge, because that is a policy contradicting itself, and the safe
// reading of a contradiction is a refusal. Build a Decision with AllowDecision,
// DenyDecision or ChallengeDecision to keep the fields consistent.
type Outcome int

const (
	// Allow raises no objection. It does not grant anything: another policy in
	// the same phase may still deny or challenge.
	Allow Outcome = iota

	// Deny refuses the request outright and ends the phase.
	Deny

	// Challenge lets the request continue only once the caller has satisfied
	// the challenge named by the decision's ChallengeKind.
	Challenge
)

// String returns the constant's own name, so a log line reads "Deny" rather
// than "1". A value that names no outcome prints its number.
func (o Outcome) String() string {
	switch o {
	case Allow:
		return "Allow"
	case Deny:
		return "Deny"
	case Challenge:
		return "Challenge"
	default:
		return unnamed("Outcome", int(o))
	}
}

// Challenger is the optional half of Policy: a policy that can answer a
// request with a challenge reports which kinds it can raise.
//
// It exists so that wiring can be checked before traffic arrives. A challenge
// is enforced by something outside this package — an interceptor that holds
// the challenged session and an endpoint that resolves it — and a challenge
// nothing enforces is the worst kind of failure: the session is marked, the
// marker is never acted on, the caller is served anyway, and no part of the
// request path says so. A component that composes policies with the things
// that enforce them asks the engine (see Engine.CanChallenge) and refuses that
// combination at construction.
//
// # What silence means
//
// A policy that does not implement this interface is taken to raise no
// challenges. It is read that way rather than as "may raise anything" because
// the alternative is unusable: every deployment that registered one rule of
// its own — a lockout, an address check, anything — would be forced to wire
// every challenge interceptor, including ones its policies never raise, and a
// check that refuses working deployments is one consumers disable.
//
// The cost of that choice is stated plainly: a consumer whose own policy can
// challenge must implement this interface, or no wiring check can see their
// challenge and it is theirs to enforce. Every policy this package ships that
// can challenge implements it.
//
// # The contract
//
// Challenges reports the kinds this policy can raise, and must return a value
// the caller may keep and modify: a fresh slice, or a copy of one the policy
// holds. A policy must not hand out a window into its own state.
//
// It is asked while an application is being wired, not on the request path,
// and must be constant for the policy's lifetime: a policy that could start
// raising a kind it never declared would defeat the check it exists to serve.
type Challenger interface {
	Challenges() []ChallengeKind
}

// ChallengeKind names what a challenging decision asks the caller for.
//
// It is meaningful only on a Decision whose Outcome is Challenge; every other
// decision carries ChallengeNone.
type ChallengeKind int

const (
	// ChallengeNone is the zero value, carried by decisions that challenge for
	// nothing: every Allow and every Deny.
	ChallengeNone ChallengeKind = iota

	// ChallengeMFA asks for a second factor.
	ChallengeMFA

	// ChallengePasswordChange asks for a new password before the caller goes
	// any further.
	ChallengePasswordChange

	// ChallengeMFAEnrolment asks a user who must use a second factor, and has
	// none they can use, to enrol one before going any further. Only the MFA
	// requirement policy raises it, and only when WithMFAEnrolmentPath turned
	// the enrolment path on.
	//
	// It is appended rather than inserted, because durable stores keep these
	// values by number.
	ChallengeMFAEnrolment

	// ChallengeAccountRecovery is the refusal of a session a completed account
	// recovery created, until that session binds a new authenticator or
	// changes its password. No policy raises it: the recovery gate the chain
	// registers for an enabled account recovery refuses with it directly.
	//
	// It is appended rather than inserted, because durable stores keep these
	// values by number.
	ChallengeAccountRecovery
)

// String returns the constant's own name, so a log line reads "ChallengeMFA"
// rather than "1". A value that names no challenge prints its number.
func (c ChallengeKind) String() string {
	switch c {
	case ChallengeNone:
		return "ChallengeNone"
	case ChallengeMFA:
		return "ChallengeMFA"
	case ChallengePasswordChange:
		return "ChallengePasswordChange"
	case ChallengeMFAEnrolment:
		return "ChallengeMFAEnrolment"
	case ChallengeAccountRecovery:
		return "ChallengeAccountRecovery"
	default:
		return unnamed("ChallengeKind", int(c))
	}
}

// Decision is one policy's answer, and the reduction of a phase's answers.
//
// It is a value, not an error, because allowing and challenging are ordinary
// outcomes that no policy should have to express as the absence of a failure.
//
// The zero Decision is an Allow. An Allow with a Reason or a Challenge is
// contradictory, and the Engine denies it (with that Reason, or ErrDenied when
// there is none) rather than let the request through with the refusal dropped.
type Decision struct {
	// Outcome is the answer itself.
	Outcome Outcome

	// Reason says why a Deny refused, and is what a caller reports when it
	// turns the denial into an error of its own. A Deny returned by an Engine
	// always carries one: where the policy left it nil the engine substitutes
	// ErrDenied. It is nil on an Allow, and on a Challenge, which refuses
	// nothing.
	Reason error

	// Challenge names what a challenging decision asks for, and is
	// ChallengeNone otherwise.
	Challenge ChallengeKind
}

// Policy is one rule a deployment applies at named points in a request's life.
//
// It is the port a consumer implements to add a rule of their own; the policies
// that ship with this package implement it in exactly the same way, and hold no
// privileged position in an Engine.
//
// An implementation is asked concurrently, once per request, so it must be safe
// for concurrent use and must not mutate the Input it is given.
type Policy interface {
	// Name identifies this policy in logs and in configuration errors. It is
	// not an identity an Engine enforces: two policies may share a name, and
	// registering the same policy twice evaluates it twice.
	Name() string

	// Phases reports the phases this policy runs in. An Engine reads it when
	// the policy is registered, so a later change to the returned slice
	// changes nothing; returning no phases registers a policy that is never
	// asked anything.
	Phases() []Phase

	// Evaluate answers for one request. It reports its answer as a Decision
	// rather than an error, and must not return a Deny it cannot explain: a
	// reason that reaches the caller as an error is what makes the refusal
	// visible.
	Evaluate(ctx context.Context, in *Input) Decision
}

// Input is everything a policy is told about the request it is judging.
//
// It is one struct across all phases, so a field a phase cannot know is simply
// zero there: there is no session before one is established, and no first
// factor before a login has one. A policy reads what it needs and treats the
// rest as absent; the meaning of an absent field is the policy's own decision,
// stated in its documentation.
//
// A policy is handed a pointer for the sake of the fields that are already
// pointers, and must treat it as read-only. An Engine hands the same Input to
// every policy in the phase, so a policy that wrote to it would be deciding for
// the policies after it.
//
// Input is not comparable: the federated assurance it carries holds a slice,
// so == does not compile. Compare the fields you need.
type Input struct {
	// User is the authenticated user this request belongs to, and is empty
	// before authentication has resolved one. It is the consumer's own opaque
	// reference, matched byte-for-byte.
	User identity.UserID

	// Username is the identifier the caller submitted, which exists before any
	// user does — it may name no user at all. A pre-authentication policy has
	// this and nothing else to key on.
	Username string

	// Account is the user the submitted identifier resolved to before the
	// pre-authentication phase, and empty when it resolved to none or was not
	// resolved. It is the consumer's own opaque reference, matched
	// byte-for-byte. The lockout keys on it when it is set (AttemptKey).
	Account identity.UserID

	// Principal is the resolved caller once authentication has produced one,
	// and nil before that.
	Principal *identity.Principal

	// Session is the established session on a request that carries one, and
	// nil in the phases that precede it and in stateless authentication.
	Session *session.Session

	// FirstFactor is the kind of factor the login used. The empty kind means
	// none was recorded, which factor treats as unknown and never as exempt.
	FirstFactor factor.Kind

	// PasswordChangedAt is when the user's password was last changed, and the
	// zero time when that is unknown or was never recorded.
	PasswordChangedAt time.Time

	// MFASatisfied reports that this request has already satisfied a second
	// factor. It is a claim about the request, so a policy that must not be
	// talked out of a requirement states that it does not honour it.
	//
	// In the post-authentication phase the library sets it only where a
	// second-factor method has just been verified on the request: MFA
	// verification of a pending session, and a second-factor re-proof whose
	// phase asked for one. For a re-proof on the session's own first-factor
	// channel it is set for that judgement only; the session records no second
	// factor met. Each judges the phase with it set to find what a second-factor
	// challenge hid, since the engine returns only the first challenge, and
	// drops a second-factor challenge it still raises. A login leaves it
	// false. Both set Reauthenticating beside it.
	//
	// The library's policies honour it there: MFA allows, and MFARequirement
	// allows an unmet federated login it would otherwise challenge for a
	// second factor, but only with Reauthenticating also set; its refusals
	// stand. The line: a consumer policy that raises ChallengeMFA without
	// reading this field raises it again on that judgement, the challenge is
	// dropped, and whatever is registered after the policy in the engine stays
	// hidden. A policy that should not hide what follows it reads this field,
	// or is registered after the policies it would hide.
	MFASatisfied bool

	// SecondFactorAtLogin is the library's proof that this login met its
	// second factor at its first. It is the only post-authentication
	// second-factor fact the MFA policies honour: a holding proof lets the
	// login through both of them without a challenge, and neither consults
	// the exemption rule for it. The zero value proves nothing, and a login
	// without a holding proof is judged like any other login of its kind.
	//
	// Only library code can mint one that holds, and only the library's own
	// passkey verification does at a login; a second-factor re-proof of a
	// session whose login carried one rebuilds it from what the library
	// recorded on that session (session.Session.MFAAtFirstFactor), for the
	// session's first factor at the time the session records its second factor
	// as met. A cross-channel re-proof moves that time, and no policy reads it.
	// Federated evidence is
	// never this proof, whatever the provider asserted: a federated login is
	// decided by FederatedAssurance alone. A consumer that wants a separate
	// second factor even after a user-verified passkey login turns the proof
	// off at the passkey login, with passkey.WithoutSecondFactorAtLogin.
	SecondFactorAtLogin SecondFactorProof

	// FederatedAssurance is the evidence of the assurance a federated
	// provider asserted for this login: its provider, issuer, amr and acr.
	// The MFA policies decide it only for a first factor on the
	// factor.Federated channel, and only through the FederatedAssuranceSource
	// they were given (WithFederatedAssuranceSource); with none, it meets
	// nothing. It is never the proof in SecondFactorAtLogin.
	//
	// The zero value asserts nothing. Only library code mints evidence that
	// asserts anything: the OIDC handoff redemption, and the evaluation of a
	// federated session's own requests and second-factor re-proofs, which
	// rebuild it from what the session recorded. A plain field or claim cannot
	// stand in for it.
	FederatedAssurance FederatedAssurance

	// AccessTokenAssurance is what a resource server established about an
	// access-token caller (factor.AccessToken, factor.ExternalAccessToken):
	// whether it names a local user, and whether the library verified a
	// second factor at the sign-in behind the token's grant. Its federated
	// evidence, from the grant or from the token, is in FederatedAssurance.
	//
	// The type has no public constructor: only a resource server mints one.
	// The zero value means a local user with no verified second factor, so a
	// consumer evaluating the requirement policy directly for an access-token
	// first factor fails closed. Other first factors ignore it.
	AccessTokenAssurance AccessTokenAssurance

	// Reauthenticating reports that this evaluation re-authenticates an
	// existing session rather than signing a user in: the user proved a
	// factor again on a session they already hold, and the phase decides
	// whether that proof stands. The library sets it for every re-proof, by
	// password and by second factor, and for MFA verification's judgement of
	// the pending session it resolves, which is already counted; every login,
	// whatever its first factor, leaves it false.
	//
	// A policy may conclude from it that no session is being added: the one
	// re-authenticated is already the user's and is among any it counts, so a
	// limit on how many sessions a user holds is not reached by a re-proof
	// (ConcurrentSessions reads it that way). Everything else in the input is
	// what a login for the same user and first factor carries, so a policy
	// that does not read this field judges a re-proof as it judges that login.
	// A second-factor re-proof carries the session's first factor, not the
	// method re-proved with; when that session's login met its second factor
	// at its first, the login's proof in SecondFactorAtLogin; and, for a
	// federated session, the evidence its login asserted in FederatedAssurance.
	// What a re-proof means beyond that is the consumer's policy to decide.
	Reauthenticating bool

	// Now is the instant the phase is being evaluated at, taken from the
	// caller's clock. Every policy in the phase judges against the same
	// instant, so two policies cannot disagree about whether a deadline has
	// passed.
	Now time.Time
}

// AccessTokenAssurance is what a resource server established about an
// access-token caller for the MFA requirement policy. It has no public
// constructor, and its zero value means a local user with no verified second
// factor (see Input.AccessTokenAssurance).
type AccessTokenAssurance = assurance.AccessToken

// SecondFactorProof is the library's proof that a login's second factor was
// met at its first factor, as a user-verified passkey login does.
//
// The type has no public constructor and its zero value proves nothing
// (Holds reports false). Only the library produces one that holds: the passkey
// verification at a login, and a second-factor re-proof, which rebuilds one
// from a session whose login met it. A consumer can name the type and copy a
// value it was handed, and nothing more. Copying a proof from one login into
// the input of another is the consumer's own act, and the library cannot tell
// it happened.
type SecondFactorProof = assurance.Proof

// unnamed renders a value that names no constant of an enumeration, as
// "Phase(7)". Printing the number is deliberately not the same as printing one
// of the names: a value the package does not recognise must not read in a log
// as one it does.
func unnamed(kind string, value int) string {
	return kind + "(" + strconv.Itoa(value) + ")"
}

// LoginAdmission answers, ahead of any login, whether a login of a given kind
// would be admitted without a local second factor. A component that must
// judge a login it is not evaluating, such as the account-recovery way-back
// check, asks it rather than repeating the policy's rules, so the two cannot
// disagree.
//
// MFARequirement, the policy NewMFARequirement returns, implements it, and
// answers for itself alone: the challenge policy under
// WithMFAFederatedChallengeWhenUnmet(true) may still challenge a federated login
// this answer admits.
type LoginAdmission interface {
	// AdmitsWithoutLocalSecondFactor reports whether a login of kind for user
	// would be admitted without a local second factor, whatever its provider
	// asserts. Provider assurance is never assumed: it is known only at a
	// login, so an answer that would depend on it is false.
	//
	// A lookup the answer depends on that fails is returned as an error,
	// never as false or true.
	AdmitsWithoutLocalSecondFactor(ctx context.Context, user identity.UserID, kind factor.Kind) (bool, error)
}

// AllowDecision is the Decision that allows: the zero Decision, named.
func AllowDecision() Decision { return Decision{Outcome: Allow} }

// DenyDecision is the Decision that refuses with reason. A nil reason gives
// ErrDenied, so the decision always carries one.
func DenyDecision(reason error) Decision {
	if reason == nil {
		reason = ErrDenied
	}

	return Decision{Outcome: Deny, Reason: reason}
}

// ChallengeDecision is the Decision that asks for the challenge of kind. kind
// should not be ChallengeNone: a Challenge that asks for nothing names no
// challenge for a caller to enforce.
func ChallengeDecision(kind ChallengeKind) Decision {
	return Decision{Outcome: Challenge, Challenge: kind}
}
