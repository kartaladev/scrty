package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/pkg/logsample"
)

// Engine evaluates the policies registered for one phase of a request and
// reduces their answers to a single Decision.
//
// It holds no rules of its own. What it contributes is the reduction: a deny
// outranks a challenge, a challenge outranks an allow, and a policy is asked
// only in the phases it declared. That is what lets independently written
// policies be composed without one of them being able to overrule another's
// refusal.
//
// An Engine is safe for concurrent evaluation once registration has finished.
// Registration itself is not concurrent — see Add.
type Engine struct {
	// byPhase holds, per phase, the policies that declared it, in registration
	// order. Indexing at registration keeps the request path from asking every
	// policy which phases it runs in, and fixes the order a phase is evaluated
	// in at the moment the consumer wrote it.
	byPhase map[Phase][]Policy

	// asked holds every policy registered for at least one phase, once, in
	// registration order. byPhase is a map, so it cannot say which policy came
	// first across phases; this can, and a policy asked in no phase is left
	// out because it can raise nothing.
	asked []Policy
}

// NewEngine returns an Engine holding policies, registered in the order given.
//
// There is no default set. Which rules a deployment applies is the consumer's
// decision, and an engine that registered rules of its own choosing would
// enforce something nobody asked for — or, worse, would look as if it were
// enforcing everything while the consumer's own list went unregistered.
//
// An engine with no policies is valid, and allows every phase. Unlike a manager
// with no delegates, it is not a mistake that shows up later as a refusal: it
// is a deployment that has not yet written a rule, and Add exists to fill it.
//
// An absent policy is a configuration error wrapping ErrConfig, in the position
// it was given in — see Add for why it is refused rather than skipped.
func NewEngine(policies ...Policy) (*Engine, error) {
	e := &Engine{byPhase: make(map[Phase][]Policy)}

	for i, p := range policies {
		if err := e.Add(p); err != nil {
			return nil, fmt.Errorf("argument %d: %w", i, err)
		}
	}

	return e, nil
}

// Add registers one more policy, after the ones already held.
//
// It is for use while the application is being wired, before it serves: it
// writes the engine's registration index, which every evaluation reads, and is
// not safe to call concurrently with EvaluatePhase or FlushRefusalLogs. A
// consumer that must change the rules of a running application builds a new
// Engine and swaps it in.
//
// Register every policy before handing the engine to a component that checks
// its wiring at construction, such as an HTTP security chain. Such a check can
// only see the policies registered by then, so a challenge a later policy can
// raise, with nothing to enforce it, is found only when a request raises it,
// rather than before the application serves.
//
// An absent policy — nil, or a non-nil interface holding a nil pointer, which
// is what an unchecked constructor result hands over — is a configuration error
// wrapping ErrConfig. It is refused rather than skipped because skipping it
// would leave the engine making fewer checks than the consumer wrote, with
// nothing at all to show for the rule that went missing; and keeping it would
// panic at the first request, where a line of wiring reads as a runtime fault.
func (e *Engine) Add(policy Policy) error {
	if nilcheck.IsNil(policy) {
		return fmt.Errorf(
			"%w: a policy is absent, and registering it would leave the engine "+
				"making fewer checks than were written", ErrConfig)
	}

	phases := policy.Phases()
	for _, phase := range phases {
		e.byPhase[phase] = append(e.byPhase[phase], policy)
	}

	if len(phases) > 0 {
		e.asked = append(e.asked, policy)
	}

	return nil
}

// CanChallenge reports whether any registered policy can raise this kind of
// challenge.
//
// It is how a component that enforces challenges checks its own wiring before
// it serves: a policy able to raise a challenge, with nothing registered to
// enforce it, marks sessions and has them served anyway. That failure is
// silent, so it is worth refusing at construction, and this is the question
// such a refusal rests on.
//
// The answer is drawn from the optional Challenger interface, and a policy
// that does not implement it is taken to raise nothing — see Challenger for
// why silence is read that way, and for what a consumer whose own policy
// challenges has to do about it.
//
// A policy registered for no phase is never asked anything, so it can raise
// nothing whatever it declares.
//
// It reads the registration index and is meant for wiring time, alongside Add,
// rather than for the request path.
func (e *Engine) CanChallenge(kind ChallengeKind) bool {
	return slices.Contains(e.DeclaredChallenges(), kind)
}

// DeclaredChallenges reports every challenge kind a registered policy can
// raise, each once, in the order it was first declared across the policies in
// registration order.
//
// It answers what CanChallenge answers, for every kind at once, so a component
// that enforces challenges can check that each one has an enforcer rather than
// asking about the kinds it happens to know. The same rules apply: a policy
// that does not implement Challenger declares nothing, a policy registered for
// no phase raises nothing, and ChallengeNone is never a challenge.
//
// It returns a fresh slice, and is meant for wiring time.
func (e *Engine) DeclaredChallenges() []ChallengeKind {
	var kinds []ChallengeKind

	for _, p := range e.asked {
		c, ok := p.(Challenger)
		if !ok {
			continue
		}

		for _, kind := range c.Challenges() {
			if kind != ChallengeNone && !slices.Contains(kinds, kind) {
				kinds = append(kinds, kind)
			}
		}
	}

	return kinds
}

// UnwiredFederatedAssurance reports the name of every registered policy that
// decides federated logins on provider assurance and was given no source to
// decide with, in registration order, one entry per registration.
//
// It is how a component that admits federated logins, such as an HTTP security
// chain with OIDC login, checks its wiring before it serves: such a policy
// would decide every federated login as unmet, challenging or refusing users
// whose provider did assert what the deployment accepts. The answer is drawn
// from the optional FederatedAssuranceUser interface, and a policy that does
// not implement it is taken to need no source. A policy registered for no
// phase is never asked anything, so it is never reported.
//
// It returns a fresh slice, nil when there is nothing to report, and is meant
// for wiring time, alongside Add, rather than for the request path.
func (e *Engine) UnwiredFederatedAssurance() []string {
	var names []string

	for _, p := range e.asked {
		if u, ok := p.(FederatedAssuranceUser); ok && u.NeedsFederatedAssuranceSource() {
			names = append(names, p.Name())
		}
	}

	return names
}

// UnwiredFederatedAssuranceFor is UnwiredFederatedAssurance for logins of one
// first-factor kind: a policy that implements FederatedAssuranceKindUser is
// asked about that kind, so a policy exempting only the kind a component admits
// is not reported. A policy that does not implement it is asked through
// FederatedAssuranceUser, as UnwiredFederatedAssurance does. It returns a fresh
// slice, nil when there is nothing to report, and is meant for wiring time.
func (e *Engine) UnwiredFederatedAssuranceFor(kind factor.Kind) []string {
	var names []string

	for _, p := range e.asked {
		if u, ok := p.(FederatedAssuranceKindUser); ok {
			if u.NeedsFederatedAssuranceSourceFor(kind) {
				names = append(names, p.Name())
			}

			continue
		}

		if u, ok := p.(FederatedAssuranceUser); ok && u.NeedsFederatedAssuranceSource() {
			names = append(names, p.Name())
		}
	}

	return names
}

// RequiredAttemptViews reports every registered policy that requires failures
// to be recorded through its own view, with that view, in registration order,
// one entry per registration.
//
// It is how a component that records failures, such as an HTTP security chain
// with form login or Basic authentication, checks its wiring before it serves:
// a capped lockout policy whose view is bypassed reads like a cap at every call
// site and never holds anyone. The answer is drawn from the optional
// AttemptViewRequirer interface, and a policy that does not implement it
// requires nothing. A policy registered for no phase is never asked anything,
// so it is never reported.
//
// It returns a fresh slice, nil when nothing is required, and is meant for
// wiring time, alongside Add, rather than for the request path.
func (e *Engine) RequiredAttemptViews() []RequiredAttemptView {
	var views []RequiredAttemptView

	for _, p := range e.asked {
		if r, ok := p.(AttemptViewRequirer); ok {
			if view, required := r.RequiredAttemptView(); required {
				views = append(views, RequiredAttemptView{Policy: p.Name(), View: view})
			}
		}
	}

	return views
}

// IdleTimeouts reports the idle timeout of every registered policy that
// enforces one, in registration order, one entry per registration.
//
// It is how a component that coalesces session activity writes, such as an HTTP
// security chain, checks its wiring before it serves: a stored last-access time
// can be up to one coalescing interval stale, so an idle timeout no longer than
// that interval would refuse live sessions. The answer is drawn from an
// optional IdleTimeout() time.Duration method, which IdleTimeout has, and
// a policy without one is taken to enforce no idle timeout. A policy registered
// for no phase is never asked anything, so it is never reported.
//
// It returns a fresh slice, nil when nothing is enforced, and is meant for
// wiring time, alongside Add, rather than for the request path.
func (e *Engine) IdleTimeouts() []time.Duration {
	var timeouts []time.Duration

	for _, p := range e.asked {
		if r, ok := p.(interface{ IdleTimeout() time.Duration }); ok {
			timeouts = append(timeouts, r.IdleTimeout())
		}
	}

	return timeouts
}

// FailureWindows reports the failure window of every registered policy that
// counts failures over one, in registration order, one entry per registration.
//
// It is how a component that reads recorded failures outside the policy, such
// as an HTTP security chain telling an automation-challenge verifier whether an
// identifier has recent failures, takes the window the policy counts them in,
// so the two never disagree about what "recent" means. The answer is drawn from
// an optional FailureWindow() time.Duration method, which the lockout policy's
// FailureWindow is, and a policy without one is taken to count no failures. A
// policy registered for no phase is never asked anything, so it is never
// reported.
//
// It returns a fresh slice, nil when nothing is reported, and is meant for
// wiring time, alongside Add, rather than for the request path.
func (e *Engine) FailureWindows() []time.Duration {
	var windows []time.Duration

	for _, p := range e.asked {
		if r, ok := p.(interface{ FailureWindow() time.Duration }); ok {
			windows = append(windows, r.FailureWindow())
		}
	}

	return windows
}

// FlushRefusalLogs asks every registered policy that keeps a refusal-log
// sampler to report what it has suppressed. It walks the policies in
// registration order, so a policy registered for several phases is flushed
// once, not once per phase; a policy that does not implement
// logsample.Flusher is skipped.
//
// A policy whose flush fails does not stop the others: every policy is
// flushed, and the errors are returned joined (errors.Join), or nil when none
// failed. The policies in this package never fail to flush, so the error can
// only come from a consumer's policy.
//
// It is safe to call at shutdown while requests are still evaluated, since
// each policy's own flush is documented to be, and safe to call more than
// once: a policy with nothing new pending reports nothing. It makes Engine a
// logsample.Flusher itself.
func (e *Engine) FlushRefusalLogs() error {
	var errs []error

	for _, p := range e.asked {
		if f, ok := p.(logsample.Flusher); ok {
			if err := f.FlushRefusalLogs(); err != nil {
				errs = append(errs, err)
			}
		}
	}

	return errors.Join(errs...)
}

var _ logsample.Flusher = (*Engine)(nil)

// EvaluatePhase asks the policies that declared phase, in the order they were
// registered, and reduces their answers to one Decision.
//
// The reduction is the whole point of the engine:
//   - the first deny ends the phase and is returned, so nothing registered
//     after it can run, log or charge for a request that is already refused;
//   - a challenge is held while the remaining policies run, so a deny that
//     comes later still wins over it;
//   - with no deny, the first challenge in registration order is returned, and
//     otherwise the phase allows.
//
// A decision carrying an outcome this package does not define denies, with
// ErrDenied as the reason: an answer the engine cannot interpret is not
// an answer it may pass over, since passing it over would allow.
//
// A phase no policy declared allows. That is the same answer as a phase whose
// policies all allowed, deliberately: a phase is a point the library reaches,
// not a check the library requires something to be registered for.
//
// The Input is passed to every policy unchanged, so each of them judges the
// same request against the same instant. The context is not: the phase being
// evaluated is added to it, which is how a policy whose answer depends on the
// phase learns which one it is in. A consumer does not set it themselves, and
// this call is the only thing that publishes it: naming the phase here is
// already saying it. A consumer whose call path cannot reach the context
// replaces how a phase-sensitive policy learns the phase through that policy's
// own option — see WithMFARequirementPhaseSource.
//
// A deny or challenge reason whose chain cannot be walked (a cycle, a fan-out
// past budget, a panicking Unwrap) is replaced by the library's fault, and the
// outcome stands. One record of it is written: inside an httpsec chain, to the
// chain's logger, and otherwise to slog.Default(). The engine holds no logger
// of its own.
//
// A nil input denies, with ErrDenied as the reason, before any policy is
// asked: a policy handed nil either dereferences it or has nothing to object
// to, and neither a panic nor an allow is an answer to a caller's wiring
// mistake.
func (e *Engine) EvaluatePhase(ctx context.Context, phase Phase, in *Input) Decision {
	if in == nil {
		return Decision{
			Outcome: Deny,
			Reason:  fmt.Errorf("%w: the policy engine was given no request to judge", ErrDenied),
		}
	}

	// A policy that answers differently per phase has no other way to tell one
	// from another: Input's fields are fixed and carry no phase, and Evaluate is
	// handed nothing else. Such a policy must fail closed when it cannot
	// identify the phase, so an engine that passed ctx through unchanged would
	// have it refuse every request — including the ones the phase says to
	// challenge or allow. Saying the phase here says it once, for every policy
	// registered and every consumer, rather than asking each caller to repeat in
	// the context what it has just named in this argument.
	ctx = contextWithPhase(ctx, phase)

	held := Decision{}

	for _, p := range e.byPhase[phase] {
		d := p.Evaluate(ctx, in)

		switch d.Outcome {
		case Deny:
			// A deny must always carry a reason. A caller that refuses a
			// request by reporting the reason as its own error returns nil for
			// a reasonless deny — and nil is success, so the request the policy
			// meant to refuse is served. Substituting here closes that for
			// every policy at once, rather than asking each policy that will
			// ever be written to remember. A reason the policy did give is left
			// exactly as it was, unless its chain cannot be walked: the
			// policy is the consumer's code, and a reason every caller
			// matches with errors.Is must not be able to hang or panic it.
			// Such a reason becomes the library's fault, and still denies.
			if d.Reason == nil {
				d.Reason = ErrDenied
			}

			d.Reason = porterr.SanitizeTo(ctx, ctxlog.From(ctx), d.Reason, porterr.ErrUnwalkable)

			return d
		case Challenge:
			// Held, not returned: a policy further down the phase may still
			// deny, and a challenge that short-circuited would let the engine
			// ask a caller to satisfy a challenge for access it was never
			// going to be given.
			if held.Outcome != Challenge {
				d.Reason = porterr.SanitizeTo(ctx, ctxlog.From(ctx), d.Reason, porterr.ErrUnwalkable)
				held = d
			}
		case Allow:
			// An allow raises no objection and cannot clear another policy's
			// held challenge. One that carries a reason or a challenge is a
			// policy contradicting itself: it named a refusal and also said
			// allow, and acting on the allow would drop the refusal. It
			// denies, with the reason sanitised as a deny's is, or ErrDenied.
			if d.Reason != nil || d.Challenge != ChallengeNone {
				reason := d.Reason
				if reason == nil {
					reason = ErrDenied
				}

				return Decision{
					Outcome: Deny,
					Reason:  porterr.SanitizeTo(ctx, ctxlog.From(ctx), reason, porterr.ErrUnwalkable),
				}
			}
		default:
			// An outcome this engine does not recognise is not a decision it
			// can act on. Passing it over lets a policy that meant to refuse
			// be ignored — and the zero Decision this loop would otherwise
			// return is an Allow — so it denies. This is the case a later
			// Outcome constant creates if it is added without updating this
			// switch, which the compiler does not catch.
			return Decision{Outcome: Deny, Reason: ErrDenied}
		}
	}

	return held
}

// noTimeDenied is the refusal of a policy, named by name, that was asked to
// compare a deadline with an evaluation time the caller left at the zero time.
// It denies rather than falls back on a clock: the caller supplies the time,
// and a forgotten one is a caller bug that an allow would hide.
func noTimeDenied(name string) Decision {
	return Decision{
		Outcome: Deny,
		Reason:  fmt.Errorf("%w: the %s policy was given no evaluation time", ErrDenied, name),
	}
}

// RequiredAttemptChargers reports every registered policy that needs each
// failed credential charged before the credential is checked, in registration
// order, one entry per registration: its Name, and the view it hands out for
// the charge when it offers one (AttemptViewRequirer, whose view is named here
// whether or not the policy also requires it for recording), else a nil View.
// The view lets a chain tell the registered policy's view from the view of a
// policy it does not register.
//
// It is how a component that checks credentials, such as an HTTP security
// chain with form login or Basic authentication, checks its wiring before it
// serves: an account-lockout policy counts concurrent guesses correctly only
// when each is charged atomically before its check, and a login that can only
// record after the check would let every guess racing at a lapse through. The
// answer is drawn from the optional AttemptChargeRequirer interface, and a
// policy that does not implement it needs nothing. A policy registered for no
// phase is never asked anything, so it is never reported.
//
// It returns a fresh slice, nil when nothing is required, and is meant for
// wiring time rather than for the request path.
func (e *Engine) RequiredAttemptChargers() []RequiredAttemptView {
	var required []RequiredAttemptView

	for _, p := range e.asked {
		if r, ok := p.(AttemptChargeRequirer); ok && r.RequiresAttemptCharge() {
			need := RequiredAttemptView{Policy: p.Name()}
			if v, ok := p.(AttemptViewRequirer); ok {
				// The view is named whether or not the policy also requires
				// it: a charge goes through the view whatever its cap.
				need.View, _ = v.RequiredAttemptView()
			}

			required = append(required, need)
		}
	}

	return required
}
