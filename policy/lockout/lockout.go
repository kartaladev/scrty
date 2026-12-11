package lockout

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/policy"
)

// ErrAccountLocked is the reason a Policy denies a
// pre-authentication for an identifier that has failed too often too recently.
// The policy's refusal is a *Error, which matches it.
//
// It says nothing about whether the identifier names a user, and a caller that
// reports it must be as careful: an error that distinguishes a locked account
// from an unknown one tells an attacker which identifiers are worth attacking.
var ErrAccountLocked = errors.New(accountLockedText)

// accountLockedText is the text of ErrAccountLocked, which every
// *Error starts with.
const accountLockedText = "lockout: account locked after repeated failures"

// Error is the reason a Policy denies an identifier it
// holds locked. errors.Is matches it to ErrAccountLocked, so a caller that
// only needs to know "locked" keeps matching the sentinel, and errors.As
// reaches it for the wait.
//
// Wait is the full escalated wait the identifier owed when it was refused,
// which is an upper bound on what remains: the attempt store answers counts,
// not instants, so the policy cannot tell how much of the wait has already
// passed. The refusal lifts no later than the window after the newest failure,
// so a Wait longer than the configured window overstates it. Wait is zero
// where no wait lifts the lock — at the window failure limit, under WithSliding,
// and for an identifier held by the streak limit (WithFailureStreakLimit) — and a caller must
// not read zero as "try now".
//
// The refusal of a held identifier also matches ErrAccountHeld, so a consumer
// can tell its user to reset their password rather than wait. Every other
// refusal does not.
//
// A consumer that discloses locks may render Wait as an HTTP Retry-After
// header; the library writes none itself. A consumer that does not disclose
// locks should not let Wait reach the client at all, since a wait is only
// owed by an account that exists and has failed.
//
// Its text is fixed library text naming the failure count and the window,
// never anything an attempt store said.
type Error struct {
	// Wait is the escalated wait owed, or zero at the window failure limit, under a
	// sliding lock and for a hold.
	Wait time.Duration

	failures int
	window   time.Duration

	// held marks the refusal of an identifier held by the failure-streak
	// limit; failures is then the streak's count, and window is unused.
	held bool
}

// Error reports the lock in the library's own words: the failures in the
// window, or, for a hold, the consecutive failures that set it. An Error
// built by a consumer, which carries no failure count, reads as
// ErrAccountLocked.
func (e *Error) Error() string {
	if e.failures == 0 {
		return accountLockedText
	}
	if e.held {
		return fmt.Sprintf("%s: held after %d consecutive failures", accountLockedText, e.failures)
	}

	return fmt.Sprintf("%s: %d failures within %s", accountLockedText, e.failures, e.window)
}

// Is reports whether target is ErrAccountLocked, the sentinel every
// account-locked refusal matches, or ErrAccountHeld, which only the refusal of
// an identifier held by the failure-streak limit matches.
func (e *Error) Is(target error) bool {
	//nolint:errorlint // identity: Is compares against its own sentinels
	return target == ErrAccountLocked || (e.held && target == ErrAccountHeld)
}

const (
	// defaultLockoutThreshold is how many failures in the window are free
	// before a wait is owed. Five is high enough that someone mistyping a
	// password they know is not made to wait, and low enough that an attacker
	// gets very few guesses at full rate.
	defaultLockoutThreshold = 5

	// defaultLockoutWindow is how far back failures are counted. A day bounds
	// what the store holds while keeping a slow, steady guesser's failures in
	// view; a successful authentication clears them sooner, through Reset.
	// Failures older than the window no longer count toward anything, the
	// window failure limit included.
	defaultLockoutWindow = 24 * time.Hour

	// defaultLockoutFirstWait and defaultLockoutLongestWait are the ends of
	// NIST SP 800-63B's example range for waits that grow as an account
	// nears a failure-streak limit: thirty seconds up to an hour.
	defaultLockoutFirstWait   = 30 * time.Second
	defaultLockoutLongestWait = time.Hour

	// defaultLockoutCeiling is how many failures inside the window refuse an
	// identifier outright. It borrows the number NIST SP 800-63B-4 §3.2.2
	// uses, but it is not that section's limit: NIST counts consecutive failures
	// in total and disables the authenticator until it is bound again, while
	// this window failure limit counts only the window and lifts as failures age out. With
	// the default waits a guesser who respects them makes about 24 guesses a
	// day, so the window failure limit bounds bursts of concurrent requests, not a patient
	// guesser's total.
	defaultLockoutCeiling = 100

	// lockoutPolicyName is what this policy calls itself in logs and in an
	// engine's configuration errors.
	lockoutPolicyName = "account-lockout"
)

// Policy denies pre-authentication for an identifier that has
// failed too often too recently.
//
// It is the rule that turns an unlimited guessing rate into a bounded one, and
// it runs before credentials are checked precisely because it must apply
// whether or not the submitted secret is correct.
//
// By default it makes a failing identifier wait, and the wait escalates. The
// first 5 failures in a 24-hour window are free. From the threshold on, the
// identifier owes a wait of 30 seconds, doubled for each failure beyond the
// threshold and never more than an hour, and it is refused while its newest
// failure is more recent than that wait. Once the wait has passed, the next
// attempt is judged on its merits. At 100 failures in the window it is refused
// however long it has waited, until failures leave the window or a successful
// authentication clears them. That limit bounds the guessing rate, about 24
// guesses a day under the default waits, not the total. It is not NIST SP
// 800-63B-4 §3.2.2's limit on consecutive failures, which disables the
// authenticator until it is bound again. The failure-streak limit is opt-in: WithFailureStreakLimit
// holds an identifier until its failures are cleared.
//
// Waiting rather than locking is the point. A hard lock lets anyone who knows
// a username keep its owner out for as long as they keep failing; an
// escalating wait slows an attacker to one guess per lapse of the wait, about
// 24 a day under the default waits, while its owner, once the wait has passed,
// gets in with the right password. A login spends its guess through Charge,
// before the password is checked: the attempt store counts, judges and
// records in one atomic step per identifier, so each lapse admits exactly one
// guess, across every replica sharing the store, however many requests are in
// flight when it lapses. Evaluate and RecordFailure alone check and then
// record, which is not atomic: a flow built on them gives a concurrent burst
// one guess per request in flight. A login flow must not record an attempt
// this policy refused, or an attacker could keep the wait running without
// making a guess; a refused charge records nothing. A charge takes the
// window's slot only: the consecutive count of WithFailureStreakLimit advances
// when the charged password is judged wrong (Fail), never for an attempt that
// ends first.
//
// A consumer replaces the store with WithAttemptStore — which is what a
// deployment of more than one replica needs — the free failures with
// WithWaitThreshold, the span with WithFailureWindow, the waits with
// WithWait, the failures a window may hold with WithWindowFailureLimit and
// the clock with WithClock. WithFailureStreakLimit adds a limit on consecutive failures, which
// holds an identifier until its failures are cleared; by default there is
// none. WithSliding replaces the escalating wait with a sliding lock,
// which limits the failure rate within a window; WithWait with equal
// waits gives a lock of fixed duration instead. WithObserver
// adds an observer told of lockout transitions, recorded through the policy's
// view of its store, Attempts; by default nothing is reported.
//
// A refusal for a locked identifier is a *Error, which matches
// ErrAccountLocked and carries the wait owed.
//
// A wait or lock has no record of its own. Whether an identifier owes one is
// worked out from its failures at every evaluation, so it expires by itself as
// the failures age, and a successful authentication clears it through Reset.
// Nothing has to run on a timer for a refused user to get back in.
//
// A failure-streak limit is the exception (WithFailureStreakLimit). Under one, the store keeps a
// record of each identifier's consecutive failures, and the record of one
// that reached the streak limit is a hold: it is refused until its failures are
// cleared, by a password change through the chain or by Reset, which is the
// unlock call. A hold never expires.
//
// A policy is safe for concurrent use as far as its store is: it holds no
// mutable state of its own after construction.
type Policy struct {
	store     Store
	threshold int
	window    time.Duration
	clock     clock.Clock

	firstWait   time.Duration
	longestWait time.Duration
	ceiling     int

	// sliding selects the sliding lock WithSliding configures, whose
	// threshold and window replace the escalating ones at construction.
	sliding          bool
	slidingThreshold int
	slidingWindow    time.Duration

	// The set flags record which escalating options a consumer passed, so
	// that combining one with WithSliding is refused whatever the
	// order of the options.
	setThreshold, setWindow, setWait, setCeiling bool

	// observer is told of lockout transitions recorded through attempts;
	// setObserver records that WithObserver was passed, so a nil one
	// is refused rather than read as "none".
	observer    Observer
	setObserver bool
	logger      *slog.Logger
	setLogger   bool

	// events is the sink WithSecurityEvents gave the policy, for the locks it
	// decides outside a chain.
	events eventsink.Own

	// capLimit and capRetention are WithFailureStreakLimit's limit and
	// WithFailureStreakRetention's retention; the set flags record which of them
	// a consumer passed, so a retention without a limit is refused. capLimit
	// is above zero exactly when there is a failure-streak limit, and is the
	// one gate on every streak call: the store's type never is.
	capLimit                int
	capRetention            time.Duration
	setCap, setCapRetention bool

	// attempts is the view Attempts hands out, and the one RecordFailure,
	// Charge and Reset go through.
	attempts *observedAttempts

	// settleWait bounds how long Charge waits for this process's unsettled
	// charges of an identifier (WithChargeSettleWait), and settles tracks
	// them.
	settleWait time.Duration
	settles    settleWaits

	// settleParked, when set, is called each time a Charge or Evaluate parks
	// to wait for a settlement of key's charges. It is a seam for the
	// package's tests, which settle only once a waiter is known to wait; it
	// is nil in every policy New builds.
	settleParked func(key string)
}

// New returns a policy that makes an account wait, longer
// each time, after repeated failures.
//
// Defaults: a threshold of 5 free failures (WithWaitThreshold) in a window
// of 24 hours (WithFailureWindow); a wait of 30 seconds doubling up to 1 hour
// (WithWait); a limit of 100 failures in the window
// (WithWindowFailureLimit); a bounded in-memory store (WithAttemptStore), which
// keeps failures only as long as this policy needs them (the window, or the
// failure-streak retention when longer), and the system clock (WithClock); no lockout observer (WithObserver),
// no security-event sink of its own (WithSecurityEvents), and the logger of the
// chain handling the request, else slog.Default() when the record is written,
// for its records (WithLogger). WithSliding replaces
// the escalating wait with a sliding lock.
//
// Every misconfiguration is an error wrapping policy.ErrConfig, rather than something
// evaluation copes with: a threshold, window or first wait of zero or less; a
// longest wait shorter than the first; a window failure limit not above the threshold;
// WithSliding combined with any threshold, window, wait or window failure limit
// option; and a missing store or clock. Each produces a policy that reads like
// a lockout at every call site and is not one — a window of zero contains no
// failure, so nothing ever locks, and a threshold of zero is already reached by
// an account that has never failed, so everyone is locked out. A constructor
// can report that before any traffic arrives, which is the difference between
// a line of wiring being wrong and a login page being down. A nil lockout
// observer is refused too: a consumer who passed one meant to be told, and
// would hear nothing; so is a nil security-event sink, or WithSecurityEvents
// given twice.
func New(opts ...Option) (*Policy, error) {
	store, err := NewMemoryAttemptStore()
	if err != nil {
		return nil, err
	}

	p := &Policy{
		store:     store,
		threshold: defaultLockoutThreshold,
		window:    defaultLockoutWindow,
		clock:     clock.System(),

		firstWait:   defaultLockoutFirstWait,
		longestWait: defaultLockoutLongestWait,
		ceiling:     defaultLockoutCeiling,
		logger:      ctxlog.Routing(),

		capRetention: defaultLockoutCapRetention,
		settleWait:   DefaultChargeSettleWait,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}

	if p.sliding {
		var conflicts []string
		for _, c := range []struct {
			set  bool
			name string
		}{
			{p.setThreshold, "WithWaitThreshold"},
			{p.setWindow, "WithFailureWindow"},
			{p.setWait, "WithWait"},
			{p.setCeiling, "WithWindowFailureLimit"},
		} {
			if c.set {
				conflicts = append(conflicts, c.name)
			}
		}
		if len(conflicts) > 0 {
			return nil, fmt.Errorf(
				"%w: WithSliding sets its own threshold and window and has no wait or window failure limit, so "+
					"combining it with %s would silently change what that option means",
				policy.ErrConfig, strings.Join(conflicts, ", "))
		}
		p.threshold, p.window = p.slidingThreshold, p.slidingWindow
	}

	if p.threshold <= 0 {
		return nil, fmt.Errorf(
			"%w: the lockout threshold must be positive, got %d: no failure at all is already "+
				"at or above it, so every account would be locked", policy.ErrConfig, p.threshold)
	}
	if p.window <= 0 {
		return nil, fmt.Errorf(
			"%w: the lockout window must be positive, got %s: no failure is ever inside it, so "+
				"lockout would be disabled while every call site still reads like a lockout",
			policy.ErrConfig, p.window)
	}
	if !p.sliding {
		if err := p.validateEscalation(); err != nil {
			return nil, err
		}
	}
	if nilcheck.IsNil(p.store) {
		return nil, fmt.Errorf("%w: attempt store must not be nil", policy.ErrConfig)
	}
	if nilcheck.IsNil(p.clock) {
		return nil, fmt.Errorf("%w: clock must not be nil", policy.ErrConfig)
	}

	if p.setCapRetention && !p.setCap {
		return nil, fmt.Errorf("%w: WithFailureStreakRetention has no failure-streak limit to retain counts for: "+
			"pass WithFailureStreakLimit too, or drop it", policy.ErrConfig)
	}
	if p.setCap {
		if err := p.validateCap(); err != nil {
			return nil, err
		}
	}

	if p.settleWait < 0 {
		return nil, fmt.Errorf("%w: WithChargeSettleWait was given a negative wait, %s: "+
			"pass zero to turn the wait off", policy.ErrConfig, p.settleWait)
	}

	if err := p.events.Err("WithSecurityEvents"); err != nil {
		return nil, fmt.Errorf("%w: lockout: %w", policy.ErrConfig, err)
	}

	if p.setLogger && p.logger == nil {
		return nil, fmt.Errorf("%w: WithLogger was given a nil logger, which is almost always an "+
			"uninitialised variable; leave the option out to route to the chain's logger, "+
			"else slog.Default()", policy.ErrConfig)
	}

	if p.setObserver && p.observer == nil {
		return nil, fmt.Errorf("%w: lockout observer must not be nil: a consumer who passed "+
			"one meant to be told, and would hear nothing", policy.ErrConfig)
	}

	if mem, ok := p.store.(*MemoryAttemptStore); ok {
		retention := p.window
		if p.capLimit > 0 {
			retention = max(retention, p.capRetention)
		}
		mem.retainFor(retention, p.clock)
	}

	p.attempts = &observedAttempts{p: p}

	return p, nil
}

// validateEscalation refuses an escalating wait that would not escalate, or
// whose window failure limit leaves no wait at all between it and the threshold.
func (p *Policy) validateEscalation() error {
	if p.firstWait <= 0 {
		return fmt.Errorf(
			"%w: the first lockout wait must be positive, got %s: a wait of nothing never starts the "+
				"escalation, so an account past the threshold would still be guessed at full rate",
			policy.ErrConfig, p.firstWait)
	}
	if p.longestWait < p.firstWait {
		return fmt.Errorf("%w: the longest lockout wait %s is shorter than the first wait %s",
			policy.ErrConfig, p.longestWait, p.firstWait)
	}
	if p.ceiling <= p.threshold {
		return fmt.Errorf(
			"%w: the window failure limit must be above the threshold, got limit %d and threshold %d: "+
				"an account would be refused outright before it ever owed a wait",
			policy.ErrConfig, p.ceiling, p.threshold)
	}

	return nil
}

// validateCap refuses a failure-streak limit the policy could not enforce, or whose retention
// would let a count expire while the window still counts its failures. Every
// Store keeps streaks, so the store is not consulted: a limit that passes is
// enforced from the store's streaks.
func (p *Policy) validateCap() error {
	if p.capLimit <= 0 {
		return fmt.Errorf("%w: WithFailureStreakLimit must be positive, got %d: "+
			"leave the option out for no failure-streak limit", policy.ErrConfig, p.capLimit)
	}
	if p.capLimit <= p.threshold {
		return fmt.Errorf("%w: WithFailureStreakLimit must be above the threshold, got limit %d and threshold %d: "+
			"the first lock would already be a hold", policy.ErrConfig, p.capLimit, p.threshold)
	}
	if p.capRetention <= 0 {
		return fmt.Errorf("%w: WithFailureStreakRetention must be positive, got %s", policy.ErrConfig, p.capRetention)
	}
	if p.capRetention < p.window {
		return fmt.Errorf("%w: WithFailureStreakRetention %s is shorter than the lockout window %s: "+
			"a count would expire while the window still counts its failures",
			policy.ErrConfig, p.capRetention, p.window)
	}

	return nil
}

// Name identifies this policy in logs and in an engine's configuration errors.
func (p *Policy) Name() string { return lockoutPolicyName }

// Phases reports that this policy runs before credentials are checked, and
// nowhere else: the rule applies whether or not the submitted secret is
// correct, and a locked account must not be able to spend a request's worth of
// work proving its password is right.
func (p *Policy) Phases() []policy.Phase { return []policy.Phase{policy.PreAuthentication} }

// WaitThreshold reports how many failures inside the window are free before a wait
// is owed, or lock the account under a sliding lock: what WithWaitThreshold or
// WithSliding configured.
func (p *Policy) WaitThreshold() int { return p.threshold }

// FailureWindow reports how far back failures are counted: what WithFailureWindow or
// WithSliding configured.
func (p *Policy) FailureWindow() time.Duration { return p.window }

// FailureStreakLimit reports the failure-streak limit WithFailureStreakLimit configured, or zero
// when there is none.
func (p *Policy) FailureStreakLimit() int { return p.capLimit }

// FailureStreakRetention reports how long a consecutive count below the streak limit lives after
// its newest failure: what WithFailureStreakRetention configured, or 30 days. It
// only applies when FailureStreakLimit is not zero.
func (p *Policy) FailureStreakRetention() time.Duration { return p.capRetention }

// Evaluate denies when the submitted identifier owes a wait or has reached the
// window failure limit, and allows otherwise.
//
// It counts the failures recorded strictly inside the window before now. Below
// the threshold that one query is all it asks, and the request is allowed. At
// the window failure limit it denies with no wait. Between the two it asks a second
// question, whether any failure is more recent than the wait owed, and denies
// if one is. Counting is strictly after each cutoff, so a newest failure
// exactly as old as the wait has served it. Under WithSliding it denies
// whenever the threshold is reached in the window.
//
// A locked identifier's reason is a *Error matching ErrAccountLocked,
// whose Wait is the wait owed, or zero at the window failure limit and under a sliding lock.
//
// With a failure-streak limit (WithFailureStreakLimit), it first reads the identifier's consecutive
// failures, and a held identifier is denied there and then, whatever the
// window holds: its reason is a *Error matching both ErrAccountLocked
// and ErrAccountHeld, with no wait. Evaluating never writes, so a request
// refused here, whatever password it carries, leaves the hold as it was. An
// identifier that is not held is judged by the window exactly as without a
// failure-streak limit.
//
// Now is the instant the phase carries, so every policy in the phase judges
// the same request against the same moment; the policy's own clock answers
// only when the caller left that instant zero.
//
// The identifier is counted exactly as it was submitted. An empty one is not
// special-cased: it is an identifier like any other, and a deployment that
// records failures under it locks it like any other account.
//
// A store that cannot answer denies, with a reason of fixed text that matches
// policy.ErrDenied and wraps the store's error, reachable through errors.Is and
// errors.As but not repeated in the text. That holds for every query, so a
// store that answers the window but not the wait, or the window but not
// whether the identifier is held, still denies. Failing open
// would let an attacker who can break the store disable lockout altogether, so
// the one thing this policy will not do is treat "I do not know" as "nothing
// recorded". A store error whose chain cannot be inspected (a cycle, a
// fan-out, an Unwrap that panics) is denied the same way, with a fault of
// fixed text in its place, reported once to the policy's logger (WithLogger).
//
// A window lock judged while this process holds unsettled charges of the
// identifier (Charge) is waited out as Charge waits it out
// (WithChargeSettleWait): the judgement is made again once one settles, until
// it allows, nothing of this process's is pending, the bound passes or ctx
// ends, when the lock is returned as judged.
func (p *Policy) Evaluate(ctx context.Context, in *policy.Input) policy.Decision {
	if in == nil {
		return p.evaluate(ctx, in)
	}

	// A window lock this process's own unsettled charges may be holding up is
	// waited out as Charge waits it out (WithChargeSettleWait), so a burst of
	// concurrent logins of one identifier is not refused here for charges of
	// its own that are about to be given back. Evaluating still never writes.
	w := p.settleWaiter(in.AttemptKey().String())

	defer w.stop()

	for {
		w.begin()

		d := p.evaluate(ctx, in)

		var locked *Error
		if d.Outcome != policy.Deny || !errors.As(d.Reason, &locked) || locked.held {
			return d
		}

		// A caller that leaves while waiting is answered as it would have been
		// without the wait.
		if retry, err := w.await(ctx); err != nil || !retry {
			return d
		}
	}
}

// evaluate is one evaluation of in, as Evaluate documents it, without the
// wait for unsettled charges.
func (p *Policy) evaluate(ctx context.Context, in *policy.Input) policy.Decision {
	if in == nil {
		// Nothing to key on, and allowing would make a wiring mistake look
		// exactly like an account in good standing.
		return policy.Decision{
			Outcome: policy.Deny,
			Reason:  fmt.Errorf("%w: the lockout policy was given no request to judge", policy.ErrDenied),
		}
	}

	now := in.Now
	if now.IsZero() {
		now = p.clock.Now()
	}

	// Every read is keyed on the attempt's key, the account when the input
	// carries one, so a failure is judged under the key it was recorded under.
	key := in.AttemptKey().String()

	if p.capLimit > 0 {
		// A hold is checked first and decides alone: it outlives every
		// window, so the windowed count has nothing to add to it.
		streak, err := p.store.FailureStreak(ctx, key, now.Add(-p.capRetention))
		err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
		if err != nil {
			return storeDenied(err)
		}
		if streak.Held() {
			return policy.Decision{Outcome: policy.Deny, Reason: &Error{failures: streak.Failures, held: true}}
		}
	}

	count, err := p.store.FailureCount(ctx, key, now.Add(-p.window))
	err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		return storeDenied(err)
	}

	if p.sliding {
		if count >= p.threshold {
			return lockedDecision(count, p.window, 0)
		}

		return policy.Decision{}
	}

	if count >= p.ceiling {
		return lockedDecision(count, p.window, 0)
	}
	if count < p.threshold {
		return policy.Decision{}
	}

	wait := p.waitFor(count)
	recent, err := p.store.FailureCount(ctx, key, now.Add(-wait))
	err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		return storeDenied(err)
	}
	if recent > 0 {
		return lockedDecision(count, p.window, wait)
	}

	return policy.Decision{}
}

// waitFor is the wait an identifier with n failures in the window owes: the
// first wait doubled once for each failure beyond the threshold, and never
// more than the longest wait.
//
// The doubling stops as soon as the next one would pass the longest wait, so
// no failure count, however large, can overflow time.Duration into a short or
// negative wait.
func (p *Policy) waitFor(n int) time.Duration {
	wait := p.firstWait
	for range n - p.threshold {
		if wait > p.longestWait/2 {
			return p.longestWait
		}
		wait *= 2
	}

	return min(wait, p.longestWait)
}

// storeDenied is the refusal for an attempt store that could not answer.
//
// Failing open here would make breaking the attempt store a way to disable
// lockout: an attacker who can take the store down gets an unlimited guessing
// rate, and the outage looks like a quiet morning. The refusal carries the
// cause by identity, not by text, so the outage is still diagnosable without
// the store's words reaching a log; and it does not claim the account is
// locked, which it does not know.
func storeDenied(err error) policy.Decision {
	return policy.Decision{
		Outcome: policy.Deny,
		Reason: diag.Wrap(err,
			policy.ErrDenied.Error()+": the attempt store could not say how often this identifier has failed", //nolint:forbidigo // the library's own sentinel text, not the dependency's
			policy.ErrDenied),
	}
}

// lockedDecision is the refusal for an identifier that is locked: failures in
// the window, owing wait, which is zero where no wait lifts the lock.
func lockedDecision(failures int, window, wait time.Duration) policy.Decision {
	return policy.Decision{
		Outcome: policy.Deny,
		Reason:  &Error{Wait: wait, failures: failures, window: window},
	}
}

// RecordFailure records one failed authentication under key, at the policy's
// own instant. The zero key is refused with ErrInvalidAttemptKey and nothing
// is written.
//
// It is the consumer's login flow that decides what counts as a failure — a
// wrong password, an unknown identifier, a refused second factor — so the flow
// reports it here rather than the policy inferring it.
//
// A store that cannot record says so, and the caller must not treat that as
// recorded: a failure nobody counted is a guess the attacker got for free.
// The store's own error comes back behind fixed library text; it stays
// reachable through errors.Is and errors.As, but its text never is.
//
// It records through Attempts, so a failure that leaves key locked is
// reported to the observer given by WithObserver, and a failure that locks it
// is reported as a security event (see Attempts).
func (p *Policy) RecordFailure(ctx context.Context, key policy.AttemptKey) error {
	if key.IsZero() {
		return ErrInvalidAttemptKey
	}
	if err := p.attempts.RecordFailure(ctx, key.String(), p.clock.Now()); err != nil {
		return diag.Wrap(err, "lockout: record a failed attempt")
	}

	return nil
}

// Charge records one failed authentication under key, and under typed, the
// identifier as it was typed, at the policy's own instant, but only while key
// owes no wait and its window is below the window failure limit: the same rule
// Evaluate judges by, applied by the attempt store in one atomic step per key
// (Store.ChargeFailures). It is how a login spends its one guess before the
// password is checked, so that of any number of attempts racing for one
// identifier, on one replica or many sharing the store, a lapse of the wait
// admits exactly one.
//
// An admitted charge returns a Charge with Admitted set: the failure is
// recorded, and counts in the window, before the password is checked. The
// caller then settles it by what the check decided:
//
//   - a password judged wrong: Fail, which advances the consecutive count
//     under a failure-streak limit and reports the failure;
//   - a password judged right: Reset, as after any login;
//   - nothing judged, a dependency failure or a caller that ended its
//     request: Refund, which gives the failure back.
//
// A charge alone advances no consecutive count, so an attempt that ends
// before its password is judged can never build a hold.
//
// A charge that is not admitted records nothing and returns a *Error that
// matches ErrAccountLocked and carries the wait owed, or no wait at the window
// failure limit and under the sliding lock, as Evaluate's refusal does. With a
// failure-streak limit (WithFailureStreakLimit), a held identifier is refused
// before anything is charged, with a *Error that also matches ErrAccountHeld.
// The caller refuses the attempt as locked without checking its password.
//
// An identifier that names no account is charged exactly as an account is:
// its caller passes its key as both key and typed, so known and unknown
// identifiers make the same store calls. The zero key, or zero typed, is
// refused with ErrInvalidAttemptKey and nothing is written.
//
// A store that cannot charge says so, and nothing is recorded: the caller
// must deny the attempt, since a guess the store could not count is a guess
// the attacker got for free. Its error comes back behind fixed library text,
// reachable through errors.Is and errors.As. A store that reports a charge
// admitted against the policy's rule breaks its contract: the charge is
// refunded and refused with an error, never admitted.
//
// An admitted charge may still come with an error: ErrTypedRecordNotStored
// when the store recorded key's failure but not typed's. The failure is
// recorded and counts, and the error is for the caller to log, as
// RecordFailure's is.
//
// A charge reports nothing, to the observer or as a security event: Fail
// reports what the failure decided once the password is judged wrong.
//
// A charge refused by the window while this process holds unsettled charges
// of the same identifier waits for one of them to settle and charges again,
// bounded by WithChargeSettleWait (DefaultChargeSettleWait) and by ctx, so
// concurrent correct logins of one identifier are not refused for each
// other's charges. A caller whose ctx ends while waiting gets ctx's error,
// and nothing is charged. A held identifier is refused without waiting.
func (p *Policy) Charge(ctx context.Context, key, typed policy.AttemptKey) (Charge, error) {
	if key.IsZero() || typed.IsZero() {
		return Charge{}, ErrInvalidAttemptKey
	}

	text := key.String()
	w := p.settleWaiter(text)

	defer w.stop()

	for {
		w.begin()

		c, refused, err := p.attempts.charge(ctx, text, typed.String(), key, p.clock.Now())
		switch {
		case err != nil:
			return c, diag.Wrap(err, "lockout: charge a failed attempt")
		case refused == nil:
			return c, nil
		case refused.held:
			// A hold does not lift when a charge settles.
			return Charge{}, refused
		}

		// Refused: wait for one of this process's unsettled charges of the
		// identifier to settle, then charge again (WithChargeSettleWait).
		retry, err := w.await(ctx)
		switch {
		case err != nil:
			return Charge{}, diag.Wrap(err, "lockout: charge a failed attempt")
		case !retry:
			return Charge{}, refused
		}
	}
}

// Fail counts the judged-wrong password of an admitted Charge. Under a
// failure-streak limit (WithFailureStreakLimit) it advances key's
// consecutive count, at the charge's own instant. It then reports what the
// failure decided, as RecordFailure does:
//
//   - a failure that leaves key locked goes to the observer given by
//     WithObserver;
//   - one that locks it, or sets its hold, is reported as a security event
//     (see Attempts).
//
// Only Fail advances the consecutive count: a charge that is refunded, or
// never judged, leaves the count, its hold and its reports as they were.
//
// What it reports is judged from the window as it stands when Fail runs, not
// from the count the charge found: a racing charge that was refunded in
// between no longer counts, so it cannot make this failure report a lock. In
// this process the window is re-read under the identifier's lock; across
// replicas sharing a store, the read is as fresh as the store, and a
// concurrent charge refunded after it may still be counted, as for every
// reader of a shared store. A window that cannot be read loses the report,
// which is logged through WithLogger, and never the failure.
//
// Call Fail only for the attempt the charge was taken for, once its password
// was judged wrong. A Fail after a Reset of the same identifier still counts:
// it judged a real wrong password, so it advances the consecutive count,
// though the window it reports from no longer holds the charge.
//
// It settles the charge, in every copy of it, once. These are refused with
// an error, and nothing is advanced or reported:
//
//   - the zero Charge, or one that was not admitted;
//   - a Charge this policy did not admit: another policy's, or one a store
//     returned or NewCharge built;
//   - a Charge already failed or refunded.
//
// A Fail that reached the store settles its charge whatever the store
// answered, so a retry never counts one password twice; the cost of a store
// that failed is one failure the consecutive count did not see, the lenient
// side.
//
// An identifier another attempt held after this charge was admitted is
// refused as held: the error is a *Error matching ErrAccountLocked and
// ErrAccountHeld, and nothing more is reported, since the attempt that set
// the hold reported it. The caller refuses the attempt as held.
//
// The password was judged wrong whatever became of the caller's request, so
// Fail does not stop when ctx ends: its store calls run on ctx's values
// without its cancellation or deadline, bounded by a minute of their own (not
// configurable: a store that answers slower than that is down). A failure an
// attacker could cancel by closing the connection after the check would be a
// failure that never counts.
//
// A store that cannot advance the count says so, and nothing is reported. Its
// error comes back behind fixed library text, reachable through errors.Is and
// errors.As.
func (p *Policy) Fail(ctx context.Context, charge Charge) error {
	if !charge.Admitted {
		return errChargeNotAdmitted
	}
	l := charge.life
	if l == nil || l.p != p {
		return errChargeNotIssued
	}
	if !l.state.CompareAndSwap(chargeOpen, chargeFailed) {
		return errChargeSettled
	}

	// Waiting charges retry once the failure is counted (WithChargeSettleWait).
	defer p.settles.settle(l.text)

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failTimeout)
	defer cancel()

	refused, err := p.attempts.fail(ctx, l)
	switch {
	case refused != nil:
		return refused
	case err != nil:
		return diag.Wrap(err, "lockout: count a failed attempt")
	default:
		return nil
	}
}

// failTimeout bounds the store calls of a Fail, which run without the
// caller's cancellation.
const failTimeout = time.Minute

// Refund gives back the failure an admitted Charge recorded: the attempt store
// deletes exactly the rows the charge wrote, so the window's count is what it
// was before the charge. A charge that was not admitted, or was already
// refunded or cleared by Reset, refunds nothing and is not an error. A refund
// advances no consecutive count and reports nothing, and a refunded charge
// can no longer be failed.
//
// A charge Fail has counted is a judged-wrong password, which is not given
// back: refunding it is refused with an error and nothing is deleted. So is a
// charge another policy admitted. A charge built by a store rather than by
// Charge is handed to the store as it is.
//
// A store that cannot refund says so, and the error must be surfaced, not
// swallowed: the failure then still counts in the window. Refunding the
// charge again retries. Its error comes back behind fixed library text,
// reachable through errors.Is and errors.As.
func (p *Policy) Refund(ctx context.Context, charge Charge) error {
	if !charge.Admitted {
		return nil
	}
	if l := charge.life; l != nil {
		if l.p != p {
			return errChargeNotIssued
		}
		if l.state.CompareAndSwap(chargeOpen, chargeRefunded) {
			// Waiting charges retry once the failure is given back
			// (WithChargeSettleWait), whatever the store answered: a refund
			// that failed leaves the failure counted, and the retry is
			// refused as it would be.
			defer p.settles.settle(l.text)
		} else if l.state.Load() == chargeFailed {
			return errChargeSettled
		}
	}

	err := p.store.Refund(ctx, charge.stored())
	err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		return diag.Wrap(err, "lockout: refund a charged attempt")
	}

	return nil
}

// Reset clears key's failures, which is what a successful authentication
// does: the account is back in good standing, and the failures before it must
// not be able to lock it on the next mistyped password.
//
// The store's own error comes back behind fixed library text; it stays
// reachable through errors.Is and errors.As, but its text never is.
//
// It is also the unlock an administrator or a support tool calls. With a failure-streak limit
// (WithFailureStreakLimit) it lifts a hold, which nothing else in the policy does: the
// store's Reset clears the hold and the consecutive count together with the
// failures in the window, so the identifier is neither held nor waiting
// afterwards. It is not an error for an identifier with nothing to clear. An
// administrator unlocks an account with policy.AccountKey(id), and an
// identifier that names no account with policy.IdentifierKey(identifier). The
// zero key is refused with ErrInvalidAttemptKey and nothing is cleared.
//
// It clears through Attempts, so an administrator's reset that removed
// failures is reported to the observer given by WithObserver, just as
// a login's is, and one that lifted a hold is reported as ReportReleased.
func (p *Policy) Reset(ctx context.Context, key policy.AttemptKey) error {
	if key.IsZero() {
		return ErrInvalidAttemptKey
	}
	if err := p.attempts.Reset(ctx, key.String()); err != nil {
		return diag.Wrap(err, "lockout: clear failed attempts")
	}

	return nil
}

// PurgeExpired deletes the failures whose retention has ended at the policy's
// own now, and reports how many went.
//
// Each failure is written with its own retention: the recording policy's
// window after it, for a charge (Charge) and for every failure the policy or
// its view records (Store.RecordFailureUntil, Store.RecordFailuresUntil), and
// DefaultAttemptRetention (24 hours) for a failure a caller outside the
// policy wrote through the store's plain RecordFailure or RecordFailures. A
// failure so leaves the store as soon as its window has passed it, whether
// the window is shorter or longer than 24 hours. The purge hands the store its now and no cutoff,
// so it never deletes a failure while the policy that recorded it still counts
// it, whichever policy runs it: two policies with different windows sharing a
// store never shorten each other's locks. The default in-memory store judges
// by the longest retention any policy built over it needs instead (see
// MemoryAttemptStore).
//
// Limit, stated: over a durable store, a failure keeps only the retention of
// the policy that recorded it. Two policies that judge the same identifier
// over one durable store each count the other's failures too, so a failure
// the shorter-windowed policy recorded may be purged, by either policy's
// sweep, while the longer-windowed one still counts it, and that policy's
// lock on the identifier ends early. Policies sharing a durable store keep
// their identifiers apart, with a key prefix of their own, to get the full
// guarantee: a store cannot learn every policy that writes to it.
//
// With a failure-streak limit (WithFailureStreakLimit) it then deletes the
// consecutive counts whose retention has ended (each is kept for the
// failure-streak retention, WithFailureStreakRetention, after its newest
// failure) and adds them to the total. It never deletes a hold. Without a
// failure-streak limit it never touches the counts.
//
// It takes no instant of its own: now is the policy's clock, so a caller
// cannot pass a later one and unlock an account that is locked right now, and
// a sweep is therefore safe to run at any moment, as often as the deployment
// likes.
//
// When an error is returned the count is 0, even if some attempts were already
// removed.
//
// Purging is a capability a store may not have, so it is a separate contract.
// The default in-memory store has it. A consumer's store that does not
// implement AttemptReaper reports ErrReapUnsupported rather than a sweep that
// removed nothing: in a metric those two are the same number, and only one of
// them means the store is growing without bound.
//
// A reaper that cannot sweep has its own error returned behind fixed library
// text; it stays reachable through errors.Is and errors.As, but its text
// never is. ErrRetainSinceRequired — the sentinel a reaper reports for a zero
// now, which this policy never passes — is the one bare exception: it comes
// back as itself, since it carries no dependency text of its own. A reaper's
// error whose chain cannot be inspected comes back as a fault of fixed text,
// never as that sentinel, reported once to the policy's logger.
func (p *Policy) PurgeExpired(ctx context.Context) (int, error) {
	reaper, ok := p.store.(AttemptReaper)
	if !ok {
		return 0, fmt.Errorf("%w: %T", ErrReapUnsupported, p.store)
	}

	now := p.clock.Now()

	removed, err := reaper.DeleteExpiredAttempts(ctx, now)
	err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		return 0, purgeFailed(err, "lockout: purge stale failed attempts")
	}

	if p.capLimit <= 0 {
		return removed, nil
	}

	streaks, err := p.store.DeleteExpiredStreaks(ctx, now)
	err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		return 0, purgeFailed(err, "lockout: purge inactive consecutive failures")
	}

	return removed + streaks, nil
}

// purgeFailed puts a store's purge error behind the fixed text msg, except
// ErrRetainSinceRequired, which carries no store text and comes back as
// itself.
func purgeFailed(err error, msg string) error {
	if err == ErrRetainSinceRequired { //nolint:errorlint // identity: a bare sentinel carries no store text
		return err
	}

	return diag.Wrap(err, msg)
}

// RequiredAttemptView reports the policy's view, Attempts, and true when a failure-streak limit
// is configured (WithFailureStreakLimit): only the view advances the consecutive
// count, so a failure recorded straight into the store would never bring an
// identifier closer to its hold. Without a failure-streak limit it reports false, and any store
// the policy reads will do, as before.
func (p *Policy) RequiredAttemptView() (policy.AttemptStore, bool) {
	return p.attempts, p.capLimit > 0
}

// RequiresAttemptCharge reports true: the policy counts concurrent guesses
// correctly only when each is charged before its credential is checked
// (Charge), which a component handed its view does through Charger. The
// httpsec chain refuses, at construction, a password login whose attempt store
// offers no Charger, or is the view of a lockout policy the chain does not
// register, while this policy is registered. A consumer's decorator around the
// policy, registered in its place, must forward this method: one that hides it
// leaves the chain unrefused, recording after the password check.
func (p *Policy) RequiresAttemptCharge() bool { return true }

var (
	_ policy.Policy                = (*Policy)(nil)
	_ policy.AttemptChargeRequirer = (*Policy)(nil)
)

// ExpiryTask returns the task that deletes the login failures of policy whose
// retention has ended, through policy.PurgeExpired.
//
// The task is named "login-attempts". It sets no Interval, because only the
// deployment knows its cadence, and it accepts no cutoff: each failure carries
// the retention its writer gave it, and the task judges them at policy's own
// clock. It never deletes a failure a policy sharing the store would still
// count, so a sweep cannot unlock an account that is locked.
//
// With a failure-streak limit (WithFailureStreakLimit) the task also deletes the
// consecutive counts whose failure-streak retention (WithFailureStreakRetention)
// has ended, and never a hold: a held identifier stays held however many
// sweeps run.
//
// A store that cannot purge — a consumer's store that does not implement
// AttemptReaper — yields an error that matches both expiry.ErrPurgeUnsupported
// and ErrReapUnsupported, never a run that removed nothing. The default
// in-memory store can purge.
func ExpiryTask(policy *Policy) expiry.Task {
	return expiry.Task{
		Name: "login-attempts",
		Run: func(ctx context.Context) (int, error) {
			removed, err := policy.PurgeExpired(ctx)
			if errors.Is(err, ErrReapUnsupported) {
				return removed, errors.Join(err, expiry.ErrPurgeUnsupported)
			}

			return removed, err
		},
	}
}

// Charger is the charge-first port of an account lockout: Policy.Charge,
// Policy.Fail and Policy.Refund, as Policy documents them.
//
// The policy implements it, and so does its view (Policy.Attempts), which
// forwards each call to the policy, so a component handed only the view, such
// as the HTTP chain's form login and Basic authentication, charges a login
// before its password is checked through the policy that judges the window. A
// consumer's wrapper around the view should forward it too, as it forwards
// policy.AttemptPairRecorder: a store that does not offer it is recorded into
// after the password check, which lets concurrent guesses at a lapse each be
// checked before any is counted.
type Charger interface {
	Charge(ctx context.Context, key, typed policy.AttemptKey) (Charge, error)
	Fail(ctx context.Context, charge Charge) error
	Refund(ctx context.Context, charge Charge) error
}

var _ Charger = (*Policy)(nil)
