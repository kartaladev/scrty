package lockout

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/policy"
)

// ReportKind says which lockout transition a Report describes.
// The zero value is not a kind; every report carries one of the constants.
type ReportKind int

const (
	// ReportLocked reports a recorded failure that leaves its identifier
	// locked: owing a wait under the escalating wait, or refused under the
	// sliding lock. Every such failure is reported, not only the one that
	// reached the threshold.
	ReportLocked ReportKind = iota + 1

	// ReportAtWindowFailureLimit reports a recorded failure that leaves its identifier
	// at the window failure limit, refused however long it waits. The sliding lock has no
	// window failure limit, so under it a locking failure is always ReportLocked.
	ReportAtWindowFailureLimit

	// ReportCleared reports a reset that removed failures from the window.
	// Its count is read just before the reset, so a failure recorded
	// concurrently with the reset may or may not be in it: under concurrency
	// the count can be stale, and the report is a record of the clearing, not
	// an exact tally of what it removed. A reset that found nothing to clear
	// is not reported.
	ReportCleared

	// ReportHeld reports the failure that made its identifier held by the
	// failure-streak limit (WithFailureStreakLimit). It is reported once per hold,
	// by the one write the store reports as having set it, so it is exact
	// even under a concurrent burst, and including when a lowered failure-streak limit, now below an
	// existing count, is reached by the next failure. That write is reported
	// only as ReportHeld; later failures are reported by the window, as
	// before.
	ReportHeld

	// ReportReleased reports a reset that lifted a hold, in place of
	// ReportCleared, whether or not the window held any failures. The reset
	// reads the streak before it resets, so a concurrent failure that sets the
	// hold in between is reported as ReportCleared, and two concurrent resets
	// of one held identifier may both report a release.
	ReportReleased
)

// String returns "locked", "at-ceiling", "cleared", "held" or "released", and
// "unknown" for a value that is none of them.
func (k ReportKind) String() string {
	switch k {
	case ReportLocked:
		return "locked"
	case ReportAtWindowFailureLimit:
		return "at-ceiling"
	case ReportCleared:
		return "cleared"
	case ReportHeld:
		return "held"
	case ReportReleased:
		return "released"
	default:
		return "unknown"
	}
}

// Report is what an Observer is told about one lockout
// transition. A failure recorded straight into the store, rather than through
// the policy's view, is not reported.
type Report struct {
	// Key is the key the failure was recorded under, or the reset cleared:
	// the account (Key.Account) when the identifier resolved to one, else the
	// identifier exactly as it was submitted (Key.Identifier), never folded or
	// normalised.
	//
	// A report therefore tells an account from an identifier that names no
	// account. The library's own client-facing outcomes never do, and an
	// observer that exposes its reports outside the server reveals which
	// identifiers are accounts.
	Key policy.AttemptKey

	// Kind is the transition.
	Kind ReportKind

	// Failures is how many failures were in the window: after the recorded
	// failure, or, for ReportCleared, just before the reset removed them. For
	// ReportHeld it is the consecutive count after the failure that set the
	// hold, and for ReportReleased the consecutive count the reset cleared.
	Failures int

	// At is the instant of the recorded failure, or the policy clock's
	// instant at the reset.
	At time.Time
}

// Observer is told of lockout transitions, for a consumer's audit
// trail, alerting or metrics. It has no return value and cannot change a
// decision or an error: the lockout outcome belongs to the store and the
// policy.
//
// It is called synchronously, on the caller's goroutine, after the store has
// accepted the write, so a slow observer slows the login that recorded the
// failure; one that must do slow work hands it off. It may be called
// concurrently, once per concurrent failure or reset.
//
// It sees only what goes through the policy's view, Policy.Attempts,
// and the policy's own RecordFailure and Reset. A failure recorded straight
// into the store, bypassing the view, or through the view's
// RecordFailureUnreported, counts just the same but is never reported.
//
// It is told of every recorded failure that leaves its identifier locked, not
// only the first, so a concurrent burst of failures loses no report even
// though no single one of them can tell that it was the one that crossed the
// threshold. A failure the store could not record is not reported, and
// neither is one recorded but then not countable: that failure still counts,
// and only its report is lost, which the policy logs through
// WithLogger. The same holds for a reset: if the failures could not be
// counted before it, the reset still clears them, and only the ReportCleared
// report is lost and logged; with a failure-streak limit, a reset whose consecutive count could
// not be read loses its report the same way, since the policy cannot tell a
// release from a clearing without it.
//
// With a failure-streak limit (WithFailureStreakLimit) it is also told of the failure that sets a hold,
// ReportHeld, even when the failure log could not record that failure: the
// hold is in the store and no later write sets it again. A reset that lifts a
// hold is reported as ReportReleased.
//
// ctx is the caller's context, which may already be cancelled; an observer
// that hands work off detaches it first (context.WithoutCancel).
//
// A panic in the observer is recovered and logged through WithLogger,
// and the call that triggered the report returns as it would have without
// it.
type Observer func(ctx context.Context, report Report)

// WithObserver supplies an observer told of lockout transitions (see
// Observer). The default is none: nothing is reported to an observer, and
// recording through the policy's view costs nothing beyond the store's write
// unless a security-event sink watches (see Attempts).
//
// With an observer, recording a failure also counts the identifier's failures
// in the window, and a reset counts them before clearing, which is one extra
// store read on each. With a failure-streak limit as well, a reset also reads the
// consecutive count, a second read; the failure that sets a hold needs no
// read.
//
// A reset reads the consecutive count before it resets, so a report is a
// reading taken just before the reset, not a lock on the identifier. A failure
// that sets the hold in between leaves the reset reported as ReportCleared
// rather than ReportReleased, and two concurrent resets of one held
// identifier may both report ReportReleased. Reports are advisory; the reset
// itself is unaffected.
//
// The observer runs synchronously on the context of the call that triggered
// the report, unchanged: that context's deadline, cancellation and values
// reach it, a store transaction the consumer attached included. The lockout
// adds no bound of its own, but the httpsec chain's failure records and
// password-change resets give that context a 5-second bound, which the
// observer shares with the store write. A direct caller's context reaches it
// as given. The observer bounds its own work and should finish well inside
// that; one that blocks holds the call up.
//
// A nil observer is a configuration error rather than "none": a consumer who
// passed one meant to be told, and would hear nothing.
func WithObserver(observer Observer) Option {
	return func(p *Policy) {
		p.observer = observer
		p.setObserver = true
	}
}

// WithLogger replaces where the policy writes the records about its
// observer: a report lost because the store could not count a failure it had
// recorded or a reset that could not count what it cleared, and an observer
// that panicked. The default is the logger of the chain handling the request,
// else slog.Default() when the record is written. A nil logger is a
// configuration error from New, wrapping policy.ErrConfig: it is almost always
// an uninitialised variable, and leaving the option out already means "route".
//
// Its records carry fixed text, the report's kind and the dependency's error
// type; never a dependency's error text, and never the submitted identifier.
func WithLogger(logger *slog.Logger) Option {
	return func(p *Policy) {
		p.logger = logger
		p.setLogger = true
	}
}

// Attempts returns the policy's view of its attempt store, which records into
// the store the policy reads, reports lockout transitions to the observer
// given by WithObserver, and reports the locks it decides as security events.
// It is the store to hand to httpsec.FormLoginDeps.Attempts and
// httpsec.BasicAuthDeps.Attempts, so that failures recorded by the library's
// login endpoints are reported.
//
// It returns the same value on every call, so a consumer that hands it to
// several endpoints hands them one store, and anything that deduplicates
// stores sees one. With no observer, no failure-streak limit and no sink
// watching, it forwards each call to the store and does nothing else. A
// failure recorded straight into the store, rather than through this view, is
// neither told to the observer nor reported as an event.
//
// A lock is reported where it is decided. On a failure a sink watches, the
// chain's (httpsec.EnableSecurityEvents) or the policy's own
// (WithSecurityEvents), the view reads, before it records the failure,
// whether the identifier is locked by the rule Evaluate judges by, and the
// failure that takes it from allowed to locked, or under the escalating wait
// takes its count to the window failure limit, or that sets a hold, reports
// event.AuthnLoginFailMax and then event.AuthnLoginLock. Under the
// escalating wait an identifier is allowed again once its wait has run out,
// so the failure after that locks it again, for longer, and reports again.
// The failures that find it still locked lock nothing new and report no
// further lock; the observer is still told of each as before. Within one
// process the failures of one identifier are recorded one at a time while a
// sink watches, so concurrent failures that lock it together report one
// lock. With a store several processes share, failures on different
// processes at the same moment may each report it: a lock is reported at
// least once, and once within a process.
//
// Deciding it costs store reads, paid only while a sink watches. Under a
// failure-streak limit the first is the identifier's streak, since a held
// identifier is locked whatever its window holds, and a failure for one
// reports no further lock, however its window stands. An identifier not
// held, or any under no such limit, has the window's count read before the
// failure and, under the escalating wait for a count between the threshold
// and the window failure limit, whether any failure is more recent than the
// wait that count owes, since the count alone cannot tell a wait still
// running from one that has run out. The count after the failure is read too,
// and shared with the observer when there is one.
//
// So a failure a sink watches reads the window two or three times besides its
// write, with or without an observer, and the streak once more under a
// failure-streak limit. Some read less. One that sets a hold, or
// whose write to the failure log failed, reads no count after the write, so
// the window one or two times. One for an identifier already held reads the
// streak and counts the window only after the write. A failure with only an
// observer reads the window once, after the write, and none when it sets a
// hold or its write failed; one with neither, none. A store that cannot
// answer a read before the write loses the event, which the policy logs
// through WithLogger, and never the failure.
//
// A zero instant given to the view's RecordFailure is recorded at the
// policy's clock, always, whatever the policy is configured with; an instant
// that is given is kept as it is. With a failure-streak limit
// (WithFailureStreakLimit) the view's RecordFailure writes the identifier's
// consecutive-failure streak and then the failure log, and always attempts the
// log even when the streak write failed; it returns both errors joined.
//
// The view also implements policy.UnreportedAttemptRecorder. Its
// RecordFailureUnreported and ResetUnreported write the store as
// RecordFailure and Reset do, but advance no streak, tell the observer nothing
// and report no event. The httpsec chain uses them for the identifier as typed
// when it resolved to another account key, such as a verified email, so that
// one account's lock or clearing is reported once, under its key.
//
// It implements Charger too, forwarding to the policy's Charge, Fail and
// Refund, so a component handed only the view, such as the httpsec chain's form
// login and Basic authentication, charges each login before its password is
// checked.
//
// It implements policy.AttemptPairRecorder as well. Its RecordFailures records
// a login's two keys in one call to the store's RecordFailuresUntil: the key as
// RecordFailure records it, streak, reports and events included, and the
// identifier as typed as RecordFailureUnreported records it, counted and
// nothing else. Equal keys are one failure. A login whose identifier resolved
// to an account and one whose identifier resolved to none so cost the store
// the same. A store that records the key and drops the identifier as typed
// (ErrTypedRecordNotStored) has recorded the failure: the key is reported as
// usual and the error returned.
//
// Every method of the view takes an attempt key's text (policy.AttemptKey's
// String) and refuses text that is neither kind (policy.ParseAttemptKey) with
// ErrInvalidAttemptKey before the store is called: a flow still recording
// under bare usernames would otherwise write failures the policy never judges.
func (p *Policy) Attempts() policy.AttemptStore { return p.attempts }

// observedAttempts is the view Attempts hands out: it forwards every call to
// the policy's store, advances the identifier's consecutive-failure streak
// when there is a failure-streak limit, reports the transitions its writes
// cause when there is an observer, and reports a lock its write decides when
// a sink watches.
type observedAttempts struct {
	p *Policy

	// locks serializes one identifier's failures while a sink watches, so
	// one lock is reported once in this process.
	locks identifierLocks
}

// Charge, Fail and Refund are the policy's (Policy.Charge, Policy.Fail,
// Policy.Refund), so the view offers Charger to a component handed only the
// view.
func (o *observedAttempts) Charge(ctx context.Context, key, typed policy.AttemptKey) (Charge, error) {
	return o.p.Charge(ctx, key, typed)
}

func (o *observedAttempts) Fail(ctx context.Context, charge Charge) error {
	return o.p.Fail(ctx, charge)
}

func (o *observedAttempts) Refund(ctx context.Context, charge Charge) error {
	return o.p.Refund(ctx, charge)
}

var _ Charger = (*observedAttempts)(nil)

// msgReportLost is the record for a failure that was recorded but could not
// be counted afterwards: the lockout is intact, and only its report is gone.
const msgReportLost = "lockout: a lockout report was lost: the attempt store recorded the failure but could not count it"

// parseKey reads the text the view was given as an attempt key, refusing text
// that is neither kind with ErrInvalidAttemptKey before anything reaches the
// store.
func parseKey(text string) (policy.AttemptKey, error) {
	key, ok := policy.ParseAttemptKey(text)
	if !ok {
		return policy.AttemptKey{}, ErrInvalidAttemptKey
	}

	return key, nil
}

func (o *observedAttempts) RecordFailure(ctx context.Context, text string, at time.Time) error {
	key, err := parseKey(text)
	if err != nil {
		return err
	}

	return o.recordFailure(ctx, text, key, at, func(ctx context.Context, at time.Time) error {
		return o.p.writeFailures(ctx, text, text, at)
	}).err
}

// writeFailures writes one failure under key and one under typed at at, one
// when they are the same string, each kept until at plus the policy's window:
// exactly as long as the policy counts it, so a purge removes it as soon as
// the window has passed it and never while the window still counts it,
// whether the window is shorter or longer than DefaultAttemptRetention.
//
// It writes through the store's plain Until writes, RecordFailureUntil for
// one key and RecordFailuresUntil for a pair, which join a transaction the
// caller attached to ctx, never through the store's charge, which runs in a
// transaction of its own.
func (p *Policy) writeFailures(ctx context.Context, key, typed string, at time.Time) error {
	retainUntil := at.Add(p.window)
	if key == typed {
		return p.store.RecordFailureUntil(ctx, key, at, retainUntil)
	}

	return p.store.RecordFailuresUntil(ctx, key, typed, at, retainUntil)
}

// The view records a login's pair of keys in one store call for the HTTP
// security chain: the key it judges and the identifier as typed.
var _ policy.AttemptPairRecorder = (*observedAttempts)(nil)

// RecordFailures records one failure under the key text keyText and one under
// typed, the identifier as typed, in one call to the store's
// RecordFailuresUntil, kept for the policy's window, which records one when
// the two are equal. keyText's failure is recorded, judged and reported
// exactly as RecordFailure records it: its streak advanced
// under a failure-streak limit, its transitions told to the observer, its lock
// reported as a security event. typed's is counted in its window and nothing
// else: no streak, no report, no event, as RecordFailureUnreported records it.
//
// When the store records keyText's failure but drops typed's
// (ErrTypedRecordNotStored), the failure is keyText's like any other: judged
// and reported as above, with the store's error returned, joined to a failed
// streak write's, for the caller to log.
//
// Text that is not an attempt key, in either argument, is refused with
// ErrInvalidAttemptKey before the store is called, and nothing is recorded.
func (o *observedAttempts) RecordFailures(ctx context.Context, keyText, typed string, at time.Time) error {
	key, err := parseKey(keyText)
	if err != nil {
		return err
	}
	if _, err := parseKey(typed); err != nil {
		return err
	}

	return o.recordFailure(ctx, keyText, key, at, func(ctx context.Context, at time.Time) error {
		// The store's pair write records one failure when the two are the
		// same string.
		return o.p.store.RecordFailuresUntil(ctx, keyText, typed, at, at.Add(o.p.window))
	}).err
}

// errChargeAdmittedAgainstRule is the refusal of a charge the store reported
// admitted although the policy's rule refused it, or was never asked: a store
// that breaks ChargeFailures' contract. The charge is refunded and the attempt
// denied, since the policy cannot tell what the store counted.
var errChargeAdmittedAgainstRule = errors.New(
	"lockout: the attempt store admitted a charge the lockout's rule did not admit")

// chargeLife is what Policy.Charge keeps of a charge it admitted: the policy
// that took it, the identifier it was charged under, its instant, the count
// of the window it found before its own failure, and whether it has since
// been failed or refunded. Every copy of the Charge shares it, so a charge is
// settled once, whichever copy settles it.
type chargeLife struct {
	p     *Policy
	text  string
	key   policy.AttemptKey
	at    time.Time
	count int
	state atomic.Int32
}

// The states of a chargeLife: open until the first Fail or Refund settles it.
const (
	chargeOpen int32 = iota
	chargeFailed
	chargeRefunded
)

// errChargeNotAdmitted is the refusal to fail a charge that recorded nothing:
// the zero Charge, or a refused one.
var errChargeNotAdmitted = errors.New("lockout: the charge was not admitted, so there is no failure to count")

// errChargeNotIssued is the refusal to fail, or refund through the policy, a
// charge this policy did not admit: another policy's, or one a store returned
// or NewCharge built.
var errChargeNotIssued = errors.New("lockout: the charge was not admitted by this lockout policy")

// errChargeSettled is the refusal to fail a charge already failed or
// refunded, or to refund one already failed.
var errChargeSettled = errors.New("lockout: the charge was already failed or refunded")

// charge charges one failure under keyText, the stored form of key, and one
// under typed, the identifier as typed, at at, through the store's atomic
// ChargeFailures. It takes the window's slot and nothing else: it advances no
// consecutive count and reports nothing, which Fail does once the password is
// judged wrong. A charge that is not admitted writes nothing and is refused
// with the *Error Evaluate would give, returned apart from err so that no
// error a store returns is ever read as the refusal.
func (o *observedAttempts) charge(
	ctx context.Context, keyText, typed string, key policy.AttemptKey, at time.Time,
) (Charge, *Error, error) {
	p := o.p

	// A zero instant is charged at the policy's clock, as a recorded failure
	// is: a failure stored at the zero instant falls outside every window.
	if at.IsZero() {
		at = p.clock.Now()
	}

	// A held identifier is refused before anything is charged, whatever its
	// window holds, as Evaluate refuses it: a caller that charges without
	// evaluating first still never checks a held identifier's password.
	if p.capLimit > 0 {
		streak, err := p.store.FailureStreak(ctx, keyText, at.Add(-p.capRetention))
		err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
		if err != nil {
			return Charge{}, nil, err
		}
		if streak.Held() {
			return Charge{}, &Error{failures: streak.Failures, held: true}, nil
		}
	}

	// The charge counts for this process's settle wait from before the store
	// can admit it, so a charge refused while this one's failure already
	// counts in the store always finds it to wait for (WithChargeSettleWait).
	// Every path out that leaves no admitted charge records it ended refused.
	ended := p.settles.charge(keyText)
	admitted := false

	defer func() { ended(admitted) }()

	var (
		judged bool
		count  int
		admit  bool
	)
	rule := ChargeRule{
		Since:       at.Add(-p.window),
		RetainUntil: at.Add(p.window),
		Admit: func(n int, newest time.Time) bool {
			judged, count, admit = true, n, p.admits(n, newest, at)

			return admit
		},
	}

	c, err := p.store.ChargeFailures(ctx, keyText, typed, at, rule)
	err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
	if err != nil && !errors.Is(err, ErrTypedRecordNotStored) {
		return Charge{}, nil, err
	}
	if c.Admitted && (!judged || !admit) {
		refundErr := porterr.SanitizeTo(ctx, p.logger, p.store.Refund(ctx, c), porterr.ErrUnwalkable)

		return Charge{}, nil, errors.Join(errChargeAdmittedAgainstRule, refundErr)
	}
	if !c.Admitted {
		return Charge{}, p.refusal(count), nil
	}

	// A drop of the identifier as typed is given a node of its own, as a
	// recorded failure's is, so a logger reads the drop as the drop.
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrTypedRecordNotStored, err)
	}
	c.life = &chargeLife{p: p, text: keyText, key: key, at: at, count: count}
	admitted = true

	return c, nil, err
}

// fail counts the judged-wrong password of the charge l describes: it
// advances the consecutive count under a failure-streak limit and reports
// what the failure decided, as a recorded failure reports it.
//
// What it reports is judged from the window as it stands when fail runs,
// re-read under the identifier's lock while a sink watches (as record reads
// it), not from the count the charge found: a racing charge refunded since
// no longer counts, so it cannot make this failure look like the one that
// locked. The failure's place in the window is the lower of the two, the
// count its charge found plus its own and the window now, so of racing
// charges that are all failed each still reports its own step and a lock
// once. A window that cannot be read loses the report, which is logged, and
// never the failure.
//
// A streak the store could not advance is returned, and nothing is reported.
// A streak another attempt held after this charge was admitted is refused with
// the held *Error, apart from err, and nothing is reported: that attempt
// reported the hold.
func (o *observedAttempts) fail(ctx context.Context, l *chargeLife) (*Error, error) {
	p := o.p
	watched := p.eventsWatched(ctx)

	if p.capLimit > 0 {
		streak, setHold, err := p.store.AddStreakFailure(
			ctx, l.text, l.at, l.at.Add(-p.capRetention), p.capLimit, l.at.Add(p.capRetention))
		err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
		switch {
		case err != nil:
			return nil, err
		case setHold:
			if p.observer != nil {
				p.report(ctx, Report{Key: l.key, Kind: ReportHeld, Failures: streak.Failures, At: l.at})
			}
			if watched {
				p.reportLock(ctx, l.at)
			}

			return nil, nil
		case streak.Held():
			return &Error{failures: streak.Failures, held: true}, nil
		}
	}

	if p.observer == nil && !watched {
		return nil, nil
	}

	report, lock := o.judgeFail(ctx, l, watched)
	if report != nil {
		p.report(ctx, *report)
	}
	if lock {
		p.reportLock(ctx, l.at)
	}

	return nil, nil
}

// judgeFail decides what a failed charge reports: the observer's report, if
// any, and whether its failure locked the identifier, for the security
// events. It re-reads the window under the identifier's lock while a sink
// watches, so failures of this process are judged one at a time, and is told
// after the lock is released, as recordFailure tells.
func (o *observedAttempts) judgeFail(ctx context.Context, l *chargeLife, watched bool) (*Report, bool) {
	p := o.p
	if watched {
		defer o.locks.lock(l.text)()
	}

	now, err := p.store.FailureCount(ctx, l.text, l.at.Add(-p.window))
	err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		p.logger.LogAttrs(ctx, slog.LevelError, msgReportLost, diag.Failure("attempt-store", err)...)

		return nil, false
	}

	// The failure's place in the window: at most where its charge found it,
	// and never past what the window holds now. Zero when a Reset or a purge
	// has cleared it: nothing is reported then.
	after := min(l.count+1, now)

	var report *Report
	if p.observer != nil {
		switch {
		case !p.sliding && after >= p.ceiling:
			report = &Report{Key: l.key, Kind: ReportAtWindowFailureLimit, Failures: after, At: l.at}
		case after >= p.threshold:
			report = &Report{Key: l.key, Kind: ReportLocked, Failures: after, At: l.at}
		}
	}
	// The charge was admitted, so its identifier was not locked when it was:
	// a lock is reported when its own failure, at its place in the window,
	// took the count to one.
	lock := watched && after > 0 && p.locks(lockState{count: after - 1}, after)

	return report, lock
}

// admits is the rule a charge at at is judged by, given the count of the
// window and its newest failure: Evaluate's rule, applied to what the store
// holds while it holds the key's lock. Under the sliding lock, the count must
// be below the threshold. Under the escalating wait, it must be below the
// window failure limit, and from the threshold on, the newest failure must be
// at least the wait the count owes behind at; a newest failure later than at,
// recorded by a replica whose clock runs ahead, owes the whole wait.
func (p *Policy) admits(count int, newest, at time.Time) bool {
	if p.sliding {
		return count < p.threshold
	}

	switch {
	case count >= p.ceiling:
		return false
	case count < p.threshold:
		return true
	}

	return !newest.After(at.Add(-p.waitFor(count)))
}

// refusal is the *Error of a charge refused with count failures in the
// window: the wait the count owes, or none at the window failure limit and
// under the sliding lock, as Evaluate's refusal carries.
func (p *Policy) refusal(count int) *Error {
	var wait time.Duration
	if !p.sliding && count >= p.threshold && count < p.ceiling {
		wait = p.waitFor(count)
	}

	return &Error{Wait: wait, failures: count, window: p.window}
}

// recordFailure records one failure under text, the stored form of key,
// through write, the store call that writes the failure log, and reports what
// it decides.
func (o *observedAttempts) recordFailure(
	ctx context.Context, text string, key policy.AttemptKey, at time.Time,
	write func(ctx context.Context, at time.Time) error,
) recorded {
	p := o.p

	// A zero instant is recorded at the policy's clock, for the streak and the
	// log alike: Evaluate reads a zero instant as now, and a failure stored at
	// the zero instant falls outside every window, so it would never count and
	// a hold set at it would read as no hold at all.
	if at.IsZero() {
		at = p.clock.Now()
	}

	// A lock is reported where it is decided, by reading whether the
	// identifier was locked before this failure and counting the window after
	// it, and only on a failure some sink watches. The identifier's failures
	// in this process are recorded one at a time meanwhile, so one of them
	// sees the transition; the observer and the sink are told after the lock
	// is released, so neither holds the next failure.
	watched := p.eventsWatched(ctx)
	unlock := func() {}
	if watched {
		unlock = o.locks.lock(text)
	}

	// The release is deferred, so a store that panics leaves the identifier
	// free for its next failure rather than held for good.
	out := func() recorded {
		defer unlock()

		return o.record(ctx, text, key, at, watched, write)
	}()

	if out.report != nil {
		p.report(ctx, *out.report)
	}
	if out.locked {
		p.reportLock(ctx, at)
	}

	return out
}

// recorded is what recording one failure decided: the error to return, the
// report to tell the observer, if any, and whether the failure locked its
// identifier, for the security events.
type recorded struct {
	err    error
	report *Report
	locked bool
}

// record writes one failure under text, the stored form of key, through
// write, and decides what it reports. watched is whether a sink watches, so
// whether the identifier was locked is read before the write as well as the
// window counted after.
func (o *observedAttempts) record(
	ctx context.Context, text string, key policy.AttemptKey, at time.Time, watched bool,
	write func(ctx context.Context, at time.Time) error,
) recorded {
	p := o.p

	// Whether the identifier was locked before this failure, by the policy's
	// own rule, read only while a sink watches.
	var lockedBefore lockState
	if watched {
		lockedBefore = p.lockedAt(ctx, text, at)
	}

	// The streak goes first: it is the record that cannot be rebuilt from the
	// log. A failed streak write does not skip the log, though: the log entry
	// alone keeps the windowed lock counting while the streak store is failing.
	// When both writes fail both errors are returned, joined; when only one
	// does, that error is returned as it is.
	var (
		streak    FailureStreak
		setHold   bool
		streakErr error
	)
	if p.capLimit > 0 {
		streak, setHold, streakErr = p.store.AddStreakFailure(
			ctx, text, at, at.Add(-p.capRetention), p.capLimit, at.Add(p.capRetention))
		streakErr = porterr.SanitizeTo(ctx, p.logger, streakErr, porterr.ErrUnwalkable)
	}
	logErr := write(ctx, at)
	logErr = porterr.SanitizeTo(ctx, p.logger, logErr, porterr.ErrUnwalkable)

	// A pair write that recorded the key and dropped the identifier as typed
	// recorded this failure: the key is judged and reported as for any other,
	// and the dropped record's error is returned alongside, for the caller to
	// log. From here on streakErr carries it too, since every path below
	// returns streakErr as the error of a failure that was recorded.
	if errors.Is(logErr, ErrTypedRecordNotStored) {
		// The drop is always given a node of its own, whatever shape the store
		// returned it in (the bare sentinel, a wrapper, or a type that matches
		// by an Is method and has no Unwrap): the sentinel is then a direct
		// child of that node, never of the join. A drop that is a direct child
		// of a join is read by a logger as the whole join being the drop, and
		// the streak error beside it would be logged as no more than a warning.
		logErr = fmt.Errorf("%w: %w", ErrTypedRecordNotStored, logErr)
		streakErr = joinWriteErrors(streakErr, logErr)
		logErr = nil
	}

	// The hold is reported by the one write the store says set it, whatever
	// became of the log: no later write sets it again, so a report lost here
	// would be lost for good. That write is reported as the hold and not also
	// by the window.
	if setHold {
		out := recorded{err: joinWriteErrors(streakErr, logErr), locked: watched}
		if p.observer != nil {
			out.report = &Report{Key: key, Kind: ReportHeld, Failures: streak.Failures, At: at}
		}

		return out
	}
	if logErr != nil {
		return recorded{err: joinWriteErrors(streakErr, logErr)}
	}
	if p.observer == nil && !watched {
		return recorded{err: streakErr}
	}

	count, err := p.store.FailureCount(ctx, text, at.Add(-p.window))
	err = porterr.SanitizeTo(ctx, p.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		p.logger.LogAttrs(ctx, slog.LevelError, msgReportLost, diag.Failure("attempt-store", err)...)

		return recorded{err: streakErr}
	}

	out := recorded{err: streakErr}

	if p.observer != nil {
		switch {
		case !p.sliding && count >= p.ceiling:
			out.report = &Report{Key: key, Kind: ReportAtWindowFailureLimit, Failures: count, At: at}
		case count >= p.threshold:
			out.report = &Report{Key: key, Kind: ReportLocked, Failures: count, At: at}
		}
	}

	if watched {
		switch {
		case lockedBefore.err != nil:
			p.logger.LogAttrs(ctx, slog.LevelError, msgEventLost, diag.Failure("attempt-store", lockedBefore.err)...)
		case p.locks(lockedBefore, count):
			out.locked = true
		}
	}

	return out
}

// msgEventLost is the record for a failure whose lock event could not be
// decided because the store could not answer one of the reads that say,
// before the failure was recorded, whether the identifier was already locked:
// its failure streak, the window's count, or the recency of its newest
// failure. The failure is recorded and counts, and only its event is gone.
const msgEventLost = "lockout: a lock event was lost: the attempt store could not answer a read made before the failure was recorded"

// joinWriteErrors returns the one error that is set as itself, so a caller
// that compares the store's error by identity still can, and joins the two
// only when both writes failed.
func joinWriteErrors(streakErr, logErr error) error {
	if streakErr == nil {
		return logErr
	}
	if logErr == nil {
		return streakErr
	}

	return errors.Join(streakErr, logErr)
}

// msgClearReportLost is the record for a reset that succeeded but whose
// failures could not be counted beforehand: the identifier is cleared, and only
// the report of it is gone.
const msgClearReportLost = "lockout: a lockout report was lost: the attempt store could not count the failures before a reset"

// msgObserverPanicked is the record for an observer that panicked. The
// lockout outcome is the store's and the policy's, never the observer's.
const msgObserverPanicked = "lockout: the lockout observer panicked; the lockout outcome is unchanged"

// report tells the observer of r. A panic in the observer is recovered and
// logged with fixed text and the report's kind, never the identifier or the
// panic value, which may carry either.
func (p *Policy) report(ctx context.Context, r Report) {
	defer func() {
		if recover() != nil {
			p.logger.LogAttrs(ctx, slog.LevelError, msgObserverPanicked, slog.String("kind", r.Kind.String()))
		}
	}()

	p.observer(ctx, r)
}

func (o *observedAttempts) Reset(ctx context.Context, text string) error {
	key, err := parseKey(text)
	if err != nil {
		return err
	}
	p := o.p
	if p.observer == nil {
		// Nothing to report, so nothing to count first. The store's Reset
		// clears the streak, hold included, with the log.
		return porterr.SanitizeTo(ctx, p.logger, p.store.Reset(ctx, text), porterr.ErrUnwalkable)
	}
	now := p.clock.Now()

	// Read first, so a report can say what the reset removed. A count that
	// cannot be read does not stop the reset: clearing is what the caller
	// asked for, and only the report depends on the count.
	count, countErr := p.store.FailureCount(ctx, text, now.Add(-p.window))
	countErr = porterr.SanitizeTo(ctx, p.logger, countErr, porterr.ErrUnwalkable)

	// With a failure-streak limit the streak is read too, to tell a release from a clearing.
	// Without it the policy cannot tell which one the reset was, so it
	// reports neither rather than the wrong one.
	var (
		streak    FailureStreak
		streakErr error
	)
	if p.capLimit > 0 {
		streak, streakErr = p.store.FailureStreak(ctx, text, now.Add(-p.capRetention))
		streakErr = porterr.SanitizeTo(ctx, p.logger, streakErr, porterr.ErrUnwalkable)
	}

	if err := porterr.SanitizeTo(ctx, p.logger, p.store.Reset(ctx, text), porterr.ErrUnwalkable); err != nil {
		return err
	}

	switch {
	case streakErr != nil:
		p.logger.LogAttrs(ctx, slog.LevelError, msgClearReportLost, diag.Failure("attempt-store", streakErr)...)
	case streak.Held():
		// A hold outlives the window, so its release is reported whatever
		// the window held, and in place of the clearing.
		p.report(ctx, Report{Key: key, Kind: ReportReleased, Failures: streak.Failures, At: now})
	case countErr != nil:
		p.logger.LogAttrs(ctx, slog.LevelError, msgClearReportLost, diag.Failure("attempt-store", countErr)...)
	case count > 0:
		p.report(ctx, Report{Key: key, Kind: ReportCleared, Failures: count, At: now})
	}

	return nil
}

func (o *observedAttempts) FailureCount(ctx context.Context, text string, since time.Time) (int, error) {
	if _, err := parseKey(text); err != nil {
		return 0, err
	}
	count, err := o.p.store.FailureCount(ctx, text, since)

	return count, porterr.SanitizeTo(ctx, o.p.logger, err, porterr.ErrUnwalkable)
}

// The view records a second, unreported record for the HTTP security chain:
// the identifier as typed when it resolved to another account key.
var _ policy.UnreportedAttemptRecorder = (*observedAttempts)(nil)

// RecordFailureUnreported records one failure under the key text straight into the
// policy's store, at the policy's clock when at is zero, as RecordFailure
// records the window's: it advances no failure streak, tells the observer
// nothing and reports no lock, and takes no identifier lock, since it decides
// no transition. The failure counts in the key's window like any other. Text
// that is not an attempt key is refused with ErrInvalidAttemptKey, as by
// RecordFailure.
func (o *observedAttempts) RecordFailureUnreported(ctx context.Context, text string, at time.Time) error {
	if _, err := parseKey(text); err != nil {
		return err
	}
	p := o.p

	// A zero instant would fall outside every window and never count, as in
	// RecordFailure.
	if at.IsZero() {
		at = p.clock.Now()
	}

	return porterr.SanitizeTo(ctx, p.logger, p.writeFailures(ctx, text, text, at), porterr.ErrUnwalkable)
}

// ResetUnreported clears the key text's failures straight in the policy's store,
// as Reset does, and reports neither a clearing nor a release. It clears the
// identifier's window and any hold or streak the store keeps under it without
// a report, so a hold that identifier earned while it named no account
// (reported then as ReportHeld) is lifted with no ReportReleased.
func (o *observedAttempts) ResetUnreported(ctx context.Context, text string) error {
	if _, err := parseKey(text); err != nil {
		return err
	}

	return porterr.SanitizeTo(ctx, o.p.logger, o.p.store.Reset(ctx, text), porterr.ErrUnwalkable)
}
