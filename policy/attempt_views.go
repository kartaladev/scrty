package policy

import (
	"context"
	"time"
)

// AttemptStore records and counts failed authentication attempts per attempt
// key. It is what the account lockout policy keys its decision on.
//
// With no store configured the policy uses lockout.NewMemoryAttemptStore, which counts
// within one replica only and does not survive a restart. A consumer replaces
// it through lockout.WithAttemptStore with any implementation — typically one row per
// failure in their own database, so that every replica locks the same account
// at the same time.
//
// The string every method takes is an attempt key's text (AttemptKey.String):
// "user:" followed by a user identifier for an account, or "name:" followed by
// an identifier that names no account (AccountKeyPrefix, IdentifierKeyPrefix).
// A store attaches no meaning to it: it stores and matches the string exactly
// as given, and never folds its case, because an implementation that did would
// decide, on the library's behalf, that two logins are the same account. A
// store keeps any string; it is the lockout policy's view (lockout.Policy.Attempts)
// that refuses text that is no key.
//
// Consumer code that reads a store directly, rather than through the policy,
// must ask by key too. Every failure the library records is under a key, so a
// bare username, such as "ada" where the failures are under "name:ada" or
// "user:<id>", matches nothing and reads as no failures, without an error.
//
// An implementation is called on the request path, once per login attempt, so
// it must be safe for concurrent use.
//
// Keys match exactly. A store compares the string it is given byte for byte, and must
// not fold case or normalise it: whatever folding a deployment needs is the caller's. A component
// that records one failure under two keys, such as an HTTP security chain's login by an
// identifier that resolved to an account, which records it under the account and under the
// identifier as typed, relies on this. A store that folds case is outside this contract, and
// counts such a failure twice whenever the two keys differ only in case, so it locks sooner than
// configured.
type AttemptStore interface {
	// RecordFailure records one failed attempt under key at the instant at,
	// which is the caller's clock rather than the store's: the same instant the
	// policy judges the window against.
	RecordFailure(ctx context.Context, key string, at time.Time) error

	// Reset clears key's recorded failures, which is what a successful
	// authentication does. Clearing a key that has no failures is not
	// an error: a login succeeding is the ordinary case, and it must not have
	// to ask first.
	Reset(ctx context.Context, key string) error

	// FailureCount reports how many of key's failures were recorded
	// strictly after since.
	//
	// Strictly is the contract, not an implementation detail. The policy passes
	// now minus its window, so a failure exactly as old as the window has just
	// fallen out of it; counting it would make the window one instant longer
	// than the one the deployment configured, and would keep an account locked
	// for that instant after its lockout expired.
	FailureCount(ctx context.Context, key string, since time.Time) (int, error)
}

// UnreportedAttemptRecorder is an optional interface of an attempt store that
// can record a failure, and clear failures, under an attempt key without
// reporting it: nothing it writes is told to a lockout observer, reported as a
// security event, or advances a consecutive-failure streak.
//
// It exists for a second record of one attempt. A login by an identifier that
// resolves to an account records the failure under the account's key, which
// the lockout judges and reports, and again under the identifier as typed
// (IdentifierKey), which the automation challenge reads (FailureCount) so that
// a registered identifier accrues failures exactly as an unknown one does.
// Reporting that second record too would report one account's lock, hold or
// clearing twice, once under each key. The HTTP security chain therefore
// writes the typed identifier's record through this interface when the store
// it was given implements it, and through RecordFailure and Reset otherwise: a
// store that reports nothing has nothing to report twice. A refused password
// is recorded through AttemptPairRecorder instead, when the store offers it.
//
// A consumer's wrapper around a lockout policy's view (Policy.Attempts) must
// forward this interface as well as AttemptStore. One that hides it receives
// plain writes, which the view reports, so the identifier as typed is
// reported a second time, as before this interface existed.
//
// The failures it writes land in the same store as any other, so FailureCount
// counts them, and a lockout judging that key would count them too. What it
// skips is the reporting and the streak, not the record. The lockout policy's
// view (lockout.Policy.Attempts) implements it, and refuses text that is no
// attempt key as its other methods do; with no observer, streak limit or
// sink, the result is the same as RecordFailure and Reset.
type UnreportedAttemptRecorder interface {
	// RecordFailureUnreported records one failed attempt under key at the
	// instant at, as AttemptStore.RecordFailure does, and reports nothing.
	RecordFailureUnreported(ctx context.Context, key string, at time.Time) error

	// ResetUnreported clears key's recorded failures, as AttemptStore.Reset
	// does, and reports nothing. It clears the key's window and any hold or
	// streak the store keeps under it without a report, so a hold that
	// identifier earned while it named no account (reported then as
	// ReportHeld) is lifted with no ReportReleased.
	ResetUnreported(ctx context.Context, key string) error
}

// AttemptPairRecorder is an optional interface of an attempt store that can
// record one failed attempt under two attempt keys in one call: key, the key
// the lockout judges and reports, and typed, the identifier as it was typed
// (an identifier key), which the automation challenge reads.
//
// It exists so that a login whose identifier resolved to an account and one
// whose identifier resolved to no account make the same store calls. The first
// has two keys to record, the account's and the identifier as typed; the
// second has one, and passes it as both. Two writes against one would be a
// timing difference after the same password work, telling an attacker which
// identifiers are accounts. The HTTP security chain therefore records a
// refused password through this interface when the store it was given
// implements it, and through RecordFailure and
// UnreportedAttemptRecorder.RecordFailureUnreported otherwise.
//
// key is recorded as AttemptStore.RecordFailure records it, and typed as
// UnreportedAttemptRecorder.RecordFailureUnreported does: counted in its
// window, never reported and never advancing a consecutive-failure streak.
// When the two are the same string, byte for byte, one failure is recorded.
// Both are attempt keys' text (AttemptKey.String).
//
// The lockout policy's view (lockout.Policy.Attempts) implements it, and so
// does every scrty store, in one statement or one critical section. A consumer's
// attempt store should implement it too: one that does not still records both
// keys, in two writes. A consumer's wrapper around the lockout policy's view
// must forward it, as it forwards UnreportedAttemptRecorder.
type AttemptPairRecorder interface {
	// RecordFailures records one failed attempt under key and one under typed,
	// at the instant at, in one call. key's failure is recorded whenever key
	// can be stored; typed's is best effort. When only typed cannot be
	// written, key's is recorded and counts, and the error is
	// lockout.ErrTypedRecordNotStored wrapping the reason, for the caller to
	// log. Nothing is recorded only when key cannot be.
	RecordFailures(ctx context.Context, key, typed string, at time.Time) error
}

// AttemptViewRequirer is implemented by a policy whose decisions depend on
// failures being recorded through a view of its attempt store that it hands
// out, rather than through the store itself.
//
// It is the optional interface a wiring check reads. A component that records
// failures, such as an HTTP security chain's password logins, asks the engine
// for every view it must record into (Engine.RequiredAttemptViews) and refuses
// construction when it was given another store. A policy that does not
// implement it is taken to accept failures recorded into any store.
type AttemptViewRequirer interface {
	// RequiredAttemptView returns the view and true when failures must be
	// recorded through it, and false when any attempt store will do.
	RequiredAttemptView() (AttemptStore, bool)
}

// AttemptChargeRequirer is implemented by a policy whose decisions are only
// sound when every failed credential is charged to it before the credential is
// checked, in one atomic step, rather than recorded afterwards: the
// account-lockout policy, whose charge port is lockout.Charger.
//
// It is the optional interface a wiring check reads
// (Engine.RequiredAttemptChargers). A component that checks credentials and
// was given no way to charge refuses construction. A policy that does not
// implement it is taken to accept failures recorded after the check.
//
// A consumer's decorator around such a policy, registered in the engine in its
// place, must forward RequiresAttemptCharge (and AttemptViewRequirer's
// RequiredAttemptView). The engine asks only what it was given: a decorator
// that hides the requirement is taken to need nothing, so a chain built over
// it is not refused, and its password logins record after the check, with
// none of the charge's bound on concurrent guesses.
type AttemptChargeRequirer interface {
	// RequiresAttemptCharge reports whether failures must be charged before
	// the credential is checked.
	RequiresAttemptCharge() bool
}

// RequiredAttemptView names a registered policy, by its Name, and the view
// failures must be recorded through (Engine.RequiredAttemptViews) or charged
// through (Engine.RequiredAttemptChargers) for it to decide correctly. View is
// nil when a policy that needs the charge names no view of its own.
type RequiredAttemptView struct {
	Policy string
	View   AttemptStore
}
