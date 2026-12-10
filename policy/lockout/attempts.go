package lockout

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/policy"
)

// ErrReapUnsupported is returned by Policy.PurgeExpired when the
// configured attempt store cannot delete anything.
//
// It is reported rather than treated as a sweep that removed nothing, because
// in a metric the two are indistinguishable and only one of them means the
// store is growing without bound.
var ErrReapUnsupported = errors.New("lockout: attempt store cannot purge attempts")

// ErrRetainSinceRequired is returned by a purge (AttemptReaper's
// DeleteExpiredAttempts, Store's DeleteExpiredStreaks) given the zero time as
// its now, and nothing is deleted.
//
// The zero time is what a caller who forgot to pass an instant passes. A
// store comparing retentions against it would delete nothing, and one that
// substituted its own clock would judge time by a clock the policy never
// chose; refusing it makes the mistake visible at the first sweep.
var ErrRetainSinceRequired = errors.New("lockout: a retain-since cutoff is required")

// ErrAttemptStoreFull is returned by MemoryAttemptStore when it already holds
// as many identifiers as its maximum number of identifiers allows, a sweep has released none, and
// it is asked to record a failure for an identifier it does not hold, or to
// count the failures of one.
//
// The lockout policy treats it as it treats any store error: the login is
// denied. A full store that let a new identifier through would let it guess
// without being counted, which is the one thing a lockout store must never do.
var ErrAttemptStoreFull = errors.New("lockout: the attempt store is full")

// ErrTypedRecordNotStored is returned by Store.RecordFailures when it recorded
// the failure under the key the lockout judges but could not record the one
// under the identifier as typed. It wraps the reason: ErrAttemptStoreFull from
// a full MemoryAttemptStore, or a SQL store's refusal of text it cannot hold.
//
// The judged key's failure counts: the lockout's view reports its transitions
// as for any recorded failure and returns this error so the caller can log it.
// Only the automation challenge, which reads the identifier as typed, misses
// this one failure. Its text names neither identifier.
var ErrTypedRecordNotStored = errors.New("lockout: the failure under the identifier as typed was not recorded")

// ErrAccountHeld matches the refusal of an identifier held by the
// failure-streak limit, alongside ErrAccountLocked.
//
// A hold has no wait: it lasts until the identifier's failures are cleared,
// by a password change through the chain or by the policy's Reset.
var ErrAccountHeld = errors.New("lockout: account held until its failures are cleared")

// ErrInvalidAttemptKey is returned by the policy's RecordFailure and Reset for
// the zero key, and by its attempt view (Policy.Attempts) for text that is
// neither an account key nor an identifier key (policy.ParseAttemptKey): a bare
// username, the empty string, an unknown prefix, or the account prefix with no
// user identifier. Nothing is read from or written to the store.
//
// It exists so that a flow still recording failures under bare usernames fails
// loudly, rather than writing failures the policy never judges. Its text names
// no key.
var ErrInvalidAttemptKey = errors.New("lockout: not a valid attempt key")

// AttemptReaper is the optional half of Store: a store that can delete
// the failures it no longer needs to hold.
//
// It is separate because purging is a capability, not an obligation. A store
// whose rows are swept by a database job, or which keeps every failure for
// audit, implements Store and stops there; PurgeExpired over it reports
// ErrReapUnsupported rather than pretending to have swept. MemoryAttemptStore
// implements it.
//
//go:generate mockgen -source=attempts.go -package=lockout_test -destination=attempts_mock_test.go -typed
type AttemptReaper interface {
	// DeleteExpiredAttempts removes the failures whose retention has ended,
	// those kept until an instant at or before now, whatever identifier they
	// belong to, and reports how many went.
	//
	// Each failure carries its own retention, written with it: the recording
	// policy's window after it (ChargeRule.RetainUntil for a charge, the
	// retainUntil of Store.RecordFailureUntil and Store.RecordFailuresUntil
	// otherwise), or DefaultAttemptRetention for a failure written through the
	// plain RecordFailure or RecordFailures, outside the policy. That is what makes a sweep safe to
	// run at any moment and by any policy: a failure is never removed while
	// the policy that recorded it still counts it, so no sweep can shorten a
	// lockout, not even one run by a policy with a shorter window sharing the
	// store.
	//
	// A zero now is refused with ErrRetainSinceRequired and nothing is
	// deleted.
	DeleteExpiredAttempts(ctx context.Context, now time.Time) (int, error)
}

// FailureStreak is an identifier's consecutive failures: how many there have
// been since it was last cleared, the newest of them, and when it became held.
//
// The zero FailureStreak is an identifier with no consecutive failures.
type FailureStreak struct {
	// Failures is how many failures there have been since the streak was
	// last cleared or restarted.
	Failures int

	// Newest is the instant of the newest failure in the streak.
	Newest time.Time

	// HeldAt is the instant of the failure that brought the streak to the
	// streak limit, and is zero while the streak is not held.
	HeldAt time.Time
}

// Held reports whether the streak has reached a failure-streak limit and is held.
func (s FailureStreak) Held() bool { return !s.HeldAt.IsZero() }

// DefaultAttemptRetention is how long a store keeps a failure written through
// the plain policy.AttemptStore.RecordFailure or
// policy.AttemptPairRecorder.RecordFailures, which carry no retention of their
// own: 24 hours after the failure, the longest default window. Those are the
// writes of a caller outside the lockout policy; the policy itself writes
// every failure with its own window as the retention, through
// Store.RecordFailureUntil, Store.RecordFailuresUntil or Store.ChargeFailures.
//
// It is also the retention the security-state migration back-fills existing
// attempts with, and the column default for writers of a release that
// predates the column.
const DefaultAttemptRetention = 24 * time.Hour

// ChargeRule is what Store.ChargeFailures judges a charge by and records it
// with. The lockout policy builds one per charge from its own configuration;
// a store never interprets the escalation itself.
//
// A caller that builds its own rule, rather than charging through
// Policy.Charge, owns two obligations the store does not check: Since is not
// the zero time, since a window that starts at the zero time counts every
// failure the key ever had, and RetainUntil is after the charge's at, since a
// failure kept until an instant at or before it is removed by the next purge
// while its window still counts it.
type ChargeRule struct {
	// Since is the start of the window the charge is judged on: Admit is given
	// the key's failures recorded strictly after it. It must not be the zero
	// time.
	Since time.Time

	// RetainUntil is stored with every failure the charge writes. A purge
	// (AttemptReaper.DeleteExpiredAttempts) removes the failure once its
	// instant is at or before the purge's now, and never earlier, whichever
	// policy runs the purge. It must be after the charge's at.
	RetainUntil time.Time

	// Admit reports whether a key whose window holds count failures, the
	// newest of them at newest (the zero time when count is zero), may be
	// charged one more. It is pure, and the store calls it while it holds the
	// key's lock, so no other charge of the key is judged in between.
	Admit func(count int, newest time.Time) bool
}

// Charge is the outcome of Store.ChargeFailures: whether the failure was
// admitted and recorded, and, when it was, a reference to exactly the rows the
// charge wrote, which Store.Refund deletes.
//
// The zero Charge is a charge that was not admitted: it wrote nothing, and
// refunding it does nothing. A Charge is a comparable value, safe to copy; a
// copy is the same charge, so a charge Policy.Fail has failed is failed in
// every copy. It is handed back as it was returned: a Charge rebuilt with
// NewCharge from another's Ref is a different charge, which Policy.Fail
// refuses and the in-memory store cannot refund.
//
// A Charge formats, through fmt and log/slog alike, as whether it was admitted
// and nothing else: the identifiers it keeps for Policy.Fail and Refund, and
// the store's reference, are never printed.
type Charge struct {
	// Admitted reports whether the charge recorded a failure.
	Admitted bool

	// ref names the rows the charge wrote, in the store's own terms.
	ref string

	// mem is what MemoryAttemptStore keeps of a charge it took, in place of a
	// reference that would spell out the identifiers.
	mem *memoryCharge

	// life is what Policy.Charge keeps of a charge it admitted, for Fail and
	// Refund, and nil for a charge a store returned to anyone else.
	life *chargeLife
}

// NewCharge returns an admitted charge whose rows ref names. A store calls it
// from ChargeFailures with whatever its Refund needs to find exactly those
// rows again (their identifiers, for a SQL store); the policy never reads it.
// ref should name nothing a log must not hold, such as an identifier.
func NewCharge(ref string) Charge { return Charge{Admitted: true, ref: ref} }

// Ref returns the reference the store gave NewCharge, or the empty string for
// a charge that was not admitted.
func (c Charge) Ref() string { return c.ref }

// String reports whether the charge was admitted, and nothing else.
func (c Charge) String() string {
	if c.Admitted {
		return "lockout.Charge{Admitted:true}"
	}

	return "lockout.Charge{Admitted:false}"
}

// GoString is String, so %#v prints no identifier either.
func (c Charge) GoString() string { return c.String() }

// Format prints String for every verb, quoted for %q, so no verb or flag
// prints the fields String leaves out.
func (c Charge) Format(state fmt.State, verb rune) {
	if verb == 'q' {
		_, _ = fmt.Fprintf(state, "%q", c.String())

		return
	}
	_, _ = state.Write([]byte(c.String()))
}

// stored is the charge as its store returned it, without what the policy
// added, for handing back to the store.
func (c Charge) stored() Charge {
	c.life = nil

	return c
}

// Store is where a lockout policy counts failures: the windowed failure log of
// policy.AttemptStore, plus each identifier's consecutive failures, for a
// policy configured with WithFailureStreakLimit. It is what WithAttemptStore
// takes. The in-memory store and the library's durable stores implement it.
//
// Every Store keeps streaks, even one whose policy sets no failure-streak
// limit: the policy calls the streak methods only when a limit is set, never
// because of the store's type, so a store given to a policy without a limit
// never sees a streak call.
//
// A store must clear the streak, hold included, in Reset, atomically with the
// failures Reset already clears: one transaction for a SQL store. No reader
// may ever see the failure log cleared and the hold kept, or the reverse, so
// that every path that clears an identifier's failures also lifts its hold.
//
// Every string a Store method takes is an attempt key's text
// (policy.AttemptKey.String), matched exactly, as policy.AttemptStore matches
// it: the store attaches no meaning to it. Every instant is the caller's,
// never the store's clock.
//
// An identifier the store cannot hold, such as one with a NUL byte in a
// PostgreSQL text column, is refused by AddStreakFailure with an error whose
// text does not contain the identifier, and reads from FailureStreak as the
// zero FailureStreak with a nil error. The policy denies on a read error, so
// an unstorable identifier must read as no streak rather than fail the read,
// exactly as FailureCount treats it.
//
// The lockout policy always passes a non-zero since that is before the instant
// of the failure, and a limit of at least 2. A store need not validate them,
// and its behaviour outside them is unspecified.
//
// A store whose streak methods do nothing is trusted as it is: under a
// failure-streak limit, such a store never holds anyone. The store
// conformance suite's streak cases catch it.
//
// An implementation is called on the request path, once per failed login, so
// it must be safe for concurrent use. Purging failures is the separate,
// optional AttemptReaper; purging streaks, DeleteExpiredStreaks, is part of
// Store, because a failure-streak limit's retention depends on it.
//
// A store that embeds another Store and overrides the attempt methods of
// policy.AttemptStore inherits AddStreakFailure, FailureStreak and
// DeleteExpiredStreaks, which act on the embedded store's streaks and not the
// override's: a failure-streak limit then holds, or releases, a user by
// records the override never wrote. Such a store overrides the three streak
// methods too, and overrides them as a set, since a streak written through
// one and read through another is read from two places. It overrides
// ChargeFailures and Refund with the failure log as well: the lockout charges
// through them, so an override of RecordFailure alone is skipped by every
// charged login.
type Store interface {
	policy.AttemptStore

	// AddStreakFailure adds one failure at at to key's streak, in one
	// atomic write, and returns the streak after it.
	//
	// A streak that is not held and whose newest failure is at or before since
	// restarts: the cutoff is inclusive, so a newest failure exactly at since
	// is inactive. A restarted streak is {Failures: 1, Newest: at}. The write
	// that brings the count to limit or above, on a streak not yet held, sets
	// HeldAt to at and reports setHold true; no later write moves HeldAt, and
	// no other write reports setHold. A limit lowered below a streak's count is
	// therefore reached by that streak's next write.
	//
	// On a streak that continues, Newest never moves backwards: an at earlier
	// than the stored newest failure still counts, but leaves Newest where it
	// is. The restart is judged against the stored newest failure, never
	// against at.
	//
	// The caller passes a non-zero since that is before at, and a limit of at
	// least 2. A store need not validate them, and its behaviour outside them
	// is unspecified.
	//
	// An identifier the store cannot hold is refused with an error whose text
	// does not contain it.
	//
	// The streak is kept until retainUntil, or until the retention an earlier
	// add gave it when that is later: an add never shortens a streak's
	// retention. A held streak is kept whatever its retention.
	AddStreakFailure(
		ctx context.Context, key string, at, since time.Time, limit int, retainUntil time.Time,
	) (streak FailureStreak, setHold bool, err error)

	// FailureStreak reads key's streak. One that is not held and whose
	// newest failure is at or before since reads as the zero FailureStreak.
	// An identifier with no streak reads as the zero FailureStreak, and is
	// not an error. So is an identifier the store cannot hold: it reads as the
	// zero FailureStreak with a nil error.
	//
	// The caller passes a non-zero since. A store need not validate it, and its
	// behaviour for a zero since is unspecified.
	//
	// The policy trusts this read and AddStreakFailure to hold a cap on
	// consecutive failures. A store whose FailureStreak always reads the zero
	// streak, or whose AddStreakFailure records nothing, never reaches the cap
	// and never holds an identifier, with no error to show for it. The
	// "advances by one per add" case of RunFailureStreakSuite, in package
	// storetest, fails on such a store.
	FailureStreak(ctx context.Context, key string, since time.Time) (FailureStreak, error)

	// DeleteExpiredStreaks removes every streak that is not held and whose
	// retention (AddStreakFailure's retainUntil) has ended, at or before now,
	// and reports how many went. A held streak is never removed, whatever its
	// retention.
	//
	// A zero now is refused with ErrRetainSinceRequired and nothing is
	// deleted.
	DeleteExpiredStreaks(ctx context.Context, now time.Time) (int, error)

	// RecordFailures records one failed attempt under each of two attempt
	// keys at the instant at, in one store call: key, the key the lockout
	// judges, and typed, the identifier as it was typed, which the automation
	// challenge reads. Each is recorded exactly as RecordFailure records it,
	// in the failure log only: neither streak is touched, since the policy
	// advances key's streak itself through AddStreakFailure. When key and
	// typed are the same string, byte for byte, one failure is recorded.
	//
	// It exists so a login that resolved to an account and one that resolved
	// to none make the same store calls: one pair write, with an unknown
	// identifier passing its key as both arguments. Under a cap the policy
	// also advances the key's streak, and observers and sinks read the
	// window, the same for both. Two writes for a known account against one
	// for an unknown identifier would be a timing difference telling which
	// identifiers are accounts. A SQL store runs it as one statement, the
	// in-memory store in one critical section.
	//
	// key's failure is recorded whenever key can be stored; typed's is best
	// effort. When typed cannot be written (text the store cannot hold, or no
	// room for it in a full in-memory store), key's failure is recorded alone
	// and the error is ErrTypedRecordNotStored, wrapping the reason, so
	// errors.Is matches both. A store with no reason to give may return
	// ErrTypedRecordNotStored itself, and a store may return its own type
	// that matches it through an Is method. The lockout's view accepts every
	// such shape and gives the drop a node of its own, with the sentinel as a
	// direct child, so what the store joined to the sentinel is read as part
	// of the drop's reason. Nothing is written only when key itself cannot
	// be: text the store cannot hold, or no room for it (ErrAttemptStoreFull),
	// and then the error is not ErrTypedRecordNotStored. Every error's text
	// contains neither argument. The judged key is never dropped for the typed
	// record's sake: an all-or-nothing pair would let an attacker who filled
	// the store keep an account from locking by typing a new spelling of its
	// identifier on every guess.
	//
	// A wrapper that embeds a Store and overrides RecordFailure, to count,
	// filter or inject faults, must override RecordFailures,
	// RecordFailureUntil and RecordFailuresUntil too: otherwise those writes
	// are promoted from the inner store and skip the wrapper. The lockout
	// policy writes only through the Until forms and ChargeFailures.
	//
	// RecordFailures keeps each failure for DefaultAttemptRetention.
	RecordFailures(ctx context.Context, key, typed string, at time.Time) error

	// RecordFailureUntil records one failed attempt under key at the instant
	// at, as RecordFailure does, and keeps it until retainUntil: a purge
	// (AttemptReaper.DeleteExpiredAttempts) removes it once retainUntil is at
	// or before the purge's now, and never earlier. RecordFailure is this
	// method with a retainUntil of at plus DefaultAttemptRetention.
	//
	// It is how the lockout policy writes a failure, with retainUntil at
	// plus its window, so that a purge removes the failure as soon as the
	// policy that recorded it no longer counts it, and never while it still
	// does. It joins a transaction the caller attached to ctx, as
	// RecordFailure does.
	//
	// The caller passes a retainUntil after at. A store need not validate it,
	// and does not refuse a zero or past retainUntil: the failure is
	// recorded and counted, and the next purge removes it. The policy always
	// passes at plus a positive window.
	RecordFailureUntil(ctx context.Context, key string, at, retainUntil time.Time) error

	// RecordFailuresUntil records one failure under key and one under typed
	// at at, exactly as RecordFailures records them, one when the two are the
	// same string, and keeps each until retainUntil, as RecordFailureUntil
	// keeps its one. typed is best effort, with ErrTypedRecordNotStored, as
	// for RecordFailures. It joins a transaction the caller attached to ctx.
	//
	// The caller passes a retainUntil after at, under the same terms as
	// RecordFailureUntil.
	RecordFailuresUntil(ctx context.Context, key, typed string, at, retainUntil time.Time) error

	// ChargeFailures records one failure under key and one under typed at at,
	// as RecordFailures records them, but only when rule.Admit admits the
	// charge; otherwise it records nothing and returns the zero Charge with a
	// nil error.
	//
	// Admit is given key's failures recorded strictly after rule.Since, and
	// the newest of them, as the store holds them: the newest is the stored
	// one, never at, so a caller whose clock lags another replica's is judged
	// on the failure that replica recorded. The count, the call to Admit and
	// the write are one atomic step, serialised per key across every store
	// instance over the same data: a mutex for an in-memory store, a per-key
	// lock held for the transaction in a SQL store. Of any number of charges
	// racing for one key, each is judged on the count the previous one left.
	// A SQL store charges in a transaction of its own, ignoring one the
	// caller attached, so its lock is never held for longer than the charge.
	// Called inside a caller's transaction, it therefore takes a second
	// connection from the pool while the caller's is held: over a pool of one
	// connection it waits for a connection until ctx ends, and fails then.
	// A caller that charges inside its own transaction sizes its pool for it.
	//
	// Every failure it writes is kept until rule.RetainUntil. The admitted
	// Charge names exactly the rows it wrote, for Refund.
	//
	// typed is best effort, as for RecordFailures: when it cannot be written,
	// key's failure is recorded alone and charged, and the error is
	// ErrTypedRecordNotStored alongside an admitted Charge. When key and typed
	// are the same string, one failure is recorded.
	//
	// A rule with no Admit is refused with an error, and nothing is written.
	// A store that cannot answer returns its error, and nothing is written;
	// the lockout policy then denies the attempt.
	ChargeFailures(ctx context.Context, key, typed string, at time.Time, rule ChargeRule) (Charge, error)

	// Refund deletes exactly the rows an admitted Charge wrote, and nothing
	// else. Refunding a charge that was not admitted, a charge already
	// refunded, or one whose rows a Reset or a purge has removed, deletes
	// nothing and is not an error. A charge whose reference the store cannot
	// read is refused with an error, and nothing is deleted.
	Refund(ctx context.Context, charge Charge) error
}

// defaultAttemptStoreCapacity is how many identifiers MemoryAttemptStore holds
// unless WithAttemptStoreMaxIdentifiers replaces it.
const defaultAttemptStoreCapacity = 100_000

// maxPlainIdentifierLen is the longest identifier MemoryAttemptStore keeps as
// given. A longer one is kept by its SHA-256 digest, so the bytes an attacker
// can make the store hold per identifier are bounded, whatever they submit.
const maxPlainIdentifierLen = 256

// fullSweepInterval is the most often a full store sweeps again to make room.
// A full store is swept on demand rather than once per retention, so it frees
// space as soon as failures age out; the interval keeps that sweep from being
// something an attacker can make run on every request.
const fullSweepInterval = time.Minute

// compactMinIdentifiers is the high-water mark below which the store's map is
// never replaced: below it, the buckets a sweep leaves behind are not worth a
// copy.
const compactMinIdentifiers = 1024

// attemptKey is how MemoryAttemptStore holds an identifier: as given when it
// is at most maxPlainIdentifierLen bytes, and by digest otherwise. The flag
// keeps the two apart, so no identifier as given can collide with another's
// digest.
type attemptKey struct {
	id       string
	digested bool
}

// keyFor returns the key username is held under.
func keyFor(username string) attemptKey {
	if len(username) <= maxPlainIdentifierLen {
		return attemptKey{id: username}
	}
	sum := sha256.Sum256([]byte(username))

	return attemptKey{id: string(sum[:]), digested: true}
}

// failureRow is one failure MemoryAttemptStore holds: when it happened, until
// when it is kept, and the charge that wrote it, zero for a failure recorded
// without a charge.
type failureRow struct {
	at          time.Time
	retainUntil time.Time
	charge      uint64
}

// attemptEntry is everything MemoryAttemptStore holds for one identifier.
type attemptEntry struct {
	failures []failureRow
	streak   FailureStreak

	// streakRetainUntil is how long the streak is kept, the latest any add
	// asked for.
	streakRetainUntil time.Time
}

// empty reports whether the entry holds nothing the policy needs: no failure
// and no streak.
func (e *attemptEntry) empty() bool {
	return len(e.failures) == 0 && e.streak.Failures == 0 && !e.streak.Held()
}

// MemoryAttemptOption configures a MemoryAttemptStore.
type MemoryAttemptOption func(*MemoryAttemptStore)

// WithAttemptStoreMaxIdentifiers replaces how many identifiers the store holds at
// once. The default is 100,000.
//
// A maximum of zero or less holds nothing, so every login would be refused;
// it is a wiring mistake, and NewMemoryAttemptStore refuses it with an error
// wrapping policy.ErrConfig.
func WithAttemptStoreMaxIdentifiers(maxIdentifiers int) MemoryAttemptOption {
	return func(s *MemoryAttemptStore) { s.capacity = maxIdentifiers }
}

// MemoryAttemptStore keeps failed attempts in process memory. It is the
// default store and it is safe for concurrent use.
//
// It stays bounded. A lockout policy built over it tells it the longest it
// needs a failure kept: the window, or the failure-streak retention (WithFailureStreakLimit)
// when that is longer. The store then forgets what is older than that as it is
// written to: each write drops the written identifier's expired failures, and
// once per retention a write sweeps every identifier. A hold is never
// forgotten before it lifts. A store shared by several policies keeps what the
// longest-retaining of them needs. A store no policy has been built over does
// not know how long a failure matters, and forgets nothing by age.
//
// It holds at most 100,000 identifiers (WithAttemptStoreMaxIdentifiers). An
// identifier longer than 256 bytes is held by its SHA-256 digest, so a long
// one costs no more than a short one. When the store is full and a sweep frees
// nothing, a failure for an identifier it does not hold is refused with
// ErrAttemptStoreFull, and so is counting that identifier's failures, so the
// lockout policy denies its login. That is the trade-off: a flood of distinct
// identifiers can stop new identifiers from logging in on this replica until
// the flood's failures age out, rather than let any of them guess uncounted.
// Identifiers the store already holds are counted and judged as before, and
// so is a login's account key when only the identifier as typed has no room
// (RecordFailures drops that record, with ErrTypedRecordNotStored).
// Forgetting counts to make room was rejected, because a way to make the store
// forget is a way to disarm lockout.
//
// Its other limits are stated rather than worked around:
//
//   - It is per replica. Two processes behind a load balancer count their own
//     failures, so an attacker spread across replicas needs the threshold on
//     each of them before any one locks the account.
//   - It does not survive a restart. A deploy clears every count, and every
//     account locked at that moment is unlocked.
//   - Holds never age out. Under a failure-streak limit (WithFailureStreakLimit)
//     an identifier held by it stays in the store until its failures are
//     cleared, by Reset or a password change, whatever the retention, because
//     forgetting a hold would lift it. Held identifiers count against the
//     maximum like any other, so enough of them, which anyone who knows or
//     invents usernames can cause, fill the store: from then on every new
//     identifier is refused with ErrAttemptStoreFull, and its login denied,
//     until a hold is cleared or the process restarts. A durable store
//     (WithAttemptStore), which holds as many identifiers as its database
//     does, is the override.
//
// A lockout policy tells the store its retention only when the store passed to
// WithAttemptStore is a *MemoryAttemptStore itself. A consumer type that wraps
// one never learns the retention, so it never sweeps, and once full it refuses
// every new identifier until it is reset. Build such a wrapper over a store the
// consumer sweeps itself, or pass the inner *MemoryAttemptStore to the policy
// and have the wrapper forward to it.
//
// A deployment that needs any of those, or a number of identifiers a single process cannot
// hold, supplies its own store through WithAttemptStore: a durable or shared
// store is the override for the full-store trade-off.
type MemoryAttemptStore struct {
	mu       sync.Mutex
	entries  map[attemptKey]*attemptEntry
	capacity int

	// retention is how long a failure matters to the longest-retaining policy
	// built over the store, and zero while no policy has been. clk is the
	// first such policy's clock, used to sweep a full store on a read, which
	// carries no instant of its own.
	retention time.Duration
	clk       clock.Clock

	// sweptAt paces the regular sweep, once per retention; fullSweptAt paces
	// the sweep a full store runs to make room, once per fullSweepInterval.
	sweptAt, fullSweptAt time.Time

	// highWater is the most identifiers held since the map was last replaced,
	// which tells a map emptied by a sweep from one that was always small.
	highWater int
}

// NewMemoryAttemptStore returns the default attempt store, holding nothing,
// with a maximum of 100,000 identifiers unless WithAttemptStoreMaxIdentifiers
// replaces it. It refuses a maximum of zero or less with an error wrapping
// policy.ErrConfig, and returns no store.
func NewMemoryAttemptStore(opts ...MemoryAttemptOption) (*MemoryAttemptStore, error) {
	s := &MemoryAttemptStore{
		entries:  make(map[attemptKey]*attemptEntry),
		capacity: defaultAttemptStoreCapacity,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.capacity <= 0 {
		return nil, fmt.Errorf("%w: WithAttemptStoreMaxIdentifiers must be positive, got %d: "+
			"a store that holds nothing refuses every login", policy.ErrConfig, s.capacity)
	}

	return s, nil
}

// retainFor tells the store a policy built over it needs failures kept for
// retention, judged by clk. The store keeps the longest retention it has been
// told, so no policy sharing it loses a failure it still counts.
func (s *MemoryAttemptStore) retainFor(retention time.Duration, clk clock.Clock) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.retention = max(s.retention, retention)
	if s.clk == nil {
		s.clk = clk
	}
}

// entryForWriteLocked returns key's entry, creating it if there is room, after
// the sweep the write at now is due.
func (s *MemoryAttemptStore) entryForWriteLocked(key attemptKey, now time.Time) (*attemptEntry, error) {
	s.sweepLocked(now)

	if e, ok := s.entries[key]; ok {
		return e, nil
	}
	if !s.roomLocked(now) {
		return nil, ErrAttemptStoreFull
	}

	e := &attemptEntry{}
	s.entries[key] = e
	s.highWater = max(s.highWater, len(s.entries))

	return e, nil
}

// roomLocked reports whether the store can take one more identifier, sweeping
// a full store first when that sweep is due.
func (s *MemoryAttemptStore) roomLocked(now time.Time) bool { return s.roomForLocked(now, 1) }

// roomForLocked reports whether the store can take n more identifiers,
// sweeping a store without that room first when the sweep is due.
func (s *MemoryAttemptStore) roomForLocked(now time.Time, n int) bool {
	if len(s.entries)+n <= s.capacity {
		return true
	}
	if s.retention <= 0 {
		return false
	}

	// A clock stepped backwards would otherwise stop the sweep until it caught
	// up; re-arming from now resumes it one interval later.
	if now.Before(s.fullSweptAt) {
		s.fullSweptAt = now
	}
	if s.fullSweptAt.IsZero() || now.Sub(s.fullSweptAt) >= min(fullSweepInterval, s.retention) {
		s.pruneLocked(now)
		s.fullSweptAt = now
	}

	return len(s.entries)+n <= s.capacity
}

// sweepLocked sweeps the store at most once per retention, from the writes
// themselves, so there is no goroutine to start, stop or leak, and an attacker
// cannot make it run more often by sending more requests.
func (s *MemoryAttemptStore) sweepLocked(now time.Time) {
	if s.retention <= 0 {
		return
	}
	if now.Before(s.sweptAt) {
		s.sweptAt = now

		return
	}
	if !s.sweptAt.IsZero() && now.Sub(s.sweptAt) < s.retention {
		return
	}

	s.pruneLocked(now)
	s.sweptAt = now
}

// pruneLocked forgets, for every identifier, the failures recorded strictly
// before now minus the retention, and the identifiers left with nothing the
// policy needs. A streak whose newest failure is that old is inactive and goes
// too; a held one never does.
func (s *MemoryAttemptStore) pruneLocked(now time.Time) {
	cutoff := now.Add(-s.retention)
	for key, e := range s.entries {
		e.failures = dropBefore(e.failures, cutoff)
		if !e.streak.Held() && !e.streak.Newest.After(cutoff) {
			e.streak, e.streakRetainUntil = FailureStreak{}, time.Time{}
		}
		if e.empty() {
			delete(s.entries, key)
		}
	}
	s.compactLocked()
}

// compactLocked replaces the map once a sweep has left it under a quarter of
// its high-water mark. Go maps keep their buckets after their entries are
// deleted, so without it a flood's memory would stay held after its
// identifiers had gone.
func (s *MemoryAttemptStore) compactLocked() {
	n := len(s.entries)
	if s.highWater < compactMinIdentifiers || 4*n >= s.highWater {
		return
	}

	fresh := make(map[attemptKey]*attemptEntry, n)
	maps.Copy(fresh, s.entries)
	s.entries, s.highWater = fresh, n
}

// dropBefore removes, in place, the failures recorded strictly before cutoff,
// and returns the ones kept.
func dropBefore(rows []failureRow, cutoff time.Time) []failureRow {
	return dropWhere(rows, func(r failureRow) bool { return r.at.Before(cutoff) })
}

// dropWhere removes, in place, the failures drop reports, and returns the ones
// kept.
func dropWhere(rows []failureRow, drop func(failureRow) bool) []failureRow {
	kept := rows[:0]
	for _, r := range rows {
		if !drop(r) {
			kept = append(kept, r)
		}
	}
	clear(rows[len(kept):])

	return kept
}

// RecordFailure records one failed attempt for key at the instant at.
//
// The instant is the caller's, not the store's: the policy counting the window
// and the store holding the failures must agree about when it happened, and
// only the caller knows which clock the deployment judges time by.
//
// A full store refuses an identifier it does not hold with
// ErrAttemptStoreFull; see MemoryAttemptStore.
//
// The failure is kept for DefaultAttemptRetention, as RecordFailureUntil with
// that retention would keep it.
func (s *MemoryAttemptStore) RecordFailure(ctx context.Context, key string, at time.Time) error {
	return s.RecordFailureUntil(ctx, key, at, at.Add(DefaultAttemptRetention))
}

// RecordFailureUntil records one failed attempt for key at the instant at,
// kept until retainUntil, as RecordFailure records it. A zero or past
// retainUntil is not refused: the failure counts until the next purge. Once a
// policy has been built over the store, the store's clamp decides what a
// purge removes instead; see DeleteExpiredAttempts.
func (s *MemoryAttemptStore) RecordFailureUntil(_ context.Context, key string, at, retainUntil time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(at)

	k := keyFor(key)
	if _, ok := s.entries[k]; !ok && !s.roomForLocked(at, 1) {
		return ErrAttemptStoreFull
	}
	s.appendFailureLocked(k, failureRow{at: at, retainUntil: retainUntil})

	return nil
}

// appendFailureLocked appends a failure at at to key's entry, creating the
// entry when the store does not hold it, and drops the entry's failures older
// than the retention. The caller holds s.mu and has made room for a new entry.
func (s *MemoryAttemptStore) appendFailureLocked(key attemptKey, row failureRow) {
	e, ok := s.entries[key]
	if !ok {
		e = &attemptEntry{}
		s.entries[key] = e
		s.highWater = max(s.highWater, len(s.entries))
	}
	if s.retention > 0 {
		e.failures = dropBefore(e.failures, row.at.Add(-s.retention))
	}
	e.failures = append(e.failures, row)
}

// Reset clears key's recorded failures and its consecutive-failure
// streak, hold included, and is not an error for an identifier that has
// neither.
func (s *MemoryAttemptStore) Reset(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.entries, keyFor(key))

	return nil
}

// FailureCount reports how many of key's failures were recorded strictly
// after since.
//
// Nothing the store holds leaves it: the count is a number, and the instants
// it was computed from stay behind the lock, so a caller cannot reach into the
// record of what an account has been locked for.
//
// A full store that does not hold key, and cannot make room for it,
// answers ErrAttemptStoreFull rather than zero: the failure that login would
// go on to record could not be counted, so it must not be let through to make
// it.
func (s *MemoryAttemptStore) FailureCount(_ context.Context, key string, since time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[keyFor(key)]
	if !ok {
		if s.fullLocked() {
			return 0, ErrAttemptStoreFull
		}

		return 0, nil
	}

	count, _ := windowOf(e, since)

	return count, nil
}

// fullLocked reports whether the store has no room for one more identifier,
// sweeping it first, by the owning policy's clock, when that sweep is due.
func (s *MemoryAttemptStore) fullLocked() bool {
	if len(s.entries) < s.capacity {
		return false
	}
	if s.clk == nil {
		return true
	}

	return !s.roomLocked(s.clk.Now())
}

var _ policy.AttemptStore = (*MemoryAttemptStore)(nil)

// clampFloorLocked returns the store clock's now minus the longest retention
// any policy built over the store has asked for, before which nothing a purge
// removes may have happened, and whether there is such a floor: without a
// retention, which no policy has set yet, or without a clock, there is none.
// The caller holds s.mu.
func (s *MemoryAttemptStore) clampFloorLocked() (time.Time, bool) {
	if s.retention <= 0 || s.clk == nil {
		return time.Time{}, false
	}

	return s.clk.Now().Add(-s.retention), true
}

// DeleteExpiredAttempts removes the failures whose retention has ended, at or
// before now, whatever identifier they belong to, and reports how many went.
// An identifier left with no failures and no streak is forgotten. A zero now
// is refused with ErrRetainSinceRequired and nothing is deleted.
//
// Once a policy has been built over the store, the store keeps its clamp
// instead: it knows the longest retention any policy over it needs, and a
// failure is removed exactly when it happened strictly before the store's now
// minus that retention, whatever retention it was written with. A store
// shared by policies with different windows so keeps what the
// longest-retaining of them still counts, whichever policy purges, and no
// longer than any of them counts it. A store no policy has been built over
// removes by each failure's own retention.
func (s *MemoryAttemptStore) DeleteExpiredAttempts(_ context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		return 0, ErrRetainSinceRequired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	floor, clamped := s.clampFloorLocked()

	var n int
	for key, e := range s.entries {
		before := len(e.failures)
		e.failures = dropWhere(e.failures, func(r failureRow) bool {
			if clamped {
				return r.at.Before(floor)
			}

			return !r.retainUntil.After(now)
		})
		n += before - len(e.failures)
		if e.empty() {
			delete(s.entries, key)
		}
	}
	s.compactLocked()

	return n, nil
}

var _ AttemptReaper = (*MemoryAttemptStore)(nil)

// AddStreakFailure adds one failure at at to key's streak and returns
// the streak after it, under the store's lock, so concurrent adds each see the
// previous one's result. It follows Store's contract: an inactive
// streak that is not held restarts at one with Newest at at, the add that
// brings the count to limit or above sets the hold and is the only one to
// report it, and on a continuing streak Newest never moves backwards.
//
// It holds any identifier, long ones by digest, but a full store refuses one
// it does not hold with ErrAttemptStoreFull; see MemoryAttemptStore.
func (s *MemoryAttemptStore) AddStreakFailure(
	_ context.Context, key string, at, since time.Time, limit int, retainUntil time.Time,
) (FailureStreak, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, err := s.entryForWriteLocked(keyFor(key), at)
	if err != nil {
		return FailureStreak{}, false, err
	}

	cur := e.streak
	if !cur.Held() && !cur.Newest.After(since) {
		cur = FailureStreak{}
	}
	cur.Failures++
	if at.After(cur.Newest) {
		cur.Newest = at
	}
	setHold := false
	if !cur.Held() && cur.Failures >= limit {
		cur.HeldAt, setHold = at, true
	}
	e.streak = cur
	if retainUntil.After(e.streakRetainUntil) {
		e.streakRetainUntil = retainUntil
	}

	return cur, setHold, nil
}

// FailureStreak reads key's streak. One that is not held and whose
// newest failure is at or before since reads as the zero FailureStreak, as
// does an identifier with no streak.
func (s *MemoryAttemptStore) FailureStreak(_ context.Context, key string, since time.Time) (FailureStreak, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[keyFor(key)]
	if !ok {
		return FailureStreak{}, nil
	}
	cur := e.streak
	if !cur.Held() && !cur.Newest.After(since) {
		return FailureStreak{}, nil
	}

	return cur, nil
}

// DeleteExpiredStreaks removes every streak that is not held and whose
// retention has ended, at or before now, and reports how many went. A held
// streak is kept whatever its retention. A zero now is refused with
// ErrRetainSinceRequired and nothing is deleted.
//
// Once a policy has been built over the store, the clamp DeleteExpiredAttempts
// keeps decides instead: a streak not held goes exactly when its newest
// failure is strictly before the store's now minus the longest retention any
// policy built over it has asked for, so a policy with a shorter
// failure-streak retention cannot drop a count another policy on the same
// store still holds.
func (s *MemoryAttemptStore) DeleteExpiredStreaks(_ context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		return 0, ErrRetainSinceRequired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	floor, clamped := s.clampFloorLocked()

	var n int
	for key, e := range s.entries {
		if e.streak.Failures == 0 || e.streak.Held() {
			continue
		}
		if clamped && !e.streak.Newest.Before(floor) || !clamped && e.streakRetainUntil.After(now) {
			continue
		}
		e.streak, e.streakRetainUntil = FailureStreak{}, time.Time{}
		n++
		if e.empty() {
			delete(s.entries, key)
		}
	}
	s.compactLocked()

	return n, nil
}

// RecordFailures records one failure under key and one under typed at at, in
// one critical section, as RecordFailure records each: in the failure log, and
// in neither streak. When key and typed are the same string it records one.
//
// The key the lockout judges is recorded whenever the store holds it or has
// room for it. The identifier as typed is best effort: when the store is full
// and does not hold it, key is recorded alone and the error is
// ErrTypedRecordNotStored wrapping ErrAttemptStoreFull. Only when there is no
// room for key itself is nothing recorded, with ErrAttemptStoreFull, even if
// the store holds typed. See MemoryAttemptStore.
//
// Each failure is kept for DefaultAttemptRetention, as RecordFailuresUntil
// with that retention would keep it.
func (s *MemoryAttemptStore) RecordFailures(ctx context.Context, key, typed string, at time.Time) error {
	return s.RecordFailuresUntil(ctx, key, typed, at, at.Add(DefaultAttemptRetention))
}

// RecordFailuresUntil records one failure under key and one under typed at
// at, each kept until retainUntil, as RecordFailures records them, under the
// terms RecordFailureUntil states for retainUntil.
func (s *MemoryAttemptStore) RecordFailuresUntil(_ context.Context, key, typed string, at, retainUntil time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(at)

	k := keyFor(key)
	if _, ok := s.entries[k]; !ok && !s.roomForLocked(at, 1) {
		return ErrAttemptStoreFull
	}
	row := failureRow{at: at, retainUntil: retainUntil}
	s.appendFailureLocked(k, row)

	// The room for typed is judged after key is written, so the full sweep a
	// full store may run here cannot forget key: its failure at at is inside
	// the retention.
	tk := keyFor(typed)
	if tk == k {
		return nil
	}
	if _, ok := s.entries[tk]; !ok && !s.roomForLocked(at, 1) {
		return fmt.Errorf("%w: %w", ErrTypedRecordNotStored, ErrAttemptStoreFull)
	}
	s.appendFailureLocked(tk, row)

	return nil
}

// The in-memory store is a lockout Store and, through its plain writes, still
// a policy.AttemptPairRecorder (and a policy.AttemptStore, asserted above), so
// it can be handed to the HTTP chain directly.
var (
	_ Store                      = (*MemoryAttemptStore)(nil)
	_ policy.AttemptPairRecorder = (*MemoryAttemptStore)(nil)
)

// windowOf reports how many of e's failures were recorded strictly after
// since, and the newest of them, the zero time when there are none.
func windowOf(e *attemptEntry, since time.Time) (int, time.Time) {
	var (
		count  int
		newest time.Time
	)
	for _, r := range e.failures {
		if !r.at.After(since) {
			continue
		}
		count++
		if r.at.After(newest) {
			newest = r.at
		}
	}

	return count, newest
}

// chargeSeq numbers the charges of every MemoryAttemptStore in the process, so
// a charge's reference names its rows in this store and in no other.
var chargeSeq atomic.Uint64

// errChargeRuleNoAdmit is the refusal of a ChargeRule with no Admit.
var errChargeRuleNoAdmit = errors.New("lockout: a charge rule without Admit cannot judge a charge")

// errChargeRefUnreadable is the refusal of a charge this store did not take:
// one another store took, one rebuilt with NewCharge, or one with no
// reference. Its text names nothing the charge holds.
var errChargeRefUnreadable = errors.New("lockout: the charge was not taken by this in-memory attempt store")

// memoryCharge is what MemoryAttemptStore keeps of a charge it took: the
// store, so another store's charge is refused, the charge's number, which
// marks its rows, and the keys it wrote them under. It travels with the Charge
// instead of in a table of the store's, so the store holds nothing for a
// charge once its caller lets it go, and it never reaches the reference, so
// no identifier is ever printed with it.
type memoryCharge struct {
	store      *MemoryAttemptStore
	id         uint64
	key, typed attemptKey
}

// ChargeFailures records one failure under key and one under typed at at,
// each kept until rule.RetainUntil, when rule.Admit admits it for key's
// failures after rule.Since, in one critical section under the store's lock,
// as Store's contract describes. When key and typed are the same string it
// records one.
//
// Room is judged as RecordFailures judges it: a full store that does not hold
// key refuses the charge with ErrAttemptStoreFull, and one that has no room
// for typed charges key alone, with ErrTypedRecordNotStored wrapping
// ErrAttemptStoreFull alongside the admitted Charge.
func (s *MemoryAttemptStore) ChargeFailures(
	_ context.Context, key, typed string, at time.Time, rule ChargeRule,
) (Charge, error) {
	if rule.Admit == nil {
		return Charge{}, errChargeRuleNoAdmit
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(at)

	k := keyFor(key)
	e, ok := s.entries[k]
	if !ok && !s.roomForLocked(at, 1) {
		return Charge{}, ErrAttemptStoreFull
	}
	var (
		count  int
		newest time.Time
	)
	if e != nil {
		count, newest = windowOf(e, rule.Since)
	}
	if !rule.Admit(count, newest) {
		return Charge{}, nil
	}

	id := chargeSeq.Add(1)
	mem := &memoryCharge{store: s, id: id, key: k, typed: k}
	c := NewCharge("memory:" + strconv.FormatUint(id, 10))
	c.mem = mem
	row := failureRow{at: at, retainUntil: rule.RetainUntil, charge: id}
	s.appendFailureLocked(k, row)

	tk := keyFor(typed)
	if tk == k {
		return c, nil
	}
	if _, ok := s.entries[tk]; !ok && !s.roomForLocked(at, 1) {
		return c, fmt.Errorf("%w: %w", ErrTypedRecordNotStored, ErrAttemptStoreFull)
	}
	s.appendFailureLocked(tk, row)
	mem.typed = tk

	return c, nil
}

// Refund deletes exactly the failures charge wrote, under its key and its typed
// identifier, and forgets an identifier left with nothing. A charge that was
// not admitted, or whose failures are already gone, deletes nothing. A charge
// this store did not take, another store's or one rebuilt with NewCharge, is
// refused with an error, and nothing is deleted.
func (s *MemoryAttemptStore) Refund(_ context.Context, charge Charge) error {
	if !charge.Admitted {
		return nil
	}
	m := charge.mem
	if m == nil || m.store != s {
		return errChargeRefUnreadable
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, k := range []attemptKey{m.key, m.typed} {
		e, held := s.entries[k]
		if !held {
			continue
		}
		e.failures = dropWhere(e.failures, func(r failureRow) bool { return r.charge == m.id })
		if e.empty() {
			delete(s.entries, k)
		}
	}

	return nil
}
