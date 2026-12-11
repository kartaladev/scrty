package lockout

import (
	"context"
	"sync"
	"time"
)

// DefaultChargeSettleWait is how long Charge waits, by default, for this
// process's unsettled charges of an identifier to settle before it gives up on
// a refused charge (WithChargeSettleWait): the password provider's default
// verification-slot wait, so a login waits no longer here than it may already
// wait for a slot.
const DefaultChargeSettleWait = 2 * time.Second

// settleWaits tracks, per identifier, the charges this process has in
// flight and has not yet settled, and wakes the charges waiting on them
// (WithChargeSettleWait).
//
// A charge counts from before its store call until it settles: while the
// store judges it (in flight), and once admitted until Fail or Refund settles
// it (pending). Counting it only once Charge has recorded the store's answer
// would leave a window in which its failure already counts in the store but
// nothing of this process's is pending, and a charge refused in that window
// would give up at once, for a charge about to be given back.
//
// A refused caller waits only for the charges in flight when it was refused
// (its horizon), never for ones that started after its store read, which that
// read cannot have counted: so a stream of charges the store refuses, as a
// flood of guesses at a locked identifier is, cannot keep a caller waiting
// for its bound, and a genuine lock is refused as soon as the charges that
// could have counted have ended.
//
// An identifier has an entry while it has charges in flight or pending, or a
// Charge or Evaluate in progress (a watcher). Each settlement advances the
// entry's generation, and closes and replaces its changed channel, which the
// end of a refused charge also does when it was the oldest in flight and
// nothing is pending: a waiter retries after a settlement, and gives up once
// nothing within its horizon is left that could settle. No goroutine is ever
// left blocked on the channel. Keeping the entry while it is watched means a
// watcher always sees a settlement that lands during its attempt, even the
// one that leaves nothing pending. The entry goes when it has none of these,
// so the map holds only identifiers with a login in flight. A charge never
// settled (a caller that never calls Fail or Refund) keeps its identifier's
// entry, and makes later refused charges of that identifier wait out their
// bound.
type settleWaits struct {
	mu sync.Mutex
	m  map[string]*settleEntry
}

type settleEntry struct {
	pending, watchers int

	// inflight holds the sequence numbers of the charges in their store
	// call, numbered from one by last.
	inflight map[uint64]struct{}
	last     uint64

	// gen counts the settlements of the identifier's charges, and changed is
	// closed, and replaced, at each one and when a refused charge ends a
	// waiter's wait.
	gen     uint64
	changed chan struct{}
}

// entry is key's entry, created when absent. The caller holds mu.
func (w *settleWaits) entry(key string) *settleEntry {
	if w.m == nil {
		w.m = make(map[string]*settleEntry)
	}

	e := w.m[key]
	if e == nil {
		e = &settleEntry{changed: make(chan struct{})}
		w.m[key] = e
	}

	return e
}

// wake closes and replaces e's changed channel, waking every waiter on it.
// The caller holds mu.
func (e *settleEntry) wake() {
	close(e.changed)
	e.changed = make(chan struct{})
}

// inflightBefore reports whether a charge numbered below horizon is in its
// store call. The caller holds mu.
func (e *settleEntry) inflightBefore(horizon uint64) bool {
	for seq := range e.inflight {
		if seq < horizon {
			return true
		}
	}

	return false
}

// release drops key's entry once nothing is in flight, pends on or watches
// it. The caller holds mu.
func (w *settleWaits) release(key string, e *settleEntry) {
	if len(e.inflight) == 0 && e.pending <= 0 && e.watchers <= 0 {
		delete(w.m, key)
	}
}

// enter registers a watcher of key, and leave drops it.
func (w *settleWaits) enter(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.entry(key).watchers++
}

func (w *settleWaits) leave(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	e := w.m[key]
	if e == nil {
		return
	}

	e.watchers--
	w.release(key, e)
}

// settlement is what watch saw of an identifier.
type settlement struct {
	// changed is closed at the identifier's next settlement, or when a
	// refused charge ends, and gen is its settlement generation.
	changed <-chan struct{}
	gen     uint64

	// horizon is the horizon watch judged busy by: the one it was given, or,
	// given zero, one past the last charge that has started.
	horizon uint64

	// busy is whether a charge is pending, or in flight below horizon: one
	// that may yet settle.
	busy bool
}

// watch reports key's settlement state, judged against horizon, or, when
// horizon is zero, against every charge started so far. It is the zero
// settlement for a key with no entry.
func (w *settleWaits) watch(key string, horizon uint64) settlement {
	w.mu.Lock()
	defer w.mu.Unlock()

	e := w.m[key]
	if e == nil {
		return settlement{}
	}

	if horizon == 0 {
		horizon = e.last + 1
	}

	return settlement{
		changed: e.changed,
		gen:     e.gen,
		horizon: horizon,
		busy:    e.pending > 0 || e.inflightBefore(horizon),
	}
}

// charge records a charge of key entering its store call, and returns the
// function that records how it left: admitted, the charge is pending until it
// settles; otherwise it counts no more, and when it was the oldest charge in
// flight and nothing is pending, the waiters are woken to look again, so a
// waiter whose horizon has emptied gives up rather than wait out its bound.
// The returned function must be called exactly once, on every path.
func (w *settleWaits) charge(key string) func(admitted bool) {
	w.mu.Lock()
	e := w.entry(key)
	e.last++
	seq := e.last

	if e.inflight == nil {
		e.inflight = make(map[uint64]struct{})
	}

	e.inflight[seq] = struct{}{}
	w.mu.Unlock()

	return func(admitted bool) {
		w.mu.Lock()
		defer w.mu.Unlock()

		e := w.m[key]
		if e == nil {
			return
		}

		delete(e.inflight, seq)

		if admitted {
			e.pending++

			return
		}

		if e.pending <= 0 && !e.inflightBefore(seq) {
			e.wake()
		}

		w.release(key, e)
	}
}

// settle records that a pending charge of key settled, and wakes every charge
// waiting on key.
func (w *settleWaits) settle(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	e := w.m[key]
	if e == nil {
		return
	}

	e.gen++
	e.wake()
	e.pending--
	w.release(key, e)
}

// settleWaiter is one caller's wait for the settlements of text's charges,
// across the retries of one Charge or Evaluate: begin before each attempt,
// await after a refusal, stop when done. It watches text from its creation to
// stop, so a settlement during an attempt is never missed. Its bound
// (WithChargeSettleWait) covers every retry together, not each one.
type settleWaiter struct {
	p    *Policy
	text string

	// gen is the settlement generation read by begin.
	gen uint64

	// deadline is when the bound passes, set at the first refusal; timer
	// fires then, and is made only at the first refusal that waits.
	deadline time.Time
	timer    *time.Timer
}

func (p *Policy) settleWaiter(text string) *settleWaiter {
	p.settles.enter(text)

	return &settleWaiter{p: p, text: text}
}

// begin reads text's settlement generation before an attempt.
func (w *settleWaiter) begin() {
	w.gen = w.p.settles.watch(w.text, 0).gen
}

// await waits, after a refused attempt, for one of this process's unsettled
// charges of text to settle, and reports whether to try again. It reports
// false at once when the wait is off or nothing is pending, and once the bound
// has passed; it returns ctx's error when ctx ends first.
//
// The bound is hard: it starts at the first refusal and covers every retry
// after it, and before any retry, including one for a settlement that landed
// since begin, ctx and the bound are checked again. A stream of settlements
// therefore cannot carry a caller past WithChargeSettleWait, nor keep a caller
// that has left retrying.
func (w *settleWaiter) await(ctx context.Context) (bool, error) {
	if w.p.settleWait <= 0 {
		return false, nil
	}

	// The bound starts at the first refusal. Only its deadline is set here:
	// the timer is made once a wait is actually owed, so a refusal with
	// nothing pending, the usual answer for a locked identifier, allocates
	// none.
	if w.deadline.IsZero() {
		w.deadline = time.Now().Add(w.p.settleWait)
	}

	// Wait until a settlement lands, or nothing that could settle is left:
	// nothing pending, and none of the charges in flight when this caller was
	// refused, the only ones its store read could have counted. A refused
	// charge ending wakes the waiters to look again, not to retry.
	var horizon uint64

	for {
		s := w.p.settles.watch(w.text, horizon)
		horizon = s.horizon

		if s.gen != w.gen {
			break
		}

		if !s.busy {
			return false, nil
		}

		if w.timer == nil {
			w.timer = time.NewTimer(time.Until(w.deadline))
		}

		if w.p.settleParked != nil {
			w.p.settleParked(w.text)
		}

		select {
		case <-s.changed:
		case <-w.timer.C:
			return false, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}

	// A settlement landed: retry, unless the caller left or the bound passed
	// in the meantime.
	if err := ctx.Err(); err != nil {
		return false, err
	}

	if !time.Now().Before(w.deadline) {
		return false, nil
	}

	return true, nil
}

// stop releases the bound's timer and stops watching text.
func (w *settleWaiter) stop() {
	if w.timer != nil {
		w.timer.Stop()
	}

	w.p.settles.leave(w.text)
}
