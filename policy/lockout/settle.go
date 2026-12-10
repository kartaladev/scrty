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

// settleWaits tracks, per identifier, the charges this process admitted and
// has not yet settled, and wakes the charges waiting on them
// (WithChargeSettleWait).
//
// An identifier has an entry while it has charges pending or a Charge or
// Evaluate in progress (a watcher): the number of each, and a channel closed,
// and replaced, at every settlement, so every waiter wakes once per settlement
// and no goroutine is ever left blocked on it. Keeping the entry while it is
// watched means a watcher always sees a settlement that lands during its
// attempt, even the one that leaves nothing pending. The entry goes when it
// has neither, so the map holds only identifiers with a login in flight. A
// charge never settled (a caller that never calls Fail or Refund) keeps its
// identifier's entry, and makes later refused charges of that identifier wait
// out their bound.
type settleWaits struct {
	mu sync.Mutex
	m  map[string]*settleEntry
}

type settleEntry struct {
	pending, watchers int
	settled           chan struct{}
}

// entry is key's entry, created when absent. The caller holds mu.
func (w *settleWaits) entry(key string) *settleEntry {
	if w.m == nil {
		w.m = make(map[string]*settleEntry)
	}

	e := w.m[key]
	if e == nil {
		e = &settleEntry{settled: make(chan struct{})}
		w.m[key] = e
	}

	return e
}

// release drops key's entry once nothing pends on or watches it. The caller
// holds mu.
func (w *settleWaits) release(key string, e *settleEntry) {
	if e.pending <= 0 && e.watchers <= 0 {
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

// watch returns the channel closed at key's next settlement, and whether key
// has charges pending. It is nil and false for a key with no entry.
func (w *settleWaits) watch(key string) (<-chan struct{}, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	e := w.m[key]
	if e == nil {
		return nil, false
	}

	return e.settled, e.pending > 0
}

// add records an admitted charge of key as pending.
func (w *settleWaits) add(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.entry(key).pending++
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

	close(e.settled)
	e.settled = make(chan struct{})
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

	// settled is the settlement channel read by begin.
	settled <-chan struct{}

	// deadline is when the bound passes, set at the first refusal; timer
	// fires then, and is made only at the first refusal that waits.
	deadline time.Time
	timer    *time.Timer
}

func (p *Policy) settleWaiter(text string) *settleWaiter {
	p.settles.enter(text)

	return &settleWaiter{p: p, text: text}
}

// begin reads text's settlement channel before an attempt.
func (w *settleWaiter) begin() {
	w.settled, _ = w.p.settles.watch(w.text)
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

	next, pending := w.p.settles.watch(w.text)
	if w.settled == next {
		if !pending {
			return false, nil
		}

		if w.timer == nil {
			w.timer = time.NewTimer(time.Until(w.deadline))
		}

		if w.p.settleParked != nil {
			w.p.settleParked(w.text)
		}

		select {
		case <-next:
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
