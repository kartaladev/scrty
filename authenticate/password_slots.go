package authenticate

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kartaladev/scrty/internal/detach"
)

// defaultVerificationWait is how long AcquireVerification waits for a slot
// when WithPasswordVerificationLimit is not applied.
const defaultVerificationWait = 2 * time.Second

// WithPasswordVerificationLimit bounds how many password derivations the
// authenticator runs at once, and how long AcquireVerification waits for one.
//
// The default is runtime.GOMAXPROCS(0) slots, at least one, read once at
// construction (a later change to GOMAXPROCS does not move it), and a wait of
// two seconds. Every derivation counts: a verification, the reference
// verification an unknown user or an unusable hash costs (VerifyDecoy
// included), and the encode of a hash upgrade (PasswordUpgrade.Result).
//
// The bound is for memory. Each derivation allocates what the encoder is
// configured for, 64 MiB with the default Argon2id, and a verification uses
// what its stored record demands, since a stronger record is not downgraded.
// The peak is therefore slots times the largest memory any stored record
// demands, at most 1 GiB, which is the encoder's own figure only while no
// stored record is stronger; a host with many CPUs and little memory sets slots from
// its memory budget rather than its CPU count. The budget belongs to this
// authenticator alone: separate authenticators, for login and for Basic
// authentication say, each have their own.
//
// A derivation run without a held slot waits for one, bounded only by its
// context, and is never refused; a direct caller that passes a context with no
// deadline waits as long as every slot stays busy. Only AcquireVerification
// refuses, with ErrVerificationBusy, once maxWait passes. A wait of zero takes
// a free slot at once and refuses when none is free.
//
// slots below one, or a negative maxWait, fails construction with ErrConfig.
func WithPasswordVerificationLimit(slots int, maxWait time.Duration) PasswordOption {
	return func(a *UsernamePasswordAuthenticator) {
		a.slots, a.maxWait, a.slotsSet = slots, maxWait, true
	}
}

// configureSlots validates the derivation bound, or applies its default, and
// builds the semaphore.
func (a *UsernamePasswordAuthenticator) configureSlots() error {
	if a.slotsSet {
		if a.slots < 1 {
			return fmt.Errorf("%w: the password verification slots must be at least 1, got %d", ErrConfig, a.slots)
		}
		if a.maxWait < 0 {
			return fmt.Errorf("%w: the password verification wait must not be negative, got %s", ErrConfig, a.maxWait)
		}
	} else {
		a.slots = max(1, runtime.GOMAXPROCS(0))
		a.maxWait = defaultVerificationWait
	}

	// A channel of zero-sized elements allocates no buffer, so a large slot
	// count costs nothing until it is used.
	a.sem = make(chan struct{}, a.slots)

	return nil
}

// slotKey is the context key a held slot's mark travels under.
type slotKey struct{}

// slotHold marks one acquisition. It counts for owner only while it is not
// released. parent is the mark the context already carried, so a slot held of
// one authenticator stays visible when another's is taken under it.
type slotHold struct {
	owner    *UsernamePasswordAuthenticator
	released atomic.Bool
	parent   *slotHold
}

// holdsSlot reports whether ctx carries an unreleased mark of this
// authenticator.
func (a *UsernamePasswordAuthenticator) holdsSlot(ctx context.Context) bool {
	h, _ := ctx.Value(slotKey{}).(*slotHold)
	for ; h != nil; h = h.parent {
		if h.owner == a && !h.released.Load() {
			return true
		}
	}

	return false
}

// noRelease is the release of a slot that was not taken.
func noRelease() {}

// waitSlot takes a slot for one derivation, unless ctx already holds one of
// this authenticator. It waits on ctx alone and never refuses as busy. The
// release it returns is idempotent; the error, when ctx ended the wait, holds
// ctx's error and its cause.
//
// A free slot is taken even when ctx has already ended, so a derivation that
// does not have to wait behaves exactly as it did before slots existed.
func (a *UsernamePasswordAuthenticator) waitSlot(ctx context.Context) (func(), error) {
	if a.holdsSlot(ctx) {
		return noRelease, nil
	}

	select {
	case a.sem <- struct{}{}:
		return a.releaser(), nil
	default:
	}

	select {
	case a.sem <- struct{}{}:
		return a.releaser(), nil
	case <-ctx.Done():
		return nil, errors.Join(contextErrs(ctx)...)
	}
}

// errSlotWaitPassed reports that waitSlotBounded gave up once the
// acquisition wait passed with every slot busy.
var errSlotWaitPassed = errors.New("authenticate: the verification slot wait passed")

// waitSlotBounded is waitSlot bounded by the acquisition wait as well
// (WithPasswordVerificationLimit): it gives up with errSlotWaitPassed once
// maxWait passes with every slot busy, at once for a wait of zero, and with
// ctx's error and its cause when ctx ends first. It is for a derivation that
// may be skipped, never one a verdict depends on.
func (a *UsernamePasswordAuthenticator) waitSlotBounded(ctx context.Context) (func(), error) {
	if a.holdsSlot(ctx) {
		return noRelease, nil
	}

	select {
	case a.sem <- struct{}{}:
		return a.releaser(), nil
	default:
	}

	if a.maxWait == 0 {
		return nil, errSlotWaitPassed
	}

	timer := time.NewTimer(a.maxWait)
	defer timer.Stop()

	select {
	case a.sem <- struct{}{}:
		return a.releaser(), nil
	case <-timer.C:
		return nil, errSlotWaitPassed
	case <-ctx.Done():
		return nil, errors.Join(contextErrs(ctx)...)
	}
}

// releaser returns the idempotent release of one slot just taken.
func (a *UsernamePasswordAuthenticator) releaser() func() {
	return sync.OnceFunc(func() { <-a.sem })
}

// AcquireVerification takes one of this authenticator's derivation slots ahead
// of an attempt, as VerificationSlots describes, waiting at most the
// acquisition wait (WithPasswordVerificationLimit).
//
// A context that already holds an unreleased slot of this authenticator is
// granted at once, with a release that does nothing, so acquiring twice on
// one path cannot deadlock it.
func (a *UsernamePasswordAuthenticator) AcquireVerification(ctx context.Context) (context.Context, func(), error) {
	if ctx.Err() != nil {
		return ctx, noRelease, busy(ctx)
	}
	if a.holdsSlot(ctx) {
		return ctx, noRelease, nil
	}

	select {
	case a.sem <- struct{}{}:
		return a.mark(ctx)
	default:
	}
	if a.maxWait == 0 {
		return ctx, noRelease, ErrVerificationBusy
	}

	timer := time.NewTimer(a.maxWait)
	defer timer.Stop()

	select {
	case a.sem <- struct{}{}:
		return a.mark(ctx)
	case <-timer.C:
		return ctx, noRelease, ErrVerificationBusy
	case <-ctx.Done():
		return ctx, noRelease, busy(ctx)
	}
}

// mark returns ctx marked as holding the slot just taken, and its release.
// The mark is spent before the slot is returned, so a derivation that sees it
// afterwards takes a slot of its own.
func (a *UsernamePasswordAuthenticator) mark(ctx context.Context) (context.Context, func(), error) {
	parent, _ := ctx.Value(slotKey{}).(*slotHold)
	h := &slotHold{owner: a, parent: parent}

	release := func() {
		if h.released.CompareAndSwap(false, true) {
			<-a.sem
		}
	}

	return context.WithValue(ctx, slotKey{}, h), release, nil
}

// busy is ErrVerificationBusy for an acquisition ctx's end cut short, joined
// with ctx's error and its cause.
func busy(ctx context.Context) error {
	return errors.Join(append([]error{ErrVerificationBusy}, contextErrs(ctx)...)...)
}

// contextErrs returns ctx's error, and its cause when that is a different
// error.
//
// The cause is consumer input, read under the bounded walk: one the walk gives
// up on is left out, as it may hang or panic whoever reads the returned error
// next.
func contextErrs(ctx context.Context) []error {
	ctxErr := ctx.Err()
	errs := []error{ctxErr}

	// The walk is only the abort check: the cause is joined unless it is
	// ctx's own error itself.
	_, abort := detach.CauseWalk(ctx, ctxErr)
	if cause := context.Cause(ctx); abort == nil && cause != nil && cause != ctxErr { //nolint:errorlint // identity is the claim
		errs = append(errs, cause)
	}

	return errs
}

var _ VerificationSlots = (*UsernamePasswordAuthenticator)(nil)
