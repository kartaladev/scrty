package httpsec

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/hangup"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// attemptCharge is the lockout charge a password attempt took before its
// password was checked (lockout.Charger), and how it is settled.
//
// A password endpoint whose attempt store is the lockout policy's view
// (lockout.Policy.Attempts), or anything else offering lockout.Charger, takes
// the charge once the pre-authentication phase has let the attempt through,
// and before the password is checked. The store admits it in one atomic step
// per identifier, only while no wait is owed and the window is below its
// ceiling, so of any number of attempts racing at the moment a wait lapses,
// exactly one has its password checked. It is settled once, by what the check
// decided:
//
//   - a password judged wrong: fail, which advances the consecutive count and
//     reports the lock, as recording a failure did;
//   - anything else: refund, which gives the failure back. That is a success
//     (a right password is no failure, and the caller's clearing then reports
//     only the failures before it), a dependency failure, a caller that ended
//     its request, and a panic.
//
// The zero attemptCharge, and the one for a store that offers no charge, is
// inactive: its attempt is recorded after the check, as before
// (recordAttemptFailure), and settling it does nothing.
type attemptCharge struct {
	charger lockout.Charger
	charge  lockout.Charge

	// settled is set by the first settlement, so the deferred refund
	// (refundUnsettled) gives back only a charge nothing else settled.
	settled atomic.Bool
}

// chargerOf is the charge-first port store offers, and false when it offers
// none or is nil.
func chargerOf(store policy.AttemptStore) (lockout.Charger, bool) {
	c, ok := store.(lockout.Charger)
	if !ok || nilcheck.IsNil(c) {
		return nil, false
	}

	return c, true
}

// chargeAttempt takes the lockout's charge for the attempt at, through store
// when it offers one (chargerOf), and returns it.
//
// A caller that hung up during the charge is answered as a load its hang-up
// ended (resolveEndedByCaller), logged at debug.
//
// A charge the lockout does not admit is returned as its refusal, a
// *lockout.Error matching lockout.ErrAccountLocked, for the caller to refuse
// as a lock. A store that cannot charge is denied, as the pre-authentication
// phase denies a store it cannot read: the error matches policy.ErrDenied and
// carries the store's error beneath fixed text, and it is logged. Nothing was
// charged, and no password may be checked: a guess the store could not count
// is a guess the attacker got for free.
//
// Known and unknown identifiers charge alike, with at's key and its
// identifier as typed (equal for an identifier that names no account), so
// they make the same store call. A charge admitted with its identifier as
// typed dropped (lockout.ErrTypedRecordNotStored) counts: the drop is logged,
// and the attempt goes on.
func chargeAttempt(
	ctx context.Context, log *slog.Logger, store policy.AttemptStore, at passwordAttempt,
) (*attemptCharge, error) {
	charger, ok := chargerOf(store)
	if !ok {
		return &attemptCharge{}, nil
	}

	charge, err := charger.Charge(ctx, at.key, at.typed)
	if charge.Admitted {
		if err != nil {
			logPairWriteErr(ctx, log, err)
		}

		return &attemptCharge{charger: charger, charge: charge}, nil
	}

	if err == nil {
		// Not admitted and not refused: a charger outside its contract. It is
		// read as the outage it stands for, never as a free pass.
		err = errChargeUnanswered
	}

	if !errors.Is(err, lockout.ErrAccountLocked) {
		err = porterr.SanitizeTo(ctx, log, err, porterr.ErrUnwalkable)

		// A caller that hung up while its charge was taken, or while it
		// waited for another to settle, found no outage: it is answered as
		// any load its hang-up ended, and recorded at debug.
		if hangup.ByCaller(ctx, err) {
			log.LogAttrs(ctx, slog.LevelDebug, msgChargeCallerEnded, diag.Failure("attempt-store", err)...)

			return nil, resolveEndedByCaller(ctx)
		}

		log.LogAttrs(ctx, slog.LevelError, msgAttemptNotCharged, diag.Failure("attempt-store", err)...)

		return nil, diag.Wrap(err, msgAttemptNotCharged, policy.ErrDenied)
	}

	return nil, err
}

// errChargeUnanswered is the error a charger that neither admitted nor
// refused a charge is read as.
var errChargeUnanswered = errors.New("httpsec: the lockout neither admitted nor refused the charge")

// active reports whether c holds a charge to settle.
func (c *attemptCharge) active() bool { return c != nil && c.charger != nil }

// claim marks c settled, and reports whether this call did, so a charge is
// settled once.
func (c *attemptCharge) claim() bool { return c.active() && c.settled.CompareAndSwap(false, true) }

// fail counts the attempt's judged-wrong password (lockout.Policy.Fail), which
// runs detached from the caller's context, so a client that leaves after the
// check is still counted.
//
// An identifier another attempt held after this charge was admitted is
// returned as that refusal, a *lockout.Error matching lockout.ErrAccountHeld,
// for the caller to refuse as held. Any other error is logged and returns
// nil: the password was judged wrong, and the attempt is refused as that
// whatever the store did with the count (an error the lockout already settled
// the charge on, so it is not retried).
func (c *attemptCharge) fail(ctx context.Context, log *slog.Logger, f factor.Kind) error {
	if !c.claim() {
		return nil
	}

	// The context names the factor, which the lockout reports a lock with.
	err := c.charger.Fail(eventsink.WithFactor(ctx, f), c.charge)
	if err == nil {
		return nil
	}

	if errors.Is(err, lockout.ErrAccountHeld) {
		return err
	}

	logAttemptStoreErr(ctx, log, msgAttemptNotRecorded, err)

	return nil
}

// refundUnsettled gives c's failure back unless something settled it first:
// the outcome of every attempt that judged no wrong password, and of one that
// panicked. It runs detached from the caller's context, bounded, since a
// caller that ended its request is one of the outcomes it refunds. A store
// that cannot refund is logged, and the outcome is unchanged: the failure
// then stays counted until its window passes, the strict side.
func (c *attemptCharge) refundUnsettled(ctx context.Context, log *slog.Logger) {
	if !c.claim() {
		return
	}

	bounded, cancel := detach.Bounded(ctx, detach.WriteTimeout)
	defer cancel()

	if err := c.charger.Refund(bounded, c.charge); err != nil {
		logAttemptStoreErr(ctx, log, msgAttemptNotRefunded, err)
	}
}

// The records of a lockout charge that could not be taken or given back. They
// are constants: the refusal or the outcome they accompany says nothing of the
// cause, so the record is where an operator learns of it.
const (
	msgAttemptNotCharged  = "httpsec: a login attempt could not be charged to the lockout"
	msgAttemptNotRefunded = "httpsec: a login attempt's lockout charge could not be refunded"
	msgChargeCallerEnded  = "httpsec: the caller left while its login attempt was charged to the lockout"
)
