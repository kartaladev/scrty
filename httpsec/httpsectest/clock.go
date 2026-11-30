package httpsectest

import (
	"errors"

	"github.com/kartaladev/scrty/pkg/clock"
)

// WithClock sets the time source a realm reads. The default is clock.System().
//
// It sets the Authentication.Time the realm publishes on every request,
// through the interceptor and through Context, for a user with a session as
// for one without. The times of a session the realm creates come from the
// session manager's clock, and recency reads the session's time, not this
// one. The session manager, the chain and the guards each read a clock of
// their own, set on them and not here, so a test that controls time gives all
// four the same fake clock.
//
// A nil clock fails construction ("nil clock"), and WithClock may be given
// once, whatever clock each call names.
func WithClock(clk clock.Clock) Entry {
	return entryFunc(func(cfg *realmConfig) error {
		if clk == nil {
			return errors.New("nil clock")
		}

		if cfg.clockSet {
			return errors.New("clock given twice")
		}

		cfg.clockSet = true
		cfg.clock = clk

		return nil
	})
}
