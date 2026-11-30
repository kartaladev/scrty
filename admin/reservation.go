package admin

import (
	"context"
	"fmt"
	"time"

	"github.com/kartaladev/scrty/expiry"
)

// usernameReservationTaskName is the name of the task UsernameReservationExpiryTask
// returns.
const usernameReservationTaskName = "username-reservations"

// WithUsernameReservation makes Users.Update reserve the username a rename
// gives up. For period after the service clock's time, the store refuses that
// username to every user but the one who released it, so a token or a person
// that still names the old username cannot be handed to a new account that
// takes it. The releaser may take the username back, which ends the
// reservation.
//
// A period of zero or less fails NewUsers with an error matching ErrConfig.
//
// Choose period to cover the longest lifetime of any token issued while it carries
// the username as its subject. Subjecting tokens to the user identifier, the
// default, removes the need: an identifier is never reused, so nothing
// outlives a rename. A token that outlives the period is not protected.
//
// The reservation ends by the store's clock, and the service stamps its end
// with its own (WithClock): give both the same clock, because skew between
// them lengthens or shortens every reservation by the difference. Reservations
// outlive turning this option off: the store keeps honouring each until it
// ends. An Importer reserves only under its own option
// (WithImportUsernameReservation). Expired reservations refuse nothing, so
// skipping their purge is safe, but schedule it
// (UsernameReservationExpiryTask) to reclaim the space.
//
// Default: off. A rename then frees the old username at once.
func WithUsernameReservation(period time.Duration) UsersOption {
	return usersOption(func(c *usersConfig) error {
		if period <= 0 {
			return fmt.Errorf("%w: WithUsernameReservation needs a period above zero", ErrConfig)
		}

		c.reserve = period

		return nil
	})
}

// WithImportUsernameReservation makes an Importer reserve the username an
// import gives up when it renames a user, as WithUsernameReservation does for
// Users.Update: the old username is reserved for period after the importer's clock
// (WithClock) and the store decides whether the import was a rename. The
// same guidance on the period and on matching the store's clock applies.
//
// A period of zero or less fails NewImporter with an error matching
// ErrConfig. An import honours live reservations whether or not this option is
// given; the option only decides whether it records one.
//
// Default: off. An import that renames frees the old username at once.
func WithImportUsernameReservation(period time.Duration) ImporterOption {
	return importerOption(func(c *importerConfig) error {
		if period <= 0 {
			return fmt.Errorf("%w: WithImportUsernameReservation needs a period above zero", ErrConfig)
		}

		c.reserve = period

		return nil
	})
}

type importerOption func(*importerConfig) error

func (o importerOption) applyImporter(c *importerConfig) error {
	if o == nil {
		return nil
	}

	return o(c)
}

// release returns the release a write carries: the zero release when
// reservation is off, else one ending d after now.
func release(c common, d time.Duration) UsernameRelease {
	if d <= 0 {
		return UsernameRelease{}
	}

	return UsernameRelease{ReservedUntil: c.clock.Now().Add(d)}
}

// PurgeExpiredReservations deletes the username reservations that ended at or
// before the service clock's time and reports how many it deleted. It deletes
// no user and no other record. A reservation that has ended refuses nothing
// whether or not it was purged, so skipping the purge is safe; it only
// reclaims space. A store failure is returned wrapped.
func (u *Users) PurgeExpiredReservations(ctx context.Context) (int, error) {
	n, err := u.store.PurgeUsernameReservations(ctx, u.cfg.clock.Now())
	if err != nil {
		return n, fmt.Errorf("admin: purge username reservations: %w", err)
	}

	return n, nil
}

// UsernameReservationExpiryTask returns the expiry task that runs
// PurgeExpiredReservations. It is named
// "username-reservations" and sets no Interval, because only the deployment
// knows its cadence. The task deletes only reservations that have ended by the
// service's clock; it never deletes a user or role. Schedule it so ended
// reservations do not accumulate.
//
// A nil users yields a task of the same name whose Run fails with an error
// matching ErrConfig instead of panicking.
func UsernameReservationExpiryTask(users *Users) expiry.Task {
	return expiry.Task{
		Name: usernameReservationTaskName,
		Run: func(ctx context.Context) (int, error) {
			if users == nil {
				return 0, fmt.Errorf("%w: username reservation task has no Users service", ErrConfig)
			}

			return users.PurgeExpiredReservations(ctx)
		},
	}
}

// releaseFor is the release Update passes: one only when reservation is on and
// the change names a username. The store decides whether it was a rename.
func (u *Users) releaseFor(change UserChange) UsernameRelease {
	if change.Username == nil {
		return UsernameRelease{}
	}

	return release(u.cfg.common, u.cfg.reserve)
}
