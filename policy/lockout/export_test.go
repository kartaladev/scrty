package lockout

// This file exposes what the package's tests need and consumers must not have.
// It is a test file, so nothing here reaches a production build.

// IdentifiersForTest reports how many distinct identifiers the store holds,
// so a test can show what a sweep released.
func (s *MemoryAttemptStore) IdentifiersForTest() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.entries)
}

// StoreForTest exposes the store a policy counts in, so a test of the default
// store can reach the one the policy built for itself.
func (p *Policy) StoreForTest() Store { return p.store }

// IdentifiersLockedForTest reports how many identifiers the policy's view
// holds a lock for, so a test can show that every failure released its own.
func (p *Policy) IdentifiersLockedForTest() int {
	locks := &p.attempts.locks

	locks.mu.Lock()
	defer locks.mu.Unlock()

	return len(locks.locks)
}

// The refusals of a charge Fail or Refund cannot settle, for the tests that
// tell them apart.
var (
	ErrChargeNotAdmittedForTest = errChargeNotAdmitted
	ErrChargeNotIssuedForTest   = errChargeNotIssued
	ErrChargeSettledForTest     = errChargeSettled
)

// WithSettleParkedForTest calls parked each time a Charge or Evaluate parks to
// wait for a settlement of key's unsettled charges, so a test settles them only
// once the waiter is known to be waiting, rather than after a sleep.
func WithSettleParkedForTest(parked func(key string)) Option {
	return func(p *Policy) { p.settleParked = parked }
}

// SettleEntriesForTest reports how many identifiers the policy tracks pending
// charges or waiters for, so a test can show that every entry was released.
func (p *Policy) SettleEntriesForTest() int {
	p.settles.mu.Lock()
	defer p.settles.mu.Unlock()

	return len(p.settles.m)
}
