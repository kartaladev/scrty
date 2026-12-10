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
