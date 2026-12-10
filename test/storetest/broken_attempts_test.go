package storetest_test

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// attemptDefect is one deliberate flaw an attemptStore can carry.
type attemptDefect string

const (
	attemptConforming attemptDefect = "conforming"
	// FailureCount also counts a failure recorded exactly at since.
	attemptCountInclusive attemptDefect = "count-inclusive"
	// A purge also deletes a failure whose retention ends a microsecond after
	// its now.
	attemptReapEarly attemptDefect = "reap-early"
	// RecordFailure and FailureCount strip NUL bytes from the username, so
	// two submitted identifiers count as one.
	attemptStripsNUL attemptDefect = "strips-nul"
	// RecordFailure and FailureCount refuse a username holding a NUL byte,
	// without echoing it. The contract allows it, so this conforms.
	attemptRefusesNUL attemptDefect = "refuses-nul"
	// ChargeFailures keeps every failure for the default retention, whatever
	// its rule's RetainUntil.
	attemptChargeIgnoresRetention attemptDefect = "charge-ignores-retention"
	// ChargeFailures judges the count in one step and records in another, so
	// racing charges are each judged on the count before any of them.
	attemptChargeChecksThenRecords attemptDefect = "charge-checks-then-records"
	// ChargeFailures ignores a newest failure later than its own instant, as a
	// store that judged only failures up to the charge would.
	attemptChargeIgnoresLaterNewest attemptDefect = "charge-ignores-later-newest"
	// Refund deletes nothing.
	attemptRefundKeepsRows attemptDefect = "refund-keeps-rows"
)

// attemptStore is the in-memory attempt store, which keeps failures, charges
// and purges by each failure's own retention while no policy is built over
// it, carrying one defect in the methods that defect concerns. Without a
// defect it is the conforming store the suite is seen passing on.
type attemptStore struct {
	*lockout.MemoryAttemptStore

	defect attemptDefect
}

var (
	_ lockout.Store         = (*attemptStore)(nil)
	_ lockout.AttemptReaper = (*attemptStore)(nil)
)

func newAttemptStore(defect attemptDefect) *attemptStore {
	return &attemptStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore()), defect: defect}
}

// username applies the defect's handling of a NUL byte to username.
func (s *attemptStore) username(username string) (string, error) {
	switch {
	case !strings.ContainsRune(username, 0):
		return username, nil
	case s.defect == attemptStripsNUL:
		return strings.ReplaceAll(username, "\x00", ""), nil
	case s.defect == attemptRefusesNUL:
		return "", errors.New("the username holds text the store cannot keep")
	default:
		return username, nil
	}
}

func (s *attemptStore) RecordFailure(ctx context.Context, username string, at time.Time) error {
	username, err := s.username(username)
	if err != nil {
		return err
	}

	return s.MemoryAttemptStore.RecordFailure(ctx, username, at)
}

func (s *attemptStore) FailureCount(ctx context.Context, username string, since time.Time) (int, error) {
	username, err := s.username(username)
	if err != nil {
		return 0, err
	}
	if s.defect == attemptCountInclusive {
		since = since.Add(-time.Nanosecond)
	}

	return s.MemoryAttemptStore.FailureCount(ctx, username, since)
}

func (s *attemptStore) DeleteExpiredAttempts(ctx context.Context, now time.Time) (int, error) {
	if s.defect == attemptReapEarly && !now.IsZero() {
		now = now.Add(time.Microsecond)
	}

	return s.MemoryAttemptStore.DeleteExpiredAttempts(ctx, now)
}

func (s *attemptStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	switch s.defect {
	case attemptChargeIgnoresRetention:
		rule.RetainUntil = at.Add(lockout.DefaultAttemptRetention)
	case attemptChargeIgnoresLaterNewest:
		admit := rule.Admit
		rule.Admit = func(count int, newest time.Time) bool {
			if newest.After(at) {
				newest = time.Time{}
			}

			return admit(count, newest)
		}
	case attemptChargeChecksThenRecords:
		// Judge under the store's lock but record nothing, yield so the other
		// racers judge the same count, then record whatever was judged.
		var admitted bool
		judge := rule
		judge.Admit = func(count int, newest time.Time) bool {
			admitted = rule.Admit(count, newest)

			return false
		}
		if _, err := s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, judge); err != nil {
			return lockout.Charge{}, err
		}
		if !admitted {
			return lockout.Charge{}, nil
		}
		time.Sleep(time.Millisecond)
		runtime.Gosched()
		rule.Admit = func(int, time.Time) bool { return true }
	}

	return s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, rule)
}

func (s *attemptStore) Refund(ctx context.Context, c lockout.Charge) error {
	if s.defect == attemptRefundKeepsRows {
		return nil
	}

	return s.MemoryAttemptStore.Refund(ctx, c)
}

// brokenLossyAttemptStore is an in-memory attempt store whose RecordFailure
// drops a failure while another is being recorded, as a store that read the
// failures and wrote them back would lose the write it raced. One recording
// at a time is recorded, so every case that records one failure after another
// passes on it.
type brokenLossyAttemptStore struct {
	*lockout.MemoryAttemptStore

	inFlight atomic.Int32
}

var _ policy.AttemptStore = (*brokenLossyAttemptStore)(nil)

func newBrokenLossyAttemptStore() *brokenLossyAttemptStore {
	return &brokenLossyAttemptStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore())}
}

func (s *brokenLossyAttemptStore) RecordFailure(ctx context.Context, username string, at time.Time) error {
	defer s.inFlight.Add(-1)
	if s.inFlight.Add(1) > 1 {
		return nil
	}
	// Stay in flight long enough for a concurrent recording to arrive.
	time.Sleep(2 * time.Millisecond)

	return s.MemoryAttemptStore.RecordFailure(ctx, username, at)
}
