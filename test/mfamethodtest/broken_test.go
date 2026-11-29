package mfamethodtest_test

import (
	"context"
	"sync"
	"testing"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/test/internal/storefix"
	"github.com/kartaladev/scrty/test/mfamethodtest"
)

// brokenVar names the environment variable that selects the one broken
// variant the child test runs, so each verdict is attributable to that variant.
const brokenVar = "MFAMETHODTEST_BROKEN"

// flaw is the one defect a double carries.
type flaw string

const (
	// flawKeepsEnrolment removes nothing yet returns nil.
	flawKeepsEnrolment flaw = "removal keeps the enrolment"
	// flawErrorsWhenAbsent refuses to remove an enrolment that is not there.
	flawErrorsWhenAbsent flaw = "removal of an absent enrolment errors"
	// flawRemovesEveryone deletes every user's enrolment.
	flawRemovesEveryone flaw = "removal deletes every user's enrolment"
)

// doubleMethod is an mfa.Method over a set of enrolled users, carrying one
// flaw in its removal. Only Enrolled and RemoveEnrolment matter to the suite.
type doubleMethod struct {
	flaw flaw
	mu   sync.Mutex
	set  map[identity.UserID]bool
}

var _ mfa.Method = (*doubleMethod)(nil)

func newDouble(f flaw) *doubleMethod {
	return &doubleMethod{flaw: f, set: map[identity.UserID]bool{}}
}

func (d *doubleMethod) Name() string            { return "double" }
func (d *doubleMethod) Channel() factor.Channel { return factor.AuthenticatorApp }
func (d *doubleMethod) Response() mfa.ResponseFormat {
	return mfa.FormField("code", 16)
}

func (d *doubleMethod) Verify(context.Context, identity.UserID, []byte) error {
	return mfa.ErrInvalidCode
}

func (d *doubleMethod) Enrolled(_ context.Context, user identity.UserID) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.set[user], nil
}

func (d *doubleMethod) RemoveEnrolment(_ context.Context, user identity.UserID) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	switch d.flaw {
	case flawKeepsEnrolment:
		return nil
	case flawErrorsWhenAbsent:
		if !d.set[user] {
			return mfa.ErrInvalidCode
		}
	case flawRemovesEveryone:
		clear(d.set)

		return nil
	}
	delete(d.set, user)

	return nil
}

func (d *doubleMethod) enrol(user identity.UserID) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.set[user] = true
}

func variant(f flaw, failsCase string) storefix.BrokenVariant {
	return storefix.BrokenVariant{
		Name: string(f),
		Run: func(t *testing.T) {
			t.Run("double", func(t *testing.T) {
				mfamethodtest.Run(t, mfamethodtest.Harness{
					New: func(*testing.T) mfa.Method { return newDouble(f) },
					Enrol: func(_ *testing.T, m mfa.Method, user identity.UserID) {
						m.(*doubleMethod).enrol(user)
					},
				})
			})
		},
		FailsCase: failsCase,
	}
}

// brokenVariants are the defects the suite must catch, each at the case that
// guards it.
func brokenVariants() []storefix.BrokenVariant {
	return []storefix.BrokenVariant{
		variant(flawKeepsEnrolment, "RemoveLeavesNotEnrolled"),
		variant(flawErrorsWhenAbsent, "RemoveWhenNotEnrolled"),
		variant(flawRemovesEveryone, "RemoveLeavesOthersEnrolled"),
	}
}

// TestMethodConformance_Broken runs the broken variant named by the
// environment, and is the child half of TestBrokenMethods. Without a variant
// named it skips.
func TestMethodConformance_Broken(t *testing.T) {
	storefix.RunBrokenChild(t, brokenVar, "TestBrokenMethods", brokenVariants())
}

// TestBrokenMethods checks that the suite fails against each broken method, at
// the case guarding its defect. Each variant runs in its own process, because
// a failing suite reports through its own *testing.T and would fail this test
// with it.
func TestBrokenMethods(t *testing.T) {
	t.Parallel()

	storefix.CatchBrokenVariants(t, brokenVar, "TestMethodConformance_Broken", "double", brokenVariants())
}
