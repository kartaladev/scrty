package mfamethodtest

import (
	"testing"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
)

// Harness adapts one mfa.Method to the suite. Both fields are required; Run
// fails the test when either is nil.
type Harness struct {
	// New returns the method under test, fresh for each case: no enrolment
	// from an earlier case may be visible to it.
	New func(t *testing.T) mfa.Method

	// Enrol leaves user with a confirmed enrolment on m, so that
	// m.Enrolled reports true for user. It drives whatever enrolment the
	// method has, and fails the test when it cannot.
	Enrol func(t *testing.T, m mfa.Method, user identity.UserID)
}
