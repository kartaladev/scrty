// Package mfamethodtest is a conformance suite for an mfa.Method a consumer
// writes, such as an SMS or push method.
//
// The operator reset (mfa.ResetEnrolment) and the account-recovery reset
// (recovery.MFAEnrolments) call RemoveEnrolment, then read Enrolled again and
// refuse to go on while the method still reports the user enrolled. A method
// whose Enrolled does not follow what its RemoveEnrolment deletes therefore
// fails every reset, and each failed recovery attempt costs the saved codes it
// spent. The suite checks the contract between the two methods: a removal that
// returns nil leaves the user not enrolled, removing an enrolment that is not
// there is not an error, and removing one user's enrolment leaves every other
// user's alone.
//
// A consumer adapts its method to a Harness and calls Run from its own test:
//
//	func TestMyMethod(t *testing.T) {
//		mfamethodtest.Run(t, mfamethodtest.Harness{
//			New:   func(t *testing.T) mfa.Method { return newMyMethod(t) },
//			Enrol: func(t *testing.T, m mfa.Method, u identity.UserID) { enrol(t, m, u) },
//		})
//	}
//
// scrty's own TOTP method passes the suite in this package's tests; the suite
// is for the methods a consumer adds.
package mfamethodtest
