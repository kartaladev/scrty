package authenticate

import "time"

// ReferencePassword exposes the input of the reference hash to the external
// tests, which must show that presenting it never admits anyone.
const ReferencePassword = referencePassword

// VerificationLimit exposes the slot count and acquisition wait the
// authenticator was built with.
func (a *UsernamePasswordAuthenticator) VerificationLimit() (int, time.Duration) {
	return a.slots, a.maxWait
}

// FreeSlots reports how many derivation slots are free.
func (a *UsernamePasswordAuthenticator) FreeSlots() int { return cap(a.sem) - len(a.sem) }
