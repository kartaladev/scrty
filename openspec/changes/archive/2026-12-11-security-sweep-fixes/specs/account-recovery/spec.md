## ADDED Requirements

### Requirement: The per-user recovery limit holds under concurrent recoveries
A recovery SHALL charge the user's recovery limit atomically before it checks any proof. It SHALL refund that charge when the recovery succeeds, and on every outcome the limit does not count: a dependency failure, a caller that ended its request, and a busy refusal. So no number of concurrent recoveries for one user checks more proofs than the limit allows in its window.

#### Scenario: Concurrent password guesses behind one valid saved code
- **WHEN** the user limit is 5 per 15 minutes, and 20 recoveries for `ada`, each with the same valid saved code and a different wrong password, run at the same time
- **THEN** at most 5 of them check a password, and the rest are refused as throttled

#### Scenario: Success refunds
- **WHEN** a recovery for `ada` with correct proofs completes
- **THEN** the charge it took is refunded, and her user limit counts only the failed recoveries in the window

#### Scenario: Outage refunds
- **WHEN** the password check fails as a dependency failure during a recovery
- **THEN** the recovery fails as a dependency failure and the charge is refunded

### Requirement: The notice after regenerating codes is sent even when the caller leaves
Once a new set of recovery codes is written, loading the user's contact address and sending the notice SHALL be detached from the caller's cancellation. Loading the user and resolving the contact address SHALL be bounded by the library's detached-write deadline; the send itself SHALL carry no library deadline, since the sender owns its own bound. A caller that ends its request after the write SHALL NOT prevent the notice.

#### Scenario: Caller leaves after the write
- **WHEN** `ada` regenerates her codes, and her request's context is cancelled right after the new set is written
- **THEN** one notice is sent to her contact address

### Requirement: A hold that cannot be represented is refused before anything is spent
A hold whose length, added to the hold token's window, cannot be represented as a duration SHALL be treated as a risk-hook failure: the recovery is refused before any proof is spent, and the failure is logged. A hold delay configured so that the delay plus the window cannot be represented SHALL fail construction with the configuration error.

#### Scenario: Hook returns the longest duration
- **WHEN** the consumer's risk hook returns the maximum representable duration for a recovery with valid proofs
- **THEN** the recovery is refused, no saved or issued code is spent, and no pending record is written

#### Scenario: Overflowing hold delay
- **WHEN** the recoverer is constructed with a hold delay equal to the maximum representable duration
- **THEN** construction fails with an error matching the configuration error
