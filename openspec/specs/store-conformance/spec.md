# store-conformance Specification

## Purpose

Defines what every security-state store implementation must prove, and how it proves it: shared behavioural suites, suites for durability, races, transactions and sealed columns, and a PostgreSQL test helper that verifies rollback. Backend parity is therefore tested rather than assumed, and consumers can hold their own stores to the same bar.

## Requirements

### Requirement: Every scrty store implementation passes the shared suites
scrty SHALL publish, in its test module, one behavioural suite for each security-state store contract. Every durable store scrty ships SHALL run the suite for its contract, on every supported backend, against a real PostgreSQL database. A behaviour that differs between backends SHALL fail the suite for the backend that differs.

#### Scenario: Backend diverges
- **WHEN** one backend's handoff store returns a consumed handoff's consumption time as zero while the other backends return it
- **THEN** the handoff store suite fails for that backend
- **AND** the failure names the suite case and the backend under test

#### Scenario: All backends conform
- **WHEN** the test gates run
- **THEN** each security-state store suite runs against each supported backend, and every run must pass for the gates to pass

### Requirement: In-memory defaults pass the behavioural suites
Every in-memory default store scrty ships for a security-state contract SHALL pass that contract's behavioural suite. The suites for durability, database races, transactions and sealed columns SHALL NOT be required of in-memory stores.

#### Scenario: In-memory one-time token store
- **WHEN** the one-time token suite runs against the in-memory default store
- **THEN** every case passes

### Requirement: Consumers can run the suites against their own stores
The suites SHALL be usable by a consumer who implements a security-state store contract themselves. A consumer's store that satisfies the contract SHALL pass, and one that violates it SHALL fail.

#### Scenario: Consumer's own store
- **WHEN** a consumer runs the one-time token suite against their own store backed by another database
- **AND** that store's consumption is a read followed by an unconditional write
- **THEN** the sequential cases can pass while the race suite fails with more than one successful consumption for some token

### Requirement: Required suite inputs cannot be skipped
A suite that needs an input from its caller (such as out-of-band database access, a way to begin a caller-owned transaction, or the connection pool width) SHALL fail immediately when that input is missing. It SHALL NOT skip, pass or silently run fewer cases.

#### Scenario: Missing out-of-band access
- **WHEN** the sealed-column suite is run without out-of-band database access
- **THEN** the suite fails, naming the missing input

### Requirement: Suites assert exact outcomes on isolated state
Each suite run SHALL use state isolated from every other suite run, and SHALL assert exact counts and exact records rather than lower bounds. Suites SHALL drive time through the store's clock, not by waiting.

#### Scenario: Deletion count is exact
- **WHEN** the suite for a store's expiry deletion plants two expired records and one live record, then deletes expired records
- **THEN** the suite asserts that exactly two records were deleted and the live record remains

#### Scenario: No waiting for expiry
- **WHEN** a suite tests that an expired flow cannot be completed
- **THEN** it advances the store's clock past the expiry instead of sleeping

### Requirement: The race suite proves atomic single use and unique inserts
For stores with single-use consumption or unique inserts, a race suite SHALL release many concurrent callers at once against many independent records. It SHALL require exactly one success per record. It SHALL fail when the connection pool it is given is narrower than the number of racers per record. The race suite SHALL be shown to fail against an implementation that reads before writing.

#### Scenario: Exactly one winner per record
- **WHEN** the race suite releases 8 consumers for each of 50 independent tokens at once
- **THEN** it passes only if every token has exactly one successful consumption

#### Scenario: TOTP step race
- **WHEN** the race suite releases 8 callers recording the same TOTP time step for each of 50 independent enrolments at once
- **THEN** it passes only if every enrolment has exactly one successful recording

#### Scenario: Pool too narrow
- **WHEN** the race suite is given a pool of 2 connections for 8 racers per record
- **THEN** the suite fails, stating that the pool cannot exercise the race

#### Scenario: Read-then-write implementation caught
- **WHEN** the race suite runs against a store variant whose consumption reads the record and then updates it unconditionally
- **THEN** the suite fails

#### Scenario: Saved-code spend race
- **WHEN** the race suite releases 8 callers spending the same saved code for each of 50 independent users at once
- **THEN** it passes only if every code has exactly one successful spend

#### Scenario: Recovery completion race
- **WHEN** the race suite releases 8 completions and 8 cancellations for each of 50 independent pending recovery records at once
- **THEN** it passes only if every record has exactly one successful completion or cancellation

#### Scenario: Passkey counter race
- **WHEN** the race suite releases 8 callers recording the same next counter for each of 50 independent passkey credentials at once
- **THEN** it passes only if every credential has exactly one successful recording

#### Scenario: Passkey credential ID race
- **WHEN** the race suite releases 8 inserts of the same credential ID, for different users, for each of 50 independent credential IDs at once
- **THEN** it passes only if every credential ID has exactly one stored credential

#### Scenario: Passkey user-handle race
- **WHEN** the race suite releases 8 handle assignments for each of 50 independent users who hold none, at once
- **THEN** it passes only if every user holds exactly one handle and every caller received it

#### Scenario: Session supersession race
- **WHEN** the race suite releases 8 supersessions of the same session, each having observed no successor, for each of 50 independent sessions at once
- **THEN** it passes only if every session has exactly one successor, and every other caller received the renewal-conflict error

#### Scenario: Read-then-write supersession caught
- **WHEN** the session supersession race runs against a store variant that reads the old record and then updates it unconditionally
- **THEN** the suite fails

#### Scenario: User-wide delete racing a supersession
- **WHEN** the race suite holds a supersession of one of a user's sessions inside its write, starts each user-wide delete (every session of the user, every session but an unrelated one, every session of a provider sign-in, and every session of the user through one provider), then lets the supersession commit
- **THEN** it passes only if neither the superseded session nor its successor loads once each delete returns

#### Scenario: Single-pass user-wide delete caught
- **WHEN** that race runs against a store variant whose user-wide delete runs its statement once
- **THEN** the suite fails

### Requirement: The ambient-transaction suite proves transaction participation
Every durable store scrty ships SHALL pass an ambient-transaction suite. The shared PostgreSQL rate limiter SHALL NOT run it, because it ignores the caller's transaction by design; the suite's documentation SHALL state that exclusion. The suite SHALL show that:
- work performed inside a caller-owned transaction is rolled back and committed with it;
- a refusal inside the transaction leaves it usable;
- a configured transaction resolver is honoured;
- a transaction attached for another backend is ignored.

#### Scenario: Rollback discards store work
- **WHEN** the suite begins a caller-owned transaction, performs a store write inside it, and rolls back
- **THEN** the suite asserts, through a separate connection, that the write is absent

#### Scenario: Store bypasses the transaction
- **WHEN** the suite runs against a store variant that ignores the attached transaction
- **THEN** the suite fails

#### Scenario: Resolver honoured
- **WHEN** the suite configures the store with a resolver that returns the caller's transaction, without attaching it to the context, and rolls back after a write
- **THEN** the suite asserts that the write is absent

#### Scenario: Rate limiter excluded and the exclusion stated
- **WHEN** a reader looks for the shared PostgreSQL rate limiter among the ambient-transaction suite's runs
- **THEN** it is absent, and the suite's documentation names it as excluded and why

### Requirement: The sealed-column suite proves secrets are unusable at rest
Every durable store with sealed columns SHALL pass a sealed-column suite. Using out-of-band database access, the suite SHALL show that:
- the stored value, after undoing any text encoding, neither equals nor contains the plaintext;
- a sealed value copied into another record fails to open;
- reading with a keyring that lacks the sealing key is reported as an error, never as absence;
- a value re-sealed on read opens with a keyring holding only the active key;
- every seal and open the store makes carries the context of the store operation it serves.

The suite SHALL be shown to fail against a cipher that returns its input unchanged, and against a store that seals or opens with a context of its own.

#### Scenario: Plaintext absent from the column
- **WHEN** an MFA secret `SENTINEL-TOTP` is enrolled and its column is read out of band and decoded
- **THEN** neither the stored text nor the decoded bytes equal or contain `SENTINEL-TOTP`

#### Scenario: Pass-through cipher caught
- **WHEN** the suite runs against a store configured with a cipher that returns its input unchanged
- **THEN** the suite fails

#### Scenario: Missing key is not absence
- **WHEN** an enrolment sealed under key `k1` is read through a store whose keyring does not contain `k1`
- **THEN** the read returns an error and does not report the user as not enrolled

#### Scenario: The cipher carries the operation's context
- **WHEN** the suite writes and reads every sealed column of a store, including the passkey credential's emailed code, through a cipher that records its context, under a context carrying a value
- **THEN** every seal and open the cipher received carries that value

### Requirement: The PostgreSQL test helper isolates tests and verifies rollback
The test module SHALL provide a helper that gives each call an isolated PostgreSQL database in a real PostgreSQL server. When asked, it SHALL apply a migration set. When migrations were applied, it SHALL at test cleanup roll them all the way back to zero, and SHALL fail the test when that rollback errors. Cleanup scripts registered with the helper SHALL run after the rollback, in the order they were declared. The helper SHALL offer a leftover-table check, run after the rollback and the cleanup scripts, that fails the test naming any table left behind other than the version tables of the sets it applied, and the security-state set's own test SHALL use it. The helper SHALL be usable only from test code.

#### Scenario: Isolated databases
- **WHEN** two tests each obtain a database from the helper and write a session with the same identifier
- **THEN** neither test sees the other's session

#### Scenario: Forgotten table in a rollback
- **WHEN** a migration set's rollback omits dropping one of its tables and a test uses the helper with that set
- **THEN** the test fails at cleanup, naming the table left behind

#### Scenario: Rollback error fails the test
- **WHEN** rolling back the migrations at cleanup returns an error
- **THEN** the test is reported as failed, not merely logged

#### Scenario: Native uuid round trip
- **WHEN** a library-owned identifier is written to a uuid column in a helper database and read back
- **THEN** the identifier read back equals the one written

### Requirement: The recovery stores have behavioural suites
The test module SHALL publish a behavioural suite for the saved-recovery-code store contract and one for the recovery-record store contract. Every durable store of either contract that scrty ships SHALL run its suite, the race suite and the ambient-transaction suite on every supported backend, and the in-memory defaults SHALL run the behavioural suites. The saved-code suite SHALL show that replacing a set inside a caller's transaction that is rolled back leaves the previous set whole.

#### Scenario: Replacement rolled back with the caller
- **WHEN** the suite begins a caller-owned transaction, replaces a user's set inside it, and rolls back
- **THEN** the suite asserts, through a separate connection, that the previous set's unspent codes still match

#### Scenario: In-memory saved-code store
- **WHEN** the saved-code suite runs against the in-memory default store
- **THEN** every case passes

### Requirement: The passkey stores have behavioural suites
The test module SHALL publish a behavioural suite for the passkey credential store contract and one for the passkey user-handle store contract. Every durable store of either contract that scrty ships SHALL run its suite, the race suite and the ambient-transaction suite on every supported backend. The in-memory defaults SHALL run the behavioural suites. The durable credential store SHALL also pass the sealed-column suite for the emailed confirmation code.

#### Scenario: In-memory passkey store
- **WHEN** the passkey credential suite runs against the in-memory default store
- **THEN** every case passes

#### Scenario: Emailed code sealed at rest
- **WHEN** a credential awaiting the emailed code `SENTINEL-PASSKEY` is stored and its column is read out of band and decoded
- **THEN** neither the stored text nor the decoded bytes equal or contain `SENTINEL-PASSKEY`

#### Scenario: Insert rolled back with the caller
- **WHEN** the suite begins a caller-owned transaction, inserts a credential inside it, and rolls back
- **THEN** the suite asserts, through a separate connection, that the credential is absent

### Requirement: The enrolment suites prove the TOTP attempt charge
The MFA enrolment suite SHALL cover charging and giving back TOTP verification attempts, and the race suite SHALL release many concurrent chargers against many independent confirmed enrolments at once, requiring exactly the limit to succeed per enrolment. Each suite case SHALL be shown to fail against a store variant with the defect it targets.

#### Scenario: TOTP attempt charge race
- **WHEN** the race suite releases 20 chargers, with a limit of 5, for each of 50 independent confirmed enrolments at once
- **THEN** it passes only if every enrolment has exactly five successful charges

#### Scenario: Uncapped charge caught
- **WHEN** the suites run against a store variant whose charge ignores the limit
- **THEN** the suites fail

#### Scenario: Read-then-write charge caught
- **WHEN** the race suite runs against a store variant whose charge reads the count and then writes it unconditionally
- **THEN** the suite fails

#### Scenario: Window that never ends caught
- **WHEN** the suites run against a store variant that keeps counting in an ended window
- **THEN** the suites fail

#### Scenario: Give-back across windows caught
- **WHEN** the suites run against a store variant whose give-back ignores the window it names
- **THEN** the suites fail

### Requirement: The session suite covers activity, supersession and families
The session store suite SHALL cover, for every session store, the narrow activity write, supersession and its conflict, loading superseded sessions with their own deadlines, the sweep keeping them until their retention deadline, family revocation, deleting a user's other sessions while keeping the presenting sign-in, first-presentation recording, and the round trip of every family and supersession value. The in-memory default store SHALL pass it.

#### Scenario: Store that widens the activity write caught
- **WHEN** the session suite runs against a store variant whose activity write saves the whole record
- **THEN** the suite fails on the case that changes another field between load and activity

#### Scenario: In-memory default conforms
- **WHEN** the session suite runs against the in-memory default store
- **THEN** every activity, supersession and family case passes

### Requirement: The session suite covers reading whether a successor was used
The session store suite SHALL cover, for every session store, reading whether a superseded session's successor was used: presented, unused, superseded, no longer stored and not stored, and that the read writes nothing.

#### Scenario: Store that reads a gone successor as used caught
- **WHEN** the session suite runs against a store variant that reports a successor no longer stored as used
- **THEN** the suite fails on the case whose successor is no longer stored

### Requirement: The conformance suites prove bounded inserts
The one-time-token and passkey-credential conformance suites SHALL prove, for the one-time token store and the passkey credential store, that concurrent bounded inserts for one subject never take the count past the limit, that bounded inserts for different subjects do not block each other, and that a refused bounded insert writes nothing.

#### Scenario: Count-then-insert store
- **WHEN** the race suite runs against a store whose bounded insert counts and then inserts without a per-subject lock
- **THEN** the suite fails with more records than the limit for some subject

### Requirement: The isolation suite proves guarantees under a repeatable-read default
scrty's durable stores SHALL run, on every supported backend, the cases that decide outcomes by conditional writes and counters against a database whose default isolation is REPEATABLE READ: failure streaks, saved-code set replacement, identity provisioning and update, limiter records, and bounded inserts. Each case SHALL pass with the same outcome as at READ COMMITTED. Inside a caller's REPEATABLE READ transaction, an operation that refuses stronger isolations SHALL be shown to refuse.

#### Scenario: Store that inherits the database default
- **WHEN** a store begins its own transactions at the database default and the default is REPEATABLE READ
- **THEN** the isolation suite fails for the saved-code replacement and failure-streak cases

### Requirement: The enrolment suites prove generation-conditional writes
The enrolment suites SHALL prove that confirming an enrolment and recording an accepted time step are refused when they name an enrolment generation other than the current one, and when they name no generation. For every store, they SHALL also prove that confirming an enrolment whose device is proven is refused and changes nothing, whether or not the proof issued an emailed code, and whether or not that code has expired or run out of attempts. The race suite SHALL prove that a confirmation and a device proof of one generation, released together, never both succeed, so a store cannot pass by checking the proof and then writing separately.

#### Scenario: Store ignoring the generation
- **WHEN** the enrolment suite runs against a store whose confirmation ignores the named generation
- **THEN** the suite fails on the case that confirms naming a replaced generation

#### Scenario: Store ignoring the device proof
- **WHEN** the enrolment suite runs against a store whose confirmation ignores the device proof
- **THEN** the suite fails on the case that confirms a proven enrolment

#### Scenario: Store confirming by reading and then writing
- **WHEN** the race suite runs against a store whose confirmation checks the device proof and then writes in a separate step
- **THEN** the suite fails on the case that races a confirmation against a device proof

#### Scenario: Store whose refusal still writes
- **WHEN** the enrolment suite runs against a store whose confirmation of a proven enrolment reports false and clears the emailed code
- **THEN** the suite fails on the case that confirms a proven enrolment

#### Scenario: Store honouring only a live emailed code
- **WHEN** the enrolment suite runs against a store whose confirmation refuses a proven enrolment only while its emailed code is unexpired
- **THEN** the suite fails on the case that confirms a proven enrolment whose code has expired

### Requirement: The session suite covers the strict-rotation mark
The session store suite SHALL cover, for every session store, the strict-rotation mark: recorded by a supersession made without grace, not recorded by one made with a grace window, returned on load, never written by create or save, a save of a marked record refused as not-found, and removed with the session by the sweep once its retention deadline passes. The in-memory default store SHALL pass it.

#### Scenario: Store that drops the mark caught
- **WHEN** the session suite runs against a store variant that does not persist the strict-rotation mark
- **THEN** the suite fails on the case that loads a session superseded without grace

#### Scenario: Store whose save writes the mark caught
- **WHEN** the session suite runs against a store variant whose save writes the strict-rotation mark
- **THEN** the suite fails on the save case

#### Scenario: Store that saves onto a strictly rotated record caught
- **WHEN** the session suite runs against a store variant whose save writes a record marked as rotated without grace
- **THEN** the suite fails on the save-refused case

#### Scenario: Managers sharing a store
- **WHEN** the suite rotates a session without grace through one manager and its old identifier through another manager over the same store
- **THEN** the second rotation fails with the renewal-conflict error for every store that passes the suite

### Requirement: The session suite covers listing, metadata and binding
The shared session-store suite SHALL check that a store lists a user's live sign-ins one per family, excludes expired and superseded members, never lists another user's sessions, matches the user reference exactly, persists sign-in metadata, key binding and CSRF token unchanged, keeps all three across save, and inserts a successor with them on supersession. A listing SHALL NOT be required to return sealed fields (the retained ID token and the CSRF token) or the session identifier, which a store may keep only as a digest; the suite SHALL identify listed sign-ins by their family and SHALL NOT compare those fields in a listing. A consumer's own session store SHALL be able to run these checks.

#### Scenario: Consumer store missing the listing
- **WHEN** a consumer runs the session suite against their own store whose listing returns another user's session
- **THEN** the suite fails, naming the listing check

#### Scenario: Consumer store that lets save change the binding
- **WHEN** a consumer runs the session suite against a store whose save overwrites the key binding
- **THEN** the suite fails, naming the binding check

### Requirement: The key-store suite proves deletion
The signing-key store suite SHALL prove, for every key store, that deleting removes only the named keys, that a missing identifier or none is no error and changes nothing, that a deleted key is no longer loaded, and that a deleted identifier can be stored again. The in-memory default store SHALL pass it. The ambient-transaction suite SHALL cover deletion wherever it covers the store's other writes.

#### Scenario: Store with an over-broad delete
- **WHEN** the key-store suite runs against a store whose delete removes every record
- **THEN** the suite fails on the case that deletes only the named keys

#### Scenario: Store refusing a missing key
- **WHEN** the key-store suite runs against a store whose delete fails on an identifier it does not hold
- **THEN** the suite fails on the case that deletes a missing key

### Requirement: The provider stores have behavioural suites
The conformance suites SHALL cover every provider store, and every scrty adapter and in-memory default SHALL pass them. They SHALL be exported for consumers' own stores. The race suite SHALL prove:
- single use of codes, handles and assertion identifiers under concurrency;
- a revocation recorded before a grant is stored survives the store;
- a sign-in's end that races its code's exchange leaves the grant revoked.

#### Scenario: Consumer store fails the tombstone case
- **WHEN** a consumer's grant store lets a later write clear a grant's revoked mark, and the suite runs against it
- **THEN** the suite fails, naming the case

#### Scenario: Concurrent code spend
- **WHEN** the race suite spends one code from many goroutines against an adapter
- **THEN** exactly one spend succeeds, or the suite fails

### Requirement: Refresh token reuse is proved over scrty's own lineage stores
Reuse of a refresh token after its grace window SHALL be proved to revoke the whole grant over the in-memory lineage store and each scrty adapter's. It SHALL NOT be in the exported suite, because no consumer can supply a lineage store.

#### Scenario: Reuse after the grace window
- **WHEN** a superseded refresh token is presented after its grace window, on any scrty lineage store
- **THEN** the whole grant is revoked

### Requirement: The device authorization store has a behavioural suite
The conformance suites SHALL cover the device authorization store, and every scrty adapter and the in-memory default SHALL pass them. The suite SHALL be exported for consumers' own stores. Its race cases SHALL prove that a claim, an approval or denial, a poll record and a spend each succeed exactly once under concurrency.

#### Scenario: Concurrent spends
- **WHEN** the race suite spends one approved device code from many goroutines against an adapter
- **THEN** exactly one spend succeeds, or the suite fails

#### Scenario: A consumer store judging expiry by its own clock
- **WHEN** a consumer's device authorization store answers a user-code lookup by comparing with its own clock, and the suite runs against it
- **THEN** the suite fails, naming the case

#### Scenario: A store accepting a record no durable store could hold
- **WHEN** a store's create accepts a record with an unknown state, an approval naming no grant family, or no client, and the suite runs against it
- **THEN** the suite fails, naming the case

### Requirement: The attempt-store suite proves concurrent recording and the charge
The attempt-store suite SHALL record 32 failures for one identifier concurrently and assert that all 32 are counted. It SHALL prove the lockout charge: racing charges at a lapse record exactly one failure, a refund restores the count, and a purge keeps rows another retention still needs. It SHALL include a broken store that loses contended writes and show the suite fails it. The in-memory default SHALL run the suite with its reaper required.

#### Scenario: Lossy store rejected
- **WHEN** the suite runs against a store that drops a failure when two are recorded at once
- **THEN** the suite fails

#### Scenario: Shipped stores pass
- **WHEN** the suite runs against the in-memory store with its reaper required, and against each durable store
- **THEN** it passes
