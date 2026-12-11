## ADDED Requirements

### Requirement: The client key-set cache holds at most one entry per client and drops idle ones
The provider's cache of client key sets SHALL hold at most one entry per client. A client whose key-set URL changes SHALL replace its entry, not add one. An entry that has outlived its lifetime and has no open failure backoff or refetch cooldown SHALL be dropped within one minute of the next cache write. Dropping an entry SHALL never fail an assertion: a later assertion fetches the set again.

#### Scenario: A client moves its key-set URL many times
- **WHEN** one client's key-set URL is changed 500 times and the client authenticates once after each change
- **THEN** the cache holds one entry for that client

#### Scenario: Idle clients
- **WHEN** 500 clients each authenticate once, and the cache is written again after their sets' lifetime, the cooldown and one minute have passed
- **THEN** the cache holds fewer than 500 entries

#### Scenario: A dropped client authenticates again
- **WHEN** a client whose entry was dropped sends an assertion signed with a key its set publishes
- **THEN** the set is fetched again and the client is authenticated
