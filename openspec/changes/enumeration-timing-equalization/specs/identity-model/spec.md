## MODIFIED Requirements

### Requirement: The user reference is opaque and consumer-owned
The library SHALL treat a user reference as an opaque string: it SHALL store, compare and return it byte-for-byte, and SHALL NOT parse it, change its case, trim it or derive meaning from its format. Role, organization and group identifiers SHALL follow the same rules. The one exception is the reserved form of a dummy subject, which only the library creates and which the library recognises by its form; a consumer reference in that form is not supported.

#### Scenario: Arbitrary format round trip
- **WHEN** user details whose reference is `Tenant-7/ÅSA:0042 ` are mapped to a principal
- **THEN** the principal carries exactly `Tenant-7/ÅSA:0042 `, including the trailing space

#### Scenario: References differing only in case
- **WHEN** user references `abc` and `ABC` are compared
- **THEN** they are different users

#### Scenario: Reserved dummy form
- **WHEN** the library is asked whether a reference it derived for an unknown identifier is a dummy subject, and whether `Tenant-7/ÅSA:0042 ` is
- **THEN** it answers yes for the first and no for the second

## ADDED Requirements

### Requirement: A loader costs the same whether the user is found or not
The user-loader and email-loader contracts SHALL state that a loader should do the same work, and make the same number of store round trips, for a user it finds as for one it does not. The documentation SHALL state that a loader whose costs differ lets response time reveal which accounts exist in every flow that looks a user up (login, recovery, password reset, magic link), and that the library cannot correct for it.

#### Scenario: Documented on the ports
- **WHEN** a consumer reads the documentation of the user loader and the email loader
- **THEN** it states the equal-cost expectation and the consequence of a loader that breaks it

### Requirement: An identifier's matched form follows the loader
The library SHALL take an identifier's matched form, the form under which case variants reach one account, as the username exactly and the email lowercased by default, as the default stores match them. A loader SHALL be able to declare its own forms through an optional interface, which the library then uses. The documentation SHALL state that the default lowercasing can differ from a database's on some non-ASCII letters.

#### Scenario: Default forms
- **WHEN** the matched forms of the username `Ada` and the email `Ada@Example.COM` are taken with the default store
- **THEN** they are `Ada` and `ada@example.com`

#### Scenario: Consumer loader that folds usernames
- **WHEN** the consumer's user loader declares that it matches usernames ignoring case, and the matched form of `Ada` is taken
- **THEN** it is the form that loader declares, the same as for `ada`

### Requirement: An unknown subject has a deterministic dummy subject
For an identifier that names no usable account, the library SHALL derive a dummy subject from the identifier's matched form: a user reference in the reserved form, computed by SHA-256 from a fixed domain string and the matched form, the same on every replica without configuration. A function SHALL report whether a reference is a dummy subject.

#### Scenario: Deterministic
- **WHEN** the dummy subject of `nobody` is derived twice, in two processes
- **THEN** both derivations are equal, and the predicate reports each as a dummy subject

#### Scenario: Case variants of an email share one dummy
- **WHEN** the dummy subjects of the emails `Nobody@x.example` and `nobody@x.example` are derived through their matched forms
- **THEN** they are equal

#### Scenario: Real references are not dummy subjects
- **WHEN** the predicate is asked about a user reference the default store assigned
- **THEN** it reports false

### Requirement: A dummy subject never acts or appears as a user
No flow SHALL let a dummy subject authenticate, complete a recovery, be issued a token or code, or be sent a message. No event, notification or log record SHALL name a dummy subject as a user.

#### Scenario: A check that passes for a dummy subject
- **WHEN** a recovery against a dummy subject passes every check it runs
- **THEN** it is still refused with the recovery-refused error and nothing is spent
