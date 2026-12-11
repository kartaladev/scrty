# password-encoding Specification

## Purpose

Hashes and verifies passwords with a safe default algorithm and replaceable parameters above a stated floor. Verification costs the same whether or not a password matches, so a caller can make a login for an unknown user take as long as a wrong password.

## Requirements

### Requirement: Argon2id is the default encoding
With no configuration, the default password encoder SHALL use Argon2id with 64 MiB of memory, 1 iteration, 4 threads, a 16-byte random salt and a 32-byte derived key. The encoded result SHALL name the algorithm and carry the memory, iterations, threads, salt and derived key needed to verify it.

#### Scenario: Default encoding
- **WHEN** a password is encoded by the default encoder
- **THEN** the result begins with `argon2id$65536$1$4$`
- **AND** it matches the same password

#### Scenario: Salted
- **WHEN** the same password is encoded twice
- **THEN** the two results differ and both match the password

### Requirement: bcrypt and scrypt are available
The library SHALL provide a bcrypt encoder, with a default cost of 10, and a scrypt encoder, with defaults N = 32768, r = 8, p = 1, a 16-byte random salt and a 32-byte derived key. Each SHALL match passwords it encoded, and a consumer SHALL be able to choose either in place of Argon2id. The scrypt encoded result SHALL name the algorithm and carry N, r, p, the salt and the derived key.

#### Scenario: scrypt round trip
- **WHEN** a password is encoded by the scrypt encoder with no options
- **THEN** the result begins with `scrypt$32768$8$1$`
- **AND** it matches the same password

#### Scenario: Consumer chooses bcrypt
- **WHEN** a consumer configures the bcrypt encoder with cost 12 and encodes a password
- **THEN** the result is a bcrypt hash at cost 12 that matches the password

### Requirement: Matching reads parameters from the stored hash
Matching SHALL derive the key using the parameters recorded in the stored hash, not the encoder's current parameters. It SHALL compare derived keys in constant time. A wrong password, a stored hash that cannot be parsed, and a stored hash of another algorithm SHALL each report no match.

#### Scenario: Older parameters
- **WHEN** an Argon2id encoder configured with 128 MiB of memory matches a password against a hash that encoder's algorithm produced with 64 MiB
- **THEN** it reports a match for the correct password

#### Scenario: Wrong password
- **WHEN** `hunter3` is matched against the encoding of `hunter2`
- **THEN** no match is reported

#### Scenario: Malformed or foreign hash
- **WHEN** a password is matched by the Argon2id encoder against `argon2id$65536$1$4$!!!$AAAA`, and against a scrypt hash
- **THEN** no match is reported in either case

### Requirement: Parameters are replaceable above a stated floor
Every encoding parameter SHALL be configurable. Constructing an encoder below the floor SHALL fail with a "weak parameters" error that names the parameter. The floors SHALL be:
- Argon2id: either at least 46 MiB of memory with at least 1 iteration, or at least 19 MiB of memory with at least 2 iterations; at least 1 thread; a salt of at least 16 bytes; a derived key of at least 32 bytes;
- bcrypt: a cost of at least 10;
- scrypt: N of at least 32768, r of at least 8, and p of at least 1.

#### Scenario: Weak Argon2id memory
- **WHEN** an Argon2id encoder is constructed with 19 MiB of memory and 1 iteration
- **THEN** construction fails with a "weak parameters" error naming memory and iterations

#### Scenario: Weak bcrypt cost
- **WHEN** a bcrypt encoder is constructed with cost 8
- **THEN** construction fails with a "weak parameters" error naming cost

#### Scenario: Consumer raises parameters
- **WHEN** a consumer constructs an Argon2id encoder with 128 MiB of memory and 3 iterations
- **THEN** new encodings begin with `argon2id$131072$3$`

### Requirement: bcrypt never matches by truncation
The bcrypt encoder SHALL refuse to encode a password longer than 72 bytes, with a "password too long" error that callers can identify. Matching a password longer than 72 bytes SHALL report no match, even when its first 72 bytes equal the stored password. The bcrypt encoder SHALL also refuse to encode a password containing a NUL byte, with an error that callers can identify, and matching a password containing a NUL byte SHALL report no match, because bcrypt's key schedule makes a password and its NUL-joined repetition the same credential.

#### Scenario: Exactly 72 bytes
- **WHEN** a 72-byte password is encoded with bcrypt
- **THEN** encoding succeeds and the password matches

#### Scenario: 73 bytes refused
- **WHEN** a 73-byte password is encoded with bcrypt
- **THEN** encoding fails with an error identifiable as "password too long"

#### Scenario: Shared 72-byte prefix
- **WHEN** a 73-byte password whose first 72 bytes equal a stored 72-byte password is matched against that password's bcrypt hash
- **THEN** no match is reported

#### Scenario: NUL-joined repetition
- **WHEN** `hunter2\x00hunter2` is matched against the bcrypt hash of `hunter2`
- **THEN** no match is reported

#### Scenario: NUL refused on encoding
- **WHEN** a password containing a NUL byte is encoded with bcrypt
- **THEN** encoding fails with an identifiable error

### Requirement: A mismatch costs the same work as a match
Matching against a hash SHALL perform the full key derivation its parameters specify, whether or not the password matches. A hash that the encoder produces when a caller is constructed SHALL therefore serve as a decoy: matching any presented password against it SHALL cost the same work as matching against a stored hash produced with the same algorithm and parameters.

The Argon2id and scrypt encoders SHALL additionally perform that derivation whatever the presented password's length. The bcrypt encoder is exempt from the length rule, and SHALL refuse an input longer than 72 bytes before deriving anything, because deriving would match by truncation; the cost of that refusal reveals only the length of the password the caller supplied.

#### Scenario: Decoy for an unknown user
- **WHEN** a decoy hash is encoded at construction, and matching a wrong password against it and matching a wrong password against a stored hash with the same parameters are each benchmarked
- **THEN** their median durations differ by less than 10 percent

#### Scenario: bcrypt refuses an over-length password rather than deriving
- **WHEN** a password longer than 72 bytes is matched against a bcrypt hash
- **THEN** it is refused without a derivation, and the refusal is not treated as a match

#### Scenario: Decoy follows consumer parameters
- **WHEN** a consumer configures Argon2id with 128 MiB of memory and a decoy hash is encoded with that encoder
- **THEN** matching against the decoy performs a derivation using 128 MiB of memory

### Requirement: Password bytes are hashed exactly as given
Encoders SHALL hash the password exactly as given, without trimming, case folding or Unicode normalization. A consumer SHALL be able to opt in to Unicode Normalization Form C by wrapping an encoder: the wrapper SHALL encode the NFC form, and SHALL match the NFC form first, then the bytes as given, so that hashes stored before the opt-in still match. Through the wrapper every match SHALL derive both forms, so a match and a mismatch cost the same work, twice that of the wrapped encoder; the documentation SHALL say so.

#### Scenario: Different normalization forms
- **WHEN** a password containing `é` as one code point is encoded, and the same text with `e` followed by a combining acute accent is matched against it
- **THEN** no match is reported

#### Scenario: Normalization opted in
- **WHEN** the consumer wraps the encoder for NFC, a password containing `é` as `e` followed by a combining acute accent is encoded, and the same text with `é` as one code point is matched against it
- **THEN** a match is reported

#### Scenario: Hash stored before the opt-in
- **WHEN** a password containing `e` followed by a combining acute accent was encoded without the wrapper, and the same bytes are matched through the NFC wrapper
- **THEN** a match is reported

### Requirement: Salt failures are reported
When a salt cannot be read from the secure random source, encoding SHALL return an error wrapping the cause and SHALL NOT return an encoded hash.

#### Scenario: Random source fails
- **WHEN** the random source fails while a password is encoded
- **THEN** encoding returns an error wrapping that failure and no hash

### Requirement: A stored hash cannot demand unbounded work
Matching SHALL report no match, without deriving a key, for a stored hash whose parameters exceed the record ceilings:
- Argon2id: 1 GiB of memory, 16 iterations, 16 threads, a 64-byte salt, a 64-byte derived key;
- bcrypt: a cost of 16;
- scrypt: p of 16, a working memory of `(N + p) × 128 × r` bytes above 1 GiB, a 64-byte salt, a 64-byte derived key.

The ceilings are a stated limit with no override, because a stored hash is data the library must not let consume the process.

#### Scenario: scrypt parallelism beyond the ceiling
- **WHEN** a password is matched against a stored scrypt hash with N 32768, r 8 and p 1073741823
- **THEN** no match is reported, quickly, and no key is derived

#### Scenario: bcrypt cost beyond the ceiling
- **WHEN** a password is matched against a stored bcrypt hash of cost 20
- **THEN** no match is reported without running bcrypt

#### Scenario: Argon2id threads beyond the ceiling
- **WHEN** a password is matched against a stored Argon2id hash recording 64 threads
- **THEN** no match is reported

#### Scenario: scrypt derived key beyond the ceiling
- **WHEN** a password is matched against a stored scrypt hash recording a 1 MiB derived key
- **THEN** no match is reported and no key is derived

### Requirement: An encoder cannot be built to produce hashes it would refuse
Constructing an encoder with any parameter above its record ceiling SHALL fail with the encoder's invalid-parameters error (`password.ErrInvalidParameters`, the package's configuration error), naming the parameter.

#### Scenario: scrypt parallelism above the ceiling
- **WHEN** a scrypt encoder is constructed with p 32
- **THEN** construction fails with an error naming p

#### Scenario: bcrypt cost above the ceiling
- **WHEN** a bcrypt encoder is constructed with cost 17
- **THEN** construction fails with an error naming cost

#### Scenario: At the ceiling
- **WHEN** an Argon2id encoder is constructed with 1 GiB of memory and 16 iterations
- **THEN** construction succeeds, and a password it encodes matches

### Requirement: An encoder can report that a stored hash needs upgrading
Every encoder, a consumer's own included, SHALL report, for a stored hash, whether it needs upgrading to the encoder's current output. For each built-in encoder: a hash of the encoder's own algorithm produced with weaker parameters, or a hash of any other algorithm, needs upgrading; a hash produced with the current parameters, or stronger ones, does not. The report SHALL derive no key.

#### Scenario: Raised Argon2id memory
- **WHEN** an Argon2id encoder at 128 MiB is asked about a stored Argon2id hash at 64 MiB
- **THEN** it reports that the hash needs upgrading

#### Scenario: Current parameters
- **WHEN** the same encoder is asked about a hash it produced itself
- **THEN** it reports that no upgrade is needed

#### Scenario: Stronger parameters
- **WHEN** an Argon2id encoder at 64 MiB is asked about a stored Argon2id hash at 128 MiB
- **THEN** it reports that no upgrade is needed

#### Scenario: Another algorithm
- **WHEN** an Argon2id encoder is asked about a stored bcrypt hash
- **THEN** it reports that the hash needs upgrading

#### Scenario: Unparseable hash
- **WHEN** an encoder is asked about a value that is no hash it can parse
- **THEN** it reports that no upgrade is needed, so a login never re-encodes a password whose stored value it could not have verified

### Requirement: A stored hash too short to verify reports no match
Matching SHALL report no match, and the encoder SHALL NOT recognise the record as one it can verify, when a stored Argon2id or scrypt hash records a derived key shorter than 16 bytes or a salt shorter than 8 bytes. A short key lets wrong passwords match by chance. The floors are a stated limit with no override.

#### Scenario: One-byte derived key
- **WHEN** a stored Argon2id hash records a 1-byte derived key, and 2000 wrong passwords are matched against it
- **THEN** none of them is reported as a match, and the right password is not reported as a match either

#### Scenario: Sixteen-byte derived key
- **WHEN** a stored scrypt hash records a 16-byte derived key and an 8-byte salt
- **THEN** the right password matches and a wrong one does not
