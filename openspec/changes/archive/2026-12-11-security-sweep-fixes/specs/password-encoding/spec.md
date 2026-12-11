## MODIFIED Requirements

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

## ADDED Requirements

### Requirement: A stored hash too short to verify reports no match
Matching SHALL report no match, and the encoder SHALL NOT recognise the record as one it can verify, when a stored Argon2id or scrypt hash records a derived key shorter than 16 bytes or a salt shorter than 8 bytes. A short key lets wrong passwords match by chance. The floors are a stated limit with no override.

#### Scenario: One-byte derived key
- **WHEN** a stored Argon2id hash records a 1-byte derived key, and 2000 wrong passwords are matched against it
- **THEN** none of them is reported as a match, and the right password is not reported as a match either

#### Scenario: Sixteen-byte derived key
- **WHEN** a stored scrypt hash records a 16-byte derived key and an 8-byte salt
- **THEN** the right password matches and a wrong one does not
