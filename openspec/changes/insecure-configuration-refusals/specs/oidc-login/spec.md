# Spec Delta

## ADDED Requirements

### Requirement: A symmetric ID-token algorithm needs a key as long as its hash
Construction SHALL fail with a configuration error naming the provider when the provider accepts a symmetric signature algorithm and its client secret, which is the algorithm's key, is shorter than that algorithm's hash output: 32 bytes for `HS256`, 48 bytes for `HS384`, 64 bytes for `HS512`. When several symmetric algorithms are accepted, the longest requirement SHALL apply. There SHALL be no option to accept a shorter key.

#### Scenario: Short secret
- **WHEN** a provider accepts `HS256` with a client secret of 5 bytes
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Exact length
- **WHEN** a provider accepts `HS256` with a client secret of exactly 32 bytes
- **THEN** construction succeeds

#### Scenario: Several symmetric algorithms
- **WHEN** a provider accepts `HS256` and `HS512` with a client secret of 48 bytes
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Asymmetric only
- **WHEN** a provider accepts only `RS256` and has a client secret of 5 bytes
- **THEN** construction succeeds, because the secret is not a signing key
