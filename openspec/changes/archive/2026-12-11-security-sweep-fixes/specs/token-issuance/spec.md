## ADDED Requirements

### Requirement: A token verifies only in the encoding it was issued in
Verification SHALL accept a token only when each of its three segments is canonical unpadded base64url: URL alphabet, no padding, no whitespace, a length not ≡ 1 mod 4, and zero in every unused bit of its last character (RFC 4648 §3.5, RFC 7515 §2). So one issued token has exactly one string that verifies, and a consumer may key revocation, replay or rate limits on it. A non-canonical segment SHALL fail as invalid before any key is fetched.

#### Scenario: Unused bits set in the signature
- **WHEN** a token's signature segment ends in a character that decodes to the same bytes but has non-zero unused bits
- **THEN** verification fails with the invalid-token error

#### Scenario: Unused bits set in the header or payload
- **WHEN** a token's header or payload segment is altered only in the unused bits of its last character
- **THEN** verification fails with the invalid-token error

#### Scenario: The issued string verifies
- **WHEN** a token is verified exactly as it was issued
- **THEN** verification succeeds
