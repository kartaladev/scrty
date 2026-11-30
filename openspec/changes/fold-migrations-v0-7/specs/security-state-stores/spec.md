# Spec Delta

## MODIFIED Requirements

### Requirement: A sign-in's proof survives every durable store
Durable stores of pending requests, browser sessions, authorization codes, device authorizations and grants SHALL store and return unchanged a sign-in's second-factor marker and its federated evidence (provider, issuer, `amr` in order, `acr`). A record stored without them SHALL read back with no marker and no evidence, including a row whose proof columns are NULL and a stored sign-in document that holds none of the values. The values SHALL be stored unsealed.

#### Scenario: Grant round trip across backends
- **WHEN** a grant recording a verified second factor and the federated evidence `corp`, `https://idp.example`, `["mfa"]`, `urn:corp:loa:2` is stored through one supported backend and loaded through another
- **THEN** it loads with the same marker and evidence

#### Scenario: Code carries it to the grant
- **WHEN** an authorization code is stored with a sign-in whose second factor was verified, and is redeemed through another backend
- **THEN** the grant it makes records the verified second factor

#### Scenario: Record from before the upgrade
- **WHEN** a grant, an authorization code or a browser session whose proof columns are NULL is loaded
- **THEN** it reads back with no marker and no evidence

#### Scenario: Sign-in document without the values
- **WHEN** a pending request or a device authorization whose stored sign-in document holds no marker and no evidence is loaded
- **THEN** it reads back with no marker and no evidence

### Requirement: A persistent browser cookie choice survives a durable store
Durable session stores SHALL store and return unchanged a session's persistent-cookie mark. A session stored without it, including a row whose mark column is NULL, SHALL read back with it unset.

#### Scenario: Mark round trip across backends
- **WHEN** a session created with the persistent-cookie mark is saved through the store of one supported backend and loaded through another
- **THEN** it loads with the mark set

#### Scenario: Session stored before the migration
- **WHEN** a session row whose persistent-cookie column is NULL is loaded
- **THEN** it loads with the mark unset
