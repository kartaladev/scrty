# Proposal

## Why

A library-wide defect and compliance sweep, then an independent re-triage, confirmed 40 findings in released scrty (v0.7.0). Each finding is proved by a failing test, or is a documentation error measured against the code. Three of them let an attacker act against other users under default wiring:

- a login CSRF that signs a victim into the attacker's account (E2);
- a durable account lockout reachable from one source in hours (H1);
- anonymous access through a host-permit rule on HTTP/2 or fiber (A2).

The others weaken guarantees the library documents or a standard requires. This change fixes them. It ships **before** `admin-delegation` and `enumeration-timing-equalization`, because both edit code it changes.

## What Changes

The finding IDs come from the sweep. Each item states the default it sets.

**Federated login and provider**
- **E2.** A handoff code is redeemed only by the client that started the login. By default the callback sets a `__Host-` binding cookie and stores its digest with the code; redemption requires the cookie. A cross-site SPA or native app opts into a PKCE-style `handoff_challenge` / `handoff_verifier` instead. Unbound redemption is never offered. **BREAKING** for landing pages on another site, which must adopt the verifier.
- **E1.** Login starts are throttled per source, by default at 300 a minute, and the flow lifetime is capped at 30 minutes.
- **E3.** An ID token without `iat` is refused.
- **D1.** The provider's client key-set cache keeps one entry per client and drops idle entries.

**HTTP chain and adapters**
- **B1.** The password-change endpoint refuses a session that did not authenticate within the recent-authentication window. The check comes before cookie rotation, grant revocation and the consumer's function. A built-in current-password check is available as an opt-in. Recovery-pending sessions are exempt.
- **A2.** The host matcher folds ASCII letter case only.
- **J1.** fiber's header and query values are copied before the chain keeps them.
- **C1.** A request with more than one `Authorization` header is refused as malformed, before any credential interceptor.
- **B2.** Basic authentication matches its scheme case-insensitively and accepts one or more spaces after it (RFC 9110). **BREAKING** only for a client relying on `basic` being passed through unclaimed.
- **A3.** A consumer's error handler receives the request with the chain's values: the resolved client, the logger and the CSP nonce.
- **A1.** `CSPDirective` copies its sources.
- **A4.** A CORS method list holding a lower-case spelling of a method browsers upper-case is refused at construction.
- **A5.** A privilege guard naming no privilege, or a blank one, fails at wiring on every adapter.

**Tokens, credentials and recovery**
- **G1.** A token verifies only in the base64url spelling it was issued in, with every unused pad bit zero.
- **G2.** The per-user recovery limit is charged before any proof is checked, and refunded on success. A concurrent burst stays within it.
- **G3.** The notice after regenerating recovery codes is sent even when the caller has left.
- **G4.** A hold that cannot be represented is refused before anything is spent, and an overflowing hold configuration fails construction.
- **G5.** An explicitly empty one-time-token binding is refused.
- **F1.** Stored argon2id and scrypt hashes with a key under 16 bytes or a salt under 8 bytes report no match. scrypt records gain the 64-byte salt and key ceilings that argon2id has.
- **F2.** A magic-link confirm path containing `?` or `#` fails construction.
- **F5.** An opt-in NFC-normalising encoder wrapper. It falls back to the raw bytes for hashes stored before the opt-in. The default stays byte-exact.
- **F6.** An API key issued with a negative lifetime is refused; zero still means it never expires. **BREAKING** for callers that pass a negative lifetime.
- **K1.** `id.ID.IsZero` no longer depends on the mutable `id.Nil`.
- **F3, F4.** Godoc corrections only: single use of challenge methods, and Argon2id memory sizing.

**Policy, lockout, stores and expiry**
- **H1.** Account lockout records failures through a new atomic charge-first attempt-store operation. Concurrent attempts at the moment a wait lapses get one guess, across replicas. **BREAKING** for consumer attempt stores, which must implement the operation.
- **I1.** The policy engine denies an Allow decision that carries a reason or names a challenge.
- **I2.** A negative session count is treated as a failed count.
- **H2.** Purging attempts never removes a failure another lockout policy on the same durable store still counts. Each row records its retention, through a new security-state migration.
- **H3.** A durable store refuses a caller handle that is not a transaction.
- **H4.** The godoc now states that held identifiers never age out of the bounded in-memory attempt store.
- **H5.** A Redis refund across windows keeps the key's lifetime.
- **H6.** A panicking expiry observer or logger is recovered, so later tasks run and the process survives.
- **H7.** Godoc only: the default memory attempt store can purge.
- **H8.** The PostgreSQL limiter prune runs at READ COMMITTED, on both drivers.
- **H9.** Conformance pins concurrent failure recording and requires the reaper of the memory store.

**Administration and notifications**
- **I3.** An admin body with a duplicated name at any depth is refused with 422.
- **I5.** The importer can, when the consumer opts in, end sessions and revoke grants when an import changes a password or deactivates a user. The import store reports the changed fields so it can.
- **J2.** SMTP bodies are sent 7-bit as quoted-printable, so no line exceeds 998 octets.
- **J3.** A panicking event sink is logged with the panic type and frames.

**Re-triaged and left unchanged, with reasons in design.md:**
- the default consecutive-failure cap (H10);
- CSRF with neither `Origin` nor `Sec-Fetch-Site`;
- the reset-trigger and session-view check windows (I4, DH1–DH5);
- backward clock steps on outage holds (H11);
- a nil event-sink logger (unreachable).

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `oidc-login`: handoff binding (E2), per-source login-start throttle and bounded flow lifetime (E1), required `iat` (E3).
- `oidc-provider-clients`: bounded client key-set cache (D1).
- `http-security-chain`: password-change recency and opt-in current password (B1), repeated `Authorization` refused (C1), RFC 9110 Basic scheme (B2).
- `http-request-matching`: ASCII-only host folding (A2).
- `http-error-propagation`: error handler sees the chain's request values (A3).
- `cors`: case-variant method names refused at construction (A4).
- `framework-adapters`: privilege guards fail at wiring (A5), request values kept past the request are copies (J1).
- `token-issuance`: a token verifies only in its issued encoding (G1).
- `account-recovery`: concurrent user limit (G2), regeneration notice outlives the caller (G3), unrepresentable holds (G4).
- `one-time-tokens`: empty binding refused (G5).
- `password-encoding`: record floors and scrypt ceilings (F1), opt-in NFC (F5).
- `magic-link`: confirm path shape checked at construction (F2).
- `api-keys`: negative lifetime refused (F6).
- `security-policy`: contradictory allow (I1), negative session count (I2), one guess per lapse (H1), held identifiers in the bounded store (H4).
- `security-state-stores`: atomic attempt charge (H1), handoff binding stored (E2), non-transaction handle refused (H3). H8 needs no delta: the existing isolation requirement already demands READ COMMITTED for the prune.
- `store-conformance`: charge and concurrent-recording cases (H1, H9).
- `expiry-sweeping`: shared-store purge (H2), panicking observer (H6).
- `schema-migrations`: the security-state set gains a migration after its baseline.
- `admin-endpoints`: duplicate names at any depth (I3).
- `security-administration`: import revocation opt-in (I5).
- `email-notification`: 7-bit transfer (J2).

## Impact

- **Code:**
  - root module: `authenticate/{oidc,password,magiclink,apikey,passkey,mfa}`, `httpsec`, `oidcprovider`, `token`, `token/onetime`, `recovery`, `policy`, `policy/lockout`, `store/{sqlstore,migrate}`, `internal/{pglimiter,eventsink}`, `expiry`, `admin`, `notify`, `pkg/id`;
  - nested modules: `httpsec/{fibersec,ginsec}`, `store/{pgxstore,gormstore}`, `ratelimit/redisstore`, `expiry/sweep`, `test`.
- **Ports (BREAKING for consumer implementations):**
  - the lockout attempt store gains a charge operation (H1);
  - the handoff store records a binding (E2);
  - the import store reports changed fields, and `Importer.Import` returns a result carrying them (I5).
- **Schema:** one new security-state migration, adding the handoff binding and per-row attempt retention. It applies to populated databases.
- **Order:**
  - This change lands first.
  - `enumeration-timing-equalization` is then refreshed: its recovery limiter order (D7, task 6.1), its lockout store calls (D8, tasks 7.1–7.2), and its `basic.go` and godoc line references.
  - `admin-delegation` is then refreshed:
    - its importer lane, against the new import-store report;
    - its failure-modes table, which gains a row for a refused non-transaction handle;
    - the super-actor and promotion-on-removal cross-references recorded in `design.md`.
  - `sign-in-pages` depends on B1 (its password page) and on A3 (the nonce in refusals).
- **Dependencies:** none new. `golang.org/x/text` is already in the module graph, for NFC.

## References

The full list is in `design.md`, grouped by decision. The primary standards are:

- RFC 6749
- RFC 9700
- OIDC Core 1.0
- RFC 9110
- RFC 4648
- RFC 7515
- RFC 9106
- RFC 8259
- RFC 6152
- RFC 5321
- NIST SP 800-63B-4
- OWASP ASVS 5.0
