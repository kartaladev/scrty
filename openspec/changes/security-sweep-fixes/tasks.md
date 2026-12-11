# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the reason the finding states. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Doubles come from `use-mockgen`. PostgreSQL and Redis come from `use-testcontainers`, through the existing helpers in `test/internal/storefix`. Finding IDs (E2, H1, …) and decisions (D1–D31) refer to `design.md`. Each task states how completion is verified.

**Prerequisites.**
- Every decision in `design.md` is settled (2026-12-10).
- This change lands before `admin-delegation` and `enumeration-timing-equalization`.

**Scoped verification** (`test-scope.md`). Each group names its own focused run. After a group, also run:

- the changed root packages and their dependents, found with `go list` as `test-scope.md` shows;
- `go vet` and `gofmt -l` over the touched packages;
- for a group that touches a port or a store, the nested modules that implement it: `(cd store/pgxstore && go test -race -count=1 ./...)`, `(cd store/gormstore && go test -race -count=1 ./...)`, and `(cd test && go test -race -count=1 ./<suite>/...)`, which needs Docker.

## 1. Schema: one security-state migration after the baseline

- [x] 1.1 Add `store/migrate/securitystate/20261210000000_handoff_binding_attempt_retention.sql` (D21). It adds:
  - `scrty_oidc_handoffs.binding_kind` and `binding_digest`, nullable;
  - `retain_until` on `scrty_login_attempts` and `scrty_login_failure_streaks`, back-filled from the longest default lockout window, then `NOT NULL`, with an index;
  - `lock_timeout`, and a Down that drops exactly these.

  Red: `TestSecurityStateMigration_HandoffBindingAttemptRetention`, a new test covering the `schema-migrations` scenarios:
  - "Populated database" (attempts and an unexpired handoff present before Up; every attempt reads a retention);
  - "Rollback" (only the baseline's columns remain).

  The existing `TestSecurityStateMigrations_VersionTable` and `TestSecurityStateBaseline` are updated for "One migration recorded" (baseline plus this one, in order), and `TestSecurityStateMigrations_Schema` for the new columns.

  Verified by `(cd test && go test -race -count=1 -run 'TestSecurityState|TestMigrations|TestPopulatedMigration' . ./...)` and `go test -count=1 ./store/migrate/`.

## 2. Tokens and identifiers

- [x] 2.1 G1 (D12): `canonicalCompact` refuses a segment of length ≡ 1 mod 4, and non-zero unused bits in the last character, for all three segments, before any key fetch. Replace the invalid placeholder `"any.token.here"` in the two tests that use it.
  - Red: new rows of `TestVerifyRejectsNonCanonicalEncoding` for unused bits set in the header, payload and signature, plus a length ≡ 1 row (`token-issuance` scenarios).
  - Verified by `go test -race -count=1 ./token/`.
- [x] 2.2 G5 (D15): `onetime` refuses an explicitly given empty binding with `ErrConfig`, and stores nothing.
  - Red: `TestIssue_ExplicitEmptyBindingIsRefused` (table: empty given, refused; none given, unbound).
  - Verified by `go test -race -count=1 ./token/onetime/ ./authenticate/passkey/ ./authenticate/magiclink/`.
- [x] 2.3 K1 (D19): `ID.IsZero` compares with `ID{}`, and the 31 library comparisons against `id.Nil` outside tests switch to `IsZero()`, found with gopls references. `Nil`'s godoc says not to assign it.
  - Red: `TestIsZero_UnaffectedByWritesToNil`.
  - Verified by `go test -count=1 ./pkg/id/`, then the dependents found with `go list`.

## 3. Credentials

- [x] 3.1 F1 (D16): Argon2id and scrypt parsers refuse a derived key under 16 bytes or a salt under 8 bytes: not recognised, no match. scrypt gains the 64-byte salt and key ceilings.
  - Red: `TestMatch_ShortDerivedKeyRecordIsNotAVerifier` (table: 1-byte key refused; 16-byte key with 8-byte salt matches; scrypt 1 MiB key refused without deriving).
  - Verified by `go test -race -count=1 ./authenticate/password/`.
- [x] 3.2 F5 (D17): add `password.WithNFC(enc)`.
  - `Encode` hashes the NFC form.
  - `Match` derives both forms and matches if either does, so every call costs two derivations.
  - `NeedsUpgrade` reports a raw-form match.
  - The godoc states the doubled cost and the default (off).

  Red: `TestWithNFC` (table: composed versus decomposed matches through the wrapper; a pre-opt-in raw hash matches and needs an upgrade; a mismatch derives twice; the unwrapped encoder still refuses a different form).

  Verified by `go test -race -count=1 ./authenticate/password/`.
- [x] 3.3 F4 and F3 (D24): correct the `NewArgon2idEncoder` and `WithPasswordVerificationLimit` godoc on peak memory. Correct the `mfa.Method.Verify` and `ChallengeMethod` godoc on single use.
  - No test (documentation only).
  - Verified by `go doc ./authenticate/password NewArgon2idEncoder` and `go doc ./authenticate/mfa Method` reading as stated.
- [x] 3.4 F2 (D11): `validateConfirmPath` refuses `?` and `#` with `ErrConfig`.
  - Red: new rows in `links_options_test.go` (fragment, query), plus `TestRequest_EmailedLinkCarriesTokenInQuery`.
  - Verified by `go test -race -count=1 ./authenticate/magiclink/`.
- [x] 3.5 F6 (D18): `apikey` `Issue` refuses a negative lifetime with `ErrConfig`, and stores nothing. Zero still never expires. Update the godoc.
  - Red: a "negative lifetime" row in the issue table.
  - Verified by `go test -race -count=1 ./authenticate/apikey/`.

## 4. Recovery

- [x] 4.1 G2 (D13): `checkUserLimit` charges the user limit. `Refund` runs on success, a password-check outage, a caller-ended load, a code-store outage, a credential-issue failure and busy. `refuse` stops calling `RecordFailure`. Update the mock expectations and the op names in `detached_deadline_test.go`, `events_test.go`, `limiter_porterr_test.go`, `codes_burst_test.go` and `recover_test.go`.
  - Red: `TestRecover_ConcurrentPasswordGuessesStayWithinUserLimit` (20 concurrent, limit 5, under `-race`); `TestRecover_UserChargeRefunded` (table: success; each outage).
  - Verified by `go test -race -count=1 ./recovery/`.
- [x] 4.2 G3 (D14): `Regenerate` loads the user and sends the notice detached after the write, bounded by `detach.WriteTimeout`.
  - Red: `TestRegenerate_NotifiesEvenWhenCallerLeavesAfterTheSetIsWritten`.
  - Verified by `go test -race -count=1 ./recovery/`.
- [x] 4.3 G4 (D14): an unrepresentable hook hold is refused before any spend, as a hook failure. `WithHoldDelay` refuses `delay + window` overflow at construction.
  - Red: `TestRecover_RiskHoldOutOfRangeStrandsNoProof`; `TestNewRecoverer_RefusesHoldWhoseTokenLifetimeOverflows`.
  - Verified by `go test -race -count=1 ./recovery/`.

## 5. Policy engine

- [x] 5.1 I1 (D26): `EvaluatePhase` denies an Allow carrying a Reason or a Challenge (sanitised reason, or `ErrDenied`). Add `AllowDecision`, `DenyDecision` and `ChallengeDecision`. Update the Outcome and Decision godoc. Flip the row at `policy_porterr_test.go:270`.
  - Red: `TestEngine_RefusesContradictoryAllow` (table: reason with no outcome; challenge with no outcome; plain zero still allows).
  - Verified by `go test -race -count=1 ./policy/`.
- [x] 5.2 I2 (D26): `ConcurrentSessions` denies a negative count as a failed count.
  - Red: a "negative count" row in `concurrent_test.go`.
  - Verified by `go test -race -count=1 ./policy/`.

## 6. Lockout: the atomic charge (H1) and retention (H2), core and memory store

- [x] 6.1 Add `ChargeRule`, `Charge`, `ChargeFailures` and `Refund` to the attempt-store port, plus `Policy.Charge` and `Policy.Refund`, implemented by the memory store under its per-key lock (D20), with godoc stating the contract.
  - Red: `TestMemoryAttemptStore_ChargeAtLapseRecordsOne` (32 racing charges after a lapse record exactly one; a refund restores the count; a charge at the ceiling is refused).
  - Verified by `go test -race -count=1 ./policy/lockout/`.
- [x] 6.2 Each failure and each streak records its retention (D22): `lockout.Store` gains `RecordFailureUntil`/`RecordFailuresUntil` (the plain `RecordFailure`/`RecordFailures` of `policy.AttemptStore` keep the 24 h default), `AddStreakFailure` gains `retainUntil`, the policy passes `at + window` on every failure write through the new methods (no write through `ChargeFailures` with an admit-all rule), and `DeleteExpiredAttempts`/`DeleteExpiredStreaks` replace the cutoff purges. The memory store keeps its clamp, and `ExpiryTask` and `PurgeExpired` call the new methods.
  - Red: `TestMemoryAttemptStore_RecordsRetention`.
  - Verified by `go test -race -count=1 ./policy/lockout/`.
- [x] 6.3 Correct the false claims (D20, D24, H4, H7):
  - `lockout.go:150-157` (the per-source bound) and `lockout_options.go:188-196` ("about four days");
  - the memory store's capacity godoc on holds (H4);
  - `ExpiryTask`'s "cannot purge" (H7).

  Red: `TestMemoryAttemptStore_HeldIdentifiersFillTheStore` pins the documented behaviour (the `security-policy` scenario "Store full of held identifiers").

  Verified by `go test -race -count=1 ./policy/lockout/` and by reading the `go doc` output.
- [x] 6.4 Extend `test/storetest` attempt suite (H9, D25):
  - a 32-way concurrent `RecordFailure` case;
  - the `ChargeFailures`/`Refund` race and refund cases;
  - the charge failure paths: a key the store cannot hold is refused with nothing written; an unstorable typed identifier charges the key alone with `ErrTypedRecordNotStored` and a refund removes it; a `Refund` of an unreadable or foreign charge errors and deletes nothing;
  - a shared-retention purge case;
  - a lossy broken variant, with a test proving the suite fails it;
  - the memory store run with `RequireReaper()`, and the stale comments in `broken_attempts_test.go` and `memory_test.go` fixed.

  Red: `TestAttemptStoreSuite_RejectsAStoreThatLosesConcurrentFailures`.

  Verified by `(cd test && go test -race -count=1 ./storetest/)`.

- [x] 6.5 Amend the unreleased migration `20261210000000_handoff_binding_attempt_retention.sql` (D21): back-fill `scrty_login_failure_streaks.retain_until` with `newest_failure_at + interval '30 days'` and give that column `DEFAULT now() + interval '30 days'`; attempts keep `+ 24 hours`. Add the partial index `ON scrty_login_failure_streaks (retain_until) WHERE held_at IS NULL` (and drop it in Down). Update the migration pins.
  - Red: the populated-database migration test gains a streak whose newest failure is 3 days old; after the migration, `DeleteExpiredStreaks(now)` keeps it.
  - Verified by `(cd store/migrate && go test -count=1 ./...)` and `(cd test && go test -race -count=1 -run 'Migration' .)`.

- [x] 6.6 Only a judged-wrong password advances the consecutive count (D20): `Charge` takes the window slot only; `Policy.Fail(ctx, Charge) error` advances the streak and emits the lock/held reports and events, and refuses a zero, not-admitted or already-failed charge; a charge that finds its identifier held after `Fail` is refused as held; `Charge` formats without its identifiers. Godoc: `ChargeRule` caller obligations (non-zero `Since`, `RetainUntil` after `at`), `ChargeFailures` second connection inside a caller's transaction, `PurgeExpired` and the durable stores' shared-identifier limit (D22).
  - Red: `TestPolicy_RefundedChargesDoNotHold` (cap 6; six charge+refund pairs; the seventh charge is admitted, no hold, no lock reported); `TestPolicy_FailAdvancesTheStreak` (table: wrong password holds at the cap; double `Fail` refused; not-admitted refused); `TestPolicy_ChargeRefusedWhenHeldMeanwhile`.
  - Verified by `go test -race -count=1 ./policy/lockout/` and `(cd test && go test -race -count=1 ./storetest/)`.

## 7. Lockout charge and retention on durable stores

- [x] 7.1 sqlstore implements `ChargeFailures`/`Refund`: per-key `pg_advisory_xact_lock` in its own READ COMMITTED transaction, recording only while no wait is owed and the window is under the ceiling. It also writes `retain_until` and purges by `retain_until <= cutoff` for attempts and streaks (D20, D22).
  - Red: the attempt suite from 6.4 run against sqlstore, plus `TestLockoutPurge_SharedStoreKeepsWhatAnotherPolicyCounts` (the sqlstore row, and the streaks row).
  - Verified by `(cd test && go test -race -count=1 -run 'TestAttemptStore|TestLockoutPurge|TestIsolation' ./sqlstore/ .)`.
- [x] 7.2 pgxstore: the same as 7.1. It can run in parallel with 7.3.
  - Verified by `(cd store/pgxstore && go test -race -count=1 ./...)` and `(cd test && go test -race -count=1 -run 'TestAttemptStore|TestLockoutPurge' ./pgxstore/ .)`.
- [x] 7.3 gormstore: the same as 7.1, including the gorm model columns.
  - Verified by `(cd store/gormstore && go test -race -count=1 ./...)` and `(cd test && go test -race -count=1 -run 'TestAttemptStore|TestLockoutPurge' ./gormstore/ .)`.

## 8. Store and limiter robustness

- [x] 8.1 H3 (D23): gormstore `usable` refuses a handle whose `ConnPool` is not a `gorm.TxCommitter`. sqlstore `resolveConn` refuses `*sql.DB`/`*sql.Conn`. The ambient `InsertWithin` paths probe an opaque wrapper with `SAVEPOINT`, and the savepoint-based operations map 25P01 the same way. Add broken-wiring rows to each backend's `TestAmbientTx_Scenarios` (the shared `storetest` ambient suite has no pool-resolving harness, and pgx is immune by type). The error is `ErrNotATransaction`.
  - Red: `TestInsertWithin_RefusesAHandleThatIsNoTransaction` (table: attached pool; resolver returns pool; real transaction keeps the bound) in `test/gormstore` and `test/sqlstore`.
  - Verified by `(cd test && go test -race -count=1 -run 'TestInsertWithin|TestAmbient' ./gormstore/ ./sqlstore/)` and `(cd store/gormstore && go test -race -count=1 ./...)`.
- [x] 8.2 H8 (D25): the `pglimiter.Runner` gains a READ COMMITTED `Exec` with a result, and `Prune` uses it per batch on sqlstore and pgx. Pin the prune under a REPEATABLE READ default in `test/pg_ratelimit_isolation_test.go`, beside the shared isolation suite.
  - Red: `TestPGLimiter_PruneSucceedsUnderARepeatableReadDefault` (sqlstore and pgx rows).
  - Verified by `(cd test && go test -race -count=1 -run 'TestPGLimiter' .)`.
- [x] 8.3 H5 (D25): `luaCarryOnNewest` runs `ZADD` before `ZREM`.
  - Red: `TestRedisLimiter_RefundAcrossWindowsKeepsKeyLifetime`.
  - Verified by `(cd test && go test -race -count=1 -run 'TestRedisLimiter' .)` and `(cd ratelimit/redisstore && go test -race -count=1 ./...)`.
- [x] 8.4 H6 (D25): `expiry.Runner.report` calls the observer and logger through `internal/recovered.Call`, and logs a recovered panic once.
  - Red: `TestRunner_ReportPanicDoesNotStopLaterTasks` (observer and logger rows); `TestSweeper_ObserverPanicDoesNotEndTheProcess` (child process, in `expiry/sweep`).
  - Verified by `go test -race -count=1 ./expiry/` and `(cd expiry/sweep && go test -race -count=1 ./...)`.

## 9. OIDC relying party core and handoff stores

- [x] 9.1 E3 (D3): ID-token verification requires `iat`.
  - Red: a "missing issued-at" row in `verify_test.go`, with a present-`iat` control.
  - Verified by `go test -race -count=1 ./authenticate/oidc/`.
- [x] 9.2 E1, the TTL part (D2): `WithFlowTTL` refuses more than 30 minutes, and zero or less. Update `relying_party_test.go:134-136`.
  - Red: rows of the construction table.
  - Verified by `go test -race -count=1 ./authenticate/oidc/`.
- [x] 9.3 E2, core (D1): `HandoffRecord` gains a binding kind and digest. `Issue` takes a binding and refuses none. `Redeem` takes the presented proof and compares it in constant time at step 1, leaving the code unspent on a mismatch. The memory handoff store keeps it. `Flow` carries an optional handoff challenge.
  - Red: `TestHandoffs_RedeemRequiresTheBinding` (table: right cookie binder; wrong binder, unspent; verifier match; verifier mismatch; no binding at issue, refused).
  - Verified by `go test -race -count=1 ./authenticate/oidc/`.
- [x] 9.4 E2, durable stores: sqlstore, pgx and gorm store and return the binding columns from task 1.1, and refuse an unbound insert. Extend `test/oidc` handoff suite and `test/crossbackend` with a verifier-bound round trip.
  - The durable flow stores persist `Flow.HandoffChallenge`, through a nullable `scrty_oidc_flows.handoff_challenge` column added to the unreleased migration of task 1.1, so a verifier-bound login works on every backend.
  - Red: `TestHandoffStoreSuite` binding cases; a flow-store suite case that a stored challenge reads back unchanged on each backend.
  - Verified by `(cd test && go test -race -count=1 ./oidc/... ./crossbackend/...)` and the pgx/gorm module runs.

## 10. OIDC provider

- [x] 10.1 D1 (D4): the client key-set cache is keyed by client ID with the URL as a field, and swept on write at most once a minute.
  - Red: `TestClientKeySets_RetainsOnlyLiveEntries` (table: one client moves its URL 500 times; 500 idle clients; a dropped client authenticates again).
  - Verified by `go test -race -count=1 ./oidcprovider/`.

## 11. Administration import

- [x] 11.1 I5 (D28): the `ImportStore.ImportUser` result reports the changed security-relevant fields (hash, active, username, email), implemented in sqlstore, pgx, gorm and the `test/admin` toy store, and pinned by the import conformance cases.
  - Red: `TestImport_ReportsChangedFields` in the `test/admin` suite.
  - Verified by `(cd test && go test -race -count=1 ./admin/...)` and the pgx/gorm module runs.
- [x] 11.2 I5: `Importer.Import` returns `ImportResult`, and `NewImporter` gains `WithImportSessionRevocation` and `WithImportGrantRevocation` (nil is `ErrConfig`, default off). They revoke after commit on a changed hash or on active→inactive. `UserImported` names the changed fields and no values.
  - Red: `TestImporter_RevokesOnPasswordOrDeactivation` (table: new hash; equal hash; deactivated; not opted in; revoker fails, import kept).
  - Verified by `go test -race -count=1 ./admin/`.

## 12. Notifications and events

- [x] 12.1 J2 (D29): the SMTP body is quoted-printable. Add a CHANGELOG note on `=3D` in raw DATA.
  - Red: `TestSMTPSender_SendsSevenBitShortLines` (table: non-ASCII to a server without 8BITMIME; a 1200-octet line).
  - Verified by `go test -race -count=1 ./notify/ ./authenticate/magiclink/` and `(cd test && go test -race -count=1 -run 'TestSMTPSenderIntegration' .)`.
- [x] 12.2 J3 (D30): `eventsink.Deliver` logs `diag.PanicAttrs(r)` with a sink panic. Relax `httpsec/events_test.go:153` and `httpsec/admin_sessions_test.go:1164` to allow only `panic_type` and `frames`.
  - Red: `TestDeliver_LogsSinkPanicWithPanicAttrs`.
  - Verified by `go test -race -count=1 ./internal/eventsink/ ./httpsec/ -run 'TestDeliver|TestSecurityEvents|TestAdminSessions'`.

## 13. HTTP chain (`httpsec`)

These tasks are sequential dispatches of one lane, because they share the package. They need groups 2, 5, 6 and 9.

- [x] 13.1 H1 wiring (D20): `judgePassword` and `basic.go` take the verification slot, then charge (through `lockout.Charger`) after pre-authentication and before the password check. A refused charge is refused as locked. A success refunds, then resets. A refund runs on an outage or on a caller that ended its request. A chain with a registered lockout policy whose `Attempts` lacks `Charger` is refused at `New`. `Policy.Charge` waits, bounded by `WithChargeSettleWait` (default 2 s), for this process's unsettled charges of the identifier to settle before refusing, so concurrent correct-password logins are admitted (D20). A password judged wrong calls `Policy.Fail` with the charge (D20), which advances the streak and reports; no other outcome does. Update the strict store-call expectations in `login_account_key_test.go`, `lockout_porterr_test.go` and `password_outage_test.go`.
  - Red: `TestFormLogin_BurstAtALapseRecordsOneGuess` (40 concurrent at a lapse, 4 slots and default slots); `TestFormLogin_PacedBurstsReachTheCeilingWithinTheWindow` (now: never reached); `TestBasicAuth_BurstAtALapseRecordsOneGuess`.
  - Verified by `go test -race -count=1 -run 'TestFormLogin|TestBasicAuth|TestLogin|TestLockout|TestPassword' ./httpsec/`.
- [x] 13.2 B2 (D9): Basic matches the scheme case-insensitively, with `1*SP`, through `presentedCredential`. Invert the `basic_test.go:86` row.
  - Red: `TestBasicAuth_AcceptsCredentialsInRFC9110Shapes` (`BASIC`; two spaces).
  - Verified by `go test -race -count=1 -run 'TestBasicAuth' ./httpsec/`.
- [x] 13.3 C1 (D8): one chain-wide refusal of a repeated `Authorization` header, as a 400 malformed request, before slot 400, active when any interceptor that reads it is enabled.
  - Red: `TestChain_RefusesRepeatedAuthorizationHeader` (table: session bearer; signed bearer; Basic; API key; one header still judged).
  - Verified by `go test -race -count=1 -run 'TestChain_Refuses|TestBearer|TestSessionBearer|TestBasicAuth|TestAPIKey' ./httpsec/`.
- [x] 13.4 B1 (D5): password-change recency by default, `WithPasswordChangeRecency`, and the opt-in `WithPasswordChangeCurrentPassword`, with recovery-pending sessions exempt. Set a recent `AuthenticatedAt` in the about 12 fixtures that need it.
  - Red: `TestPasswordChangeEndpoint_NeedsARecentProof` (table: stale refused, nothing revoked; recent proceeds; recovery-pending exempt; consumer window); `TestPasswordChangeEndpoint_CurrentPassword` (table: wrong, refused and recorded; right; off by default; enabled without password login, construction error).
  - Verified by `go test -race -count=1 -run 'TestPasswordChange|TestChangePassword|TestRecovery|TestSessionCookie_PasswordChange|TestPortErrors_LoginAndPasswordChange|TestChain_DetachedCallsCarryDeadline' ./httpsec/`.
- [x] 13.5 E1 (D2): the login-start source guard (`oidc.login-start`, 300 a minute, `WithOIDCLoginStartLimiter`), flushed with the other refusal logs. Update the tests that count rate-limiter factory calls.
  - Red: `TestOIDCLogin_OneSourceCannotFillTheDefaultFlowStore` (default store, default cap); `TestOIDCLogin_ConsumerLoginStartLimit`.
  - Verified by `go test -race -count=1 -run 'TestOIDC|TestOptions|TestRateLimiterFactory' ./httpsec/`.
- [x] 13.6 E2 (D1): the callback sets the `__Host-` binding cookie and binds the record; the completion fallback is bound the same way. `WithOIDCHandoffVerifier` accepts `handoff_challenge` at start and `handoff_verifier` at redemption. A challenge while the option is off is a 400. The `handoffRequest` helper carries the cookie, and the about 33 dependent tests are updated. The README landing-page recipe documents both bindings.
  - Red: `TestOIDCHandoff_BoundToTheBrowserThatStartedTheLogin` (attacker's code from the victim's browser; own browser; digest at rest); `TestOIDCHandoff_VerifierBinding` (match; mismatch; challenge while off); `TestOIDCRetriage_CookieConveyanceRefusesACallbackReplayedInAnotherBrowser` kept as a regression.
  - Verified by `go test -race -count=1 -run 'TestOIDC|TestRedemption|TestCSRF_TokenAtRedemption|TestDPoP|TestCertificateBinding|TestChain_EveryIssuedTokenAuthenticates' ./httpsec/`.
- [x] 13.7 A2 (D6): `RequestWithHost` folds ASCII only, using `internal/ascii` (moved from fibersec). Godoc.
  - Red: `TestRequestWithHost_FoldsOnlyASCIILetters`; `TestHostRule_SelectsWhatTheRouterRoutes` (an HTTP/2 `docſ.example` request does not reach the permit rule).
  - Verified by `go test -race -count=1 -run 'TestRequestWith|TestHostRule' ./httpsec/ ./internal/ascii/`.
- [x] 13.8 A1, A4, A5 (D11): `CSPDirective` clones its sources and `With` deep-copies. CORS refuses non-upper-case spellings of the six normalised methods. `RequireAll`/`RequireAny` panic with `ErrConfig` on no or blank privileges, or a blank group or resource.
  - Red: `TestCSPDirective_ConsumerSliceChangedAfterNewDoesNotChangeThePolicy`; `TestCORS_AllowedMethodsInBrowserSpelling`; `TestPrivilegeGuard_NamingNoPrivilegeFailsAtWiring`.
  - Verified by `go test -race -count=1 -run 'TestCSP|TestCORS|TestPrivilegeGuard|TestHeaders' ./httpsec/`.
- [x] 13.9 A3 (D10): the outermost run's values, without its cancellation, reach `handleError` and the consumer's error handler.
  - Red: `TestWithErrorHandler_SeesTheResolvedClient` (table: trusted-proxy client; CSP nonce; not cancelled with the run).
  - Verified by `go test -race -count=1 -run 'TestWithErrorHandler|TestChain|TestRefusal' ./httpsec/`.
- [x] 13.10 J1, the core layer (D7), and the shared canonical check (D12): `withSignInUserAgent` clones what it keeps; the memory flow store clones `next`; DPoP's `canonicalCompactJWS` uses the token package's canonical check, and its comment is corrected.
  - Red: `TestSignInMetadata_KeepsACopy`; a DPoP non-canonical-bits row.
  - Verified by `go test -race -count=1 -run 'TestSignIn|TestDPoP' ./httpsec/ ./authenticate/oidc/`.
- [x] 13.11 I3 (D27): `checkAdminKeys` refuses a repeated name at any depth after unescaping, naming the top-level field.
  - Red: new rows in `TestAdminRequestHelpers` (repeated attribute; escaped repetition; distinct case kept); `TestDecodeAdminBody_RefusesDuplicateAttributeName`.
  - Verified by `go test -race -count=1 -run 'TestAdmin' ./httpsec/`.
- [x] 13.12 A2 follow-up (D6, host normalisation): the net/http chain hands its rules and the consumer's handler a request copy whose host (`Host`, and `URL.Host` when set) is ASCII lower-cased with every trailing dot removed before any port (idempotent); non-ASCII and empty hosts unchanged; the caller's request untouched. The matcher removes a trailing dot only from the rule's host. The CSRF same-origin check and DPoP's `htu` comparison normalise both hosts, and CORS origin matching folds ASCII only. `RequestWithHost` refuses a host ending in more than one dot at construction. fibersec's rule view of the host (its exchange's `Host`) goes through `ascii.NormaliseHost`, because fiber's `Domain` router removes trailing dots. `internal/ascii.NormaliseHost` does the normalisation, so ginsec (14.2) applies the same rule. `RequestWithHost`'s godoc states the chain-in-front-of-the-router assumption.
  - Red: `TestHostRule_AgreesWithACaseSensitiveRouter` (table, HTTP/1.1 and HTTP/2: `DOCS.example` and `docs.example.` reach the public `ServeMux` route; `ADMIN.example:8443` refused by a protecting rule, port kept; non-ASCII host unchanged); `TestNormaliseHost` (table of host shapes, incl. IPv6 literal with port, empty, `..`); the caller's request left unmutated; nested chains with `admin.example..`; a trailing-dot same-origin POST without Fetch Metadata; a DPoP proof whose `htu` names the trailing-dot host.
  - Verified by `go test -race -count=1 -run 'TestHostRule|TestRequestWith' ./httpsec/ && go test -race -count=1 ./internal/ascii/`.

## 14. Framework adapters

- [x] 14.1 fibersec J1 (D7): `Request.Header` and `Request.Query` return copies. A5: the fiber privilege guards panic at wiring. A3: the fiber error path carries the run values. Correct the claim in `doc.go`.
  - Red: `TestFiber_RequestStringsOutliveTheRequest` (Header and Query rows, with Immutable controls); `TestFiber_SessionUserAgentSurvivesTheNextRequestOnTheConnection`; the guard-wiring and error-handler rows.
  - Verified by `(cd httpsec/fibersec && go test -race -count=1 ./...)`.
- [x] 14.2 ginsec A5, A3 and the host normalisation (D6): the gin privilege guards panic at wiring, the gin error path carries the run values, and the gin chain hands its rules and handlers the normalised host through `ascii.NormaliseHost` from 13.12. It can run in parallel with 14.1.
  - Red: the guard-wiring, error-handler and upper-case/trailing-dot host rows.
  - Verified by `(cd httpsec/ginsec && go test -race -count=1 ./...)`.
- [ ] 14.3 Add the keep-alive reuse row and the repeated-`Authorization` row to `test/httpsecconformance`, so every adapter is held to the `framework-adapters` and `http-security-chain` scenarios.
  - Red: the new conformance rows fail before 14.1 lands. Write them first, or confirm with the change reverted by hand.
  - Verified by `(cd test && go test -race -count=1 ./httpsecconformance/...)`.

## 15. Documentation and the final gate

- [x] 15.1 Write CHANGELOG entries for each BREAKING item:
  - the attempt-store, handoff-store and import-store ports;
  - the handoff binding and the verifier override;
  - Basic scheme matching;
  - a negative API-key lifetime;
  - the password-change recency default.

  Add a README note for the handoff verifier and password-change options.

  Verified by reading the rendered entries against `proposal.md` What Changes.
- [ ] 15.2 Run the full gate once: `make check`, and `make spec-check` for the OpenSpec artifacts. Read its output in the main session.
  - Verified by both exiting 0 after the last code edit.
- [ ] 15.3 Run the whole-branch review against every requirement in `specs/`, by a reviewer that wrote none of the code, with the defensive-coding enumeration first. Fix its findings by a fresh dispatch and re-run 15.2.
  - Verified by a clean review report.

## Workflow follow-up

- Archive the change once 15.2 and 15.3 are clean.
- Then refresh `enumeration-timing-equalization` (G2, H1, H4, `basic.go` references), `admin-delegation` (I5 importer lane, H3 failure row, DH2/DH4 notes) and `sign-in-pages` (B1, A3), as `design.md` Migration Plan lists.
