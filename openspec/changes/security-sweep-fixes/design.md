# Design

## Context

See `proposal.md` (Why) for the motivation. This change fixes the findings of a library-wide sweep that a second, independent pass re-proved or disproved one by one:

- **Proof.** Each finding below names its proof: a failing test seen to fail for the stated reason, which the main session ran itself. For most findings, a temporary minimal fix was also shown to turn the test green and was then removed. Those reproductions are reference only. Each task writes its own red test from the scenario in `specs/`.
- **Severities.** They are the re-triage's. Several changed from the first sweep: E2 medium (was medium-high), A2 medium (was low), G2 low-medium, H2, H3 and H4 low, E3 info.
- **Released.** v0.7.0 is tagged on every module. Changing a default is therefore a recorded compatibility decision (`library-design.md` rule 7). The security-state migration baseline is released and cannot be edited (`schema-migrations`).
- **Order.** This change lands before `admin-delegation` and `enumeration-timing-equalization` (decided by the user, 2026-12-10). Both edit files this change edits, and their artifacts are refreshed afterwards (see Migration Plan).

## Goals / Non-Goals

**Goals:**
- Close each confirmed finding with a test-first fix.
- Each fix keeps a safe default, a stated consumer override, or the reason there is none.
- Correct every design claim and godoc statement the sweep showed to be false.
- Record every departure from the established design.

**Non-Goals:**
- Reopening the findings that remain accepted (D31).
- The delegation hazards that `admin-delegation` closes.
- Areas no lane reached: device user-code generation, the back-channel logout pool, and the passkey management and MFA enrolment internals. A later sweep covers them.

## Decisions

### D1. Bind the handoff code to its client: a cookie by default, a verifier as the override (E2)

**Gap.** The callback issues a bearer code in the redirect URL, and anyone may redeem it. An attacker stops at their own redirect and sends the URL to a victim. The landing page POSTs the code, as the README recipe tells it to, and the victim holds the attacker's session. The flow cookie protects only the provider-to-callback hop. The cookie-chain conveyance completes inside the callback and is not exposed.

**Default.** At issuance the callback sets a fresh 256-bit binder in a `__Host-` cookie with `HttpOnly`, `Secure`, `SameSite=Lax` and `Path=/`. Only `SHA-256(binder)` is stored with the record, as binding kind `cookie`. Redemption compares the presented cookie's digest in constant time, in step 1 of check-then-consume. A mismatch is the invalid-handoff outcome: the code is left unspent and the refusal counts against the source. The completion fallback handoff is bound the same way. `__Host-` requires `Path=/`, so the cookie cannot be scoped to the redemption path.

**Override.** `WithOIDCHandoffVerifier()` enables verifier binding, for SPAs on another site and native apps, which hold no first-party cookie:
- the login start accepts `handoff_challenge = BASE64URL(SHA-256(verifier))`, with a verifier of 43–128 unreserved characters as in RFC 7636;
- the challenge travels through the flow into the record, as kind `verifier`. Durable flow stores persist it in `scrty_oidc_flows.handoff_challenge` (D21);
- redemption requires `handoff_verifier`.

A challenge sent while the option is off is a malformed start. This keeps an unexpected parameter from silently changing the binding.

**Accepted.**
- A second login started in the same browser before the first code is redeemed replaces the binding cookie (`__Host-scrty-handoff`), so the first code is refused. That fails closed, and the user signs in again.
- Turning the verifier option off while verifier-bound flows are in flight leaves those codes unredeemable, which also fails closed.

**Never unbound.** A consumer who wants no handoff at all uses `WithOIDCCallbackSuccess`, which is unchanged. No option issues an unbound code: offering one would reopen login CSRF with no gain over the success handler.

**Alternatives rejected.**
- *Cookie only:* breaks the conveyances the handoff exists for.
- *Verifier only:* gives no safe zero-configuration default.

**Departure from the established design.** It redeemed the code with no binding and documented that it did. Fix: RFC 9700 §2.1 and §4.7, and OIDC Core §3.1.2.1 by analogy (the handoff redirect is a second redirection hop).

**Ports.** `HandoffRecord` gains a binding kind and digest, which is BREAKING for consumer handoff stores. The record is stored by a new migration (D21). Durable stores write the kind as the text `cookie` or `verifier` and the 32-byte SHA-256 digest; `HandoffBinding.Valid` is the one rule every store applies. A NULL or unknown kind, or a digest of any other length, reads back unbound and is refused at redemption. The flow's `handoff_challenge` is a nullable `text` column; its length is enforced at `Authorize` (43 characters), and stores refuse only NUL bytes and invalid UTF-8.

**Tests.** About 33 httpsec tests redeem through the shared `handoffRequest` helper, which gains the cookie.

### D2. Throttle login starts per source and bound the flow lifetime (E1)

**Default.** A source guard on `GET …/authorize/{provider}`:
- it checks before the flow is stored and records every start;
- 300 starts per minute per source, the provider's authorize figure, which leaves room for shared corporate addresses;
- IPv6 aggregated by the library's keyer;
- its own namespace `oidc.login-start` (`oidc-authorize` is the provider's, `oidc.handoff` the redemption guard's);
- it does not depend on the handoff guard, which is still built under `WithOIDCCallbackSuccess` but never consulted there, because redemption is not served on that path.

**Override.** `WithOIDCLoginStartLimiter` and the rate-limiter factory, as for the other guards. `WithFlowTTL` is refused above 30 minutes, matching the provider's pending-request bound.

**Alternatives rejected.**
- *Per-source eviction:* behind one NAT it lets anyone delete others' flows.
- *A stateless cookie flow:* cannot enforce single use, so the brokering design already departed from it.

**Accepted remainder.** A distributed flood can still fill the default memory store. The override is a durable flow store or a larger cap.

### D3. Require `iat` in ID tokens (E3)

**Default.** `jwt.WithRequiredClaim(iat)` beside `exp`, on the ID-token path only. The logout-token path already requires it.

**No override.** OIDC Core §2 makes `iat` required. Google documents it as always present and Entra as default (checked 2026-12-10). Other providers were not surveyed.

**Departure from the established design.** It required only `exp`.

### D4. The client key-set cache keeps one entry per client and sweeps idle ones (D1)

**Default.** Entries are keyed by client ID, and the key-set URL is a field: a changed URL resets the entry. On write, at most once a minute, entries past their lifetime with no open backoff or cooldown are dropped. A sweep may remove an entry while its fetch is in flight. When the fetch settles, it re-attaches its result if the client has no live entry, or only an empty one for the same URL. So the fetched set, or the failure backoff the fetch opened, is kept.

**Accepted.**
- A client whose key-set URL alternates (A, B, A) resets its backoff at each change, as for any genuine change. This is reachable only through the consumer's client store.
- The sweep is linear in the number of entries and runs under the cache lock, once a minute at most.
- A clock that steps backwards pauses sweeping until it passes the last sweep again.
- A caller that takes a fresh entry just before a swept fetch settles and re-attaches its own entry can start one fetch inside that fetch's failure window. This needs a sweep during the fetch and a gap of microseconds, and costs at most one fetch each time.

**No override.** Nothing is configurable here; the cache's TTL and cooldown options are unchanged.

### D5. Password change: recency by default, current password as an opt-in (B1)

**Default.** `resolve` first checks `session.AuthenticatedWithin(s.AuthenticatedAt, now, window)`, before cookie rotation, grant revocation and the consumer's function. The window defaults to `DefaultRecentAuthenticationWindow` (15 min). This matches the settled rule that ending sign-ins needs a recent authentication (`http-security-chain`), which the endpoint ends by default.

**Exemptions.**
- *Recovery-pending sessions:* their `AuthenticatedAt` is the recovery time and they cannot re-prove. They are already confined, and the recovery lifetime bounds them.
- *`PasswordChangePending` sessions:* not exempt. The user can sign in again, and that sign-in is recent.

**Override.**
- `WithPasswordChangeRecency(d)`; zero or less is a configuration error.
- `WithPasswordChangeCurrentPassword()` (optional field name) verifies the current password through the chain's password login, with lockout, failure recording and verification slots, right after the recency check and before anything else. Enabling it without password login fails construction.

**Compliance line.** ASVS 5.0 6.2.3 requires the current password. The godoc states that conformance needs either the opt-in or the consumer's function. The recency default closes the ordering gap for every consumer: no grant is revoked for a stale or hijacked session.

**Rulings made in implementation** (the main session, 2026-12-11; cost if wrong: a status code or a configuration error a consumer meets at `New`):
- Both options are `PasswordChangeOption`s, like the endpoint's other options; either one without `WithPasswordChangeEndpoint` is a configuration error, as for its siblings. An empty field name, or more than one, is a configuration error.
- "Password login" means form login (`EnableFormLogin`), as the reauthentication re-proof reads it; a chain with only Basic is refused at construction when the opt-in is on.
- Order: the recency check runs first, then the current-password check, then everything else.
- A missing or empty current password is 400 `ErrCredentialsMissing` and counts nothing, as the re-proof does; only a presented wrong password is a judged failure (D13).
- A proven current password clears the user's failures (D20: success refunds, then resets), even when the consumer's function then refuses the new password.
- The check does not run the post-authentication phase (an expired-password challenge would block the change that cures it), does not cancel held recoveries and does not upgrade the stored hash; those belong to a sign-in.
- A sign-in time in the future counts as recent, which is `session.AuthenticatedWithin`'s rule throughout the library (accepted; clock skew bounded by the consumer's clock).
- Breaking for consumers: a session signed in more than 15 minutes ago is refused at the endpoint (CHANGELOG).

**Tests.** Two fixtures needed a recent `AuthenticatedAt` (`owingPasswordChange`, which every harness-based resolve test goes through, and the cookie-deadline test), not the about 12 first estimated.

**Cross-reference.** `sign-in-pages` gains a current-password field and handling of reauthentication-required.

### D6. Host matching folds ASCII only (A2)

**Default.** `RequestWithHost` compares with ASCII case folding and refuses any non-ASCII byte. fibersec's byte-wise fold is replaced by the shared `internal/ascii` one (`ascii.EqualFoldBytes`), and the request-copy step that normalises the host lives once, in `internal/hostreq`, for net/http and gin (review 15.3).

**Reachability.** It was re-proved over net/http HTTP/2 and over fasthttp; HTTP/1.1 net/http refuses the host itself. A permit-by-host rule on a host-routed mux gave anonymous access.

**No override.** RFC 4343 §3 limits DNS case-insensitivity to ASCII.

**Host normalisation at chain entry (user decision, 2026-12-11).** Folding alone still lets the rules and the router disagree. Go's `ServeMux` (and gorilla/mux) match a pattern's host exactly, so with a permit rule for `docs.example` in front of a mux whose catch-all is private, `DOCS.example` and `docs.example.` reached the private handler anonymously. This was reproduced over HTTP/1.1 and HTTP/2 on Go 1.27.4 and existed before this change. Matching exactly instead would open the reverse hole on folding routers (chi hostrouter, fiber `Domain`): `ADMIN.example` bypasses a rule protecting `admin.example`. So:

- **Default.** The net/http adapter (and ginsec, task 14.2) hands the rules and the consumer's handler a request whose host is ASCII lower-cased, with every trailing dot removed before any port (idempotent, so nested chains agree: removing one dot let `admin.example..` pass an outer protecting rule and reach the inner router as `admin.example`, found in implementation). The matcher no longer removes a trailing dot from the request's host, only from the rule's host, so it compares the host the router sees (a MODIFIED http-request-matching requirement). Every check that compares the request's host with a host the client sent (the CSRF same-origin check against `Origin`, DPoP's `htu`) normalises both sides. This is the normalisation RFC 3986 §6.2.2.1 recommends. The caller's request is not mutated; the chain's own request copy carries the normalised host (`Host`, and `URL.Host` when set). The port is kept. A host holding a non-ASCII byte is left as it is and still never matches (above). An empty host stays empty.
- **fiber.** fasthttp's `Request.Host()` is already lower-cased, but fiber v3.7.0's `Domain` router removes every trailing dot from both its pattern and the request's hostname. The rules on fiber therefore see the host through `ascii.NormaliseHost`, as on net/http and gin, so they match what `Domain` routes. fibersec normalises the host only in the view the rules read, since fiber hands the consumer's handler its own context. Correction found in review (main-session ruling, 2026-12-11): the earlier text said `Domain` treats a trailing-dot host as a different host. It does not. With a protecting `RequestWithHost("admin.example")` rule and `Domain("admin.example")` routing to a private handler, anonymous `admin.example.`, `ADMIN.Example.`, `admin.example..` and `admin.example.:8443` reached the private handler with 200 (REPRODUCED, fiber v3.7.0). The user's decision stated the aim, that the rules and the router see the same host, and this ruling keeps that aim. The user confirmed it on 2026-12-11 (rules-only on fiber, over rewriting fiber's host or refusing trailing-dot hosts).
- **A rule host with more than one trailing dot is refused at construction** (`ErrConfig`, found in implementation). The matcher removes one dot from the rule and the request reaches it with none, so `RequestWithHost("admin.example..")` could never match: a protecting rule would fail open. A wiring mistake fails at construction (library-design).
- **Every host comparison folds ASCII only.** Lower-casing with Unicode rules folds the Kelvin sign (U+212A) to `k`, so a non-ASCII host could compare equal to an ASCII one. The CSRF same-origin check and DPoP `htu` were reproduced accepting such a host and now compare through `ascii.NormaliseHost`. CORS origin parsing must follow the same rule (reproduce first). Found in the whole-branch review (15.3, REPRODUCED): the trusted-proxy forwarded host and DPoP's allowlisted request host still folded with Unicode rules, so `\u212Aey.example` matched an allowed `key.example`. Both now fold ASCII only, as do the forwarded scheme and the `Forwarded` parameter names, and a non-ASCII trusted forwarded host is refused at construction with `ErrConfig`, as `RequestWithHost` refuses one.
- **Layout assumption.** The guarantee holds when the chain sits in front of the host router. A router that picks the handler before the chain runs (the chain mounted per route) has already chosen; `RequestWithHost`'s godoc says so.
- **No override.** Turning it off reopens the anonymous-access path on case-sensitive routers. A consumer whose `ServeMux` pattern names an upper-case host writes it in lower case (DNS names are case-insensitive). The visible change to `r.Host` is documented and named in the CHANGELOG.
- **Alternatives rejected.** Documenting the limit only (the hole stays); exact matching (reverse bypass on folding routers); refusing a non-canonical host with 400/421 (RFC 9110 §7.4) by default (refuses legitimate non-browser clients).

### D7. fiber values the chain keeps are copied in the adapter (J1)

**Default.** fibersec `Request.Header` and `Request.Query` return `strings.Clone`, as every other accessor already does. In depth, `withSignInUserAgent` and the default memory flow store also clone what they keep.

**Alternatives rejected.** Copying only at each retention site (the 2026-09-24 rule) already missed two sites, so it is kept only as the second layer.

**Departure from the established design.** It returned the zero-copy views.

**No override.** One allocation per read; fiber's `Immutable` remains the consumer's own choice.

### D8. Refuse a repeated `Authorization` header once, chain-wide (C1)

**Default.** One check before slot 400 (the first credential interceptor), active when any interceptor that reads `Authorization` is enabled, answers 400 malformed. It replaces nothing: `token_header.go` keeps its own path-scoped refusal for the resource server, so on a chain whose only `Authorization` reader is the resource server, a repeated header off its prefixes passes on (the settled scenario requires it). Basic and API key gain the protection too.

**No override.** RFC 9110 §5.3 forbids the repetition, and RFC 6750 §3.1 says to answer 400.

### D9. Basic matches the scheme per RFC 9110 (B2, reopened)

**Default.** The scheme is compared case-insensitively and followed by `1*SP`, reusing the bearer's `presentedCredential`. The row of `basic_test.go` that pins "lowercase not claimed" is inverted. A credential must follow the spaces (RFC 7617's token68): `Basic`, `Basic ` (trailing whitespace is stripped from field values, RFC 9110 §5.5) and a tab separator are not Basic credentials and pass through unclaimed, as the bearer's do. The scheme comparison is ASCII-only once `internal/ascii` exists (13.7).

**Departure.** This departs from the archived http-security design ("matched exactly", which recorded no reason) and from the established design. The API-key scheme is documented as exact and stays so.

### D10. The error handler receives the chain's run values (A3)

**Default.** The outermost run's context is captured before `Assemble` restores the scope. Its values, without its cancellation (`context.WithoutCancel`), are handed to `handleError` and the consumer's handler on net/http, gin and fiber. That carries the resolved client, the logger and the CSP nonce.

**Alternatives rejected.** A narrower `ClientFromRefusal(err)` would not carry the nonce that `sign-in-pages` needs.

**Rulings made in implementation.** The outermost run records the context it ends with on the exchange (an unexported field), because `Assemble` restores the scope before the error path runs. The handler receives every value of that context, not a filtered set; the http-error-propagation requirement says so. The fiber and gin adapters still read the context from the start of the run, so tasks 14.1 and 14.2 need a core accessor for the recorded context; its shape is decided in that dispatch.

**Accessor and adapter rulings (tasks 14.1, 14.2, main session, 2026-12-11).** The accessor is `guardauth.AnswerContext(exchange)` (module-internal, installed by the chain's package as `guardauth.RunContext` is): the context the net/http path answers on, the run's final context else the exchange's own, without cancellation, nil for anything that is not an exchange. Both adapters answer every refusal of the chain on it, whether or not the route ran, so an interceptor that sets a value after `next` and then refuses is seen by every adapter's error path alike (found in review: gin answered an after-route refusal on the route's context). gin has no error-handler hook of its own, so after a refusal `c.Request` carries that context, and every gin middleware outside the chain, not only an error renderer, sees no cancellation and no deadline for the rest of the request (accepted, see Failure modes; Middleware's godoc says so). A guard's own error handler (`WithGuardErrorHandler`) keeps the request's context, as the net/http guards do.

### D11. Construction checks (A1, A4, A5, F2)

- **A1.** `CSPDirective` clones its sources, and `With` deep-copies directives.
- **A4.** `New` refuses a non-upper-case spelling of the six Fetch-normalised methods in `AllowedMethods`. Other methods stay case-sensitive.
- **A5.** `RequireAll` and `RequireAny` panic at wiring with `ErrConfig` on no privileges, a blank privilege, or a blank group or resource, on all three adapters, as the recency and ownership guards do.
- **F2.** `validateConfirmPath` refuses `?` and `#`, as `passwordreset` already refuses `#`.

There is no override: each case is a wiring mistake (`library-design.md` rule 6).

**A1 detail.** The security-headers delta states the copy as a requirement: a consumer's slice changed after construction, and a policy derived with `With` and then changed, leave the sent policy unchanged. `RequireOne` gets the same wiring checks as `RequireAll` and `RequireAny`.

### D12. A token verifies only in its issued encoding (G1)

**Default.** `canonicalCompact` refuses a segment whose length ≡ 1 mod 4, or whose last character has non-zero unused bits (the low 4 bits at length ≡ 2, the low 2 bits at length ≡ 3). The check allocates nothing and runs before any key fetch. All three segments are covered: jwx rebuilds the signing input from decoded bytes, so up to 4096 strings verified per token. The same check is shared with DPoP's `canonicalCompactJWS`, whose comment claims canonicity.

**Other JWS readers.** They key replay on `jti` and promise nothing, so they are unchanged.

**Tests.** Two tests use an invalid placeholder (`"any.token.here"`) and get a well-formed one.

**No override.** The godoc promises one verifying string per token.

**Departure from the established design.** It had no canonical check.

### D13. Charge the recovery user limit first (G2)

**Default.** `checkUserLimit` calls `Charge`. `Refund` runs on success and on every outcome the limit does not count: a password-check outage, a load the caller ended, a code-store outage, a credential-issue failure, busy, and the other dependency failures (MFA lookup, listing, grant revocation, failures after the spend). The rule: the charge is kept exactly when a presented proof was judged wrong, and every other outcome refunds it. That includes a risk-hook failure, an unrepresentable hold and a failure during the spend, which all come after the proofs matched. Once a proof is judged wrong the charge is kept whatever happens next, so a caller who ends a request after a wrong guess cannot buy an uncounted guess. A failed refund is logged at ERROR and leaves the charge counted until its window passes. A port panic propagates with the charge kept, so a panic cannot buy uncounted guesses. Accepted: a limiter whose refund panics after a committed recovery loses that recovery's response (proofs spent, credential issued), as a panicking sender does. `refuse` no longer calls `RecordFailure`. Borderline outcomes, by the rule: a lock returned alone refunds, since pre-authentication refused it before any password was compared; a lock the password check conceals behind `ErrAuthenticationFailed` keeps the charge (accepted: nothing was compared, but refunding would tell a concealed lock apart from a wrong password, and keeping is the safe direction); a consumer check's refusal refunds, since a check sees no proof value and runs after every proof matched, so a check cannot stand in for a secret-judging proof (stated on `Check` and `WithChecks`); `mfa.ErrAuthenticatorRefused`, `ErrSameChannel` and `ErrVerifyThrottled` at the spend refund; an MFA method the user is not enrolled on keeps, since it is indistinguishable from a wrong code by design.

**Port.** `ratelimit.Limiter` already embeds `Charger`, so there is no port change.

**Override.** `WithUserLimiter` and `WithUserLimiterFactory`, unchanged.

**Alternatives rejected.**
- *Charging just before the password check:* leaves the MFA-proof path check-then-record.
- *A per-user mutex:* per process only.

**Cross-reference.** `enumeration-timing-equalization` D7, task 6.1 and its account-recovery delta name `Exceeded … RecordFailure`, and are refreshed afterwards. Its dummy subject only charges.

### D14. Recovery robustness (G3, G4)

- **G3.** After `codes.Generate` succeeds, `LoadByUserID` and the notice run under `context.WithoutCancel`, through `notifyDetached`, like the other notice paths. The user load and the contact resolution are bounded by `detach.WriteTimeout`; the send itself carries no deadline, because the sender owns its own bound (a deadline would cut an SMTP exchange short). Corrected in review (15.3): the spec had said the send was bounded too.
- **G4.** In `checkRest`, before any spend, a hook hold with `hold > MaxInt64 − window` is treated as a hook failure: refused, logged, no event. `WithHoldDelay` validation refuses `delay + window` overflow.

**Alternatives rejected.** Saturating the hold would be silent.

### D15. An explicit empty binding is refused (G5)

**Default.** `mint` returns `ErrConfig` when `WithBinding` was given an empty value.

**Reachability.** No shipped wiring reaches it. A direct caller of `BeginRegistration` with an ID-less session, or a non-conformant session store, did.

The central check catches future callers. The no-binding path is unchanged.

**What those callers see.** `passkey.BeginRegistration` with an ID-less session returns the refusal wrapped as its registration-throttled error, which still matches the configuration error. httpsec's challenge issuance returns it as a challenge-not-issued failure. Neither is reachable through a request, because httpsec loads sessions by the presented ID. A session store that breaks its contract, or a direct caller, gets the refusal instead of an unbound challenge.

### D16. Floors and ceilings for stored password hashes (F1)

**Default.** Argon2id and scrypt records with a derived key under 16 bytes, or a salt under 8 bytes, are not recognised and report no match. scrypt gains the 64-byte salt and key ceilings that Argon2id has.

**Rationale.**
- RFC 9106 §3.1 recommends a 16-byte tag, and §4 calls 128 bits sufficient and allows a 64-bit salt.
- The encoders already write at least a 32-byte key and a 16-byte salt.
- No mainstream writer emits less (this was not verified per tool).

**No override.** The floors are a stated limit, like the ceilings.

**Departure from the established design.** It had no floor.

### D17. Opt-in NFC normalisation (F5, reopened)

**Default.** Unchanged: bytes are hashed exactly as given. `password.WithNFC(enc)` wraps any encoder:
- `Encode` hashes `norm.NFC(pw)`;
- `Match` derives both `NFC(pw)` and the raw `pw` and reports a match if either matches, so hashes stored before the opt-in keep working;
- a match and a mismatch both cost two derivations, which keeps the constant-work requirement;
- `NeedsUpgrade` reports a raw-form match, so the next rehash stores the NFC form. `NeedsUpgrade` receives only the stored hash, which cannot tell a raw-form hash from an NFC one. So the wrapper keeps an in-process record of the hashes `Match` matched only in the raw form: per wrapper instance, SHA-256 digests only, bounded at 1024 entries with arbitrary eviction, and consumed on read. The login path calls `Match`, then `NeedsUpgrade`, on the same encoder. A lost entry only skips the upgrade until a later login, and never causes a false match. Causes are eviction, a restart, another instance, `NeedsUpgrade` without a preceding `Match`, and a discarded upgrade handle. Entries that are never consumed keep the map full, for example matches made without an upgrade handle.
- The wrapper keeps the wrapped encoder's input limit (`InputLimiter`), applied to the NFC form.
- Every encoder that writes or matches the same users' passwords must be wrapped the same way, or a user whose typed form is not NFC cannot sign in. The godoc says so.

**Why opt-in.** Tags exist and stored hashes are byte-exact. Turning normalisation on by default would lock out users whose stored password is not in NFC, unless every path fell back to raw, at double cost for everyone.

**Correction.** NIST SP 800-63B-4 §3.1.1.2 asks for NFC (a SHOULD), not NFKC as the sweep first said.

**Dependency.** `golang.org/x/text/unicode/norm` is already a direct dependency (`admin/username_policy.go`).

### D18. A negative API-key lifetime is refused (F6, reopened)

**Default.** `Issue` refuses `lifetime < 0` with `ErrConfig`. Zero stays "never expires". `Rotate` takes the caller's lifetime for the replacement, so it refuses a negative one the same way: nothing is stored, and the old key stays live.

**Why.** A negative value is what `deadline.Sub(now)` gives for a past deadline, and today it silently mints a permanent key.

**Compatibility.** BREAKING only for such callers.

### D19. `IsZero` no longer depends on `id.Nil` (K1)

**Default.** `IsZero` compares against `ID{}`. The 31 library `== id.Nil` and `!= id.Nil` comparisons outside tests switch to `IsZero()`. `Nil` stays an exported variable, documented as must-not-assign, because making it a function is a reported API break touching about 100 sites.

### D20. Account lockout charges a failure atomically before the password check (H1)

**Gap.** Through httpsec's real verification slots, each lapse of a wait admits as many guesses as there are slots, per replica: 9 of 4 slots, and 19 on default slots, against 6 expected. One source sending eight requests an hour reached the 101-failure ceiling in 11 hours, so the owner's correct password was refused for the rest of the 24-hour window. Under the NIST streak limit the hold arrives in hours.

The following claims are false and are corrected: the login-source-throttling design (":85 never longer than an hour unless the ceiling is reached", ":169 the ceiling is unreachable"), the consecutive-failure-hold design ("about four days"), and the godoc at `lockout.go:150-157` and `lockout_options.go:188-196`.

**Default.**
- A new attempt-store operation, `ChargeFailures(ctx, key, typed string, at time.Time, rule ChargeRule) (Charge, error)`, records the pair (the judged key and the identifier as typed, like `RecordFailures`) only when `rule.Admit(count, newest)` says so for the key's window count since `rule.Since` and its newest failure. Otherwise it records nothing and returns `Charge{Admitted: false}`.
- The pair keeps known and unknown identifiers making the same store calls.
- `rule.Admit` is the policy's pure wait-and-ceiling judgement, so the store never re-implements the escalation.
- Each row is written with `rule.RetainUntil` (D22).
- It is serialised per key: a mutex in memory, and `pg_advisory_xact_lock(hashtextextended('scrty.attempt:' || key, 0))` inside its own READ COMMITTED transaction in SQL (a 64-bit key, namespaced so it cannot collide with another feature's advisory locks on the same key text), with `Admit` called inside the lock.
- `Charge` carries an opaque reference for `Refund(ctx, Charge)`, which deletes exactly the rows it wrote.
- The policy exposes `Charge(ctx, key, typed policy.AttemptKey) (Charge, error)`, which returns a locked `*lockout.Error` when not admitted, `Refund`, and `Fail(ctx, Charge) error`.
- **The consecutive count advances only on a judged-wrong password** (user decision, 2026-12-10). `Charge` takes the window slot only. `Fail`, called once the password was judged wrong, advances the streak and emits the lock and held reports and security events. A refunded or never-judged charge leaves the streak, its hold and its reports unchanged. Otherwise an attacker who ends each request after its charge (which refunds) would advance the streak at full speed and hold any account under a cap in `cap` requests, against the four days H10's acceptance rests on (found in review, REPRODUCED by `TestPolicy_RefundedChargesDoNotHold`). This matches D13's rule and the established design, whose streak advanced only after a wrong password. `Fail` refuses a zero or not-admitted charge, and a second `Fail` of one charge. Accepted: a crash between the charge and the judgement leaves the streak one step short, the lenient side, bounded by one per charge admitted.
- `Fail` judges its lock report from the window as it stands when it runs, re-read under the per-identifier lock, not from the count its charge found, so a racing charge that was later refunded never produces a lock report on another charge's `Fail` (found in review, REPRODUCED). Across replicas the re-read is as fresh as the store; a report may still count a concurrent charge that is refunded after the read, the same window every reader of a shared store has. A `Fail` places its failure at the lower of its charge's count plus one and the window's count, so two failed racing charges report a lock once. Accepted: after a refund and a third racing charge, a lock may be reported twice for one lock; a report never names a lock the window does not hold. `Fail` after a `Reset` of the same identifier counts (it judged a real wrong password); the godoc says to call `Fail` only for the attempt the charge was taken for.
- After `Fail` advances the streak, a charge whose streak was held by another attempt in the meantime is refused as held, so the held-identifier check made before the charge cannot admit racing attempts past a new hold.
- `Charge` keeps the identifiers it needs for `Fail` and `Refund` in unexported fields, and formats without them, so a consumer who logs a `Charge` logs no typed identifier.
- Accepted: a charge whose COMMIT succeeds on the server while the client sees a context or network error returns an error with no charge to refund, so one unjudged failure stays counted until its window passes. It errs on the strict side and is bounded at one per charge.
- `Fail` runs detached from the caller's context (`context.WithoutCancel`, bounded by one minute), so a client that disconnects after its password was judged wrong is still counted; this follows D13's "a wrong judgement keeps the charge whatever follows". A `Refund` of a charge `Fail` already settled is refused and deletes nothing.
- Accepted: a `Fail` whose streak write fails settles the charge (its window row stays counted) and returns the error; it cannot be retried, so the streak may be one step short, the lenient side, and that attempt's lock report is lost. The error is surfaced to the caller.
- Accepted: the in-memory store refunds only the `Charge` value it returned (its ref is a process-local sequence); a charge rebuilt with `NewCharge(ref)` is refused. Durable stores refund by row ids, so a rebuilt charge refunds; one from another database deletes nothing and is indistinguishable from an already-refunded charge, which is the idempotent outcome.
- httpsec's `judgePassword` and `basic.go` take the verification slot, then charge after pre-authentication passes and before the password check. The slot comes first because a charge refused without a slot would answer at once while a free account waits for a slot and answers busy under saturation, which tells an attacker which accounts are locked; slot-first also bounds the decoys a refused charge spends (found in implementation, accepted in review). A refused charge is refused as locked. A success refunds its charge, then calls `Reset`, so clearing reports stay exact and a re-proof that calls no `Reset` leaves no failure counted. A password judged wrong calls `Fail`; a `Fail` error other than held is logged and the attempt is still answered as a wrong password. An outage, or a caller that ended its request, refunds the charge. A charge the store cannot take is denied (`policy.ErrDenied`, 403), as a store-read outage at pre-authentication is; a caller that hung up during the charge is logged as such, not as an outage.
- **httpsec reaches the policy through `lockout.Charger`** (Charge, Fail, Refund), an additive port the policy and its attempt view implement, because httpsec holds only the attempt store. A chain with a registered lockout policy whose `Attempts` does not offer `Charger` (a bare store, or a consumer wrapper that does not forward it) is refused at `New` with `ErrConfig` naming the field: falling back to record-after-check would silently drop this guarantee (library-design rules 4 and 6). A chain with no registered lockout policy keeps the plain path.
- **Concurrent logins of one identifier wait, then retry** (user decision, 2026-12-11). An in-flight charge counts until it settles, so without this a sixth concurrent correct-password login under a threshold of five would be refused as locked (found in review: a sign-in burst test failed under load). When a charge is refused while this process has charges of the identifier in flight, `Charge` waits for one of them to settle, bounded by `WithChargeSettleWait` (default 2 s, the default verification-slot wait; zero turns waiting off; negative is a configuration error), and charges again. A legitimate login settles by refunding, so the retry is admitted; a wrong guess settles with `Fail`, so the retry stays refused and the one-guess-per-lapse bound holds. The wait ends with the caller's context. Pre-authentication (`Evaluate`) waits the same way, since it also counts in-flight charges and would otherwise refuse the same concurrent logins before they charge. A charge counts as in flight from before its store call, not from when the store admits it: its failure row counts in the window as soon as the store writes it, so a charge refused in that gap must still wait (found in implementation, REPRODUCED by `TestPolicy_SettleWaitCountsChargesInTheirStoreCall`). A waiter waits only for the charges in flight when it was refused (its horizon), so a flood of new guesses cannot keep it parked until its bound (`TestPolicy_SettleWaitIgnoresChargesStartedAfterTheRefusal`). Settlements are detected by a per-identifier generation counter, so no wakeup is lost between a refusal and the wait. Every settlement wakes all waiters for the identifier and each retries against the store, bounded by the wait (accepted cost); a charge that ends refused, when no charge of the identifier is pending and no older charge is still in flight, wakes the waiters to re-check without retrying the store. Accepted: a store that breaks `ChargeFailures` by admitting a charge its rule refused makes that login error (the policy refunds it), and its end counts as a refusal, so a waiter that counted the row is woken only to re-check and is refused once without the retry that would now succeed; only a contract-breaking store reaches it. Accepted: the in-flight check scans the identifier's in-flight set under a shared mutex, quadratic in a same-identifier burst but bounded by the verification slots. A chain with any registered lockout, capped or not, needs a store offering `Charger`; the policy reports it through `policy.AttemptChargeRequirer` (`Engine.RequiredAttemptChargers`), which `New` checks. Accepted: charges in flight on another replica are not waited for, so concurrent logins of one identifier spread across replicas can still be refused as locked. The wait holds the verification slot (found by an automated security scan, judged in review): a waiter parks only while a charge of the same identifier from its horizon is unsettled, and that charge's holder is itself in its store call or verifying in a slot, so a waiter holds its slot for about one in-flight verification, not the full wait, and costs no CPU; an attacker can already hold every slot for one hash per request by spraying identifiers below the threshold. Releasing the slot around the wait, or waiting before the slot, would reopen the busy-versus-locked oracle above; a per-identifier waiter cap, or the wait off by default, would bring back refused correct logins. Ruling: keep the slot held, with a regression test that a burst against one identifier does not starve another identifier's login — cost if wrong: under a sustained same-identifier burst, slots are held about twice as long. The wait is a hard bound: a retry after a settlement checks the deadline and the caller's context first. Accepted: the deny latency of a pre-authentication that waited tells a prober that this process has a login in flight for an identifier at its threshold, a signal of little value that needs a concurrent login of the target. A `Charger` that is the view of a lockout policy the chain does not register is refused at `New`; the view is recognised by its exact type, so a consumer wrapper around another policy's view is not detected (accepted, the same line as for decorators below). Accepted, as `checkAttemptViews` already has it: views are compared with `==`, so a consumer policy whose view is a value of a non-comparable type (a struct holding a map or slice) is refused even when the login is given that very view; such a view must be a pointer. The settle-wait bound runs on the system clock, not the policy's `WithClock`, because it bounds real waiting time. Accepted, as for `policy.AttemptViewRequirer`: a consumer decorator around `*lockout.Policy` registered in the engine hides `RequiresAttemptCharge`, so that chain is not refused and records after the check; the decorator's godoc obligation is to forward the requirement.
- The policy's `Evaluate` still answers the read-only pre-authentication question.

**No override.** This is a guarantee, not a policy. The pre-existing per-source guard and lockout options are unchanged.

**Ports.** The attempt store gains `ChargeFailures` and `Refund`, `RecordFailureUntil` and `RecordFailuresUntil`, and `AddStreakFailure` gains a `retainUntil` argument (D22), which is BREAKING for consumer stores. The memory, sqlstore, pgx and gorm stores implement it, and conformance proves it (D25).

**Alternatives rejected.**
- *A per-key in-flight lock in httpsec:* per process, misses direct policy callers, and is the user's rejected option.
- *Documentation only:* leaves the denial of service open.

**Departure.** This departs from the login-source-throttling decision ("closing it needs an atomic count-and-record port, which this decision rejects"). The decision now holds, and the established design's check-then-record is not followed. Fix: NIST SP 800-63B-4 §3.2.2, ASVS 5.0 6.1.1, and the OWASP Authentication Cheat Sheet on lockout used as denial of service.

**Cross-reference.** `enumeration-timing-equalization` D8 and tasks 7.1–7.2 (identical store calls for known and unknown identifiers) are refreshed afterwards. Unknown identifiers charge too, so the calls stay identical.

**Restated rationale for H10.** With H1 fixed, the "about four days" to reach a 100-failure streak becomes true again, so H10's acceptance stands (D31).

### D21. One migration after the baseline (E2, H2)

`20261210000000_handoff_binding_attempt_retention.sql` adds:
- `scrty_oidc_handoffs.binding_kind` and `binding_digest`, nullable for existing rows. An existing row is unbound and refused at redemption; such a code lives 60 s at most.
- `scrty_oidc_flows.handoff_challenge`, nullable: the verifier challenge a login started with (D1). An existing flow has none and completes cookie-bound.
- `scrty_login_attempts.retain_until`, back-filled with `attempted_at` plus the longest default window (24 h), and `scrty_login_failure_streaks.retain_until`, back-filled with `newest_failure_at` plus the default failure-streak retention (30 days), each with `NOT NULL` after the back-fill, and an index on `retain_until`. A streak back-filled with the attempt window would be purged by the first sweep after the migration while its policy still counts it, which weakens the streak cap; keeping it longer is the safe side (user decision, 2026-12-10).
- `scrty_login_attempts.retain_until` gets `DEFAULT now() + interval '24 hours'` and `scrty_login_failure_streaks.retain_until` gets `DEFAULT now() + interval '30 days'`, for writers that predate the column. During a rolling deploy, replicas still on the previous release insert failures without it. With no default those inserts would fail, and each guess on an old replica would be checked but never counted toward lockout. The library's own writers always set `retain_until` explicitly, and the store tests pin the exact value, so a missing write is still caught. Accepted remainders: a previous-release replica that updates a streak does not extend its retention, so in a mixed fleet a non-held streak can be purged up to 30 days after it was created rather than after its newest failure. A held streak is never purged. A consumer who configured a failure-streak retention longer than 30 days, or a lockout window longer than 24 h, has existing rows back-filled with the defaults, so the first sweeps after the migration may purge such rows early; rows written after it carry their policy's own retention.

It applies to populated databases, rolls back by dropping exactly these columns and the index, and runs with `lock_timeout` like the others. gorm models and pgx/sql statements change with it.

**Accepted in review (15.3).** The back-fill rewrites `scrty_login_attempts` and `scrty_login_failure_streaks` under the exclusive lock the column change takes; `lock_timeout` bounds only the wait for that lock, so logins that touch those tables wait for the rewrite to finish. The CHANGELOG tells operators to apply it in a low-traffic window. The older purge indexes stay, because replicas still on the previous release purge through them during a rolling deploy; a later migration drops them.

### D22. Purge by each row's retention (H2)

**Default.**
- Each failure records `retain_until = at + policy window`, and each streak `retain_until = newest + cap retention`.
- The lockout port gains `RecordFailureUntil(ctx, key, at, retainUntil)` and `RecordFailuresUntil(ctx, key, typed, at, retainUntil)`, and the policy writes every failure through them with `at + window`, so a sweep removes a failure as soon as its own window has passed (`expiry-sweeping`, "Recent login failures survive"). The writes still join a caller's transaction. Writing every failure through `ChargeFailures` with an admit-all rule was rejected: it would move each write into the store's own transaction and lock (user decision, 2026-12-10). The user chose to carry the retention on the plain write path; it takes new names because `lockout.Store` embeds `policy.AttemptStore`, whose three-argument `RecordFailure` (and `policy.AttemptPairRecorder`'s `RecordFailures`, which httpsec finds by type assertion to keep known and unknown identifiers on identical store calls) cannot change without breaking every `Attempts:` wiring and silently reopening the enumeration timing difference. Accepted: a consumer `lockout.Store` wrapper that overrides only `RecordFailure`/`RecordFailures` (to count, filter or inject faults) is no longer called by the policy, which writes through the `Until` methods; the port godoc says so, and the CHANGELOG names it with the BREAKING port change. The plain `RecordFailure`/`RecordFailures` keep `DefaultAttemptRetention` (24 h) for writers outside the lockout policy; that constant is also the migration's back-fill and the column default for previous-release writers.
- `AttemptReaper.DeleteAttemptsBefore(ctx, retainSince)` is replaced by `DeleteExpiredAttempts(ctx, now)`, and `Store.DeleteStreaksBefore` by `DeleteExpiredStreaks(ctx, now)`.
- Both delete `WHERE retain_until <= now`, never a held streak, and refuse a zero `now`.
- So a sweep by any policy never removes a row while the policy that recorded it still counts it.
- **Limit (documented, library-design rule 4):** a row keeps only its recording policy's retention. Two policies that judge the same identifier over one durable store each count the other's failures, so a shorter policy's rows may leave the longer policy's count before its window ends. Retaining every row for the longest window across policies would need a cross-process registry of policies. Consumers who run several policies over one store keep their identifiers apart (a per-policy key prefix) to get the full guarantee; the godoc of `PurgeExpired` and of the durable stores says so. The in-memory store's clamp still covers it within one process.
- The streak table gets a partial index `ON scrty_login_failure_streaks (retain_until) WHERE held_at IS NULL`, so the purge does not scan held rows (the migration is in no tag).
- A charge inside a caller's transaction runs on a second pool connection of its own (its own READ COMMITTED transaction and advisory lock); a pool of size one waits until the caller's context ends. The `ChargeFailures` godoc states it. The in-memory store keeps its clamp. The PostgreSQL limiter already stores `longest_window_us` in the same way.

**Alternatives rejected.**
- *A process-local clamp:* wrong across processes.
- *Documenting "one window per database":* silently degrades, against rule 4.

**Departure from the established design.** It used a single cutoff with one policy per deployment.

### D23. A handle that is not a transaction is refused (H3)

**Default.**
- gorm's `usable` refuses an ambient handle whose `Statement.ConnPool` is not a `gorm.TxCommitter`.
- sqlstore's `resolveConn` refuses `*sql.DB` and `*sql.Conn`.
- An opaque consumer `DBTX` wrapper is probed with `SAVEPOINT` in the ambient `InsertWithin` paths (one-time tokens, passkeys), which are the operations that otherwise degrade silently.
- The error is the typed `ErrNotATransaction`.

**pgx.** It is immune by type.

**Probe outcomes.** SQLSTATE 25P01 (no transaction) is `ErrNotATransaction`. Any other failure of the probe, including one with no SQLSTATE such as a lost connection, or a failed `RELEASE`, is returned as that error, and nothing is written. The savepoint-based operations (identity, recovery codes, audited writes, OIDC grants and devices) map a 25P01 to `ErrNotATransaction` the same way.

**Accepted.** A consumer's custom gorm connection pool over a real transaction that does not implement `Commit` and `Rollback` is refused. This is gorm's own test for an open transaction, and there is no override. A consumer pool that has `Commit` and `Rollback` but autocommits is also refused, at its first savepoint, with the raw 25P01 error.

**No override.** A non-transaction handle breaks `security-state-stores`' "one atomic operation serialised per subject".

**Cross-reference.** `admin-delegation`'s failure-modes table gains a "non-transaction handle refused" row.

### D24. Documentation corrections (H4, H7, F3, F4)

- **H4.** The memory attempt store godoc states that holds never age out and can fill it, and names a durable store as the override. Evicting holds would break "a hold is never forgotten before it lifts".
- **H7.** Remove "the default in-memory one among them" from `ExpiryTask`, and fix the stale comments in `test/storetest`.
- **F3.** `mfa.Method.Verify` and `ChallengeMethod` godoc: for a challenge method, single use comes from the library's challenge spend, not from `Verify`.
- **F4.** `NewArgon2idEncoder` and `WithPasswordVerificationLimit` godoc: the peak is slots × the largest memory any stored record demands (at most 1 GiB), because stronger records are not downgraded. The archived verification-limits design statement is corrected here.

### D25. Stores, limiters and conformance (H5, H6, H8, H9)

- **H5.** `luaCarryOnNewest` runs `ZADD` before `ZREM`, so the set never empties and Redis never drops the key's TTL.
- **H6.** `expiry.Runner.report` wraps the observer and logger in `internal/recovered.Call`. Accepted: a logger that panics on every record also loses the record of its own recovery. The run continues.
- **H8.** The pglimiter `Runner` gains a READ COMMITTED `Exec` that returns a result, and `Prune` uses it per batch on sqlstore and pgx. The isolation suite gains the prune.
- **H9.** The attempt suite gains a 32-way concurrent `RecordFailure` case, a lossy broken variant, and the `ChargeFailures` cases (D20). The memory store runs with `RequireReaper()`.

### D26. Policy contract violations are denied (I1, I2)

- **I1.** `EvaluatePhase` treats `Outcome == Allow` with a non-nil `Reason`, or `Challenge != ChallengeNone`, as a deny. The reason is sanitised, or it is `ErrDenied`.
  - No API change, and no built-in policy is affected. One row of `policy_porterr_test.go:270` flips.
  - *Alternative rejected:* making the zero `Outcome` invalid. It changes 8 production and 29 test literals and turns every consumer `Decision{}` into a silent outage after upgrade.
  - The additive constructors `AllowDecision`, `DenyDecision` and `ChallengeDecision` are added for clarity.
- **I2.** `ConcurrentSessions` treats `count < 0` as a failed count, as `admin/users.go` already does.

**Departure from the established design.** It had the same zero-allow and the same comparison.

### D27. Repeated names refused at any depth (I3, reopened)

**Default.** `checkAdminKeys` keeps a seen-set per object at every depth and compares names after unescaping. A repeat is answered 422 naming only the top-level field.

**Departure.** This reverses `2026-12-08-admin-endpoints/design.md:336` ("nested keys … are the consumer's data"). Refusing ambiguous JSON is not interpreting it, and rule 5 requires the data to be returned unchanged, which a silent last-wins breaks. Fix: RFC 8259 §4 and RFC 7493 §2.3.

**Accepted (found in review).** The JSON decoder turns invalid UTF-8 and lone surrogate escapes in a name into U+FFFD, so two different invalid spellings count as one name and the body is refused as a repetition. This fails safe and matches how the decoded attribute map would collapse them; it is not pinned by a test.

### D28. The importer can end sessions and revoke grants (I5, reopened)

**Default.** Off.
- `ImportStore.ImportUser` reports the security-relevant fields it changed: hash, active, username, email.
- `admin.NewImporter` gains `WithImportSessionRevocation` and `WithImportGrantRevocation`.
- With either set, a changed hash, or active going to inactive, ends sessions or revokes grants after the commit, like `SetPassword` and `Deactivate`.
- The result and `UserImported` name the changed fields, never their values.
- `ImportResult` also reports `Deactivated` (active went true to false). A creation names no changed field. Grants revoked by an import carry the cause `admin_import`.
- A store report that contradicts itself or the payload (for example a changed hash on an unchanged outcome) is refused with an error: nothing is reported or revoked.

**Accepted.**
- A store that under-reports a change (says nothing changed when the hash or the active bit did) leaves the user's sessions alive. The importer cannot detect it; the port godoc states the store's obligation and the conformance suite pins it for every shipped store.
- A revocation that fails, or is lost to a crash after the import committed, is not retried by importing again: the row now reads as unchanged. Unlike `Deactivate`, a repeat call does not retry. The importer returns `ErrSessionsNotRevoked` and logs at error level, and the consumer retries through the revoker (`WithImportSessionRevocation` godoc).

**Ports.** `ImportStore.ImportUser` returns `ImportResult{Outcome ImportOutcome; Changed ImportChanges}` and `Importer.Import` returns the same, which is BREAKING for consumer import stores and for callers of `Import`. sqlstore, pgx, gorm and `test/admin`'s store implement it.

**Departure.** This reverses `2026-12-02-account-state-enforcement/design.md:30, :68` for a password change and a deactivation. The deferral at :521 lapsed when username reservations shipped. Rename still ends nothing. Fix: ASVS 5.0 7.4.2 and 7.4.3.

**Cross-reference.** The importer lane of `admin-delegation` (`plans.md:65`) is refreshed afterwards.

### D29. SMTP bodies are quoted-printable (J2, NEW-1)

**Default.** `Content-Transfer-Encoding: quoted-printable`, through `mime/quotedprintable`, with soft line breaks at 76 characters. The transfer is 7-bit and its lines are at most 998 octets. ASCII bodies stay readable on the wire, and dot-stuffing is unchanged.

**Alternatives rejected.**
- *base64:* about 33% larger and unreadable.
- *8-bit when offered:* more code, and still needs line folding.

**Compatibility.** A consumer test that searches the raw DATA for a link sees `=3D`. This is noted in the CHANGELOG.

**Accepted.** Header fields are unchanged. The subject is already encoded, but a non-ASCII address in `From` or `To` is still sent raw, which is out of this decision's scope.

**Departure from the established design.** It sent raw UTF-8 with no transfer encoding.

### D30. A sink panic is logged with its type and frames (J3)

`eventsink.Deliver` adds `diag.PanicAttrs(r)`, which never carries the panic value, so the spec's "without the event's contents" holds. Two tests that pin zero attributes are relaxed to allow only `panic_type` and `frames`. A nil logger is unreachable (every caller refuses it at construction), so it is not changed.

### D31. Re-triaged and left unchanged

Each item below keeps its acceptance, and its rationale is now recorded.

- **H10.** No consecutive-failure cap by default (`security-policy`, "By default the lockout policy SHALL have no cap").
  - A default hold makes every username a lever for an indefinite lockout. Once D20 holds, reaching a 100 streak takes about four days again, which is what the acceptance rests on.
  - NIST SP 800-63B-4 §3.2.2 makes the cap a SHALL for federal verifiers; `NISTFailureStreakLimit` remains the documented opt-in.
- **CSRF with neither `Origin` nor `Sec-Fetch-Site`.** Accepted in `csrf-protection` and in `2026-11-03-close-security-gaps/design.md:223`.
  - Cookie-authenticated unsafe requests still need the session-bound token, which is the fallback the OWASP CSRF cheat sheet allows.
  - Compliant browsers send `Origin` on every non-GET/HEAD request.
- **I4 and DH3.** The reset trigger and session view check the target before acting. Accepted in `2026-12-07-admin-write-guards/design.md:188, :249`. The link goes only to the target's own verified address, and a re-check would narrow the window without closing it.
- **DH1, DH2, DH4, DH5.** Accepted in the write-guards and security-administration designs. They are hazards for `admin-delegation`, which closes them. DH2 (super actors are not covered by `ActorAssignment`) and DH4 (promotion on removal) are cross-referenced into its task 6.2 and task 5.2.
- **H11.** Backward clock steps extend running outage holds. This is deliberately fail-closed and pinned by `internal/unavailable/hold_test.go`.
- **J3, nil logger.** Unreachable.

## Decided

- 2026-12-10, by the user:
  - **E2:** a cookie by default plus a verifier override (D1).
  - **B1:** recency by default plus an opt-in current password (D5).
  - **H1:** an atomic charge-first port (D20).
  - **Reopened:** I3, I5, F6, B2, and F5 as an opt-in.
  - **Order:** this change lands before `admin-delegation` and `enumeration-timing-equalization`.
  - **Migration default (D21):** `retain_until` gets `DEFAULT now() + interval '24 hours'`, so previous-release writers keep recording failures during a rolling deploy.
- 2026-12-10, by the main session, on the re-triage's recommendation: I1 option (a), H2 per-row retention, G2 charge and refund, G4 refusal, J1 adapter copy, A3 run values, J2 quoted-printable, K1 `IsZero` only, E1 at 300 a minute with a 30-minute bound, D1 keyed by client. Any of these can be overruled before apply.

- 2026-12-11, by the user, at the final gate (15.2): the gate runs on Go 1.27.5, which ships the standard-library fixes `govulncheck` reported on 1.27.4 (GO-2026-7049, -7039, -7038, -7037 and two more), and `golang.org/x/net` moves from v0.63.0 to v0.64.0 in `httpsec/ginsec`, `httpsec/fibersec` and `test` for GO-2026-7051 (excessive CPU in IDNA processing, reached through net/http's init). `golang.org/x/crypto` moves from v0.59.0 to v0.60.0 with it, because x/net v0.64.0 requires it; `go work sync` aligns every workspace module's go.mod with that selection, so each module builds alike with `GOWORK=off`. At the user's request the open Dependabot updates are folded in too: `github.com/lestrrat-go/jwx/v4` v4.7.0 → v4.7.1 (fixes JWT signing writing to shared headers, JWE per-recipient header reuse, and `ParseInsecure`/verified-payload handling), `github.com/redis/go-redis/v9` v9.24.0 → v9.24.1 (a bulk reply no longer allocates the length its header announces up front; `ScanIterator.Vals` now resumes where `Next` left off, which the one use, a single loop in a test helper, does not notice), and `actions/setup-node` v7.1.0 → v7.2.0 in CI. Both predate this change; they are folded in because the gate requires a clean scan and the change is a security sweep. CI already builds on the latest 1.27.x.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Attacker's handoff code posted from the victim's browser | Handled, tested (D1) | invalid-handoff; code unspent; no session |
| Cross-site SPA or native app with no cookie | Handled, tested (D1 verifier) | Redeems with `handoff_verifier` |
| `handoff_challenge` sent while the verifier is off | Handled, tested | 400 malformed start; no flow stored |
| Handoff stored before the migration (unbound) | Accepted (D21) | invalid-handoff, logged at ERROR (sampled, no code or proof); the code expires within 60 s |
| Store inserts or returns a handoff with no binding | Handled, tested (D1) | Insert refused; a record read back unbound is invalid-handoff |
| Flow store returns a corrupted handoff challenge at the callback | Handled, tested (D1) | 500 dependency failure (a store contract break, not a client error); no code issued, no cookie set; logged at ERROR |
| `crypto/rand` fails while drawing the handoff binder | Accepted (D1) | Unreachable: since Go 1.24 `crypto/rand.Read` never returns an error (the module requires 1.24); the branch is wrapped and answers 500, untested |
| Binder cookie after a successful redemption | Handled, tested (D1) | Expired on a cookie-bound success (no verifier posted) with the same attributes; left in place after a refused redemption, since the code stays redeemable, and after a verifier redemption, so another pending login's binder survives |
| Cookie-bound code redeemed with a stray `handoff_verifier` beside its binder | Accepted (D1) | Redeems by the cookie; the binder is not expired and lapses at its 60 s Max-Age, proving only a spent code. Exactness would need the redemption result to carry the binding kind (a port change) |
| Timing differs between an unknown code and a wrong binder | Accepted (D1) | Reachable only by a holder of the code's secret; tells them only that their own code is live |
| gin middleware outside the chain waits on the request context after a refusal | Accepted (D10) | That context has no cancellation or deadline once the chain refused, so a goroutine waiting on its `Done` never ends and work after `c.Next()` outlives a client hang-up or an outer timeout; such middleware keeps the original context before calling `c.Next()`. gin offers no separate error-handler hook through which the run's values could reach the renderer alone |
| fiber middleware outside the chain waits on the context after a refusal | Accepted (D10) | As on gin: once the chain refused, fiber's `c.Context()` carries the run's answer context, with no cancellation or deadline; Middleware's godoc says so |
| One source floods login starts | Handled, tested (D2) | 429 beyond 300/min; others' logins proceed |
| Distributed flood fills the memory flow store | Accepted, documented (D2) | `ErrFlowStoreFull` → 500; the remedy is a durable store or a larger cap |
| Limiter outage on login start | Handled, tested (fail closed, as other guards) | 503 |
| ID token without `iat` | Handled, tested (D3) | invalid ID token; login fails |
| Stale session posts a password change | Handled, tested (D5) | reauthentication required; nothing revoked |
| Recovery-pending session changes its password | Handled, tested (D5 exemption) | Proceeds |
| Current-password opt-in with a wrong password | Handled, tested | 401; failure recorded under lockout |
| Current-password opt-in on a chain without password login | Handled, tested | Construction error |
| Non-ASCII host against an ASCII rule | Handled, tested (D6) | Rule does not match |
| fiber handler compares `c.Hostname()` exactly with a trailing-dot host | Accepted (D6): fibersec normalises only the rules' view; fiber hands its own context | The handler reads the host as fasthttp parsed it (`docs.example.`); fiber's `Domain` router and the rules agree |
| fiber buffer reused after the request | Handled, tested (D7) | Stored values unchanged |
| Two `Authorization` headers | Handled, tested (D8) | 400; no credential judged |
| Consumer mutates the CSP sources slice after `New` | Handled, tested (D11) | Policy unchanged |
| Non-canonical base64url segment | Handled, tested (D12) | invalid token, before key fetch |
| Concurrent recoveries behind one saved code | Handled, tested (D13) | At most the limit check a proof; the rest are throttled |
| Recovery limiter outage | Handled, tested (as today: fail closed) | Dependency failure; nothing spent |
| Caller leaves after regenerating codes | Handled, tested (D14) | Notice still sent |
| Consumer's sender hangs on the regenerate notice | Accepted (D14) | `Regenerate` waits for as long as the sender's own bound; the library sets none on the send |
| A password whose NFC form exceeds the encoder's input limit (`WithNFC`) | Accepted (D17, review 15.3) | `Policy.Check` measures the raw input, so it can pass a password that `Encode` then refuses with `ErrTooLong`; nothing is stored. Measuring the NFC form would need a new public normaliser port; `WithNFC`'s godoc tells consumers to leave room for NFC expansion |
| A consumer assigns `id.Nil` | Accepted (D19, review 15.3) | `IsZero` is unaffected; library functions that return `Nil` as their "none" value return the assigned value. `Nil`'s godoc says it must not be assigned |
| Risk hook returns an unrepresentable hold | Handled, tested (D14) | Refused before spend; logged |
| Explicit empty one-time binding | Handled, tested (D15) | `ErrConfig`; nothing stored |
| Short-key password record | Handled, tested (D16) | No match; not recognised |
| NFC wrapper over a pre-opt-in hash | Handled, tested (D17) | Matches through the raw fallback; upgraded on rehash |
| NFC raw-match record loses an entry (eviction, restart, other instance) | Accepted (D17) | That login's upgrade is skipped; a later login upgrades; never a false match |
| NFC wrapper over an encoder with an input limit | Handled, tested (D17) | The limit still applies at the policy check |
| Negative lifetime on `Rotate` | Handled, tested (D18) | `ErrConfig`; nothing stored; old key live |
| Negative API-key lifetime | Handled, tested (D18) | `ErrConfig`; nothing stored |
| Consumer writes `id.Nil` | Handled, tested (D19) | `IsZero` unaffected |
| Burst of guesses at a lapse | Handled, tested (D20) | One password checked; the rest refused as locked |
| Charge then outage | Handled, tested (D20) | Dependency failure; charge refunded |
| Attempt store outage on charge | Handled, tested (as today: fail closed) | Denied |
| Consumer attempt store without `ChargeFailures` | Handled (compile-time: port change) | Does not compile until implemented |
| Contradictory allow from a consumer policy | Handled, tested (D26) | Denied |
| Negative session count | Handled, tested (D26) | Denied as too many sessions |
| Two lockout policies share a durable table | Handled, tested (D22) | Each keeps its own retention |
| Migration on a populated database | Handled, tested (D21) | Applies; rows readable |
| Migration rollback | Handled, tested | Only the added columns and the index are dropped |
| Previous-release replica records a failure after the migration (rolling deploy) | Handled, tested (D21 default) | Failure recorded with a 24 h retention; lockout keeps counting |
| Previous-release replica extends a streak after the migration | Accepted (D21) | A non-held streak may be purged up to its old retention early |
| Non-transaction handle attached or resolved | Handled, tested (D23) | `ErrNotATransaction`; nothing written |
| Opaque wrapper over a pool | Handled, tested (D23 probe) | `ErrNotATransaction` on bounded inserts |
| Probe fails for another reason (lost connection, failed RELEASE) | Handled, tested (D23) | That error; nothing written |
| Redis refund across windows | Handled, tested (D25) | Key keeps its TTL |
| Expiry observer or logger panics | Handled, tested (D25) | Logged; later tasks run; process survives |
| Prune under a REPEATABLE READ default | Handled, tested (D25) | Prune completes |
| Lossy consumer attempt store | Handled, tested (D25) | Conformance suite fails it |
| Duplicate nested admin body name | Handled, tested (D27) | 422 naming the top-level field |
| Import changes a hash with revocation opted in | Handled, tested (D28) | Sessions ended / grants revoked after commit |
| Import revocation fails after commit | Handled, tested (D28) | sessions-not-revoked error; import kept |
| Non-ASCII mail to a relay without 8BITMIME | Handled, tested (D29) | Delivered intact |
| Sink panics | Handled, tested (D30) | Logged with type and frames; no event content |
| Held identifiers fill the memory attempt store | Accepted, documented (D24) | New identifiers denied until restart or clear |

## Risks / Trade-offs

- [Three port changes (attempt store, handoff store, import store) break consumer implementations] → Each has a conformance suite case, a CHANGELOG entry and godoc naming what to add; v0 semver allows it, and the release report flags it.
- [The binding cookie breaks a landing page on another site after upgrade] → The error is invalid-handoff on redemption. The godoc and README recipe name the verifier override and give a sample. The CHANGELOG states it.
- [Charge-first changes the store-call sequence that timing equalisation pins] → Unknown identifiers charge too, so the calls stay identical. `enumeration-timing-equalization` is refreshed after this lands.
- [The NFC wrapper doubles password derivation cost] → It is opt-in, and the godoc states it. Slots bound the concurrency.
- [Quoted-printable changes the raw wire text] → Clients decode it. Only raw-DATA test assertions change.
- [Recency on password change strands a user whose UI never re-authenticates] → The error is the documented reauthentication-required challenge, which the chain already answers on other recency-guarded routes.

## Migration Plan

1. **Land the change** (one PR per lane; see `plans.md`). The new migration ships with the stores.
2. **Consumers:**
   - run the security-state migration set;
   - implement `ChargeFailures`, `Refund`, the `retainUntil` streak argument and the expired-row reapers on a custom attempt store, the binding on a custom handoff store, and the changed-field report on a custom import store;
   - move cross-site landing pages to the handoff verifier;
   - set the password-change recency or the current-password option.
3. **Rollback:** roll the migration back (it drops only what it added), and redeploy the previous release. Handoffs issued after the migration are refused by the old code only if they are redeemed across the rollback, within 60 s.
4. **After this change is archived:**
   - refresh `enumeration-timing-equalization`: its D7, task 6.1 and recovery delta (G2); D8 and tasks 7.1–7.2 and its design line 26 (H1); its task 7.2 godoc text (H4); its `basic.go` line references;
   - refresh `admin-delegation`: its importer lane (I5), its failure-modes row (H3), its task 6.2 (DH2) and task 5.2 (DH4) notes;
   - refresh `sign-in-pages`: its password page (B1) and its nonce in refusals (A3).

## References

### Researched (accessed 2026-12-11)

- **Final gate, dependency and toolchain fixes:**
  - [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051): excessive CPU consumption in IDNA processing, `golang.org/x/net` fixed in v0.64.0 (as reported by `govulncheck` in the gate run).
  - Dependabot pull requests #247–#253 (read 2026-12-11): release notes of jwx v4.7.1 (lestrrat-go/jwx#2481, #2483, #2485, #2486) and go-redis v9.24.1 (redis/go-redis#4343, #4428).
  - [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049), [GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039), [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038), [GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037): standard-library issues fixed in Go 1.27.5 (as reported by `govulncheck`; the advisory pages themselves were not opened).

### Researched (accessed 2026-12-10)

- **D1 (E2), handoff binding:**
  - [RFC 6749 §10.12](https://www.rfc-editor.org/rfc/rfc6749.html): "The client MUST implement CSRF protection for its redirection URI".
  - [RFC 9700 §2.1, §4.7](https://www.rfc-editor.org/rfc/rfc9700.html): one-time CSRF tokens "securely bound to the user agent MUST be used".
  - [OIDC Core 1.0 §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html): CSRF mitigation by "cryptographically binding the value … with a browser cookie".
  - [OWASP ASVS 5.0 V10.2.1](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x19-V10-OAuth-and-OIDC.md): the OAuth client is protected against browser-based request forgery.
  - Browser blocking of third-party and `SameSite=None` cookies (the reason for the verifier): unverified.
- **D2 (E1), login-start throttle:** [OWASP ASVS 5.0 V2.4.1](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md): anti-automation against excessive calls.
- **D3 (E3), required `iat`:**
  - [OIDC Core 1.0 §2](https://openid.net/specs/openid-connect-core-1_0.html): "iat — REQUIRED".
  - [Microsoft Entra ID token claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference): `iat` in default claims.
  - [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect): `iat` "always".
- **D5 (B1), password change:**
  - [OWASP ASVS 5.0 6.2.3](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x15-V6-Authentication.md): change requires current and new password.
  - [OWASP ASVS 5.0 7.5.2](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x16-V7-Session-Management.md): terminate sessions after authenticating again.
- **D6 (A2), host folding:** [RFC 4343 §3](https://www.rfc-editor.org/rfc/rfc4343.html), DNS case-insensitivity is ASCII only. Unverified this pass; reachability was re-proved by test.
- **D6, host normalisation at chain entry (accessed 2026-12-11):**
  - [RFC 9110 §4.2.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.3): scheme and host are case-insensitive and normally provided in lower case. [§7.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.4): misdirected requests (the rejected refusal option).
  - [RFC 3986 §3.2.2, §6.2.2.1](https://www.rfc-editor.org/rfc/rfc3986.html): the host is case-insensitive and should be normalised to lower case.
  - Go 1.27.4 `net/http` source (`routing_tree.go` `match`/`findChild`, `server.go` `findHandler`/`stripHostPort`) and `go doc net/http.ServeMux`: pattern hosts match exactly; nothing lower-cases `r.Host`.
  - [gorilla/mux regexp.go](https://github.com/gorilla/mux/blob/db9d1d0073d27a0a2d9a8c1bc52aa0af4374d265/regexp.go): host matched case-sensitively.
  - [go-chi/hostrouter](https://github.com/go-chi/hostrouter/blob/e06fce7be9e95723249545de02a360fa35acc81f/hostrouter.go): lower-cases both sides.
  - [fasthttp v1.81.0 uri.go](https://github.com/valyala/fasthttp/blob/v1.81.0/uri.go): `Request.Host()` is lower-cased (ASCII). fiber v3.7.0 `Domain` lower-cases both sides and removes every trailing dot from the pattern and the request hostname (`domain.go`, module source; probe in review, 2026-12-11).
  - [ASP.NET Core HostMatcherPolicy](https://github.com/dotnet/aspnetcore/blob/7f64e1cfbafa9f42e8cfa6ed1ea7fb0358fbf023/src/Http/Routing/src/Matching/HostMatcherPolicy.cs): `OrdinalIgnoreCase`; routing and host matching are one system.
  - [Spring Security StrictHttpFirewall](https://github.com/spring-projects/spring-security/blob/main/web/src/main/java/org/springframework/security/web/firewall/StrictHttpFirewall.java): host checking is a consumer-written predicate.
  - Whether browsers always send a lower-case host (WHATWG URL host parser): unverified.
- **D8 (C1), repeated Authorization:**
  - [RFC 9110 §5.3, §11.6.2](https://www.rfc-editor.org/rfc/rfc9110.txt).
  - [RFC 6750 §2, §3.1](https://www.rfc-editor.org/rfc/rfc6750.txt): more than one method is `invalid_request`, answered 400.
- **D9 (B2), Basic scheme:**
  - [RFC 9110 §11.1, §11.4](https://www.rfc-editor.org/rfc/rfc9110.txt): case-insensitive scheme, `1*SP`.
  - [RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617.txt).
- **D11 (A4), method normalisation:** [WHATWG Fetch, normalize a method](https://fetch.spec.whatwg.org/#concept-method-normalize).
- **D12 (G1), canonical encoding:**
  - [RFC 4648 §3.5](https://www.rfc-editor.org/rfc/rfc4648.html): pad bits "MUST be set to zero"; decoders may reject.
  - [RFC 7515 §2](https://www.rfc-editor.org/rfc/rfc7515.html): base64url with no padding or other characters.
- **D16 (F1), hash floors:**
  - [RFC 9106 §3.1, §4](https://www.rfc-editor.org/rfc/rfc9106.html): 16-byte tag recommended; 128 bits sufficient; 64-bit salt allowed under constraints.
  - [RFC 7914 §6](https://www.rfc-editor.org/rfc/rfc7914.html): no floor stated.
  - [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html): states no salt or output length.
- **D17 (F5), NFC:**
  - [NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/): "SHOULD apply … NFC".
  - [RFC 8265 §4.2.2](https://www.rfc-editor.org/rfc/rfc8265.html): NFC for OpaqueString.
- **D20 (H1), lockout:**
  - [NIST SP 800-63B-4 §3.2.2](https://pages.nist.gov/800-63-4/sp800-63b.html): rate limiting, and techniques to keep attackers from locking out the claimant.
  - [OWASP ASVS 5.0 6.1.1, 6.3.1](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x15-V6-Authentication.md): prevent malicious account lockout.
  - [OWASP Authentication Cheat Sheet, Account Lockout](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html): lockout must not become a denial of service.
- **D25 (H5, H8):**
  - [Redis data types: empty aggregates are deleted](https://redis.io/docs/latest/develop/data-types/lists/).
  - [PostgreSQL 13.2.2, Repeatable Read](https://www.postgresql.org/docs/current/transaction-iso.html): serialization failure on concurrent update.
- **D27 (I3), duplicate names:**
  - [RFC 8259 §4](https://www.rfc-editor.org/rfc/rfc8259.html): names SHOULD be unique; behaviour unpredictable.
  - [RFC 7493 §2.3](https://www.rfc-editor.org/rfc/rfc7493.html): I-JSON MUST NOT have duplicate names.
- **D28 (I5), import revocation:** [OWASP ASVS 5.0 7.4.2, 7.4.3](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x16-V7-Session-Management.md).
- **D29 (J2), 7-bit transfer:**
  - [RFC 6152 §3](https://www.rfc-editor.org/rfc/rfc6152.html).
  - [RFC 5321 §2.4, §4.5.3.1.6](https://www.rfc-editor.org/rfc/rfc5321.html): high-bit octets and the 1000-octet line limit.
  - RFC 2045 §6.7 (quoted-printable line length): unverified this pass.
- **D31 (H10, CSRF):**
  - [NIST SP 800-63B-4 §3.2.2](https://pages.nist.gov/800-63-4/sp800-63b.html): limit consecutive failures to 100 (SHALL).
  - [OWASP CSRF Prevention Cheat Sheet](https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.md): fall back to a token when neither header establishes origin.
  - [WHATWG Fetch, append a request Origin header](https://fetch.spec.whatwg.org/#append-a-request-origin-header).

### Primary documentation

- **D4, D7, D10, D13, D14, D15, D18, D19, D21, D22, D23, D24, D26, D30:** reasoned from scrty's own settled specs and the established design.
- **D7:** the fiber v3.7.0 godoc for `Ctx.Get` and `Ctx.Query` ("only valid within the handler"), read from the module cache.
