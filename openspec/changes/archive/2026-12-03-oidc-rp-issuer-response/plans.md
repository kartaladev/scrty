# OIDC RP Issuer Response Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** apply RFC 9207 `iss` checking in `RelyingParty.Callback`, `AbortFlowNext` and `AbortFlow`, before the flow is spent, with a per-provider `IssuerResponse` setting and unique issuers.

**Architecture:**

- The three functions take `CallbackParams`; their callers move in the same task.
- The check runs after the provider lookup and before `completeFlow`. Metadata is read only for an `Auto` provider receiving no `iss`.
- `remote.go` parses the metadata flag. `httpsec` reads `iss` with its key-set presence and refuses a repeat.

**Tech Stack:** Go 1.27, `golang.org/x/oauth2`, testify, `table-test`, the `test/oidc` provider kit.

**Spec:** `oidc-rp-issuer-response/specs/oidc-login/spec.md` and `design.md` D1–D5.

## Global Constraints

- `CallbackParams` has the fields `Provider, Code, State, Handle, Issuer string; IssuerPresent bool`. `iss` is present when `Issuer != "" || IssuerPresent`.
- **Settings:**
  - `type IssuerResponsePolicy int`, with `IssuerResponseAuto` (the zero value), `IssuerResponseRequired` and `IssuerResponseIgnored`;
  - an unknown value, or two providers with one `Issuer`, is `ErrConfig` from `NewRegistry`.
- **Comparison:** exact string equality with `Provider.Issuer`. No normalisation. No metadata read for a present `iss`.
- **Errors:** `ErrIssuerMismatch` and `ErrIssuerMissing`, named authentication failures, each joined with `ErrFlowUnspent`. A metadata outage in the check is `ErrDiscoveryFailed` joined with `ErrFlowUnspent`.
- **Logs:** the reasons `issuer-mismatch` and `issuer-missing`. The received value is never logged or returned.

## Review Focus

1. **A callback with both `code` and `error`.** Expected: the handler's existing choice is unchanged; whichever path runs applies the check. Add a row to 2.1.
2. **A discovered provider whose cached metadata advertises the flag, then `Ignored` set in a new registry.** Expected: no check. Add a row to 1.2.
3. **An `Auto` provider receiving a matching `iss` while discovery is down.** Expected: completes, since no fetch is needed. Covered by 1.4's second row.
4. **Two pinned providers with issuers differing only by a trailing slash.** Expected: accepted, as they are different strings. Add a row to 1.1.
5. **Concurrent callbacks for one flow, one with a foreign `iss`.** Expected: the foreign one is refused before completion and cannot win the race. Add a row to 1.2 under `-race`.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1 | `authenticate/oidc/login.go` (signatures only), `registry.go` (field and validation), and every caller task 1.1 lists, in `httpsec`, `test/httpsecconformance`, `test/oidc` and `authenticate/oidc` tests | Opus | a breaking move across three modules of an interface later lanes compile against |
| B (after A) | 1.2–1.5 | `authenticate/oidc/login.go`, `errors.go`, `remote.go`, the new `authenticate/oidc/callback_issuer_test.go` | Opus | security-critical verification logic, written for the first time, with the ordering of check and spend |
| C (after B) | 2.1–2.2 | `httpsec/oidc_login.go`, its tests, `test/oidc/idp.go`, and `test/httpsecconformance` (new scenario) | Sonnet | it reads one query parameter with a decided mapping, plus a kit option and a conformance case |
| D (after C) | 3.1 | godoc, `httpsec/doc.go`, `CHANGELOG.md` | Sonnet | documentation |

**Review after each dispatch:** A and B get fresh Opus reviewers; C and D Sonnet reviewers. Before 4.2, one whole-branch review on Opus.

### Task 1.1: Signature move

**Interfaces:**

- Produces:
  - `func (m *RelyingParty) Callback(ctx context.Context, p CallbackParams) (CallbackResult, error)`;
  - `func (m *RelyingParty) AbortFlowNext(ctx context.Context, p CallbackParams) (string, error)`;
  - `func (m *RelyingParty) AbortFlow(ctx context.Context, p CallbackParams) error`;
  - `Provider.IssuerResponse IssuerResponsePolicy`.

**Steps:**

- [ ] **Step 1:** Write the two `NewRegistry` tests plus Review Focus row 4. Expected: FAIL, because they build without error.
- [ ] **Step 2:** Move the signatures, and update every gopls-found caller (`gopls references` on each function). Validate the field and the issuers. Run the scoped verification. Expected: PASS, with no behaviour change. Commit.

### Tasks 1.2–1.5: The check

- [ ] **Step 1:** Write 1.2, 1.3 and 1.4, plus Review Focus rows 2, 3 and 5. Run `go test -run 'Test(Callback|AbortFlowNext)_.*Issuer' -count=1 ./authenticate/oidc/`. Expected: FAIL. The mismatch completes, the error response ends the flow, and the outage spends it.
- [ ] **Step 2:** Implement D2 and D3, add the errors, and parse the flag in `remote.go`. Run again with `-race`. Expected: PASS. Commit: `feat(oidc): check the authorization response issuer (RFC 9207)`.

### Tasks 2.1–2.2: HTTP layer

- [ ] **Step 1:** Write 2.1 plus Review Focus row 1. Expected: FAIL, because `iss` is not forwarded and a repeat is accepted.
- [ ] **Step 2:** Add `"iss"` to `repeatedQuery`. Fill `Issuer` and `IssuerPresent` from the query. Map the two errors in the refusal event and log. Expected: PASS.
- [ ] **Step 3:** Add the kit options and write 2.2. Run the test-module scope. Expected: PASS. Commit.

**Follow-up dispatch on 0679fc73 (owner decision: issuer refusals are logged, not counted as login attempts).** Files: `httpsec/oidc_login.go`, `httpsec/oidc_issuer_response_test.go`, `httpsec/doc.go`, `test/httpsecconformance/oidc_scenarios.go`.

- [ ] **Step 4:** Change 2.1's event rows: every `ErrIssuerMismatch` or `ErrIssuerMissing` row asserts zero `authn_login_fail` events and one WARN with the reason, never the value. Add `a forged callback with a made-up cookie and state and a foreign iss emits no event` (code and error paths), and `a parked request's error response with a foreign iss gets the plain refusal, no Location, the cookie kept, the request still parked`. Run `go test -run 'TestOIDCCallback_' -count=1 ./httpsec/`. Expected: FAIL on the event counts (one event seen, none expected).
- [ ] **Step 5:** Drop the two issuer errors from `refusal` in `readCallbackFailure`, and the emit from `providerError`; keep the WARN. Update the comments that list the refusals or the repeated parameters to match. Expected: PASS.
- [ ] **Step 6:** Add a conformance row: a bare `?iss` on a callback to a `Required` provider is refused as `ErrIssuerMismatch`, on every adapter. Run the test-module scope. Expected: PASS (pins the Fiber parsing the design relies on). Commit.

### Tasks 1.6 and 3.2: follow-up from the whole-branch review (owner decision: a mistyped flag fails only where it is read)

**Files:** `authenticate/oidc/remote.go` (metadata decode), `authenticate/oidc/login.go` (`checkIssuer`, step 4; the `CallbackParams` godoc), `authenticate/oidc/callback_issuer_test.go`, `CHANGELOG.md`.

**Interfaces:** the cached `metadata` keeps the flag as `json.RawMessage` (unexported); one unexported reader returns `(advertised bool, err error)`: missing or `null` is `false, nil`; `true`/`false` as decoded; anything else `false` with the fixed "wrong type" discovery error wrapping `ErrDiscoveryFailed`, never echoing the value. Public signatures do not change.

- [ ] **Step 1 (1.6):** Write `TestCallback_MistypedIssuerFlag` with the 1.6 rows; drop the mistyped-flag row from `TestDiscovery_RefusesMalformedDocument` (its non-object rows stay). Run `go test -run 'TestCallback_MistypedIssuerFlag' -count=1 ./authenticate/oidc/`. Expected: FAIL, the `Ignored` and `Required` rows refused at `Authorize` with the wrong-type discovery error.
- [ ] **Step 2 (1.6):** Decode the flag apart from the document and read it only in `checkIssuer` step 4. Expected: PASS; then the `authenticate/oidc` scope with `-race`. Commit.
- [ ] **Step 3 (3.2):** Add the two `### BREAKING` notes and the repeated-`iss` sentence to the `CallbackParams` godoc and the migration snippet. Verified by review against D5. Commit.

### Task 3.1

- [ ] **Step 1:** Write the D5 docs, with the CHANGELOG migration snippet. Commit.
- [ ] **Step 2 (4.1, 4.2):** The main session runs the scoped verification, the whole-branch review and the full gate.
