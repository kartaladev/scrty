# Changelog

All notable changes to scrty are recorded here, for every published module. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

All published modules are released in lockstep: one version number names the same release of each.

While the major version is 0, **no compatibility is promised**: any minor release may break a
published API, and each break is stated in its entry under *Changed*, or under *BREAKING* when a release changes many ports at once. Security fixes go to the latest
minor release only, as [SECURITY.md](SECURITY.md) states.

## [Unreleased]

## [0.8.0] - 2026-12-15

### Added

- `httpsec.WithAdminSessionView` and `httpsec.WithAdminSessionListResponder`, options of `EnableAdminEndpoints` that serve `GET /admin/users/{id}/sessions` (`OperationAdminSessionsList`), a user's sign-ins, to super administrators only. The listing is charged to the administrator's list budget, then the target is checked (404 for an unknown user, 403 for the administrator's own identifier or a caller demoted since the HTTP check). Each sign-in shows `handle`, `created_at`, `last_used_at`, `first_factor`, `pending`, `client_ip` and `user_agent` (the last two empty when the session manager does not collect them), never a session identifier and never a `current` marker; every answer is `no-store`, and a store that cannot list answers 503. Each listing is reported as the new event `event.SessionsListedByAdmin`, carrying no sign-in data. Off by default: without the option the path reaches the application. The view is read-only, an accepted gap against ASVS 7.4.5: an administrator cannot end a single sign-in from it; deactivate the user to end them all, then reactivate. `WithAdminSessionListResponder` replaces the JSON answer, and then owns keeping session identifiers out.
- `httpsec.WithAdminPasswordReset`, an option of `EnableAdminEndpoints` that serves `POST /admin/users/{id}/password-reset` (`OperationAdminUsersPasswordReset`), which starts a password reset for a user, to super administrators only. It takes no body (422 otherwise) and answers 202 `{"queued":"reset"|"invitation","expires_at":…}`, never the link: the user gets a reset link if she has a password and an invitation if she has none, and 202 means queued, not delivered. The target is checked first (404 for an unknown user, 403 for the administrator's own identifier or a caller demoted since the HTTP check); then 409 names the reason (`inactive`, `email-recently-changed`, `no-verified-email`, `refused-by-check`), never the address, 429 with `Retry-After` is a spent budget, 503 is a full queue, a sender failure or a budget that cannot decide, and 422 is a non-empty body. Each trigger is reported as the new event `event.AdminPasswordResetTriggered`. Off by default, and refused at construction for a nil `Resets`, a requirement on the operation while it is not served, a provider chain without a decided grant revocation, and an `admin.Users` that sends no email-change notice.
  - `passwordreset.Resets.Trigger(ctx, user)` is the by-id method behind it, returning a `TriggerOutcome` or `ErrTriggerNotAllowed` (with its reason), `ErrTriggerLimited`, `ErrTriggerUnavailable` or `admin.ErrNoActor`. It issues under the new purpose `password-reset-admin` (the reset lifetime; a third `ExpiryTasks` task, `password-reset-admin-tokens`), so it never spends the owner's self-service quota. Refusals are judged in the order inactive, recent email change, no verified email, consumer check; a message that cannot be queued revokes its token. `WithTriggerActorLimit` (30 per hour per administrator) and `WithTriggerTargetLimit` (3 per hour per user) replace the budgets; the defaults count per process, so a deployment with several replicas passes shared chargers.
  - A 24 hour **email-change cool-down** holds on every path that mails a link: `Trigger` refuses it, `Invite` refuses it with `ErrInvitationNotAllowed`, and `Request` refuses it silently, so the owner of an account whose email an administrator changed cannot reset the password herself until it passes. `WithEmailChangeCooldown(d)` sets it and `WithoutEmailChangeCooldown()` turns it off for all three, giving up the protection against an edit-then-reset takeover.
  - `admin.WithEmailChangeNotice` and `Resets.EmailChangeNotifier()` tell the previous address when `admin.Users.Update` changes a user's email, after the rename's session revocation and detached from the caller's cancellation; a failure is logged and the change stays. The route requires it. `identity.Details.EmailChangedAt` carries when the email last changed (zero when never recorded), written by the three stores on every change other than ASCII letter case. **Apply the migration `20261205000000_email_changed_at.sql` before deploying**: the stores read the new column on every user load. It is not backfilled, so a change made before it starts no cool-down. Import and the identity port change an email without a notice.
- `authenticate/passwordreset` and `httpsec.EnablePasswordReset`: a password reset by emailed link, and an invitation for a user created without a password. `Request` sends a link to the consumer's page with the token in the URL fragment, and answers nothing, so it reveals no account's existence. `Redeem` checks the token, the user, the consumer's checks (`WithChecks`) and the password policy, consumes the token once, writes the password conditionally on the stored hash, ends the user's sessions, revokes grants when a revoker is given, and sends a notice. `Invite` does the same for a user with no password. The chain answers `POST /password-reset` (202, except 413 for an oversized body and a failed automation challenge) and `POST /password-reset/redeem` (204, 400, 409, 413, 422, 500), reads the token only from the body, clears the user's lockout failures, reports `AuthnPasswordChange` (or `AuthnPasswordChangeFail` for a failure after the token was spent) and raises `credential_changed`. Defaults: a request's work is bounded by 10 seconds (`WithRequestTimeout`), a reset lasts 30 minutes, an invitation 72 hours, 3 reset tokens per user per hour, 10 requests per source per hour and 10 refused redemptions per source per 15 minutes. Nobody is signed in by a reset. A chain that runs the OpenID Provider refuses a manager that has not decided about grants (`passwordreset.WithGrantRevoker` or `passwordreset.WithoutGrantRevocation`). Off unless enabled; no schema change.
- `httpsec.WithCleartextOrigins`, an option that accepts cleartext http origins that `EnableCORS` with `AllowCredentials` and CSRF protection would otherwise refuse at construction, and gives up the protection the refusal provides. Off by default; loopback hosts never need it.
- Last-holder protection: `WithProtectedPrivileges(...admin.ProtectedPrivilege)` on `sqlstore`, `pgxstore` and `gormstore` (identity store only; any other store refuses it at construction), with `admin.ErrLastHolder` and `admin.LastHolderError`. A write that would take a protected privilege from at least one holder to none is refused with `ErrLastHolder`, which names the privilege and never a user, and changes nothing, concurrent writes included. A holder is counted as the default authorizer with stored roles would judge it at the store's clock time: an active, not deleted user whose first in-force primary assignment has a non-blank role that is a super role or grants the privilege with scope all. Off by default: nothing is protected and no extra statement runs. Judged writes serialise behind a per-privilege advisory lock and refuse a caller transaction stricter than READ COMMITTED (`ErrIsolationTooStrong`); imports serialise behind it too. An installation with no holder yet is not blocked, and a sampled log line names the privilege (`WithLogger` on the identity stores replaces where it goes). Stated limits: configure every store instance that writes identities, run judged writes in short transactions, an assignment end date that passes is not refused, and a consumer comparer, role loader or claim-synchronised role is not mirrored. Map `ErrLastHolder` to 409 Conflict.
- `admin.WithGrantRevocation` and the `admin.GrantRevoker` port. With it, `Users` revokes every provider grant of a user, offline grants included, after a committed deactivation, deletion or password set, including a password set by the user herself, so an offline refresh token taken before the change stops working. A failed grant revocation is logged and reported as `event.GrantRevokeFailed`. `*oidcprovider.Provider` satisfies the port as it is. There is no default: without the option no grant is revoked. A provider that issues offline grants should give it.
- `httpsec.WithSessionBearerRequests`, an option of `EnableSessionBearer` that confines session references. A reference then authenticates only on the chain's own endpoints (matched by path and method, under `WithBasePath`) and on the requests the given `RequestMatcher` admits, and is refused elsewhere with the new `httpsec.ErrSessionReferenceNotAccepted` (401, matching `ErrAuthenticationRequired`) before any store call or DPoP check. The refusal is not charged to the source's throttle and is logged, without the reference, through the sampled refusal log. Off by default: without the option a reference authenticates on every request, as before. A nil matcher fails `New` with `httpsec.ErrConfig`. The refusal log names the path's first segment only when it looks like a route name, and "?" otherwise, so an identifier or token in the path is never logged. The session cookie is not confined.
- `httpsec.RequestMatcher`, a composable predicate over a request, with `And`, `Or` and `Not`, and eight built-ins: `AnyRequest`, `RequestWithMethod`, `RequestWithPath`, `RequestWithPathPrefix`, `RequestWithPathPattern`, `RequestWithHost`, `RequestWithHeader` and `SecureRequest`. It chooses the requests an authorization rule decides and the requests a header profile applies to. A built-in given an argument that cannot work, a path argument holding `//` included, panics when it is built, with an error wrapping `httpsec.ErrConfig`: a `Host` or `Transfer-Encoding` header name, a header value with leading or trailing space or tab, and a host with a leading-zero port or a non-ASCII name are refused too. The path matchers compare the decoded path, case-sensitively unless the request declares `httpsec.RouteFolding` (as fibersec does, see BREAKING), and `RequestWithMethod("GET")` also matches `HEAD`.
- `admin.Groups` and `admin.Organizations`, built by `admin.NewGroups` and `admin.NewOrganizations` over the new `admin.GroupStore` and `admin.OrganizationStore` ports. Each lists (by cursor, ordered by name), reads, creates, updates and deletes records, with a version on every record (`Group`, `Organization`, `GroupChange`, `OrganizationChange`, `GroupFilter`, `OrganizationFilter` and their pages). With only a store they work: pages of `admin.DefaultPageSize`, version 7 identifiers, the system clock, no event sink and no audit sink; every `admin.Option`, `admin.WithPageSize` and `admin.WithIDGenerator` replace those. A deletion is refused with `admin.ErrStillAssigned` while the record is referenced (a group by an organization, an organization by a live user), and there is no forced deletion: move or delete the referencing records first. The refusal holds against concurrent administrative writes, not against the identity port (`identity.UserProvisioner`), whose writes take no lock and check no organization. An organization's group, and a user's organization, must exist when an administrative write names them (`admin.ErrInvalidInput` otherwise). The identifier of a deleted record may be given to a create again.
- `admin.UserFilter.Organization` and `admin.UserFilter.Group` (and the matching `admin.UserQuery` fields), which keep the users of an organization, or of the organizations of a group, in `Users.List` and `Users.Count`. An identifier no record has matches nothing.
- The events `event.GroupCreated`, `event.GroupUpdated`, `event.GroupDeleted`, `event.OrganizationCreated`, `event.OrganizationUpdated` and `event.OrganizationDeleted` (`scrty_group_created` and so on). Each carries the actor, the target and the names of the changed fields, never values, and is added to `event.Names()`. Both services deliver before and after records to an audit sink.
- Conformance for the new ports: `RunGroupSuite` and `RunOrganizationSuite` in the test module, run through the optional `GroupFixture` interface, which `RunConformanceSuite` runs when the fixture implements it. The in-tree PostgreSQL stores (`sqlstore`, `pgxstore` and `gormstore`) implement both ports.
- `httpsec.WithOIDCHandoffVerifier`, an option of `EnableOIDCLogin` that lets a client with no first-party cookie (a single-page application on another site, a native app) bind its handoff code to a verifier, as PKCE binds an authorization code. The login start then accepts `handoff_challenge` (`httpsec.DefaultOIDCHandoffChallengeParam`), the unpadded base64url SHA-256 of a verifier of 43 to 128 unreserved characters, and the redemption must carry the verifier in `handoff_verifier` (`httpsec.DefaultOIDCHandoffVerifierParam`). Off by default: every code is then bound by the `__Host-scrty-handoff` cookie (`httpsec.OIDCHandoffCookie`), so a landing page on the chain's own site needs nothing. A login started without a challenge is still bound by cookie; a malformed or repeated challenge, or any challenge while the option is off, is refused with 400 and stores no flow; given beside `WithOIDCCallbackSuccess` or on a cookie chain, which issue no code, the option is refused at construction. A durable `oidc.FlowStore` must keep `oidc.Flow.HandoffChallenge`. No option issues an unbound code. See the README, "The handoff landing page".
- `httpsec.WithOIDCLoginStartLimiter`, which throttles the logins each source starts. Default: 300 starts a minute per source, in the namespace `oidc.login-start` of the chain's rate-limiter factory (`httpsec.WithRateLimiterFactory`) or else an in-memory limiter, with IPv6 sources aggregated as elsewhere. A source over the limit, or one that cannot be attributed, is refused with `httpsec.ErrOIDCThrottled` (429) before a flow is stored, and a limiter that cannot answer is refused with the new `httpsec.ErrOIDCLoginStartUnavailable` (503): the limit fails closed. A deployment of more than one replica gives a factory or a limiter its replicas share. `oidc.WithFlowTTL` now refuses a lifetime above the new `oidc.MaxFlowTTL` (30 minutes) with `oidc.ErrConfig`; the default `oidc.DefaultFlowTTL` is unchanged.
- `httpsec.WithPasswordChangeRecency` and `httpsec.WithPasswordChangeCurrentPassword`, options of `EnablePasswordChangeGate`'s resolve endpoint, with `httpsec.DefaultPasswordChangeCurrentPasswordField` (`current_password`). The first replaces the recent-authentication window the endpoint now requires (default `httpsec.DefaultRecentAuthenticationWindow`, 15 minutes; zero or less is `httpsec.ErrConfig`). The second, off by default, checks the user's current password through the chain's form login before anything changes, with the same source guard, verification slot, pre-authentication and account lockout as a login: a wrong password is 401 and counts as a failure, a missing one is 400 and counts nothing. Either option without `WithPasswordChangeEndpoint`, and the second on a chain without form login, fails construction with `httpsec.ErrConfig`. ASVS 5.0 6.2.3 asks for the current password: turn the second option on, or check it in your own function. See the README, "The password-change endpoint".
- `lockout.Policy.Charge`, `Policy.Fail` and `Policy.Refund`, and the `lockout.Charger` port that carries them, with `lockout.Charge`, `lockout.ChargeRule`, `lockout.NewCharge` and the store operations `ChargeFailures` and `Refund` (see BREAKING). The policy records a failure atomically, before the password is checked, only when its window still admits one; a password judged wrong then advances the consecutive-failure streak (`Fail`), and every other outcome gives the charge back (`Refund`). `lockout.WithChargeSettleWait` and `lockout.DefaultChargeSettleWait` (2 seconds, the verification-slot wait; zero turns it off, negative is a configuration error) bound how long a charge refused while this process holds unsettled charges of the same identifier waits for one to settle before charging again, so concurrent correct-password logins of one user are not refused as locked; a wrong guess still leaves the retry refused. `policy.AttemptChargeRequirer` and `policy.Engine.RequiredAttemptChargers` (with `policy.RequiredAttemptView`) report which registered policies need charging; `lockout.Policy.RequiresAttemptCharge` is the lockout's answer.
- `password.WithNFC`, an opt-in `password.Encoder` wrapper that hashes `norm.NFC(password)`, as NIST SP 800-63B-4 recommends. Default: bytes are hashed exactly as given, as before. `Match` accepts the NFC form and the raw form, so hashes stored before the opt-in keep working, and `NeedsUpgrade` reports a raw-form match so the next rehash stores the NFC form; the wrapper keeps the wrapped encoder's input limit. Wrap every encoder that writes or matches the same users' passwords, or a user whose typed form is not NFC cannot sign in.
- `admin.WithImportSessionRevocation` and `admin.WithImportGrantRevocation`, options of `admin.NewImporter` that end a user's sessions, or revoke her provider grants (cause `admin_import`), after an import that changed her password hash or deactivated her. Off by default: an import ends nothing. `admin.ImportResult` (with `admin.ImportChanges` and its `ImportChangedPasswordHash` family) names the security-relevant fields an import changed, never their values, and `Deactivated`; `event.UserImported` carries the same names. A revocation that fails leaves the import committed and returns `admin.ErrSessionsNotRevoked`; repeating the import does not retry it, so retry through the revoker. See BREAKING for the port change.
- `policy.AllowDecision`, `policy.DenyDecision` and `policy.ChallengeDecision`, constructors that name each `policy.Decision` outcome. The engine now also denies an `Allow` decision that carries a reason or names a challenge, and a negative session count from `ConcurrentSessions` is treated as a failed count (see Changed).

### BREAKING

- `oidcprovider`: private destinations are now refused by default. A client whose `BackChannelLogoutURI` or `JWKSURI` resolves to a loopback, private, link-local or cloud-metadata address is no longer contacted: a logout delivery fails with Cause `refused`, and a key-set fetch fails. Remedy for relying parties on an internal network: give `oidcprovider.WithPrivateClientDestinations()`, which gives up the protection, so whoever can register or change a client can make the provider send requests into the network it runs in; or keep the policy and confine the clients with `outbound.WithAllowedOrigins`, or with an `outbound.WithDialPolicy` of your own that allows only the internal addresses they live at.
- `oidcprovider`: a client given to `WithOutbound` must now carry a destination policy (`oidcprovider.ErrConfig` if it has none); build it with `outbound.WithDialPolicy(outbound.PublicDestinationsOnly())`, which `outbound.New` refuses with `outbound.ErrConfig` on a transport it cannot guard (a proxy, a dial function of its own such as `srv.Client()`, or a `RoundTripper` that is no `*http.Transport`). A transport given through `WithLogoutOutbound` is now guarded by the provider, and construction fails with `oidcprovider.ErrConfig` for one it cannot guard, for the same three causes. Remedy: drop the proxy and the custom dial function. Under `WithPrivateClientDestinations()` neither check applies.
- `oidcprovider`: neither logout delivery nor the default key-set fetch follows proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`), whether or not `WithPrivateClientDestinations()` is given, because a policy would judge the proxy's address and never the destination's. Remedy: pass your own client to `oidcprovider.WithOutbound` under `WithPrivateClientDestinations()`, with the proxy configured on its transport; the proxy's own egress rules then confine where it reaches.
- `authenticate/oidc`: `RelyingParty.Callback`, `AbortFlowNext` and `AbortFlow` now take one `oidc.CallbackParams` (Provider, Code, State, Handle, and the response's `Issuer` and `IssuerPresent`) in place of their separate string arguments, so a caller can pass the authorization response's `iss`. Migration:
  ```go
  // before
  res, err := rp.Callback(ctx, provider, code, state, handle)
  ended, err := rp.AbortFlow(ctx, provider, state, handle)
  // after: parse the query as sent and refuse a malformed one (httpsec also
  // refuses a raw '#', which url.ParseQuery accepts);
  // r.URL.Query() silently drops a pair with a ';' or a bad escape, so a sent
  // iss could read as absent
  q, err := url.ParseQuery(r.URL.RawQuery)
  if err != nil {
      return errRefused
  }
  // refuse a repeated iss, since Issuer holds one value
  if len(q["iss"]) > 1 {
      return errRefused
  }
  code, state := q.Get("code"), q.Get("state")
  res, err := rp.Callback(ctx, oidc.CallbackParams{
      Provider: provider, Code: code, State: state, Handle: handle,
      Issuer: q.Get("iss"), IssuerPresent: q.Has("iss"),
  })
  ended, err := rp.AbortFlow(ctx, oidc.CallbackParams{Provider: provider, State: state, Handle: handle,
      Issuer: q.Get("iss"), IssuerPresent: q.Has("iss")})
  ```
  A caller that cannot read `iss` leaves both fields zero, which means absent. A direct caller must refuse a malformed query, and a response that repeats `iss`, before calling, as `httpsec` does. A parser that drops a malformed pair, such as `URL.Query()`, can turn a sent `iss` into an absent one. `CallbackParams.Issuer` holds one value, so passing the first of several would check only that one. `httpsec.EnableOIDCLogin` does all of this for you.
- `authenticate/oidc`: `AbortFlow` and `AbortFlowNext` can now return an error where they used to return none: `oidc.ErrIssuerMismatch` or `oidc.ErrIssuerMissing` when the error response's `iss` is refused, and `oidc.ErrDiscoveryFailed` when the check needs the provider's metadata and cannot read it. Each is joined with `oidc.ErrFlowUnspent` and ends nothing (`AbortFlow` returns false). A caller keeps the flow cookie, so the genuine response can still complete or end the flow, and treats none of these as a store fault.
- `authenticate/oidc`: a provider whose discovery document advertises `authorization_response_iss_parameter_supported` is now refused a response that carries no `iss`, with `oidc.ErrIssuerMissing` (flow left unspent); a present `iss` that is not exactly the issuer is `oidc.ErrIssuerMismatch`. Remedy for a provider that advertises the flag but does not send `iss`, or whose `iss` legitimately differs from its issuer: set `Provider.IssuerResponse` to `oidc.IssuerResponseIgnored`, which gives up the mix-up defence for that provider. `oidc.IssuerResponseRequired` instead refuses every absent `iss`, for a pinned provider known to send it. The default is `oidc.IssuerResponseAuto`.
- `authenticate/oidc`: a discovery document whose `authorization_response_iss_parameter_supported` is not a boolean (such as the string `"true"`) now fails the callback of an `oidc.IssuerResponseAuto` provider that receives no `iss`, as a discovery outage: `oidc.ErrDiscoveryFailed` with the text "a member of the document has the wrong type", joined with `oidc.ErrFlowUnspent`, never echoing the value. The flag is never read as false. A missing or `null` flag reads as false. The manager logs a warning naming the provider and the reason `issuer-flag-mistyped`, never the value, at most once per provider each time the metadata is loaded, so the outage has a visible cause. Nothing else reads the flag, so discovery, `Authorize`, the token exchange, the key set, an `Auto` callback carrying `iss`, and `IssuerResponseRequired` or `IssuerResponseIgnored` providers work as before. Remedy: fix the provider's document, or set `Provider.IssuerResponse` to `oidc.IssuerResponseRequired` (when the provider sends `iss`) or `oidc.IssuerResponseIgnored`.
- `oidc.NewRegistry` now fails with `oidc.ErrConfig` for two providers that share an issuer while pinning different authorization, token or key-set endpoints, compared as exact strings (two spellings of one URL conflict), since a response's `iss` cannot tell two such servers apart. Providers sharing an issuer with no conflicting pins, and discovered providers, are accepted as before. Remedy: give the providers one set of endpoints, or discover them.
- `httpsec.New` now fails with `httpsec.ErrConfig` for a chain that registers a cookie authenticator (`EnableSessionCookie`, or a consumer's `CookieAuthenticator`) without framing protection: no `EnableSecurityHeaders`, or one whose document policy does not forbid framing (removed, report-only, no `frame-ancestors`, or a source other than `'none'`, `'self'` or a named https origin: a wildcard, a scheme-only source such as `https:`, a wildcard host or port, or an `http` origin), or one with a route profile given to `WithHeaderProfile` that does not forbid framing (the error names it as `WithHeaderProfile #n`). Comma-joined policies in one value are each judged, and one that forbids framing suffices; tokens split on ASCII whitespace only; a directive holding a non-ASCII character is ignored, as browsers ignore it, so an internationalised origin must be written in its punycode form. The CSRF refusal is still checked first. The new `httpsec.WithoutSecurityHeaders()` is an option; giving it together with `EnableSecurityHeaders` is an error on any chain. Remedy, one of:
  - add `httpsec.EnableSecurityHeaders()` for the default profile (a nonce Content-Security-Policy with `'strict-dynamic'`, which can break a page whose inline scripts carry no nonce);
  - for pages not ready for that, add `httpsec.EnableSecurityHeaders(httpsec.WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))`, which restricts only framing and still sends `nosniff`, `Referrer-Policy`, COOP and HSTS;
  - with an existing custom policy, add `frame-ancestors 'none'` (or `'self'`, or named https origins) to it;
  - for a route profile, use `httpsec.APIHeaders()`, or add `frame-ancestors 'none'` to the profile's own policy, for example `httpsec.NewHeaderProfile(httpsec.WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))`;
  - when a proxy or CDN sets the headers, give `httpsec.WithoutSecurityHeaders()`, and set `frame-ancestors`, `nosniff`, HSTS and `Referrer-Policy` there: the library cannot check it. An OpenID Provider chain that opts out also needs `httpsec.WithOIDCPagesCarryFrameAncestors`.
- `httpsec/fibersec`: on a fiber app with default routing, the path matchers now also match letter-case and trailing-slash variants, so the rules, header profiles and bearer confinement that use them change. An authorization rule, a `WithHeaderProfile` matcher, or a `WithSessionBearerRequests` matcher built on `RequestWithPath`, `RequestWithPathPrefix` or `RequestWithPathPattern` now selects `/ADMIN` and `/admin/` as well as `/admin`. A deny rule is now complete. A permit rule that names a resource below a `:param` or `*` route (`/files/readme.txt` in front of `/files/*`) now also permits its case variants, and the handler sees the client's case (`/FILES/README.TXT`), where it was denied before. Likewise a permit for `RequestWithPath("/readme.txt")` in front of `/*` now also permits `/readme.txt/`, and the handler is given `readme.txt/`; `StrictRouting: true` removes it. Only trailing slashes written literally fold: an encoded one (`/public%2F`) is not trimmed, as fiber routes it to another route; it stays part of the last segment, so a `RequestWithPathPattern` ending in `*` still selects it with that segment (`/admin/*` selects `/admin/x%2F`, which fiber routes to `/admin/:id`), and a permit for `/files/*` also permits `/files/a%2F`. Under `UnescapePath: true` fiber decodes before it trims, and an encoded trailing slash folds for every matcher. A rule that must stay exact sets fiber's `CaseSensitive: true` and `StrictRouting: true`, or uses a predicate of its own that compares `Request.Path`, which is still the path as sent. A consumer `Request` that wraps the chain's must forward `FoldsRoutes`, or the matchers compare exactly behind it.
- `httpsec`: a successful password change at the resolve endpoint (`EnablePasswordChangeGate` with `WithPasswordChangeEndpoint`) now ends the user's other sessions by default, keeping the session the request arrived with and its rotated successor. After upgrading, the user is signed out of their other devices, and the provider grants of those sign-ins that do not hold `offline_access` end with them, so a refresh token without that scope stops working. A refused change ends nothing. A failure to end them is logged and reported as a `SignInEnded` failure event with Cause `password_change`; the change stands. Remedy: give `WithoutPasswordChangeSessionRevocation()` to keep the old behaviour, or, to let the user choose, give it and call `session.Sessions.EndOtherSignIns` from your own `ChangePasswordFunc`. On a cookie chain that rotates at a password change, the exchange's session inside the function is already the rotated successor, so that call also ends the session the request arrived with at once, and a request still in flight on the old cookie fails inside its grace window; with bearer or session-reference delivery, or the rotation off, nothing is lost. A `ChangePasswordFunc` that already ends the other sessions itself may keep doing so, which is now harmless (the change keeps the successor and succeeds), or drop the call and rely on the default.
- Usernames are now unique ignoring letter case, a new identity migration refuses to run while existing users collide, and the username policy refuses names accepted before. Three changes, one for each audience:
  - **Migration `username_case_insensitive` (the last of `migrate.Identity()`).** It adds a unique index on `lower(username)` over every user, deleted ones included, and a plain index on `lower(username)` for reservations. If two users already have usernames that differ only in letter case, it fails, changes nothing and records no version, and its error names at most the first 100 of the users involved by identifier, with the total count, never a username. To find them before upgrading:
    ```sql
    SELECT id FROM scrty_users
     WHERE lower(username) IN (SELECT lower(username) FROM scrty_users GROUP BY 1 HAVING count(*) > 1)
     ORDER BY id;
    ```
    Resolve them by renaming all but one of each group by hand (nothing is renamed for you), then apply the migration again. It holds a SHARE lock on `scrty_users` until it commits, so writes to that table wait for the whole migration, and each lock wait is bounded by 5 seconds; apply it in a maintenance window. Case is folded by the database's `lower()`, so under a C or POSIX ctype only ASCII letters fold. Rolling it back drops only the two new indexes.
  - **`admin.UserStore` implementers must fold.** `CreateUser`, `UpdateUser` and `ImportUser` must refuse a username equal to another user's ignoring case, deleted users included, and the reservation checks must compare ignoring case. A consumer store that compares exactly now fails `RunConformanceSuite`: the case `Users/Reservation/CaseDiffers` is reversed to expect `ErrAlreadyExists`, and new cases cover create, rename and import collisions. The conformance cases use ASCII letters only. The three stores in this module (`sqlstore`, `pgxstore`, `gormstore`) comply, and `identity.UserLoader.LoadByUsername` stays exact: `ALICE` does not load `alice`. A consumer that wants case-insensitive sign-in lower-cases usernames before writing and before loading.
  - **A username policy now refuses inputs accepted before.** `admin.Users.Create`, and `Users.Update` when it names a username that differs from the stored one, now return `ErrInvalidInput` for a username with a Unicode format character (category Cf, such as U+200B, U+200D or U+FEFF) anywhere, or text not in NFC, with fixed text that names the rule and never the username. A username re-sent unchanged is not checked again, and neither `Importer.Import` nor just-in-time provisioning applies the policy (the username there is what the provisioning caller passes, for the OIDC broker the provider's email claim; check it with `admin.DefaultUsernamePolicy()` in an admission rule or a wrapping provisioner if wanted). The default is `admin.DefaultUsernamePolicy()`; replace it with `admin.WithUsernamePolicy(p)` (a `UsernamePolicy`), for example to allow U+200D for a script that needs it, restrict to ASCII, or refuse lookalikes. `Users.Update` now reads the user first when it names a username, one extra read. The default policy does not catch every invisible character (for example U+3164 or variation selectors) or fullwidth letters, which a consumer policy can refuse. `golang.org/x/text` is now a direct dependency of the core module.
- `authenticate/oidc`, `httpsec`: a handoff code is now bound to the client that started the login, and redeemed only by it. Before, anyone holding the code could redeem it, so an attacker could stop at their own redirect, send the URL to a victim, and have the victim's landing page POST it. Four ports change:
  - `oidc.HandoffRecord` gains `Binding` (an `oidc.HandoffBinding` of `Kind` and a 32-byte `Digest`), and a `HandoffStore.Insert` must keep it, return it unchanged from `FindByTokenID`, and refuse a record whose `Binding.Valid()` is false with `oidc.ErrHandoffUnbound`, storing nothing. A row read back with no valid binding is refused at redemption.
  - `(*oidc.Handoff).Issue` takes the binding, `oidc.CookieBinding(binder)` or `oidc.VerifierBinding(challenge)`; the zero binding is refused with `oidc.ErrConfig`. There is no way to issue an unbound code.
  - `(*oidc.Handoff).Redeem` takes an `oidc.BindingProof` (the cookie's value or the verifier) after the code, and `httpsec.HandoffRedeemer.Redeem` has the same signature. A replacement redeemer must refuse a code its proof does not prove, before anything else and without spending it.
  - `oidc.Flow` gains `HandoffChallenge`, which a durable `oidc.FlowStore` must persist.

  ```go
  // before
  code, err := handoffs.Issue(ctx, res)
  out, err := handoffs.Redeem(ctx, code, checks...)
  // after: the callback sets the cookie and passes its binder; the endpoint passes what the request presented
  code, err := handoffs.Issue(ctx, res, oidc.CookieBinding(binder))
  out, err := handoffs.Redeem(ctx, code, oidc.BindingProof{Cookie: cookieValue}, checks...)
  ```

  Consumers of `httpsec.EnableOIDCLogin` change nothing in Go. By default the callback now sets the `__Host-scrty-handoff` cookie (`httpsec.OIDCHandoffCookie`: 256 bits, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`) and redemption requires it, so **a landing page on another site, which the browser sends no cookie to, can no longer redeem a code**: give `httpsec.WithOIDCHandoffVerifier()` and have the page start the login with `handoff_challenge` and POST the code with `handoff_verifier` (README, "The handoff landing page"), or convey the login without a code through `httpsec.WithOIDCCallbackSuccess`. A browser that dropped the cookie is refused like a wrong code (401) and the code stays redeemable until it expires. A second login completed in the same browser before the first code is redeemed replaces the cookie, so only the newer code redeems; turning the verifier option off while verifier-bound flows are in flight leaves their codes unredeemable. Both fail closed. Codes issued before the upgrade are unbound and refused; they live 60 seconds. The migration that stores the binding is the third entry below.
- `policy/lockout`, `policy`: the attempt-store port changes, so that an account lockout counts a failure before the password is checked. Before, concurrent attempts at the moment a wait lapsed were each checked before any was counted: with the default verification slots, 19 guesses per lapse and replica against 6 expected, and one source sending eight requests an hour could reach the 101-failure ceiling and lock the owner out for the 24-hour window. `lockout.Store` gains:
  - `ChargeFailures(ctx, key, typed, at, rule lockout.ChargeRule) (lockout.Charge, error)`, which records the pair only when `rule.Admit` admits it, atomically and serialised per key across replicas (a mutex in memory, `pg_advisory_xact_lock` in SQL), and `Refund(ctx, lockout.Charge) error`, which deletes exactly the rows a charge wrote;
  - `RecordFailureUntil` and `RecordFailuresUntil`, which record a failure with the instant a purge may delete it. The policy writes only through these and `ChargeFailures`. The plain `RecordFailure` and `RecordFailures` keep `lockout.DefaultAttemptRetention` (24 hours) for writers outside the policy;
  - a `retainUntil time.Time` argument on `AddStreakFailure`.

  `lockout.AttemptReaper.DeleteAttemptsBefore(ctx, cutoff)` and `Store.DeleteStreaksBefore(ctx, cutoff)` are replaced by `DeleteExpiredAttempts(ctx, now)` and `DeleteExpiredStreaks(ctx, now)`, which delete each row whose own `retain_until` has passed, never a held streak, and refuse a zero `now` with `lockout.ErrRetainSinceRequired`. So a sweep run by one policy never removes a failure another lockout policy on the same store still counts. A row keeps only its recording policy's retention: policies that judge the same identifier over one durable store count each other's failures, so keep their identifiers apart with a per-policy key prefix to get the full guarantee.

  Remedy for a consumer-implemented store: implement the seven changes above (the shipped memory, `sqlstore`, `pgxstore` and `gormstore` stores already do) and run `storetest.RunAttemptStoreSuite` and the streak suite, which now hold `ChargeFailures`, `Refund`, retention and 32-way concurrent recording to the contract. The test module's `storetest` gains `storetest.Durable()` (a `SuiteOption`: pass it from a durable store's `RunAttemptStoreSuite` call to also run the cases only a transactional store can answer, such as a charge whose context ends being counted nowhere; it fails for a store that is not a `lockout.Store`) and `storetest.RunAttemptChargeRace(t, harness)`, which holds a durable `lockout.Store` to the charge being one atomic step per identifier across store instances on one database. A store that wraps another and overrides only `RecordFailure` or `RecordFailures` (to count, filter or inject faults) is **no longer called by the policy** and bypasses its wrapper: override `RecordFailureUntil`, `RecordFailuresUntil`, `ChargeFailures` and `Refund` too. `httpsec` reaches the policy through `lockout.Charger`, which the policy and its attempt view (`Policy.Attempts`) implement, so **`httpsec.New` now fails with `httpsec.ErrConfig`, naming the field, for a chain that registers a lockout policy whose `Attempts` offers no `lockout.Charger`** (a bare store, a wrapper that does not forward it, or the view of a policy the chain does not register): falling back to recording after the check would silently drop the guarantee. Forward `Charge`, `Fail` and `Refund` in a wrapper of the view. A consumer decorator of `*lockout.Policy` registered in the engine must forward `RequiresAttemptCharge`, or its chain is not refused and records after the check.
  - A charge that cannot be taken (the store is down) is now denied with `policy.ErrDenied` (403), as an outage of the pre-authentication read already was. A caller that hangs up after its password was judged wrong is still counted. A password check that errors, or whose caller ended the request, refunds its charge.
  - The consecutive-failure streak now advances only on a password judged wrong (`Policy.Fail`); a refunded or abandoned charge changes nothing.
  - Concurrent correct logins of one user wait for each other's charges to settle (`lockout.WithChargeSettleWait`, above) instead of being refused as locked. Charges in flight on another replica are not waited for.
  - A charge inside a caller's transaction runs on a second pool connection of its own; over a pool of one connection it waits until the context ends.
- `store/sqlstore`, `store/pgxstore`, `store/gormstore`, `store/migrate`: the security-state set gains `20261210000000_handoff_binding_attempt_retention.sql`, the last of `migrate.SecurityState()`. It adds `scrty_oidc_handoffs.binding_kind` and `binding_digest` (NULL for existing rows, which are then unbound and refused), `scrty_oidc_flows.handoff_challenge`, and `retain_until` on `scrty_login_attempts` (back-filled `attempted_at + 24 hours`, default `now() + 24 hours`) and on `scrty_login_failure_streaks` (back-filled `newest_failure_at + 30 days`, default `now() + 30 days`), each `NOT NULL`, with an index on `retain_until` (partial, `WHERE held_at IS NULL`, on the streaks). The defaults keep replicas of the previous release, which insert without the column, working through a rolling deploy; in a mixed fleet a streak they update is not extended, so it can be purged up to 30 days after it was created. A consumer whose lockout window is longer than 24 hours, or whose streak retention is longer than 30 days, has existing rows back-filled with the defaults, so the first sweeps may purge them early. The migration applies to a populated database, takes `lock_timeout = '5s'` and rolls back by dropping exactly what it added. The back-fill rewrites `scrty_login_attempts` and `scrty_login_failure_streaks` under an exclusive lock, so logins wait for the rewrite for as long as it takes: `lock_timeout` bounds only the wait to acquire the lock, not the rewrite. Run it in a low-traffic window. The older indexes `scrty_login_attempts_time` and `scrty_login_failure_streaks_inactive` stay for now, because replicas of the previous release purge by them during a rolling deploy; a later migration drops them. Apply it before the new release serves traffic, or the new code's writes to these columns fail.
- `admin`: the import port reports what changed. `admin.ImportStore.ImportUser` now returns `admin.ImportResult` (`Outcome`, `Changed`, `Deactivated`) in place of an `admin.ImportOutcome`, and `admin.Importer.Import` returns the same. Remedy for a consumer store: compare the stored password hash, active flag, username and email with the payload's, byte for byte, inside the write's own transaction and lock, and return the bits in `Changed` (`ImportChangedPasswordHash`, `ImportChangedActive`, `ImportChangedUsername`, `ImportChangedEmail`) and `Deactivated` for a true-to-false active flag; a creation and an unchanged import report none. A store that under-reports leaves the user's sessions alive when the importer is given `WithImportSessionRevocation`, which the importer cannot detect; the conformance suite pins it. A report that contradicts itself or the payload (a changed hash on an unchanged outcome) is refused with an error, and nothing is reported or revoked. A caller of `Import` that read the outcome as the result reads `result.Outcome`.
- `httpsec`: Basic authentication now matches its scheme case-insensitively and accepts one or more spaces after it (RFC 9110 §11.1), so `basic dXNlcjpwYXNz` and `Basic  dXNlcjpwYXNz` are now Basic credentials. They used to pass through unclaimed to whatever came next (a bearer interceptor, your own). Breaks only a client or interceptor relying on a lower-case `basic`, or a double space, being left alone: handle the header before the chain, or send it in a spelling the next reader claims. A bare `Basic`, `Basic ` and a tab separator are still not Basic credentials and pass through, as a bearer's do. The API-key scheme stays exact. The scheme comparison folds ASCII only.
- `authenticate/apikey`: `Keys.Issue` and `Keys.Rotate` now refuse a negative lifetime with `apikey.ErrConfig` and store nothing (on `Rotate` the old key stays live). Before, a negative value, which is what `deadline.Sub(now)` gives for a deadline in the past, silently issued a key that never expires. Zero still means never. Remedy: clamp the value yourself, or pass zero where a permanent key is meant.
- `httpsec`: a password change at the resolve endpoint (`EnablePasswordChangeGate` with `WithPasswordChangeEndpoint`) now requires a recent authentication, 15 minutes by default (`httpsec.DefaultRecentAuthenticationWindow`). A session signed in longer ago is refused with a `*httpsec.ReauthenticationRequiredError` (403) carrying the window, before the cookie rotates, any grant is revoked, your function runs or the other sessions end, so nothing changes. Before, a stolen session could change the password hours after sign-in. A recovery-pending session is exempt, since its authentication is the recovery it came from, which already confines it; a session owing a password change is not, since its user can sign in again. Remedy: have the client call the re-authentication endpoint (`EnableReauthentication`) on the 403 and retry, give `WithPasswordChangeRecency` a longer window (there is no way to switch the check off), and add `WithPasswordChangeCurrentPassword` if you must meet ASVS 5.0 6.2.3.
- `httpsec`, `httpsec/fibersec`, `httpsec/ginsec`: `RequireOne`, `RequireAll` and `RequireAny` now panic at wiring, with an error matching `httpsec.ErrConfig`, when no privilege is named, when one is blank, or when the group or resource given to `ResourcePrivileges` is blank, as the net/http guards already did. The two other adapters used to build a guard that refused every request. Remedy: name the privileges, or do not build the guard.
- `httpsec`, `httpsec/fibersec`, `httpsec/ginsec`: the chain now hands its rules, and on net/http and gin your handlers too, a request whose `Host` (and `URL.Host` when set) has its ASCII letters lower-cased and every trailing dot removed, port kept; the caller's own request is not changed. Before, a rule permitting `docs.example` did not apply to `DOCS.example` or `docs.example.`, which a case-sensitive `ServeMux` routed to a private handler, so a host rule on a host-routed mux gave anonymous access (reproduced on HTTP/1.1, HTTP/2 and fiber). Handlers on net/http and gin see the normalised host, so a `ServeMux` pattern that names an upper-case host must be written in lower case; fiber's own handlers keep the host fiber hands them, and only the rules read the normalised one. `httpsec.RequestWithHost` folds ASCII only (U+212A, the Kelvin sign, no longer matches `k`; a non-ASCII host matches nothing), compares the host the router sees (it no longer ignores a trailing dot on the request's host, only on the rule's), and panics at construction with `httpsec.ErrConfig` for a host ending in more than one dot. The CSRF same-origin check and DPoP's `htu` compare normalised hosts, so a trailing-dot `htu` now verifies. A trusted proxy's forwarded host and scheme, the `Forwarded` header's parameter names, and DPoP's allowlisted request host fold ASCII only too, and `httpsec.New` fails with `httpsec.ErrConfig` for a non-ASCII trusted forwarded-host entry (an IDNA A-label such as `xn--bcher-kva.example` is ASCII and still accepted). The guarantee holds when the chain sits in front of the host router: a router that picks the handler first, with the chain mounted per route, has already chosen.
- `httpsec`: `httpsec.New` now fails with `httpsec.ErrConfig` for a CORS `AllowedMethods` entry that is a lower-case or mixed-case spelling of `DELETE`, `GET`, `HEAD`, `OPTIONS`, `POST` or `PUT` (`"put"`, `"Delete"`): a browser upper-cases those before it asks, so the entry could never be allowed. Write the upper-case form. Other methods stay case-sensitive. CORS origins also fold ASCII only: a configured origin holding a non-ASCII byte equals only itself.
- `httpsec`: a request with more than one `Authorization` header is now refused with 400 (`httpsec.ErrMalformedRequest`, and `Bearer error="invalid_request"` on a chain with a built-in bearer) before any credential interceptor, whatever the lines hold, as RFC 9110 §5.3 and RFC 6750 §3.1 direct. Basic, API-key and both bearers gain it; it runs only on a chain that has one of them enabled and has no option to turn it off. A client or proxy that sends the header twice must send it once. A chain whose only `Authorization` reader is the resource server keeps that server's own refusal, on its prefixes only.
- `authenticate/password`: a stored Argon2id or scrypt record with a derived key under 16 bytes, or a salt under 8 bytes, is now not recognised and reports no match, and scrypt records gain the 64-byte salt and key ceilings Argon2id has. No encoder in this library writes less than a 32-byte key and a 16-byte salt, so this reaches only hashes written by other tools, whose users must reset the password. The floors are a stated limit with no override.
- `pkg/id`: `id.ID.IsZero` now compares with `id.ID{}` and no longer reads `id.Nil`, and every library comparison with `id.Nil` is `IsZero()`. Assigning `id.Nil` no longer changes `IsZero`; `id.Nil` stays an exported variable that must not be assigned, and the godoc says so. A consumer that assigned it to change what counts as zero must stop.
- `policy`: the engine now denies an `Allow` decision that carries a reason or names a challenge, with the reason sanitised or `policy.ErrDenied`, so a consumer policy that returned `Decision{Reason: err}` with the zero outcome, meaning to refuse, is refused where it used to be allowed. No built-in policy is affected. Return `policy.DenyDecision(err)`. A negative count from `policy.ConcurrentSessions`' source is now a failed count, as `admin.Users` already treated it.

### Changed

- The SMTP sender now sends the body quoted-printable (`Content-Transfer-Encoding: quoted-printable`, 7-bit, lines of at most 76 octets) instead of raw 8-bit UTF-8, so a relay without 8BITMIME or with a short line limit delivers non-ASCII and long lines intact. The raw DATA of a message now shows `=3D` for `=` and a soft line break (`=` at a line end) in a long line, so a consumer test that searches the raw DATA for a link must decode it (`mime/quotedprintable`). A recovered security event sink panic is now logged with `panic_type` and `frames`, never the panic value or the event.
- **A new identity migration, `group_organization_versions`, runs after the baseline.** It adds a `version` column (default 1) to `scrty_groups` and `scrty_organizations` and two indexes: `scrty_organizations_group_id`, and `scrty_users_organization_live`, a partial index on live users. `migrate.Identity()` is now the baseline followed by this migration. **Maintenance window:** the index on `scrty_users` is built inside the migration's transaction (`CREATE INDEX CONCURRENTLY` cannot run in one), which blocks writes to `scrty_users` while it builds. On a large user table, apply the migration in a maintenance window. Adding the columns is metadata-only. Both directions are lock-bounded: the migration's Up and Down each set a 5 second `lock_timeout`, so a long transaction on a table fails the migration with `lock_not_available` instead of queueing every query behind it. `goose down` drops the indexes and the columns.
- **`admin.UserStore` implementers must honour the new filters.** `ListUsers` and `CountUsers` must apply `UserQuery.Organization` and `UserQuery.Group`; a store that ignores them returns more users than asked for and fails `RunUserSuite`. A user write (`CreateUser`, `UpdateUser`) that names an organization that does not exist must be refused with `admin.ErrInvalidInput`. A consumer store that embeds a scrty store and overrides `ListUsers` must override `CountUsers` too.
- **`httpsec.WithCleartextOrigins`, a new option, and two construction errors.** `httpsec.New` now fails with `httpsec.ErrConfig` when `EnableCORS` with `AllowCredentials` lists a cleartext http origin or pattern on a host that is not loopback, or when CSRF protection trusts one (through `WithCSRFTrustedOrigins` or the CORS list). A configuration that did this before must serve the origin over https, or give `httpsec.WithCleartextOrigins()`, which accepts such origins in both places and gives up the protection: whoever controls the network path to an http page acts as the user. `oidc.NewRegistry` now fails with `oidc.ErrConfig` for an HS256, HS384 or HS512 provider whose `ClientSecret` is shorter than 32, 48 or 64 bytes; lengthen the secret.
- `admin.WithPageSize` and `admin.WithIDGenerator` now return `admin.ListOption`, which `NewUsers`, `NewGroups` and `NewOrganizations` all accept, instead of `admin.UsersOption`. `ListOption` is a `UsersOption`, so existing calls and a `[]admin.UsersOption` that holds them compile as before; code that names the old return type of either function in a signature or variable must change it to `admin.ListOption`.
- `admin.WithSessionRevocation` now ends a user's sessions after a deactivation, a deletion and an administrator's password set, not only after a rename. Reactivation, import and other updates still revoke nothing. A password set by the user herself (the principal in the context is the user) ends no session, so her current sign-in survives, though her provider grants are still revoked under `admin.WithGrantRevocation`; a system actor never counts as the user, so a job that sets a password under `WithSystemActor` signs the user out. Users deactivated before the upgrade keep their stored sessions: revoke them once through the revoker.
- `admin.Users.Delete` now returns an error matching `admin.ErrSessionsNotRevoked` when it committed the deletion but ending the user's sign-ins failed. Callers that treat any error from `Delete` as failure should treat this one as "deleted, revocation pending" and call the revoker directly: calling `Delete` again returns `ErrNotFound`.
- `admin.ErrSessionsNotRevoked` now covers every revoking call, and its text changed from `admin: the renamed user's sessions were not revoked` to `admin: the user's sign-ins were not ended`. Match it with `errors.Is`, not on the text.
- **BREAKING:** `httpsec.RouteMatcher` and `httpsec.PathPrefix` are removed. Use `httpsec.RequestMatcher` and `httpsec.RequestWithPathPrefix`, whose prefix must start with `/`: `PathPrefix("api")` read as `/api`, and `RequestWithPathPrefix("api")` panics at build. `WithHeaderProfile` now takes a `RequestMatcher`; function literals are unaffected.
- `httpsec`: a request whose path holds an empty segment (`//`), as sent or decoded once, is now refused with 400 (`httpsec.ErrMalformedRequest`) before any interceptor, rule or handler runs, beside the existing dot-segment refusal. There is no option to turn it off. What a consumer sees:
  - a path with `//` anywhere (`//admin`, `/a//b`, `/a//`), or with an encoded slash next to another slash (`/%2Fadmin`, `/a%2F/b`), answers 400. A client that builds such a path from a careless base-URL join, which net/http's `ServeMux` used to redirect with 307 to the cleaned path, now gets 400 instead;
  - a URL carried inside one path segment (`/proxy/https%3A%2F%2Fexample.com`) decodes to a path with `//` and answers 400. Carry the URL in the query, which is not read;
  - a single trailing slash and `/` are still served.

- **A burst of password attempts now gets 503 instead of waiting without bound.** Form login, Basic, the re-proof and account recovery's password proof answer `authenticate.ErrVerificationBusy` with 503 and `Retry-After: 1` when no password verification slot frees up within the wait (2 seconds by default). The refusal is not a failed attempt and never reaches the lockout. Only the chain's own slot acquisition, made before the account is loaded, answers 503: a consumer authenticator or recovery password check that returns `ErrVerificationBusy` itself, after the account or the recovery codes were judged, is answered as the user-store outage (`authenticate.ErrUnavailable`, 401, no `Retry-After`), so it reveals no lock or code state; an error that is both is the outage. A consumer wrapper around the built-in authenticator forwards `authenticate.VerificationSlots` to get the 503, and `authenticate.FirstOf` takes the slots of the first member that offers them; without it the attempt waits for a slot. Account recovery takes its slot only for a completion whose form is accepted (new `recovery.Recoverer.CheckShape`) and releases it once the password check returns. A hash-upgrade encode after a successful login waits at most the acquisition wait for a slot, then skips the upgrade until a later login. `authenticate.WithPasswordVerificationLimit(slots, maxWait)` sets the slots and the wait.
- **Email changes are now judged with an ASCII-only case fold, and the cool-down binds `Request` and `Invite`.** Behaviour changes for existing callers:
  - `passwordreset.Resets.Request` and `Invite` now refuse while an administrator's email change is under 24 hours old: `Request` silently (the public form answers as for any refusal), `Invite` with `ErrInvitationNotAllowed`. Give `WithoutEmailChangeCooldown()` to restore the old behaviour, or `WithEmailChangeCooldown(d)` to change the length.
  - An edit that keeps a user's email verification (`ColumnEmailVerifiedAtIfSameEmail`) now ignores only ASCII letter case. An edit to a Unicode variant that folded to the same text before (`alice@İcorp.example` for `alice@icorp.example`) now clears verification, is stamped and sends the notice. The unique email index still compares with `lower()`.
  - `Resets.Redeem` now refuses a link issued before the user's last email change, as it refuses one issued before the last password change; the user asks for a new link.
- `authenticate/oidc`: an ID token without `iat` is now refused, beside the `exp` check. OIDC Core §2 requires it; the logout-token path already did. A provider that omits `iat` from ID tokens can no longer sign users in. There is no option.
- `authenticate/magiclink`: `magiclink.WithConfirmPath` now fails construction for a path containing `?` or `#`, as `passwordreset` already refused `#`, since the token is appended to the path.
- `token`, `httpsec`: a token now verifies only in the base64url spelling it was issued in. A segment of a compact JWS whose length leaves one dangling character (length 1 mod 4), or whose last character has any unused pad bit set, is refused before any key fetch, on all three segments, and DPoP proofs and thumbprints are held to the same rule. A token re-encoded by a proxy or tool into another spelling of the same bytes is no longer accepted; a token issued by a conformant encoder is unaffected.
- `recovery`, `token/onetime`, `httpsec`: account recovery charges the per-user limit before any proof is checked and refunds it on success and on every outcome the limit does not count (an outage, a caller who left, a failure after the proofs matched), keeping it exactly when a presented proof was judged wrong. A concurrent burst stays within the limit; before, it could pass it. A hold that cannot be represented (`hold` over `MaxInt64` minus the window) is refused before anything is spent, and a `recovery.WithHoldDelay` whose delay plus window overflows fails construction. An explicit empty one-time-token binding (`onetime.WithBinding` with an empty value) is refused with `onetime.ErrConfig`. The notice after regenerating recovery codes is now sent even when the caller has left, detached from the request's cancellation and bounded by the write timeout.
- `httpsec`, `httpsec/fibersec`, `httpsec/ginsec`: every refusal the chain returns is now answered on the run's final context (the resolved client, the CSP nonce, the logger, the interceptors' values), without its cancellation or deadline, whether or not the route ran. Before, your error handler read the values as the run began, so a refusal answered without the resolved client or nonce. On fiber, `fiber.Config.ErrorHandler` and `fibersec.ErrorHandler` read them, and after a refusal fiber's `c.Context()` carries that context, so fiber middleware outside the chain likewise sees no cancellation and no deadline for the rest of the request. On gin, after a refusal `c.Request` carries the chain's request copy (normalised host, above) with that context, so **every gin middleware outside the chain sees no cancellation and no deadline for the rest of the request, and its `Done` channel is nil**: do not wait on it, and keep the original context before calling `c.Next()` if you need it. A guard's own handler (`httpsec.WithGuardErrorHandler`) keeps the request's context, as on net/http.
- `httpsec/fibersec`: the adapter's `Header` and `Query` now return copies (one allocation per read) instead of views into fasthttp's buffers, which a later request could overwrite after a rule or interceptor kept one; `fiber.Config.Immutable` remains your own choice.
- `httpsec`: `httpsec.CSPDirective` copies its sources, and `With` copies a policy's directives, so a slice a consumer changes after construction, or a policy derived with `With` and then changed, leaves the policy that is sent unchanged.
- `oidcprovider`: the client key-set cache now keeps one entry per client, with the key-set URL a field (a changed URL resets the entry), and drops idle entries on write, at most once a minute, so a client store that churns client identifiers no longer grows it without bound. The cache's lifetime and cooldown options are unchanged.
- `store/sqlstore`, `store/pgxstore`, `store/gormstore`: a durable store now refuses a handle that is not a transaction with `ErrNotATransaction` (`sqlstore` and `gormstore`; pgx is immune by type) rather than degrading to autocommit: an ambient `*sql.DB` or `*sql.Conn`, a gorm handle whose `ConnPool` is not a `gorm.TxCommitter`, and an opaque wrapper, probed with a `SAVEPOINT`. A probe that fails for another reason is returned as that error and nothing is written. Remedy: pass the transaction. A consumer's gorm connection pool that implements neither `Commit` nor `Rollback` over a real transaction is refused as gorm's own test would; one that has both but autocommits is refused at its first savepoint with the raw SQLSTATE 25P01 error.
- `ratelimit/redisstore`, `store/sqlstore`, `store/pgxstore`: a refund across windows no longer drops the Redis key's TTL (`ZADD` now runs before `ZREM`), and the PostgreSQL limiter's prune runs at READ COMMITTED, on both drivers, with a result.
- `expiry`: a panicking observer or logger is now recovered, so later tasks run and the process survives. A logger that panics on every record also loses the record of its own recovery.
- `admin`: a request body with a repeated name at any depth is now refused with 422 naming the top-level field, where only a repeat at the top level was. A client that sends duplicate keys, which RFC 8259 §4 says make behaviour unpredictable, must stop.
- Dependencies: `github.com/lestrrat-go/jwx/v4` 4.7.2 (with `lestrrat-go/dsig` 1.5.0), `golang.org/x/crypto` 0.61.0, `golang.org/x/text` 0.45.0 and, in the tools module only, `golang.org/x/mod` 0.44.0.

### Fixed

- `magiclink.New` built a link base URL with a doubled pair of brackets for an IPv6 origin that carries a port, so `http://[::1]:8080` produced links on `http://[[::1]]:8080`. The brackets are now written once.

### Security

- `oidcprovider`, `outbound`: the provider contacted any address a client's registration named, so whoever could register a client could make it send requests into its own network: a `BackChannelLogoutURI` that resolved to a loopback, private or link-local address, or to the cloud metadata address, was posted a logout token, and a `JWKSURI` was fetched (server-side request forgery, CWE-918; finding F12). The provider now refuses to contact a back-channel logout URI or key-set URI that resolves to a non-public address, judging each resolved address at connect time, so a name that resolves to another address by the time of the connection (DNS rebinding) is refused too. The refusal is `outbound.ErrDestinationRefused`, which never names the address, and a refused logout delivery is reported as `event.LogoutDeliveryFailed` with Cause `refused`. The same control is available for any other outbound client: `outbound.WithDialPolicy` installs a policy on a transport the client owns, and `outbound.PublicDestinationsOnly()` is the built-in policy (globally reachable unicast addresses only, IPv4-mapped and NAT64 forms decoded). Default: the policy is on for the provider's key-set fetch and logout delivery, and off for an `outbound.New` client given none. Stated limits: a consumer `LogoutDelivery` is its own code and is not guarded; a connection kept alive was judged when it was made; the block-list is defence in depth beside `outbound.WithAllowedOrigins`, which remains the stronger control where the destinations can be listed. See BREAKING.
- `httpsec`: the OIDC callback now reads its query exactly as sent, with one strict parser for every adapter, and refuses a malformed query (an undecodable pair, a raw `;` or a raw `#`) as an invalid state (`oidc.ErrInvalidState`, logged by the reason `malformed-query`, flow and cookie kept). `fibersec`'s `RawQuery` now returns the query from the request line, since fasthttp cut it at a raw `#` where net/http keeps it. The other endpoints that read the raw query (authorize, client authentication, the device user code, userinfo) now see pairs after a raw `#` on Fiber too, as they already did on net/http and Gin, so a repeated or forbidden parameter hidden behind one is refused there as well. Before, net/http and Gin read the query through `URL.Query()`, which silently drops a pair holding a `;` or an invalid percent-escape, while Fiber kept it. So on net/http `iss=https://evil.example;x` read as absent and the issuer check could pass where Fiber refused it, and `iss=a&iss=%zz` passed the repeated-`iss` check. No conforming authorization server sends such a query. The callback has no option to accept one.
- `authenticate/oidc`, `httpsec`: the OIDC callback now defends against authorization-server mix-up (RFC 9207). The response's `iss` is read by `httpsec.EnableOIDCLogin` (a repeated `iss` is refused) and checked against the provider's issuer before the flow is spent, for code and error responses alike. A response from another authorization server is refused with `oidc.ErrIssuerMismatch` and leaves the flow and its cookie in place, so the genuine callback still completes and a forged one cannot cancel the login. Refusals are logged by reason only (`issuer-mismatch`, `issuer-missing`), never the value, and emit no failed-login event, as an invalid state emits none: the check runs before the flow is found, so a forged callback reaches it too. Default: `Provider.IssuerResponse` is `oidc.IssuerResponseAuto`: a present `iss` must match, and an absent one is refused when discovery advertises the parameter. A pinned provider has no discovery document, so its responses are checked only when they carry `iss`; set `oidc.IssuerResponseRequired` for one known to send it.
- `authenticate/passwordreset`, `httpsec`: redeeming a reset or invitation token is now bounded by the form-login authenticator's verification slots. The policy's reuse rule derives one Argon2id key per remembered password (64 MiB each), and nothing limited how many redemptions ran at once, so an invitation burst could exhaust memory. `Resets.Redeem` now takes `opts ...RedeemOption`, and the new `passwordreset.WithVerificationSlots` makes it hold one slot from the moment the token is found live until the password is written, released before the user's sign-ins are ended and the notice is sent. A malformed, unknown, expired or spent token takes none. When no slot is free within the wait, `Redeem` returns an error matching `authenticate.ErrVerificationBusy` before the token is consumed, so the token stays usable, and the chain answers 503 with `Retry-After: 1`, charging nothing to the source and reporting no refused redemption. Default: `Redeem` with no option takes no slot (a direct caller passes its own slots); the chain passes form login's slots automatically, sized by `WithPasswordVerificationLimit`, with no switch to turn it off, and a chain without form login takes none. Stated limits: the breach lookup runs under the slot, so a slow one holds it for up to the breach client's own timeout; the slots are sized for form login's encoder, so the memory bound holds only when the reset manager's encoder is configured alike or the slots are sized for the larger. Compatibility: adding the variadic parameter is source-compatible for every call `Redeem(ctx, token, password)`, but a `Redeem` method value stored as `func(context.Context, string, string) (Result, error)`, or an interface that declares `Redeem` with the old signature, no longer matches. The password reset feature is itself new in this release, so no published signature changes.
- `httpsec`: a cookie chain is now refused at construction unless its pages forbid framing. A chain that authenticated browsers by cookie (`EnableSessionCookie` or a consumer's `CookieAuthenticator`) could be built without `EnableSecurityHeaders`, which is off by default, so its pages carried no `frame-ancestors` and another site could frame them (clickjacking), nor `nosniff`, HSTS or `Referrer-Policy`. `httpsec.New` now fails with `httpsec.ErrConfig` unless `EnableSecurityHeaders` is enabled with a document policy that is enforced, not report-only, and whose `frame-ancestors` holds only `'none'`, `'self'` or https origins (the default profile qualifies), with every route-matched header profile forbidding framing too, or the new `httpsec.WithoutSecurityHeaders()` is given. The security-headers layer stays off by default for chains with no cookie authenticator.
- `authenticate`: password derivations are now bounded. Each Argon2id derivation allocates 64 MiB, and nothing limited how many ran at once, so a burst of logins, or of attempts on unknown users, could exhaust memory. The built-in authenticator now runs at most `GOMAXPROCS` derivations at once (read once at construction), counting verifications, the reference verification for unknown users and the encode of a hash upgrade, and the chain refuses the excess with 503 before the account is judged. `authenticate.WithPasswordVerificationLimit` replaces the slots and the wait; size the slots from the memory budget (slots times 64 MiB). The `NewArgon2idEncoder` documentation no longer says the source rate limit bounds the total. The documentation also states that, during a parameter migration, a user with an older hash and an unknown user take different times, which the login-time upgrade closes.
- `httpsec`: a request that carries the session cookie more than once is now refused with 401 (`httpsec.ErrDuplicateSessionCookie`, matching `ErrAuthenticationRequired`) before any session lookup, and the cookie is no longer expired. Before, the duplicate was judged malformed, charged to the source and answered with an expiry of the victim's cookie, so a sibling subdomain that planted a twin cookie under a shared `WithSessionCookieDomain` could sign the user out. The refusal is not charged to the throttle and reports the new `event.SessionCookieConflict` (`scrty_session_cookie_conflict`), naming the client address and no cookie value. What a consumer sees:
  - a planted twin locks the user out while it lives, logout included, until it expires or the user clears cookies; watch the event to spot it;
  - three refusals still come first, each with no conflict event: an unsafe cross-site request is refused by CSRF, a duplicate beside `Authorization` by the cookie guard, and a duplicate beside a caller another authenticator already published (an API key header, a client certificate) by the cookie session;
  - when changing the cookie's domain, rename the cookie too, or the old cookie reads as a duplicate.
- `httpsec`: `EnableCORS` with `AllowCredentials`, and CSRF protection, accepted an origin on cleartext http, so anyone on the network path to such a page could send credentialed requests, read the answers and pass the CSRF check as the user. Both now refuse it at construction with `httpsec.ErrConfig`, whether the origin comes from `AllowedOrigins`, a `WithOriginPattern` pattern, `WithCSRFTrustedOrigins` or the CORS list CSRF protection inherits. An http origin on a loopback host (`localhost`, a loopback IP literal) is exempt. The fix is to serve the origin over https, or to give `httpsec.WithCleartextOrigins` (see *Changed*).
- `authenticate/oidc`: a provider listing HS256, HS384 or HS512 in `SigningAlgs` accepted any non-empty `ClientSecret` as the HMAC key, so a short secret made its tokens cheap to forge by guessing the key offline. `oidc.NewRegistry` now refuses a secret shorter than the hash, 32, 48 and 64 bytes, with `oidc.ErrConfig`. The fix is a longer secret, or an asymmetric algorithm.
- `httpsec`: a deny rule could be bypassed on a router that collapses repeated slashes. With gin's `RemoveExtraSlash` on and a rule denying the prefix `/admin`, `GET //admin/users` and `GET /%2Fadmin/users` reached the `/admin/users` handler with 200, because the rule judged the path as sent while gin served the single-slash route. The chain now refuses any path holding an empty segment, as sent or decoded once, with 400 before any rule runs (see *Changed*). Reproduced on v0.7.0; it affects applications whose router serves a path with `//` as the single-slash route, such as gin with `RemoveExtraSlash`.
- `httpsec`, `httpsec/fibersec`: a deny rule on fiber could be bypassed by changing the letter case or adding a trailing slash. fiber's default routing sends `/ADMIN` and `/admin/` to the `/admin` handler, but the path matchers compared the path as sent, so a rule denying `/admin` did not select them (CWE-647). A request can now declare its router's folding (the new `httpsec.RouteFolding`, whose `FoldsRoutes` returns an `httpsec.RouteFold`), the built-in path matchers apply it, and fibersec declares fiber's from the serving app's `CaseSensitive`, `StrictRouting` and `UnescapePath` on each request, so a mounted sub-app follows its parent. A path matcher on fiber now selects every path fiber routes to the path it names. `net/http` and gin are unchanged.
- `httpsec`: a password change at the resolve endpoint left every other session of the user alive, so an attacker who had signed in with the old password kept their session after the user changed it (finding F10, Low). The other sessions now end after a successful change, unless `WithoutPasswordChangeSessionRevocation()` is given; see BREAKING. ASVS 4.0.3 V3.3.3 and 5.0 V7.4.3 ask for this.
- `admin`, `store`: two users could have usernames that differ only in letter case, so `Alice` could be created beside `alice`, and one account could pass for the other to a person reading a list, a log or an audit trail (finding F9). Invisible characters such as U+200B made two names that look the same coexist as well. Usernames are now unique ignoring case, over every user and every reservation, in the stores and in the `admin.UserStore` contract, and `admin.DefaultUsernamePolicy()` refuses invisible format characters and non-NFC text in new names; see BREAKING. Sign-in still matches the username exactly, so no login resolves to a different account than before. Not covered: lookalikes across scripts, and invisible characters outside category Cf, which a consumer policy can refuse.
- `authenticate/oidc`, `httpsec`: the federated-login handoff code was a bearer credential, redeemable by anyone who held it, so an attacker who stopped at their own redirect and sent the URL to a victim, whose landing page then POSTed the code, left the victim holding the attacker's session. The code is now bound to the client that started the login (a `__Host-` cookie by default, `httpsec.WithOIDCHandoffVerifier` for clients with no cookie) and a mismatch is refused without spending the code. See BREAKING for the port and landing-page changes. Per RFC 9700 §2.1 and §4.7.
- `httpsec`, `oidc`: federated login starts are now throttled per source (300 a minute by default, `httpsec.WithOIDCLoginStartLimiter`) and a flow lives 30 minutes at most (`oidc.MaxFlowTTL`), so one source can no longer fill the flow store. Many sources together still can, in the default memory store; the remedy is a durable flow store or a larger cap (`oidc.WithMemoryFlowStoreMaxFlows`).
- `policy/lockout`, `httpsec`: concurrent attempts at the moment a lockout wait lapsed were each checked before any was counted, so each lapse admitted as many guesses as there were verification slots per replica, and a patient source could reach the failure ceiling and lock the owner out of her account for the 24-hour window. Failures are now charged atomically before the password check, across replicas, and the consecutive-failure streak advances only on a password judged wrong, so a caller who ends each request after its charge cannot advance it. The default has no consecutive-failure cap, as before. See BREAKING for the store port.
- `policy/lockout`: purging attempts removed failures by one cutoff, so a policy with a shorter window, sharing a durable store, could remove failures another policy still counted. Each row now records the instant it may be purged, and a sweep never removes one early. See the documented limit under BREAKING.
- `httpsec`: a permit rule for one host did not apply to its case or trailing-dot variants, which a case-sensitive router sent to a handler the rule meant to protect, and a non-ASCII host could compare equal to an ASCII one. Hosts are now normalised at chain entry and compared by ASCII folding only on every adapter. See BREAKING.
- `httpsec`: a password change accepted a session signed in at any time before, so a stolen session could replace the password, and end the user's own sign-ins, long after the theft. It now needs a recent authentication, before anything changes. See BREAKING.
- `httpsec`: a request with two `Authorization` headers was read by whichever credential mode looked first, so two modes could judge one request twice. It is now refused as malformed. See BREAKING.
- `authenticate/password`, `token`: a stored Argon2id or scrypt hash with a tiny key or salt no longer matches; a token no longer verifies in a second base64url spelling of its bytes (a segment with non-zero unused pad bits), which let one token present as up to 4096 distinct strings.
- `policy`: an `Allow` decision carrying a reason or naming a challenge, which a consumer policy could return by mistake, was allowed; it is denied.
- `admin`: an import that changed a password hash or deactivated a user left her sessions and grants alive, and now can end them when asked (`admin.WithImportSessionRevocation`, `admin.WithImportGrantRevocation`); an admin request body with a repeated name inside a nested object was silently read last-wins, and is now refused with 422.
- `httpsec/fibersec`: header and query values read through the adapter were views into a buffer fasthttp reuses, so a rule or interceptor that kept one could later read another request's value. They are copies now.

## [0.7.0] - 2026-12-01

### Added

- The browser session cookie: `httpsec.EnableSessionCookie` and its options. A host-only cookie name must carry the `__Host-` prefix, and a shared one the `__Secure-` prefix, each spelled exactly so: another letter case is a configuration error.
- `session.WithSuccessorFromCaller`, which builds a rotation's successor from the caller's copy and refuses one whose stored record changed since it was loaded.
- Renaming a user, and listing users by offset with a total count: `UserChange.Username` (a rename under the same rules as creating a user), `UserFilter.Offset` and `Users.Count` (an offset page and the number of users a filter matches). The store side is part of `UserStore`: `UpdateUser` takes the username and reports `renamed`, `UserQuery.Offset` is the number of users `ListUsers` skips, and `CountUsers` counts the users a query matches (see BREAKING below for what a consumer store adds). Ending a renamed user's sessions is opt-in with `WithSessionRevocation` and a `SessionRevoker`, which `*session.Sessions` satisfies; it runs only when `renamed` is true, and when the update commits but the revocation fails, `Update` returns the user together with `ErrSessionsNotRevoked`. The offset is bounded by `WithMaxListOffset`, default `DefaultMaxListOffset` (10 000); a consumer overrides the bound with that option. A consumer store that embeds a scrty store and overrides `ListUsers` must override `CountUsers` too, or the count bypasses its filtering. Cursor listing is unchanged.
- `mfa.ErrEnrolmentNotRemoved`, which `mfa.ResetEnrolment` and the account-recovery reset (`recovery.MFAEnrolments`) return when an MFA method reports a removal but still holds the user's enrolment.
- `test/mfamethodtest`, a public suite a consumer runs against its own `mfa.Method`. It checks that a removal that returns nil leaves the user not enrolled, that removing an absent enrolment is not an error, and that removing one user's enrolment leaves the others'.
- Account lockout that follows the account, and an opt-in reservation of renamed-away usernames. `policy.AttemptKey`, built by `policy.AccountKey(id)` (`user:<id>`) and `policy.IdentifierKey(identifier)` (`name:<identifier>`) and read back by `policy.ParseAttemptKey`, names what the lockout counts, locks and holds: the account when the identifier resolves to a user, the identifier as typed when it resolves to none. Unknown identifiers are counted, locked and held as before, so lockout still cannot tell a client which usernames exist. A rename moves no lockout state, and the next holder of the old username starts clean. `policy.AttemptPairRecorder` is the optional interface through which the chain records a refused password's account key and typed identifier in one write, so a known account and an unknown identifier make the same store calls; a consumer attempt store implements it to avoid one extra write for a known account.
- `admin.WithUsernameReservation(d)` on `admin.NewUsers`, and `admin.WithImportUsernameReservation(d)` on `admin.NewImporter`, both off by default: a rename, or an import that renames, reserves the released username for `d`, in the rename's own transaction. While a reservation is live every scrty write that sets that username refuses it with `ErrAlreadyExists` for the username, except the user who released it: creating a user, renaming onto it, importing it under another identifier, and provisioning it in the default identity store (`identity.ErrUserExists`). A period of zero or less is `ErrConfig` at construction. Set it to at least the longest lifetime of any token issued in username-subject mode; the user-identifier subject, the default, needs none. Give the service and the store the same clock: skew between them lengthens or shortens every reservation. Reservations stay honoured after the option is turned off, until they end.
- `admin.Users.PurgeExpiredReservations` and `admin.UsernameReservationExpiryTask(users)` (task name `username-reservations`), which delete expired reservations. An expired reservation refuses nothing, so skipping the purge only costs space.

### BREAKING

- **BREAKING: each migration set is now one baseline at `20261201000000`, and a database migrated by v0.6.0 must be recreated.** `migrate.SecurityState()` is the single migration `20261201000000_security_state` and `migrate.Identity()` is the single migration `20261201000000_identity`. The identity baseline includes `scrty_username_reservations`. The version tables keep their names, `scrty_state_migrate` and `scrty_identity_migrate`. A database that v0.6.0 migrated, or that unreleased migrations from `main` migrated, is not recognised: applying v0.7.0 fails on the first existing relation, with nothing changed. Stop every instance and recreate the database, or drop scrty's relations and both version tables, then start this release. Run the block of each set you use (security-state, identity, or both), in a schema you own (`CASCADE` makes the order irrelevant; a table that does not exist is skipped):

  ```sql
  -- Security-state set
  DROP TABLE IF EXISTS scrty_account_recoveries CASCADE;
  DROP TABLE IF EXISTS scrty_api_keys CASCADE;
  DROP TABLE IF EXISTS scrty_login_attempts CASCADE;
  DROP TABLE IF EXISTS scrty_login_failure_streaks CASCADE;
  DROP TABLE IF EXISTS scrty_mfa_enrolments CASCADE;
  DROP TABLE IF EXISTS scrty_oidc_flows CASCADE;
  DROP TABLE IF EXISTS scrty_oidc_handoffs CASCADE;
  DROP TABLE IF EXISTS scrty_oidc_links CASCADE;
  DROP TABLE IF EXISTS scrty_one_time_tokens CASCADE;
  DROP TABLE IF EXISTS scrty_op_access_tokens CASCADE;
  DROP TABLE IF EXISTS scrty_op_authorization_codes CASCADE;
  DROP TABLE IF EXISTS scrty_op_browser_sessions CASCADE;
  DROP TABLE IF EXISTS scrty_op_client_assertions CASCADE;
  DROP TABLE IF EXISTS scrty_op_clients CASCADE;
  DROP TABLE IF EXISTS scrty_op_consents CASCADE;
  DROP TABLE IF EXISTS scrty_op_device_authorizations CASCADE;
  DROP TABLE IF EXISTS scrty_op_grants CASCADE;
  DROP TABLE IF EXISTS scrty_op_pending_requests CASCADE;
  DROP TABLE IF EXISTS scrty_op_refresh_tokens CASCADE;
  DROP TABLE IF EXISTS scrty_passkey_credentials CASCADE;
  DROP TABLE IF EXISTS scrty_passkey_user_handles CASCADE;
  DROP TABLE IF EXISTS scrty_rate_limit_buckets CASCADE;
  DROP TABLE IF EXISTS scrty_recovery_codes CASCADE;
  DROP TABLE IF EXISTS scrty_sessions CASCADE;
  DROP TABLE IF EXISTS scrty_signing_keys CASCADE;
  DROP TABLE IF EXISTS scrty_state_migrate;

  -- Identity set
  DROP TABLE IF EXISTS scrty_assigned_roles CASCADE;
  DROP TABLE IF EXISTS scrty_groups CASCADE;
  DROP TABLE IF EXISTS scrty_organizations CASCADE;
  DROP TABLE IF EXISTS scrty_password_history CASCADE;
  DROP TABLE IF EXISTS scrty_resource_privileges CASCADE;
  DROP TABLE IF EXISTS scrty_roles CASCADE;
  DROP TABLE IF EXISTS scrty_user_attributes CASCADE;
  DROP TABLE IF EXISTS scrty_username_reservations CASCADE;
  DROP TABLE IF EXISTS scrty_users CASCADE;
  DROP TABLE IF EXISTS scrty_identity_migrate;
  ```

  The statements drop each set's tables and their data: lockout state, MFA enrolments, API keys, OIDC links, signing keys and identity users do not survive. Back up what you need first. Going back is not supported: running v0.6.0 against a v0.7.0 database fails on its first migration, and an earlier release needs its own recreated database.

These changes break consumer implementations of ports that v0.6.0 offered as optional. Each port below was detected by a type assertion; it is now part of its base interface, so a consumer's implementation fails to compile until it adds the methods. There is no opt-in and no fallback, and each port's conformance suite in the test module now always runs its cases. The migration is to add the methods, with the semantics their godoc gives.

- **`admin.UserStore`** gains `CountUsers(ctx, query) (int64, error)`, `UserQuery.Offset` (an offset page from `ListUsers`, where the service and the store each refuse a negative offset or one beside a cursor with `ErrInvalidInput`), and `UpdateUser` now takes the username in `UserChange` and returns `(User, renamed bool, error)`, where `renamed` is decided under the row lock.
- **`session.Store`** gains `ListByFamily` (the old `session.FamilyReader`) and `SelectRole` (the old `session.RoleSelector`). `session.Sessions.SelectsRoles` is removed; the chain no longer refuses a session manager that cannot record a role.
- **`oidc.LinkStore`** gains `ListByUser` and `DeleteLink` (the old `oidc.LinkLister` and `oidc.LinkRemover`). Just-in-time provisioning always runs the link freshness check, and `oidc.NewBroker` no longer refuses a hook over a store that cannot list or remove.
- **`mfa.EnrolmentStore`** gains `ProveDevice`, `Complete` and `ChargeEmailCode` (the old `mfa.DeviceProofStore`). `storetest.RequireDeviceProof`, `storetest.RunDeviceProofSuite` and `storetest.DeviceProofEnrolmentStore` are removed; the device-proof cases are part of the MFA store suite. A store that stubs these methods with zero values fails safe at run time, where it was a construction refusal before; a stub that reports success is trusted, so a `ChargeEmailCode` that always answers within the limit lifts the cap on emailed-code guesses.
- **`mfa.Method`** gains `RemoveEnrolment` (the old `mfa.EnrolmentRemover`), so every method implements it, a consumer's email-code method included, and `mfa.ResetDeps.Enrolments` takes `[]mfa.Method`. Both the account-recovery reset (`recovery.MFAEnrolments`) and the operator reset (`mfa.ResetEnrolment`) now read each method's enrolment again after removing it. They fail when the method still holds one, with an error matching `mfa.ErrEnrolmentNotRemoved`, or when that lookup fails. A removal that fails in an operator reset (`mfa.ResetEnrolment`) still ends the user's sessions and revokes their grants, unless the reset is set to keep them, and the reset returns the failures joined; it reports no `MFARemoved` event and sends no notice. A method's `Enrolled` must therefore read its own writes: one served from a lagging replica makes every reset fail.
- **`ratelimit.Limiter`** gains `HasRecentFailures` and `Policy` (the old `ratelimit.RecentFailureReporter` and `ratelimit.PolicyReporter`). A flow given a consumer limiter now sizes the default IPv6 aggregate from the policy that limiter reports, where it got none and a warning before, and the automation challenge trusts the limiter's recent-failures answer, where such a limiter always counted as having failures. An answer that fails still counts as failures. A limiter whose `Policy` is unusable fails construction under an IPv6 aggregate.
- **`password.Encoder`** embeds `password.Recognizer` and `password.Upgrader`, which stay as named interfaces: `admin.NewImporter` still takes `password.Recognizer`. A consumer encoder is no longer trusted with every non-empty hash (one that recognises nothing makes each login cost one reference verification and fail), and its `NeedsUpgrade` answer now drives a rehash at login where the rehash options are set.
- **`lockout.Store`**, a new interface, embeds `policy.AttemptStore` and adds the failure-streak methods `AddStreakFailure`, `FailureStreak` and `DeleteStreaksBefore` (the old `lockout.FailureStreakStore`). `lockout.WithAttemptStore` takes it. `lockout.New(opts ...Option)` is unchanged and its bounded in-memory default implements `lockout.Store`; `policy.AttemptStore` and the chain's attempt view are unchanged. A store given to `WithAttemptStore` must carry the streak methods even when no failure-streak limit is set; the policy calls them only when one is.
- **`oidcprovider.PendingRequestStore`** gains `CountLive` (the old `oidcprovider.PendingRequestCounter`). `oidcprovider.WithPendingRequestLimit` no longer refuses construction over a store.
- **`recovery.AuthenticatorKind`** gains `Usable` (the old `recovery.UsableLister`). The "another way back in" check trusts it, where it counted every held authenticator as usable before.

Lockout follows the account, and a rename can reserve the old username. These break consumer code and stores, and change how new attempt records are keyed (no migration rewrites rows already stored, see the first entry above):

- **`lockout.Policy.RecordFailure` and `Reset` take a `policy.AttemptKey`** (`policy.AccountKey(id)`, or `policy.IdentifierKey(s)` for an identifier that names no user) instead of a username. The administrator's unlock is `Reset(ctx, policy.AccountKey(id))`; a rename needs no reset. A zero key is refused with `lockout.ErrInvalidAttemptKey`, and nothing is written.
- **The policy's attempt view (`lockout.Policy.Attempts()`) refuses a string that is neither kind of key** with `lockout.ErrInvalidAttemptKey`, before the store is called. A flow of yours that records a bare username through the view now gets that error, where it silently stopped being judged. `policy.Input` gains `Account` and `AttemptKey()`.
- **`lockout.Report.Key` (a `policy.AttemptKey`) replaces `Report.Identifier`.** An observer reads `Key.Account()` or `Key.Identifier()`, so it can now tell an account from an unknown identifier. An observer that exposes reports outside the server can therefore reveal which identifiers are accounts; keep them internal. The lockout's security events still name no user.
- **`lockout.Store` gains `RecordFailures`**, which records a failure under an account key and a window-only failure under the typed identifier in one write. The key is always written when it can be stored; when only the typed record cannot be (a full in-memory store, text the store cannot hold), the store writes the key alone and returns `lockout.ErrTypedRecordNotStored`, wrapping the reason, which the lockout counts as a recorded failure for the key. A consumer store adds it with the same contract. A wrapper that embeds `lockout.Store` and overrides `RecordFailure` must override `RecordFailures` too: it compiles without, but the pair write is promoted from the inner store and skips the wrapper's override.
- **Keys are namespaced in storage.** Every row the chain and the lockout write is keyed `user:<id>` or `name:<identifier>`. Consumer code that reads a raw attempt store by a bare username finds nothing, without an error; read it by the key (`policy.AccountKey(id).String()`).
- **`admin.UserStore.UpdateUser` and `admin.ImportStore.ImportUser` take an `admin.UsernameRelease`**, the reservation to record when the call renames (the zero value records none). `admin.UserStore` gains `PurgeUsernameReservations(ctx, before) (int, error)`. A consumer store records the reservation in the rename's transaction, refuses a live reserved username in every write that sets one, and fails the admin conformance suite's reservation cases until it does.
- **The admin test kit's `admintest.Fixture` gains the required `PortsAt(now) (Ports, error)` hook**, which returns ports whose store clock is fixed at `now`. A consumer fixture that runs the kit fails to compile until it adds it.
- **Behaviour: every password login now loads the user before the lockout.** Form login, HTTP Basic, the password re-proof and account recovery's password proof resolve the identifier to an account before the pre-authentication phase, with or without login by email. Known and unknown identifiers do the same work, but a locked identifier now costs one user load. A user-store outage on a username-only login is refused as unavailable before the lockout, and logs an extra `resolve-unavailable` record beside the authenticator's own. An authenticator, or a wrapper around one, that exposes no `authenticate.IdentifierResolver` keeps identifier keying: a rename leaves its lockout state behind, as before. `authenticate.FirstOf` now resolves through its first `UsernamePasswordAuthenticator` member when no member logs in by email; a consumer whose own password member comes before scrty's should order the deciding member first or expose no resolver, else the lockout keys the attempt under scrty's account for that username.
- **Behaviour: scrty's password provider refuses an account record whose user identifier is empty, at every login, HTTP Basic included.** `authenticate.UsernamePasswordAuthenticator` treats a record its loader returns with an empty `ID` as a broken loader contract: it logs a `user-without-identifier` warning and refuses the identifier as unknown. The failure is counted under the identifier as typed (`name:<identifier>`), never under the account key every such record would share (`user:`). Basic used to accept such a principal, since it establishes no session or token; it now answers it as a wrong password, 401 with the challenge. A loader must return every user's identifier. A consumer's own provider that returns a principal with no user identifier is still accepted by Basic.

### Changed

- **BREAKING (behaviour): a strict `session.Sessions.Rotate` never extends a session, never moves it to another user, and keeps the stored first factor and second-factor-at-login mark.** A copy naming another user is refused with `session.ErrConfig`.
- **BREAKING (behaviour): MFA verification and re-authentication answer 409 when the session's stored security state changed since the request loaded it**, on every chain.
- A cookie chain never binds sessions to a sender key (DPoP proof or client certificate); the OpenID Provider's tokens still bind. Second-factor verification, re-authentication and renewal there refuse a key-bound session a consumer's authenticator published.
- A request's handler return waits for a `SwitchActiveRole` that rotates a cookie session and is in progress on it, so its cookie lands on the response and no interceptor after the handler races it; a switch after the handler returned is refused with `ErrConfig`, and one waiting behind another gives up when its context ends.
- MFA verification and re-authentication rotate with a grace window on a cookie chain.
- **BREAKING (behaviour): lockout counts, locks and holds an account by its user identifier, not its username.** A renamed account keeps its counts and its hold, and the next holder of the old username starts clean. `UserChange.Username` no longer tells an administrator to reset the old username. See BREAKING above for the API and the data.
- The GORM store's identifier, reservation and role-holder checks now fail closed when a check returns no row (a connection wrapper or callback rewrote the result): the write is refused with an error that names no identifier, and nothing is written. On PostgreSQL an `EXISTS` query always returns a row, so nothing changes there.
- A successful login by email also clears the failure records typed as the account's username, so the automation challenge is not left raised for the user's own username until they age out.
- **BREAKING (behaviour): fiber: a body read returns the body as received.** The adapter no longer decodes a `Content-Encoding` coding, so a compressed request body reaches the chain as the compressed bytes net/http and gin hand it, and a buffering failure is an error, never error text returned as the body. To decode compressed request bodies, do it in a fiber middleware ahead of the chain. A multipart body is read as sent only when the app sets `DisablePreParseMultipartForm` or `StreamRequestBody`; with fiber's defaults it is rebuilt from the form fiber parsed on arrival, and a form fasthttp cannot rebuild (a field value containing the boundary) is refused rather than returned as error text, while a field read on it still answers the posted value. The first read of a multipart body is kept, so every later read, the handler's included, returns the same bytes, and fasthttp's parsed form is kept for the handler.
- **BREAKING (behaviour): fiber: a cookie value net/http refuses (bytes outside the cookie octet set, such as non-ASCII) now reads as absent**, and **an empty cookie (`a=`) now reads as present and empty**, as on net/http and gin. fiber read the first as its bytes and the second as absent.

### Fixed

- A cookie name padded with Unicode whitespace was read as the session cookie.
- A password change on a cookie chain shortened the session's idle deadline.
- `Accept` q-values `1.` and `0.` were read as malformed.
- A sign-in over mTLS or with a DPoP proof on a cookie chain created a session its own cookie was refused with.
- A CSRF token source refusing with a nil or typed-nil entry in its error admitted the request, or panicked; it is refused as a cross-site request.
- A `SessionDelivery` that quoted the cookie's value was accepted, and its sign-in never stuck; it is refused as an altered cookie.
- A rotation took `MFAAtFirstFactor` from the caller's copy, so a copy could set or clear it; every rotation now keeps the stored record's.
- On fiber, reading a cookie rebuilt the request's `Cookie` header (quotes stripped, lines merged, pairs dropped), so a handler or a later stage saw a header the client never sent. The adapter now reads the lines as the request holds them when the chain runs (as received, unless a middleware ahead of the chain rewrote them) and leaves the request untouched.
- On fiber, reading any header on an app with `DisableHeaderNormalizing` rebuilt the `Cookie` header the same way, before any cookie stage ran. The adapter now answers a header read from a copy.
- On fiber, a body read rebuilt the `Cookie` header and decoded a `Content-Encoding` coding; it now changes neither the header nor the body.
- On fiber with `StreamRequestBody`, a form field read (`FormValue`) read the streamed body without `BodyLimit` and kept a read error as the body, so a later body read accepted a body past the limit or returned the error text. A form read now buffers the stream under `BodyLimit` and answers no form when that fails.
- On fiber, the 32 MiB multipart form cap was measured on fasthttp's rebuild of the form rather than on the body as sent, so a form over the cap with a large preamble was parsed, and one at the cap with terse part headers was answered from the query. It is now measured on the declared length, as on net/http and gin.

### Security

- fiber, with `StreamRequestBody` on: a form field read (`FormValue`) ahead of a body read let a client get past `BodyLimit`. Any remote client could send a body over the limit, and the chain buffered it whole and returned it from a later `Body` read without an error. A client that hung up partway through had its truncated body returned as if complete, again without an error. Both cases are now refused with `httpsec.ErrRequestTooLarge`, or with the read error, and no body is returned. Reproduced on v0.6.0; it affects only applications that turn on fiber's `StreamRequestBody` and read a form field (`FormValue`) before reading the body; fiber's default buffering is not affected.

## [0.6.0] - 2026-11-25

### Added

- **A resource server: the chain accepts OAuth access tokens on an API's routes.**
  `httpsec.EnableResourceServer(resourceID, opts...)` (`ResourceServerOption`, ordered at
  `httpsec.OrderResourceServer`) takes tokens from one or more sources. `httpsec.FromProvider(op)`
  trusts the chain's own provider and checks the grant on every request, `httpsec.FromIssuer(issuer)`
  verifies a remote issuer's JWT access tokens against its key set, and
  `httpsec.FromIntrospection(issuer, endpoint, clientID)` asks an RFC 7662 endpoint on every request.
  A chain may enable several, each confined by `httpsec.WithPathPrefix` and naming its API by
  `httpsec.WithResourceAliases`.
  - **Defaults, each replaceable per source.** The audience must name the resource identifier
    (`WithSourceAudience` adds another spelling). The token must be bound to a DPoP key or a
    certificate (`WithUnboundTokens` opts one source out, never on a chain that requires DPoP, nor
    on `FromProvider`), and typed `at+jwt` (`WithUntypedTokens` accepts untyped JWTs beside a claim
    that tells them from ID tokens). Key sets are found from the issuer's metadata (`WithJWKSURL`),
    fetched through `outbound.New()` (`WithOutboundClient`), signed with `RS256` or `ES256`
    (`WithAlgorithms`), judged without clock skew (`WithClockSkew`). A verified JWT is valid until it
    expires (`WithJWTIntrospection` with `httpsec.IntrospectionConfig` introspects each one), and an
    introspection answer is not cached (`WithIntrospectionCache`). `WithOpaquePrefix`,
    `WithIntrospectionSecret` and `WithIntrospectionKey` (`httpsec.IntrospectionKey`) complete an
    introspection source.
  - **Four caller strategies, one per source.** `WithClaimsOnly` (the default for external sources: the
    caller is named `<issuer>#<subject>`, carries the token's scopes and no role), `WithClaimsMapper`
    (the consumer derives the caller; `httpsec.MappedCaller`), `WithLocalUsers` (the default for
    `FromProvider`: the subject's user, reloaded on every request) and `WithLinkedUsers` (the user
    found through the identity links by issuer and subject). An external subject is never taken as a
    local user identifier.
  - **Refusals are throttled** per client address and source, through `WithRefusalLimiter` or the
    chain's rate-limiter factory, before any key set is fetched or endpoint called.
  - **What a handler sees.** `identity.PrincipalFromContext` carries the token's scopes
    (`Principal.Scopes`, now also set on a user principal), and `httpsec.AccessTokenFromContext`
    returns the accepted token (`httpsec.AccessToken`). Two first-factor kinds, `factor.AccessToken`
    and `factor.ExternalAccessToken`, are added; neither is exempt from an MFA requirement; `policy.Input.AccessTokenAssurance`
    carries what the resource server established, and only the library mints it.
  - **Challenges.** `httpsec.ErrInvalidToken` is answered 401 with `error="invalid_token"`;
    `httpsec.ErrInsufficientScope` and `authorize.MissingScopesError` are answered 403 with
    `error="insufficient_scope"` and the scopes needed; `httpsec.ErrInsufficientUserAuthentication`
    and `httpsec.InsufficientUserAuthenticationError` are answered 401 with
    `error="insufficient_user_authentication"` and `max_age` (RFC 9470). The problem-details
    integration gains the types `invalid-token`, `insufficient-scope`,
    `insufficient-user-authentication` and `account-inactive`, and the member `scope`.
  - **Session-only endpoints refuse an access-token caller** on a covered path: password change,
    passkeys, second factors, saved codes, re-authentication, session renewal and management, the
    provider's resume and consent, the active-role switch and logout.
  - **Supporting API.** `oidcprovider.Provider.UserLoader` and `Provider.MaxAccessTokenSize`;
    `oidcprovider.AccessToken` gains `AuthTime`, `ACR` and `AMR`, and the introspection answer carries
    them; a grant records whether a second factor was verified at its sign-in and the federated
    evidence it rested on. The remote key-set cache is now shared between `authenticate/oidc` and the
    resource server.
- **Password rules you own.** `password.WithRule(name, check)` (`password.RuleFunc`) adds a rule that
  runs after the built-in lists and before the breach lookup, and refuses with a
  `password.RejectedError` naming the rule. A rule that returns an error fails closed as
  `password.ErrRuleFailed`.
- **An opt-in disclosure of inactive accounts.** `authenticate.ErrAccountInactive` identifies a correct
  password for an inactive account, and `httpsec.WithInactiveDisclosure()` answers it 403 in place of
  the uniform 401.

### Changed

- **BREAKING: `token.TypeFirstParty` is renamed `token.TypeSessionToken`.** Its value, `scrty+jwt`,
  is unchanged, so every token already issued still verifies. "First-party" now means only an
  OAuth client the provider trusts (`oidcprovider.Client.FirstParty`). Replace
  `token.TypeFirstParty` with `token.TypeSessionToken`. An `Issuer` asked for that type now says
  it "does not issue session tokens". Three scenario titles in the `token-issuance` spec keep the
  old wording; their text says "session token".
- **BREAKING: each migration set is now one baseline, and earlier databases must be recreated.**
  `migrate.SecurityState()` is the single migration `20261126000000_security_state` and
  `migrate.Identity()` is the single migration `20261126000000_identity`. Each creates only
  `scrty_` relations directly, with the schema v0.5.0 ended with, and records its version in a new
  default table: `migrate.SecurityStateVersionTable` is now `scrty_state_migrate` and
  `migrate.IdentityVersionTable` is now `scrty_identity_migrate`. A consumer's own `users` or
  `sessions` table no longer blocks an install. Pass `goose.WithTableName` to keep another version
  table name, as before.
  - **There is no upgrade path.** The baselines do not detect an earlier history. Against a database
    that holds `scrty_` relations (v0.3.0 to v0.5.0) the first `CREATE TABLE` fails on the existing
    relation and nothing is applied. Against a database that holds only unprefixed scrty tables
    (v0.2.x and earlier) they create new, empty `scrty_` tables beside them. Stop every instance and
    recreate the database, or drop scrty's relations and version tables, then start this release.
    Run the statements for the sets you use, in a schema you own (`CASCADE` makes the order
    irrelevant). Drop the version tables you have; those that do not exist are skipped:

    ```sql
    DROP TABLE IF EXISTS scrty_account_recoveries CASCADE;
    DROP TABLE IF EXISTS scrty_api_keys CASCADE;
    DROP TABLE IF EXISTS scrty_assigned_roles CASCADE;
    DROP TABLE IF EXISTS scrty_groups CASCADE;
    DROP TABLE IF EXISTS scrty_login_attempts CASCADE;
    DROP TABLE IF EXISTS scrty_login_failure_streaks CASCADE;
    DROP TABLE IF EXISTS scrty_mfa_enrolments CASCADE;
    DROP TABLE IF EXISTS scrty_oidc_flows CASCADE;
    DROP TABLE IF EXISTS scrty_oidc_handoffs CASCADE;
    DROP TABLE IF EXISTS scrty_oidc_links CASCADE;
    DROP TABLE IF EXISTS scrty_one_time_tokens CASCADE;
    DROP TABLE IF EXISTS scrty_op_access_tokens CASCADE;
    DROP TABLE IF EXISTS scrty_op_authorization_codes CASCADE;
    DROP TABLE IF EXISTS scrty_op_browser_sessions CASCADE;
    DROP TABLE IF EXISTS scrty_op_client_assertions CASCADE;
    DROP TABLE IF EXISTS scrty_op_clients CASCADE;
    DROP TABLE IF EXISTS scrty_op_consents CASCADE;
    DROP TABLE IF EXISTS scrty_op_device_authorizations CASCADE;
    DROP TABLE IF EXISTS scrty_op_grants CASCADE;
    DROP TABLE IF EXISTS scrty_op_pending_requests CASCADE;
    DROP TABLE IF EXISTS scrty_op_refresh_tokens CASCADE;
    DROP TABLE IF EXISTS scrty_organizations CASCADE;
    DROP TABLE IF EXISTS scrty_passkey_credentials CASCADE;
    DROP TABLE IF EXISTS scrty_passkey_user_handles CASCADE;
    DROP TABLE IF EXISTS scrty_password_history CASCADE;
    DROP TABLE IF EXISTS scrty_rate_limit_buckets CASCADE;
    DROP TABLE IF EXISTS scrty_recovery_codes CASCADE;
    DROP TABLE IF EXISTS scrty_resource_privileges CASCADE;
    DROP TABLE IF EXISTS scrty_roles CASCADE;
    DROP TABLE IF EXISTS scrty_sessions CASCADE;
    DROP TABLE IF EXISTS scrty_signing_keys CASCADE;
    DROP TABLE IF EXISTS scrty_user_attributes CASCADE;
    DROP TABLE IF EXISTS scrty_users CASCADE;
    DROP TABLE IF EXISTS goose_security_state;
    DROP TABLE IF EXISTS goose_identity;
    DROP TABLE IF EXISTS scrty_state_migrate;
    DROP TABLE IF EXISTS scrty_identity_migrate;
    ```

    The statements drop every table of both sets, security state and identity, and their data.
    The unprefixed names of v0.2.x and earlier (`sessions`, `users`, ...) are not in the list; drop
    those only if they are scrty's own.
  - **Going back to v0.5.0 is not supported.** Its migrations fail partway on a database this release
    migrated, on a relation that already exists. Recreate the database for an older release.
  - **One `goose down` drops a whole set and its data**, bounded by a 5 second `lock_timeout`.
  - **Applying a set from two replicas at once** fails the second on an existing relation, with
    nothing applied, and succeeds on retry. Pass `goose.WithSessionLocker` to serialise them.
- **BREAKING: the SSO callback answers `server_error` for an unclassified failure after a spent
  flow.** For a login parked by the provider under `WithOIDCProviderCompletion`, a failure that is
  neither a refusal nor an outage (a failed sign-in hook or `Apply`, a store failure) was a plain
  500. It is now a 303 to `<LoginURL>?req=<handle>&error=server_error`, with the request still
  parked, or to the client's redirect URI with `error=server_error`, `state` and `iss` under
  `WithOIDCFailToClient`, which ends the request. These keep their plain answer: an unspent flow, an
  invalid state, a caller that hung up, `ErrOIDCReauthenticate`, `oidc.ErrUnknownProvider`, a login
  that is not parked, and a login that fails the parked-request checks. A `server_error` answer
  writes one error-level log record, built by `diag.Failure`, that names the cause's Go type and
  never holds the error text, the handle, the state or the redirect target; alerting that watches
  5xx answers should also watch for it. No `AuthnLoginFail` event is emitted. There is no option to
  restore the plain 500.
- **BREAKING (behaviour): a recency guard judges an access-token caller by its token's authentication
  time.** Every guard that requires recent authentication (`RequireRecentAuthentication`,
  `RequireAuthenticationWithin`, and the gin and fiber guards) refused every access-token caller,
  because it has no session. A token whose sign-in is within the window now passes. A stale token, or
  one that states no authentication time, is refused with
  `*httpsec.InsufficientUserAuthenticationError`: 401 with `error="insufficient_user_authentication"`
  and `max_age`, not 403. It also matches `httpsec.ErrReauthenticationRequired`, so an `errors.Is`
  check keeps matching, but a handler reading the window through `*httpsec.ReauthenticationRequiredError`
  no longer finds it for an access-token caller. A session caller keeps the session's time and the
  403.
- **BREAKING (behaviour): logout refuses an access-token caller on a path a resource server covers.**
  It answered 200 and deleted nothing, so a client was told it had signed out while its grant lived on.
  It now refuses with `httpsec.ErrAuthenticationRequired`. A client holding only an access token signs
  out through the provider's revocation (RFC 7009) and end-session endpoints. A chain that enables no
  resource server is unchanged.
- **BREAKING (behaviour): `authenticate.ErrAccountInactive` is now reachable beneath the uniform
  failure.** A correct password for an inactive account was refused as `ErrAuthenticationFailed` alone.
  The password provider now joins `ErrAccountInactive` beneath it, only after the password verifies, so
  `errors.Is(err, authenticate.ErrAccountInactive)` holds in a consumer's own error handler. The
  status, headers and problem type are unchanged by default (a wrong password and a concealed inactive
  account still look alike), and `httpsec.WithInactiveDisclosure()` discloses it. A consumer that
  treated every `ErrAuthenticationFailed` identically but matched exact error values needs `errors.Is`.
- **Grants, authorization codes and browser sessions from before the upgrade carry no second-factor
  marker.** `migrate.SecurityState()` now ends with `20261127000000_sign_in_proof`, which adds
  `second_factor_verified`, `external_provider`, `external_amr` and `external_acr` to
  `scrty_op_grants`, `scrty_op_authorization_codes` and `scrty_op_browser_sessions`, all nullable. Run
  it before starting this release. An MFA-required user whose grant predates it signs in again once,
  and a resource server judges such a grant as having verified no second factor.
- **A consumer's per-request policy may now receive a request with no session.** An access-token
  caller has none, and a policy of the `policy.PerRequest` phase is evaluated for it. A policy that
  dereferenced the session must check for its absence.

## [0.5.0] - 2026-11-24

A minor release with behaviour changes, each stated under *Changed* with its opt-out where one
exists. Nothing in the API is removed, and no migration is needed.

### Added

- **A cancel endpoint for the login page.** `POST /authorize/cancel` under the provider prefix
  (`httpsec.OIDCCancel`, operation `httpsec.OperationOAuth2AuthorizeCancel`) ends a parked request
  with `access_denied`. It needs no signed-in session, and follows the resume endpoint's TLS, origin,
  flow-cookie and throttle rules. `oidcprovider.Provider.EndPending` (with `EndPendingInput`) is the
  call underneath.
- `oidcprovider.CodeTemporarilyUnavailable`, `CodeServerError` and `CodeUnsupportedTokenType`, and the
  revocation cause `CauseUnanswered`, for a code written but never handed out.
- `oidc.RelyingParty.AbortFlowNext` and `oidc.AbortedFlow`, which end a flow and report where the
  request was parked.
- `httpsec.WithOIDCLoginErrorParam` and `httpsec.DefaultOIDCLoginErrorParam` (`error`), the query
  parameter that carries the code back to the login page.
- **Opt-in hardening, all off by default:**
  - `oidcprovider.WithPendingRequestLimit(limit)` caps live parked requests and answers
    `temporarily_unavailable` at the cap. The store must implement
    `oidcprovider.PendingRequestCounter`, which the memory store and the SQL stores do.
  - `httpsec.WithOIDCThrottle429()` answers a throttled source at the token, revocation,
    introspection and device-authorization endpoints with 429 and `Retry-After`, in place of
    `invalid_client`.
  - `oidcprovider.WithStrictRevocation()` answers the revocation of a valid JWT access token with
    `unsupported_token_type`, in place of success with nothing revoked.
  - `httpsec.WithOIDCEntryRedirects()` sends a refused device user code back to the code-entry page
    with `result=invalid` or `result=throttled`, in place of a 400 or 429.
- A README note, "Scheduled jobs (later work)", listing every expiry task a deployment on durable
  stores must run. Durable stores are swept only when you run them.

### Changed

- **BREAKING (behaviour): a failed brokered login for a parked request returns to the login page.**
  With `WithOIDCProviderCompletion`, a failure at the SSO start or callback used to answer a problem
  body. It now answers 303 to `<LoginURL>?req=<handle>&error=<code>`, with `access_denied`,
  `temporarily_unavailable` or `server_error`, none naming an account. The request stays parked.
  `httpsec.WithOIDCFailToClient()` sends the error to the client's redirect URI instead, ending the
  request (a device request still returns to the login page). Nothing restores the problem body.
- **BREAKING (behaviour): resume failures that can be answered are answered at the redirect URI.** A
  store failure answers `server_error`, a client that lost the code grant `unauthorized_client`, and a
  client with no usable scope `invalid_scope`. A removed client or an unregistered redirect URI is
  still refused with no redirect. There is no opt-out.
- **BREAKING (behaviour): an expired request is answered within a grace window.** A request that
  expired, and is still bound to this browser, answers the client `access_denied` for 10 minutes past
  its expiry, where it was an unknown handle. Opt out with `oidcprovider.WithPendingRequestGrace(0)`;
  the window can be set from 0 to 30 minutes.
- **BREAKING (events): a refusal beside an outage emits the login-failure event.** A callback whose
  error is both a refusal and an outage emitted nothing, and now emits the event, for every login.
  There is no opt-out.
- **BREAKING (headers): bearer 401s carry a challenge.** On a chain with a built-in bearer, every 401
  the chain answers carries `WWW-Authenticate: Bearer`, with `error="invalid_token"` when a bearer
  token was presented and refused. Opt out with `httpsec.WithoutBearerChallenge()`.
- **A sign-in hook's `ErrUserInfoFailed` passes through as that outcome.** `oidc.ErrUserInfoFailed`
  returned by a hook now reaches the caller as the bare sentinel, a provider outage, in place of a
  broker failure, so a UserInfo outage inside a hook is answered as an outage.
- **`oidc.RelyingParty.Callback` returns `CallbackResult{Next}` when it fails after the flow is
  spent.** Only `Next` is set, read from the stored flow. A flow the store completes with a state
  other than the one presented is refused as `ErrInvalidState`, spent, with no `Next`.
- **A `MemoryPendingRequestStore` you build keeps expired records for 30 minutes past expiry**, the
  longest a grace window can be, so a store you construct never deletes a request a provider might
  still answer.
- **The pending-request sweep keeps the grace window.** The `oidc-provider.pending-requests` expiry
  task deletes a request only after its expiry plus the grace window, so expired rows stay up to twice
  as long by default. They are unusable. `WithPendingRequestGrace(0)` restores the earlier retention.

## [0.4.0] - 2026-11-24

Every addition below is opt-in: a provider with no sign-in hook, a chain without server-side
completion and a link store that implements neither new interface behave as before. Nothing breaks,
and no migration is needed.

### Added

- **Upstream access for a sign-in.** `oidc.Upstream` carries the access token of the token response
  that carried the verified ID token, bound to its subject, and prints redacted. `Upstream.UserInfo`
  makes one GET to the provider's UserInfo endpoint, checks that `sub` matches, and returns the members
  unchanged. A broker that wants it implements `oidc.UpstreamBroker` and names the providers it
  wants it for with `AcceptsUpstream`; every other provider's login calls `Broker` as before. The
  library's `oidc.Broker` accepts it only for its hooked providers, so a wrapper that embeds it by pointer under
  another name (a type alias such as `type libraryBroker = oidc.Broker`, embedded as `*libraryBroker`)
  and overrides `Broker` keeps that override on unhooked providers (and overrides `BrokerUpstream` too to
  intercept hooked sign-ins).
  - `oidc.Provider.UserInfoEndpoint` pins the endpoint, replacing the one in the discovery document
    (default: discovered, and dropped with a warning if off the issuer's origin).
  - Every UserInfo failure wraps `oidc.ErrUserInfoFailed`, except a cancelled or expired context, which
    returns the context's own error. The text never holds the token or the answer.
- **The sign-in hook.** `oidc.WithBrokerSignInHook(provider, hook)` lets a consumer decide, per login
  through one provider, which user an identity belongs to. The hook returns an `oidc.SignInDecision`:
  keep the linked user, adopt an existing one, or `Provision` a new one. Its writes go in the
  decision's `Apply`, which runs only after the broker accepts the decision.
  - A provisioning `Apply` on a first sign-in must create only, with fresh random references.
  - The broker keeps one link per user for each provider and issuer, on new and existing links.
    `oidc.WithBrokerSignInHookAllowManyLinks(provider)` lifts the rule.
  - A hooked provider brokered without upstream access fails with `oidc.ErrUpstreamRequired`.
    A hook on a provider that also sets `WithBrokerJIT`, `WithBrokerClaimMirror` or
    `WithBrokerRoleSync` is a configuration error from `oidc.NewBroker`.
- `oidc.LinkLister` (`ListByUser`) and `oidc.LinkRemover` (`DeleteLink`, one link), optional beside
  `oidc.LinkStore`. The memory store and `sqlstore`, `pgxstore` and `gormstore` implement both, with
  no migration. A hook over a store without them needs `WithBrokerSignInHookAllowManyLinks`.
- **Server-side completion of a federated sign-in.** `httpsec.WithOIDCProviderCompletion()` completes
  a parked provider sign-in on the server, so a login page needs no script and no session
  credential reaches the browser (only the provider's browser-session cookie is set). It needs the
  new `httpsec.OIDCDeps.Users` loader, and falls back to the handoff when a
  step is owed. It is off by default.
  - `oidcprovider.Provider.LoginURL()` reads the login page's address.
  - `oidcprovider.ResumeResult.Outcome`, a `oidcprovider.ResumeOutcome`, names what `RedirectTo`
    carries (such as consent, code or client error). Completion decides from it, so a client's redirect URI may
    carry any query parameter.

## [0.3.0] - 2026-11-23

A minor release: security administration (the `admin` package), scoped grants and a resource
catalogue, a per-request privilege memo, login by verified email, an opt-in active-role switch, the
OAuth device authorization grant, and the `scrty_` prefix on every table. It carries breaking changes,
listed under *Changed*, and new migrations in both sets (three security-state, two identity); read
*Changed* before upgrading.
Upgrade every scrty module to `v0.3.0`.

### Added

- **The device authorization grant (RFC 8628).** It is off by default, and a provider turns it on
  with `oidcprovider.WithDeviceAuthorization(entryURL, ...DeviceOption)`, which names the
  application's own code-entry page. A client then lists `oidcprovider.GrantDeviceCode`.
  - The chain serves the device authorization and code-entry endpoints when the grant is enabled.
  - The device options are `WithDeviceLifetime` (default 10 minutes), `WithDevicePollInterval`
    (default 5 seconds), `WithUserCodeFormat`, `WithUserCodeKey`, `WithUserCodeEntryLimiter`,
    `WithUserCodeEntryKeyer` (how code-entry sources are keyed, IPv6 by /64 by default) and
    `WithDeviceAuthorizationStore`. `WithUserCodeKey` is required with a durable store, and must be
    the same on every replica.
  - `Client.DeviceCompleteURI` (default off) lets a client receive `verification_uri_complete`.
    `Client.DeviceGrantsOutliveSignIn` (default off) keeps a device client's grants past the end of
    the sign-in that approved them. Without it a device grant follows Back-Channel Logout: one without
    `offline_access` ends with its sign-in.
  - Consent is always asked for a device request, and the consent page reads a `Device` view of it.
- `oidcprovider.DeviceAuthorizationStore`, the port that keeps device authorizations, and
  `MemoryDeviceAuthorizationStore`, the default. `sqlstore.NewDeviceAuthorizationStore`,
  `pgxstore.NewDeviceAuthorizationStore` and `gormstore.NewDeviceAuthorizationStore` keep them in
  PostgreSQL, across replicas.
- `Provider.UseUserCodeEntryLimiter`, which hands the provider the chain's rate-limiter factory and
  source keying, and `Provider.DeviceEntryURL`, the consumer's code-entry page. The chain calls the first
  as it is built, so its `WithRateLimiterFactory` and `WithIPv6SourcePrefix` reach code entry, and two
  chains over one provider with the same factory count entries together. A different factory,
  namespace or prefix fails `New` with `ErrConfig`.
- The chain's device endpoints, served only when the grant is on: `OIDCDeviceAuthorization`
  (`/oauth2/device-authorization`) and `OIDCDeviceEntry` (`/oauth2/device`), with the operations
  `OperationOAuth2DeviceAuthorization` and `OperationOAuth2DeviceEntry`, and the options
  `WithOIDCDeviceAuthorizationLimiter`, `WithOIDCDeviceAuthorizationBodyLimit` and
  `WithOIDCDeviceEntryBodyLimit`. A throttled code entry answers `ErrOIDCThrottled` (429).
- A GET gate at code entry: a GET carrying `user_code` claims it only when `Sec-Fetch-Site` is
  `same-origin`, or absent. Any other (`none`, `same-site`, `cross-site`) claims nothing and is sent
  with 303 to the consumer's entry page with the code prefilled. A POST to code entry is refused with
  403 unless `Sec-Fetch-Site` is `same-origin`, `none` or absent, with CSRF protection on or off. A
  code-entry page that would make that redirect loop fails `New`.
- The authorization server metadata lists `device_authorization_endpoint` and the device grant in
  `grant_types_supported` when the grant is on. The device endpoints carry no CORS headers.
- `Provider.AuthorizeDevice` and `Provider.EnterUserCode`, for an application that serves the
  endpoints itself. The throttle on code entry lives inside `EnterUserCode`.
- The security-state migration `20261122000000_oidc_provider_device`, for the device authorization
  table and the new grant columns. Apply it before using a durable store.
- Seven events: `DeviceAuthorizationIssued`, `DeviceAuthorizationClaimed`,
  `DeviceAuthorizationApproved`, `DeviceAuthorizationDenied`, `DeviceCodeExchanged`,
  `DeviceCodeReplayed` and `UserCodeEntryThrottled`. None carries a code.
- `Grant.Origin` and `Grant.SurvivesSignInEnd`, new fields every grant store keeps. A stored grant
  reads as a code grant that ends with its sign-in by the rule it always had.
- The `oidc-provider.device-authorizations` expiry task, which sweeps expired device authorizations.
- The README's "CLI clients" section.

- **Security administration: the `admin` package.** Services over ports, with scrty's identity stores
  (`sqlstore`, `pgxstore`, `gormstore`) as the default implementation, and ports a consumer's own store
  implements. **The services do not authorize:** they record who acted, but any caller reaching them
  can change any user or role, so guard every route that reaches them (`Guards.Require`). They are:
  - `admin.Users` (`NewUsers`): `List` with search, filters and an opaque cursor (`WithPageSize`,
    default 50), `Get`, `Create`, `Update`, `Deactivate`, `Reactivate`, soft `Delete` and
    `SetPassword` through the password policy and history (`WithPasswordPolicy`,
    `WithPasswordEncoder`, `WithIDGenerator`). Email is a user field, unique among live users ignoring
    case, with a verification time; a changed email is unverified unless the change names a time.
    Profile attributes are stored, returned and searchable by exact match (`WithAttributeLimits`).
  - `admin.Roles` (`NewRoles`): create, update, list by label, get, and delete, refused with
    `ErrStillAssigned` while assigned unless forced. The role name is an immutable key; a role carries
    a display name, a description and labels.
  - `admin.Grants` (`NewGrants`): read a role's grants and replace them per resource in one
    transaction, refusing a privilege or scope the catalogue does not list (`ErrUnknownPrivilege`).
  - `admin.Assignments` (`NewAssignments`): add, remove, list and mark primary, with optional start
    and end dates.
  - `admin.Importer` (`NewImporter`): import users with given values (identifier, password hash,
    active flag, times) by identifier only, idempotently, reporting an `ImportOutcome`.
  - Writes to one role's grants or one user's roles are serialised, and a stale `version` is refused
    with `ErrStaleUpdate`. The actor comes from the context (`ActorFrom`, `WithSystemActor`); a write
    with none is `ErrNoActor`.
  - One sentinel per reason: `ErrConfig`, `ErrNotFound`, `ErrAlreadyExists` (an `AlreadyExistsError`
    naming the field), `ErrStillAssigned`, `ErrStaleUpdate`, `ErrUnknownPrivilege`, `ErrInvalidInput`,
    `ErrNoActor`. Error text never carries a username, email, attribute value or password hash.
  - Common options `WithEventSink`, `WithAudit` (an `AuditSink` receiving before and after values,
    never a password hash), `WithClock` and `WithLogger`.
  - The identity stores implement the ports: `CreateUser`, `UpdateUser`, `SetActive`, `DeleteUser`,
    `SetPassword`, `CurrentPasswordHash`, `GetUser`, `ListUsers`, `ImportUser`, `CreateRole`,
    `UpdateRole`, `DeleteRole`, `GetRole`, `ListRoles`, `GetGrants`, `ReplaceGrants`,
    `AddAssignment`, `RemoveAssignment`, `ListAssignments`, `SetPrimary` and `LoadByEmail`, on
    `sqlstore`, `pgxstore` and `gormstore`.
- **Scoped grants and a resource catalogue.** `identity.Privilege.Scope` (`identity.Scope`,
  `ScopeAll`, `ScopeOwn`, and `EffectiveScope`, which reads a grant stored without one as `all`). A
  privilege granted only with `own` does not satisfy a plain check: `authorize.HasPrivilegeAnyScope`
  and `CheckAnyScope` ask for any scope and report it, and `HasPrivilegeFor` checks one record with an
  ownership check (`PrivilegeAttributes.Accept`). `authorize.NewCatalogue` declares resources and
  privileges in code (`Catalogue`, `CatalogueResource`, `CataloguePrivilege`).
- **Authorization at runtime.**
  - A per-request privilege memo: a role's privileges load at most once per request. The chain
    installs it by default; `httpsec.WithoutPrivilegeMemo` turns it off, and `authorize.WithRequestMemo`
    installs it outside the chain.
  - `authorize.AllOf`, beside `AnyOf`, and `Guards.Require` in `httpsec`, `ginsec` and `fibersec`,
    which guards a route with any `authorize.Requirement`.
  - A bulk check, `authorize.HeldPrivileges`, answering which of several privileges the caller holds
    on one resource and with which scope (`Holdings`, `Holding`), through the optional
    `PrivilegeInspector` port (`InspectPrivileges` on `PrivilegeAuthorizer` and `FirstOf`;
    `ErrInspectionUnsupported` otherwise).
  - One sentinel per denial reason, each still matching `authorize.ErrAccessDenied`:
    `ErrNotGranted`, `ErrWrongScope`, `ErrNotOwner`, `ErrNoSubject`, `ErrNoActiveRole`.
- **Login by email**, off by default: `authenticate.WithEmailLogin()` on the password provider, with a
  user loader that also implements `identity.EmailLoader`. Only a verified email of a live user logs
  in. The chain's login and Basic endpoints resolve the identifier first
  (`authenticate.IdentifierResolver`, `ResolvedIdentifier`, `ResolverOf`, `WithResolved`,
  `ResolveIdentifier` and `EmailLogin` on the provider and on `FirstOf`), so the username and the
  email share one lockout budget. A failure is also recorded under the email as typed, for the automation
  challenge, through the new optional port `policy.UnreportedAttemptRecorder`, which the lockout
  view implements, so a lock, hold or clear is reported and evented once, under the account. `identity.Details` gains `Email`, `EmailVerifiedAt` and
  `EmailVerified`.
- **Switching the active role**, off by default: `httpsec.WithSwitchableRoles()` and
  `Chain.SwitchActiveRole`, refusing with `ErrRoleNotHeld` or `ErrRoleSwitchingDisabled`. The choice
  is recorded as `session.Session.SelectedRole` through the optional `session.RoleSelector`
  (`Sessions.SelectRole`, `Sessions.SelectsRoles`, `MemoryStore.SelectRole`; every shipped store
  implements it) and re-checked on every request.
- `identity.PrincipalFromDetailsAt` and `AssignedRole.ValidAt`, which apply a grant's start and end
  dates.
- Administration events: `event.Event` gains `Actor`, `Target` and `Changed`, and the types
  `UserCreated`, `UserUpdated`, `UserArchived`, `UserDeleted`, `UserReactivated`, `UserImported`,
  `PrivilegePermissionsChanged`, `AuthzChange`, `AuthzAdmin`, `IdentifierConflict`
  (`scrty_identifier_conflict`) and `ActiveRoleSwitched` (`scrty_active_role_switched`).
- The identity migration `20261125000000_scrty_administration` (email, its verification time and a
  unique index on live users' lower-cased emails, soft deletion, versions, role display names,
  descriptions and labels, grant scopes and profile attributes) and the
  security-state migration `20261125000000_scrty_selected_role` (the session's selected role).
- In the `test` module: `test/admin` (the administration conformance suites `RunConformanceSuite`,
  `RunUserSuite`, `RunRoleSuite`, `RunImportSuite`), `identity.RunEmailLoaderSuite` and
  `storetest.RunSessionRoleUnstorable`.
- The README's "Administration", "Resources, privileges and scopes", "The per-request privilege
  memo", "Login by email" and "Switching the active role" sections.

### Changed

- **BREAKING: every table, index and sequence scrty's migrations create is now named `scrty_<name>`.**
  The prefix is fixed. Migration `20261124000000_scrty_prefix`, in each set, renames the relations in
  place, so rows, indexes and constraints are kept. The stores, the rate limiter and the gorm models use
  the new names. The version tables `goose_security_state` and `goose_identity` are unchanged.
  - Security-state set: `account_recoveries`, `api_keys`, `login_attempts`, `login_failure_streaks`,
    `mfa_enrolments`, `oidc_flows`, `oidc_handoffs`, `oidc_links`, `one_time_tokens`,
    `op_access_tokens`, `op_authorization_codes`, `op_browser_sessions`, `op_client_assertions`,
    `op_clients`, `op_consents`, `op_device_authorizations`, `op_grants`, `op_pending_requests`,
    `op_refresh_tokens`, `passkey_credentials`, `passkey_user_handles`, `rate_limit_buckets`,
    `recovery_codes`, `sessions` and `signing_keys` become `scrty_` plus the same name.
  - Identity set: `assigned_roles`, `groups`, `organizations`, `password_history`,
    `resource_privileges`, `roles` and `users` become `scrty_` plus the same name, and the sequence
    `password_history_seq_seq` becomes `scrty_password_history_seq_seq`.
  - To upgrade, stop every replica running v0.2.x or earlier, apply the security-state set, apply the
    identity set if you use it, then start the new release. To roll back, stop the new release, roll back
    the identity rename (if you use the identity set), roll back the security-state rename (one version
    down per set), then start the previous release.
  - The rename migration waits for each table lock at most 5 seconds (`lock_timeout` bounds each wait,
    not the whole migration). With old replicas still running it could wait that long once per table,
    which is why they must be stopped first. A run that hits the bound fails with nothing renamed, and
    you can retry it.
  - A new binary against a database that was not renamed is refused when the limiter factory's `Verify`
    runs: the error wraps `ratelimit.ErrConfig` and names `scrty_rate_limit_buckets`.
  - Consumer SQL, reporting queries, function bodies and `pg_dump -t` / `--table` filters that name
    scrty's tables must be updated. Grants, row-level security policies and views reference tables by
    OID, so they follow the rename and need nothing.
  - To keep scrty's tables apart from your own, use a PostgreSQL schema and a `search_path`.
- The grant store keeps a revocation 31 minutes, where it kept it 11, so that a revocation outlives the
  longest device authorization.
- **BREAKING (behaviour): a soft-deleted user is not found.** scrty's identity stores load a user that
  `admin.Users.Delete` marked deleted as `identity.ErrUserNotFound`, by username and by identifier, so
  it cannot log in or be resolved by a session.
- **BREAKING (behaviour): a role assignment's start and end dates are enforced.** The chain builds the
  principal with `identity.PrincipalFromDetailsAt` at its clock, so an assignment before its start or
  after its end no longer reaches the principal and no longer authorizes. Before, the dates were
  carried and never checked.
- **BREAKING (behaviour): provisioning refuses a username that is another live user's email**,
  ignoring case, with `identity.ErrUserExists`. A federated first login whose username is a local
  user's email now fails instead of creating a second user the email would also name. The identity
  ports still discard an email given to `Provision` or `Update`; only the administration services and
  import set it.
- **BREAKING: two migrations.** Apply both before starting the release:
  - identity set, `20261125000000_scrty_administration`: `scrty_users` gains `email`,
    `email_verified_at`, `deleted_at` and `version`, with a unique index on `lower(email)` among live
    users; `scrty_roles` gains `display_name`, `description`, `labels` and `version`;
    `scrty_resource_privileges` gains `scope` (default `all`); profile attributes get the new table
    `scrty_user_attributes`. **If you added an `email` column to `scrty_users` yourself, rename or drop it
    first:** otherwise the migration fails, atomically, and changes nothing.
  - security-state set, `20261125000000_scrty_selected_role`: `scrty_sessions` and
    `scrty_op_refresh_tokens` gain `selected_role`.
  - Rolling back the identity migration drops emails, attributes, scopes, versions, labels and
    deletion marks.
- **BREAKING (behaviour): the password provider refuses an account with an empty username.** A user loader that returns
  one, by username or by email, with email login on or off, is answered as for an unknown user:
  `authenticate.ErrAuthenticationFailed` after the same decoy password work, with a warning whose
  reason is `user-without-username`. Before, such an account logged in under a blank username.
  `identity.UserLoader` now states that a user it returns carries its username. scrty's identity
  stores always do; **a consumer's own loader that leaves `Details.Username` empty must fill it**, or
  every login through it fails.
- `policy.AttemptStore` states that identifiers match exactly: a store must not fold case. A store
  that does counts a failure twice when a login's typed identifier and its account differ only in
  case, and so locks sooner than configured.
- **BREAKING (API): `event.Event` is no longer comparable**, because its new `Changed` field is a
  slice. Code that compares events with `==` or uses them as map keys must compare fields instead.
- **BREAKING (API), `test` module: `test/identity.Fixture` gains `SeedEmail` and `SoftDelete`.** A
  consumer's own fixture for the identity conformance suite implements both.

### Security

- An authorization-code replay no longer revokes a grant bound to a client certificate unless the
  replay presents the certificate. Before, a replay was judged by the DPoP key alone, so anyone holding
  a used code could end a certificate-bound grant.
- User-code entry charges its throttle before it looks the code up, and refunds what was not a wrong
  code, so a concurrent burst from one source is looked up no more often than the limit allows.

## [0.2.1] - 2026-11-22

A patch release that raises two dependency floors. No scrty API or behaviour changes. Upgrade every
scrty module to `v0.2.1`.

### Changed

- `github.com/kartaladev/scrty/httpsec/fibersec` and `github.com/kartaladev/scrty/test` require
  `github.com/valyala/fasthttp` `v1.79.0` (was `v1.78.0`).
  - The fasthttp release notes list request-parsing, connection-reuse, redirect and compression
    hardening under "Security fixes and hardening". A fiber application's server runs this code.
  - Neither fasthttp nor scrty has published an advisory for `v1.78.0`, so this entry records a
    hardening upgrade, not a fixed vulnerability.
  - An application that already requires `v1.79.0` or later is unaffected.
- `github.com/kartaladev/scrty/expiry/sweep` requires `github.com/go-co-op/gocron/v2` `v2.23.2` (was
  `v2.23.1`).

## [0.2.0] - 2026-11-22

A minor release with breaking changes, each stated under *Changed*. It adds the `httpsec/prblmsec`
module, which ships for the first time. Upgrade every scrty module to `v0.2.0`.

### Added

- **`github.com/kartaladev/scrty/httpsec/prblmsec`.** A new module that renders the chain's refusals
  as RFC 9457 problem details through `github.com/kartaladev/prblm`. It is opt-in: nothing changes
  for an application that does not mount it.
- `httpsec.LookupStatus`, which reports the HTTP status the chain maps an error to and whether it
  maps one at all.
- `httpsec.ChallengeError.TokenType`, the token type a challenge names.
- `ginsec.WithRefusalsRendered`, an option that leaves a chain's refusals to the application's error
  middleware, including a 404 for an unrouted path.

### Changed

- **BREAKING** `ginsec.Middleware` takes options after the chain (`...Option`). Every call compiles
  unchanged, but code that stores it as a `func(*httpsec.Chain) gin.HandlerFunc` value no longer
  compiles.
- `httpsec` sets `Cache-Control: no-store` on any response refused with a `*ChallengeError` that
  carries a `Token`. It replaces any cache policy that an outer middleware or an earlier interceptor
  set, so a credential handed out with a challenge is never cacheable. A challenge without a token
  leaves `Cache-Control` as it was. An error handler that sets `Cache-Control` again after the
  refusal overrides this.
- A challenge offered through an `As` method behind a typed-nil `*ChallengeError` is now found, and
  an error chain of more than 1,000 links is unrecognised by `httpsec.LookupStatus` and
  `httpsec.StatusForError` (status 500, not recognised).
- **BREAKING (records).** Where a component writes its records is now decided when each record is
  written. In order: the component's own logger option, else the logger of the `httpsec` chain
  handling the request (`httpsec.WithLogger`), else `slog.Default()` as it is at that moment.
  - A component without a logger option, used inside a chain, now writes to the chain's logger and
    is filtered by its level. A chain logger at Warn drops the Info and Debug records that used to
    reach the default.
  - `slog.SetDefault` called after wiring is honoured. Before, each component kept the default it
    saw at construction.
  - The same component writes to the chain's logger inside a chain and to `slog.Default()` outside
    one. A chain answers its logger to components only when `httpsec.WithLogger` was given.
  - To keep the old destination, pass `slog.Default()` to the component's logger option.
  - The chain-built source guards' suppressed-records summary now reads `ratelimit: refusal records
    suppressed` with a `flow` attribute (it read `httpsec: refusal logs suppressed`). A consumer
    `WithRefusalLogReporter` still receives it.
  - A sampler's suppressed-count summary goes where that key's own records went, so a summary that
    names a user never reaches another chain's log. Before, it went to the last logger the component
    had resolved.
- **BREAKING (configuration).** A nil logger option now fails construction with the component's
  `ErrConfig`, naming the option. These options ignored nil before, which meant "use the default" or
  "do not log": `authenticate.WithPasswordLogger`, `apikey.WithLogger`, `session.WithLogger`,
  `lockout.WithLogger`, `policy.WithMFALogger`, `policy.WithMFARequirementLogger`,
  `magiclink.WithLogger`, `passkey.WithLogger`, `recovery.WithLogger`, `recovery.WithCodesLogger`,
  `onetime.WithLogger`, `notify.WithSMTPLogger` and `notify.WithQueueLogger`. The OpenID Provider's
  `WithLogger` now refuses a typed nil as well. To get the default, leave the option out. The other
  logger options already refused nil, as `redisstore.WithLogger` does.
- **BREAKING (consumer errors).** An error returned by a consumer-supplied port (a store, limiter,
  loader, sender, authenticator, hook, refusal check, write function, key source, signer or the
  `http.Client` behind the outbound calls) is read once where it enters the library. A walkable
  error passes unchanged. An error that cannot be walked (a cycle, a fan-out, a panicking `Unwrap`)
  is replaced by a fixed error, one Error record is written, and the site answers as it does when
  that dependency is down. A store or user loader that answers neither a record nor an error is now
  a dependency failure, never a missing record or user. Before, a hostile error could make a flow
  treat a fault as "not found", "refused" or "unsupported".
- **BREAKING (identifier generators).** An `id.Generator` that answers the nil identifier with no
  error is now a failing dependency at every place the library asks it for an identifier, the
  `sqlstore`, `pgxstore` and `gormstore` backends included. The caller sees that site's own failure
  (the OpenID Provider's `server_error`, a store's failure error, a refused issuance), and nothing
  is stored under the nil identifier. The session family keeps its configuration error.
- A panic in consumer code that the library runs on a goroutine of its own is recovered, with one
  Error record, instead of ending the process. The site then answers its outage and carries on: the
  WebAuthn metadata refresh (`passkey/webauthn`; registration is refused), the OIDC relying party's
  discovery and key-set fetches (`ErrDiscoveryFailed`), the `signingkey` rotation loops, the memory
  `session` store's housekeeping, and the `expiry/sweep` scheduled jobs (locker, observer, clock).
- The `prblmsec` module requires `github.com/kartaladev/prblm` v0.3.0, and the test module requires
  its `ginprblm` and `fiberprblm` adapters at v0.3.0. prblm now bounds its own walks. Its hooks
  receive a note wrapping `prblm.ErrUnwalkableError` instead of `*PanicError` reports, a `WithStatus`
  hint joined beside a sentinel is decided in `errors.Is` order, and typed-nil pointers in a chain
  are skipped.
- Dependencies are updated across the workspace modules: `gofiber/fiber/v3` 3.7.0 (its static
  middleware now confines symlinks by default), `valyala/fasthttp` 1.78.0,
  `klauspost/compress` 1.20.4, `golang.org/x/crypto` 0.59.0, `golang.org/x/sync` 0.25.0,
  `golang.org/x/mod` 0.43.0 (tools), `pressly/goose/v3` 3.30.1, `jackc/pgx/v5` 5.13.0 and
  `go-co-op/gocron/v2` 2.23.1.

### Fixed

- `httpsec.LookupStatus` and `httpsec.StatusForError` no longer hang, crash or panic on a cyclic,
  fanned-out or panicking error chain, or on a typed-nil `*ChallengeError` or
  `*password.RejectedError` in it. They read the chain once, within 1,000 entries, and recover a
  panicking `Unwrap`, `Is` or `As`. An unreadable chain is unrecognised (500) and writes one
  redacted Error record. The `prblmsec` mapper and `fibersec` classify through the same bounded walk.
  Consumer code that calls stdlib `errors.Is` or `errors.As` on the same error is not protected.
- Refusal-path reads of an error (request cancellation causes, a consumer `httpsec.Request`'s body
  read, the outbound client's transport and body errors) use the same bounded walk, so a hostile
  error no longer hangs or crashes the request.
- Hostile consumer-port errors no longer change a security outcome. Each of these used to read a
  cycle or fan-out that claimed "not found", "refused" or "unsupported" as that answer:
  - the authenticator chain `authenticate.FirstOf` skipped a delegate and authenticated through the
    next one, and an `authorize.FirstOf` chain skipped a consumer authorizer, so the next one could grant
    access;
  - the OIDC provider's code exchange issued tokens, a code replay revoked nothing, a refresh revoked
    the grant on a user-loader fault, and revocation and introspection answered as if the token store
    had worked;
  - the OIDC broker provisioned a duplicate user, back-channel logout ended nothing, and a consent
    store fault parked the request at the consent page;
  - passkey sign-in and the passkey second factor answered a credential-store fault as an unknown
    credential, passwordless login answered a user-loader fault as an unknown user, and recovery and
    magic-link flows no longer log or refuse a store fault as an unknown user;
  - step-up verification charged nothing for a refusal, and the sealed MFA store read
    `ErrAlreadyEnrolled` where it had not been returned;
  - magic-link redemption charged the client's source for a hostile consumer check, and MFA
    enrolment answered 500 and charged its limiter twice where a plain outage answers 401.
- The expiry sweeper no longer crashes the process when a consumer error's `Is` method panics on a
  scheduler goroutine, and a lock answered as nil no longer panics `gocron`. A scheduler timer that
  never fires no longer hangs shutdown, and the memory `session` store's housekeeping no longer
  stops silently on a nil timer channel.
- The OpenID Provider no longer stores an authorization code under the nil grant family when the
  identifier generator answers the nil identifier, so one family can no longer span users' grants.
  The code exchange and a replay refuse a stored code that names the nil family, and a store that
  answers neither a pending request nor a browser session no longer causes a nil dereference.
- The store backends no longer write a row under the nil identifier. Before, a nil identifier could
  overwrite an existing signing key or replace a recovery-code set.
- Hostile errors no longer hang their caller where the library handed them back raw: the password
  policy's write and context-words errors, the password authenticator's event-id generator, the
  signing-key manager's store errors, the token generator's key-source and signer errors, and the
  sealed MFA store's cipher errors. A random-source error is no longer rendered eagerly by
  `fmt.Errorf` before it is checked.
- A consumer `slog.Handler` that panics no longer ends the process from the queued notifier's
  workers or the sign-in notice goroutine, and a consumer clock that panics no longer ends it from
  the OpenID Provider's client-key-set fetch, which now answers a dependency failure and no longer
  calls the clock while holding its lock. A panicking handler loses only that record.
- A dependency's error text no longer reaches the returned error of TOTP enrolment, the MFA
  emailed-code draw, one-time token issue, the `session` manager's identifiers and CSRF token, or
  the SMTP sender's connection deadline. Each carries fixed library text, and `errors.Is` still
  finds the cause.
- `notify.NewSMTPSender` refuses a default sender (`WithSMTPFrom`) that contains a carriage return
  or line feed, wrapping `ErrUnsafeHeaderValue`. Such a value was written unchecked into the `From`
  header of every message that named no sender of its own.

## [0.1.1] - 2026-11-11

A patch release that fixes three security defects in `v0.1.0`, and retracts `v0.1.0`. Upgrade every
scrty module to `v0.1.1`.

### Security

All three affect the `httpsec` chain in `github.com/kartaladev/scrty` `v0.1.0`.

- **A fiber application could serve a path its authorization rules never approved.** Fiber removes
  `.` and `..` segments before routing, while the chain's rules read the path as sent. So a
  `/public` rule permitted `GET /public/../admin/users`, and fiber served it from the `/admin/users`
  handler. Encoded spellings (`%2e%2e`, and segments joined by `%2F` when `UnescapePath` is set)
  did the same. The chain now refuses such paths on every adapter (see *Changed*).
- **The recovery cool-down could be bypassed the same way.** On fiber, `/x/../account/delete`
  reached a route the cool-down marks while the cool-down was in force.
- **A consumer authenticator placed after the gates skipped them.** An authenticator registered past
  the recovery, enrolment, second-factor and password-change gates could publish a session those
  gates never judged. A session still owing a second factor, an enrolment or a password change then
  reached the handler with 200. A second chain run inside the first chain's gates, mounted through
  any adapter, could do the same with its own authenticator. `Exchange.PublishSession` now refuses a
  session while a request is inside the chain's gates, or inside another chain's gates that enclose
  this run, unless the publishing chain enables every gate the enclosing chain enables, so that its
  own gates judge what it publishes. The reverse nesting is closed too: a chain with gates mounted
  inside a chain without them never judged the session the outer chain had published, so its
  handler could serve a session still owing a second factor. Its gates and authorization stage now
  judge that session. As defence in depth, the authorization stage refuses a session that
  still owes the challenge of a gate the chain enables, with that gate's own error.

### Changed

- **BREAKING (request handling).** The chain answers `400` (`httpsec.ErrMalformedRequest`) to a
  request whose path holds a `.` or `..` segment, sent as is or percent-encoded, or whose
  percent-encoding does not decode. The check runs after client resolution, whose own refusal wins
  when both apply, and before any interceptor, on every adapter. It has no opt-out, and the 400
  carries the same security headers as any other refusal. Browsers never send such paths.
- **BREAKING (configuration).** `WithLogger`, `WithClock`, `WithPolicyEngine`,
  `WithRateLimiterFactory` and `WithErrorHandler` given more than once now fail `httpsec.New`, where
  the last value used to win silently. `EnableAuthorization` keeps its last-wins authorizer, and now
  refuses a nil authorizer in any of its calls.
- **BREAKING (configuration).** `Exchange.PublishSession` returns an `httpsec.ErrConfig` error, and
  publishes nothing, when a session is published after the chain's gates have begun, or by a chain
  run inside another chain's gates that lacks one of that chain's gates. A handler's in-process
  forward through the same chain, or through a chain with the same gates, still publishes. Register a consumer authenticator at `OrderBearerToken`, no
  later: the recovery cool-down, just after it, judges a request by the session it carries when it
  runs. Mount a second chain outside the first chain's gates, or authenticate in the outer chain.
- One chain mounted twice on a request, such as on a gin engine or fiber application and again on a
  group, now runs once. The second mount lets the request through as the first one judged it, so a
  middleware between the two mounts that changes what a rule reads is not judged again. Two
  different chains still both run.
- An interceptor that keeps `next` and calls it after its run has returned, or a terminal that calls
  `next` of its own run, now gets an `httpsec.ErrConfig` error instead of running the terminal again.
- After the chain's step returns, an exchange's context, `Session` and `Authentication`, and the
  rest of its per-run state, are what they were before the run, including after a recovered
  panic. Code that read them after the step returned used to see the run's state, and an exchange
  run many times grew its context on every run. Read a run's state inside the terminal. An exchange
  refused once and run again now reports its second refusal too.
- The chain builds its interceptor fold once, when it is constructed, instead of on every request.
  With eight interceptors a request now allocates as much as with none.
- Token verification (`token.Verifier`) and the OIDC provider's ID token hint check refuse a token
  whose header names no `alg`. `token.Verifier` accepted one on `v0.1.0`, against its documentation;
  the hint check began accepting one with jwx 4.6.0. The signature was always checked under the
  algorithm recorded on the key, so neither let a token through without the issuer's key.
- Store and service calls that must finish even if the client hangs up now have a deadline where
  they had none: 5 seconds for a write, and 10 seconds for revoking a session, a session family or a
  credential. They still outlive the client's cancellation. When the deadline passes, the call
  fails as a store error from that call already did, and the failure is logged as an outage, not
  as the client leaving. Calls that already had a bound keep it. Rate-limiter calls, session end
  observers, the event sink and notification senders are not bounded by the library: the limiter
  and the sender bound themselves, and an observer or sink bounds its own work. A lockout observer
  shares the 5-second bound of the chain's failed-attempt record or reset that runs it. A consumer-supplied WebAuthn metadata fetch now receives a
  context with a deadline of `outbound.DefaultTimeout` (10 seconds). A fetch that runs past it
  refuses the registration, as any metadata failure does.
- `notify.SMTPSender.Send` returns an error that matches the context's error (`context.Canceled`
  or `context.DeadlineExceeded`) when the caller's context ended during the send. Such a send is
  logged at debug level, as a hang-up, not as a failed delivery. A timeout of the sender's own still
  returns the network error.
- Exported signatures use descriptive parameter names (no API change).
- Dependencies: `github.com/lestrrat-go/jwx/v4` 4.6.0; `github.com/testcontainers/testcontainers-go`
  and its postgres, redis and mailpit modules 0.45.0 (the `test` module only). With jwx 4.6.0 a
  token's negative `nbf` or `iat` parses as a date before 1970 instead of being refused, and a
  malformed string date is refused when the token is parsed.

## [0.1.0] - 2026-11-09

The first release. Nothing was tagged before it, so the items under *Changed* describe what differs
from the earlier, untagged tree that this release replaces. Items marked **BREAKING** change a public
signature, a default, or how stored data behaves.

### Added

**`github.com/kartaladev/scrty` (root module).** Production builds carry no web framework, database driver, scheduler or test tooling; those live in the nested modules.

- Authentication (`authenticate`): a first-of-many authenticator; password sign-in with scrypt,
  bcrypt and Argon2id encoders (`authenticate/password`); API keys (`authenticate/apikey`); magic
  links (`authenticate/magiclink`); passkeys, over a verifier port (`authenticate/passkey`); a
  second factor after the first (`authenticate/mfa`); and sign-in through external OpenID Connect
  providers (`authenticate/oidc`).
- Authorization (`authorize`) and the identity ports a consumer implements to supply users, roles and
  links (`identity`).
- Sessions with rotation, renewal and reuse detection (`session`), and signed tokens
  (`token`), with signing-key management (`token/signingkey`) and single-use credentials
  (`token/onetime`).
- Rules a deployment applies around authentication (`policy`), account lockout (`policy/lockout`),
  and a failure rate-limit port with an in-memory limiter (`ratelimit`).
- Account recovery with two independent proofs (`recovery`), and required second-factor enrolment.
- The security chain in front of any HTTP handler (`httpsec`), with:
  - login, logout, magic-link, passkey, MFA, recovery, session-management and OIDC endpoints;
  - per-route guards, including a recent-authentication guard (`Guards.RequireRecentAuthentication`,
    `RequireAuthenticationWithin`);
  - opt-in security response headers (`EnableSecurityHeaders`), CORS (`EnableCORS`), CSRF protection,
    trusted proxies and API gateways (`EnableTrustedProxies`), DPoP (`EnableDPoP`) and mTLS-bound
    tokens, and an automation-challenge seam before login, magic-link requests and recovery start;
  - opt-in re-authentication endpoints for a signed-in session (`EnableReauthentication`), under
    `/reauth` by default: the user re-proves with an enrolled second factor, or with the password
    when they hold none;
  - an opt-in session-signal stream of server-sent events about the signed-in user's own session
    (`EnableSessionSignals`), with a closed set of library signals, the consumer's own namespaced
    signals, and an in-process signal bus replaceable through a port;
  - `WithBasePath`, which puts every built-in endpoint under one prefix, and `(*Chain).Endpoints()`,
    a read-only inventory of every operation of every enabled endpoint.
- User-facing session management: list a user's live sessions, revoke one or all others, and opt-in
  sign-in metadata with an opt-in notice for a sign-in from an unseen device.
- `password.Policy`: minimum length, a common-password list, context words, an opt-in breach check
  and a no-reuse rule. A stored hash is upgraded on login when its algorithm or parameters are
  outdated.
- `password.Recognizer`, an optional encoder interface. A user whose stored hash is empty or
  unrecognised costs the same work as an unknown user.
- An OpenID Provider a consumer can run for their own applications (`oidcprovider`), built on
  scrty's own primitives with no OpenID Provider library underneath:
  - authorization code flow with PKCE, `prompt`, `max_age` and `iss` in responses; a browser session
    for single sign-on and `prompt=none`; remembered consent; refresh-token rotation with reuse
    detection; ID tokens and JWT access tokens, with DPoP and mTLS binding;
  - client authentication by `client_secret_basic`, `client_secret_post`, `private_key_jwt` and
    `none`; UserInfo, revocation and introspection; OpenID Provider and OAuth authorization server
    metadata;
  - RP-initiated logout and back-channel logout; a static client registry with in-memory and durable
    stores;
  - the OpenID Foundation conformance suite runs in CI against the Basic OP, Config OP,
    RP-initiated logout and back-channel RP-initiated logout plans (`make conformance`), with one
    recorded expected failure, `oidcc-ensure-request-without-nonce-succeeds-for-code-flow`, and one
    recorded expected warning, `oidcc-claims-essential` (the optional `claims` request parameter is
    not supported). Official
    certification has not been sought.
- A security-event port that emits OWASP Logging Vocabulary events (`event`), which the lockout and
  reuse observers feed. Removing a passkey notifies the user by default.
- Package `store`, holding the errors every durable store backend shares, and `store/seal`, which
  encrypts long-lived secrets at rest; `store/sqlstore` and `store/migrate` for PostgreSQL through
  `database/sql`.
- Time (`pkg/clock`), identifiers (`pkg/id`), log sampling (`pkg/logsample`), confined outbound HTTP
  (`outbound`), email (`notify`) and expiry (`expiry`).
- Supply chain: CI actions pinned to commit SHAs, automated dependency updates, a vulnerability
  check over every published module, and a CycloneDX SBOM per published module.

**`github.com/kartaladev/scrty/httpsec/fibersec`.** Runs the security chain in front of fiber
handlers, with the same guards, including the recent-authentication guard, and the stream support the
session signals need.

**`github.com/kartaladev/scrty/httpsec/ginsec`.** Runs the security chain in front of gin handlers,
with the same guards, including the recent-authentication guard, and the stream support the session
signals need.

**`github.com/kartaladev/scrty/store/gormstore`.** The security-state stores, and an optional
identity store, over gorm with its PostgreSQL driver.

**`github.com/kartaladev/scrty/authenticate/passkey/webauthn`.** The passkey package's verifier port
over a WebAuthn library, in a module of its own so the core carries no WebAuthn, CBOR or TPM
dependency, and `webauthntest`, a software WebAuthn authenticator for tests.

**`github.com/kartaladev/scrty/store/pgxstore`.** The security-state stores over native pgx v5.

**`github.com/kartaladev/scrty/ratelimit/redisstore`.** A `ratelimit.Limiter` over Redis or Valkey, so
one limit holds across every replica.

**`github.com/kartaladev/scrty/expiry/sweep`.** Runs the tasks of an `expiry.Runner` on a gocron
schedule.

**`github.com/kartaladev/scrty/test`.** Shared test helpers and conformance suites for scrty's ports:
security-state stores, rate limiters, identity ports, the `oidc` package, and the behaviours
every framework integration of the chain must produce identically. It also holds the conformance
OpenID Provider the suite tests. No other scrty module imports it.

### Changed

Items below are stated relative to the earlier, untagged tree.

**Package layout and names** (`restructure-layout`). **BREAKING** for every import path and many
exported identifiers; the moves and renames change no behaviour.

- **BREAKING** The root directories are regrouped by concept. Under `authenticate/`: `factor`,
  `password`, `apikey`, `magiclink`, `oidc`, `passkey` and `mfa`. Under `token/`: `signingkey` and
  `onetime`. The account-lockout group of `policy` becomes `policy/lockout`. `storeerr` becomes the
  parent package `store`, with `sqlstore`, `migrate` and `seal` under it. `identity`, `authorize`,
  `session`, `recovery`, `ratelimit`, `outbound`, `notify`, `pkg/` and `internal/` keep their places.
- **BREAKING** Nested module paths move: `passkey/webauthn` to `authenticate/passkey/webauthn`, `pgx`
  to `store/pgxstore`, `gorm` to `store/gormstore`, `redis` to `ratelimit/redisstore` (package
  `redisstore`, was `scrtyredis`), `sweep` to `expiry/sweep`, `ginsec` to `httpsec/ginsec` and
  `fibersec` to `httpsec/fibersec`.
- **BREAKING** `Manager` leaves every type name: `oidc.Manager` is `RelyingParty`,
  `oidc.HandoffManager` is `Handoff`, `authenticate.Manager` and `authorize.Manager` are `FirstOf`,
  `session.Manager` is `Sessions`, `passkey.Manager` is `Passkeys`, `signingkey.KeyManager` is
  `Keys`, `apikey.Manager` is `Keys`, `onetime.Manager` is `Tokens` and `magiclink.Manager` is
  `Links`. Constructors and option types follow.
- **BREAKING** Sentinel errors drop the package noun (`session.ErrNotFound`, `password.ErrTooLong`,
  `token.ErrInvalid`, `policy.ErrDenied`); policy types drop the `Policy` suffix (`policy.IdleTimeout`,
  `policy.ConcurrentSessions`, `policy.PasswordAge`, `lockout.Policy`); initialisms, getter prefixes
  and spellings are corrected (`JWT…`, `Signer`, `ErrMFAEnrolmentRequired`, `NormalizeName`).
- **BREAKING** Options say what they bound, with one vocabulary: Limit for a count per subject,
  `Max<Entity>` for a container's size, Timeout, Lifetime and TTL by meaning. The lockout family is
  `WithFailureStreakLimit`, `WithFailureStreakRetention`, `WithWaitThreshold`,
  `WithWindowFailureLimit`, `WithFailureWindow` and `WithAttemptStoreMaxIdentifiers`, and about
  twenty more names gained the noun they lacked.
- **BREAKING** `token.NewVerifier` requires an issuer and an audience, or an explicit waiver of each
  (`WithoutVerifyIssuer`, `WithoutVerifyAudience`), so a token minted for one service no longer
  verifies at another that shares its keys.
- **BREAKING** A user-store outage during a password login is its own outcome,
  `authenticate.ErrUnavailable`, answered as a wrong password is. Form login, Basic authentication
  and a recovery's password proof charge it to the source, never to the username, so an outage no
  longer holds real accounts.
- **BREAKING** The `ratelimit` limiter port gains an atomic charge and refund, which every shipped
  limiter implements. Saved recovery codes charge
  before the lookup and refund on success, so the limit holds under concurrent presentations.
- API key authentication can be given a user loader (`httpsec.WithAPIKeyOwners`) and then refuses a
  key whose user is inactive or gone. Without one it looks nothing up, as before.
- The SQL backends build columns only through the shared store helpers, so no caller can put text
  into a SQL statement.

**API shape** (`idiomatic-api-shape`). **BREAKING** in signatures and lifecycle behaviour.

- **BREAKING** Twelve constructors return concrete types, not interfaces: `*UsernamePasswordAuthenticator`
  and `*JWTAuthenticator` (`authenticate`), `*MFA` and `*MFARequirement` (`policy`), `*BcryptEncoder`,
  `*ScryptEncoder` and `*Argon2idEncoder` (`password`), `*JWTGenerator` and `*JWTVerifier` (`token`),
  `*StaticKeyring` and `*AEADCipher` (`seal`), and `*MemoryKeyStore` (`signingkey`). The ports keep
  their names.
- **BREAKING** `logsample.Flusher` replaces `authenticate.RefusalLogFlusher`,
  `policy.RefusalLogFlusher` and `oidc`'s anonymous interface. `policy.Engine.FlushRefusalLogs` and
  `httpsec.Chain.FlushRefusalLogs` return an `error` joining what they flush, and
  `authenticate.FirstOf` forwards the flush to its delegates.
- **BREAKING** The in-memory stores that take options (`onetime`, `session`, `lockout`) return
  `(T, error)`, and refuse a nil clock, a housekeeping interval of zero or less and a capacity of zero
  or less with their package's `ErrConfig`.
- **BREAKING** One lifecycle for `signingkey.Keys`, `session.MemoryStore`, `sweep.Sweeper` and
  `notify.QueuedSender`: `Start(ctx)` takes the context's values but not its cancellation; a second
  `Start` returns `ErrAlreadyStarted` and a `Start` after shutdown `ErrAlreadyShutdown`; `Shutdown(ctx)`
  is bounded by its context, terminal and idempotent. It replaces `Stop()` and `Close(ctx)`.
- **BREAKING** `NewGuards` in `httpsec`, `httpsec/ginsec` and `httpsec/fibersec` returns
  `(*Guards, error)` and refuses a nil authorizer unless the consumer opts in to the chain's
  authorizer explicitly. The `fibersec` guards take `GuardOption`.
- **BREAKING** `httpsec.NewExchange` and `Exchange.SetContext` panic on a nil context instead of
  substituting or ignoring it; the lifecycle methods return their package's configuration error.
- **BREAKING** `EnableOIDCLogin` takes `OIDCDeps`: one required dependency is a positional argument,
  two or more go in a `Deps` struct.
- **BREAKING** `oidc.DefaultScopes()` is a function that returns a fresh copy, not an exported
  mutable global.

**Context on the key and cipher ports** (`key-port-context`). **BREAKING** in five ports.

- **BREAKING** `ctx` is the first parameter of every method of `seal.Keyring` (`Active`, `ByID`),
  `seal.Cipher` (`Seal`, `Open`, `ActiveKeyID`), `session.Cipher` (`Seal`, `Open`),
  `signingkey.KeySource` (`Signer`, `VerificationKeys`) and `httpsec.KeySetProvider` (`JWKS`).
- **BREAKING** `KeySource.Signer` returns an error instead of a boolean:
  `Signer(ctx, alg) (kid, signer, err)`. A source holding no key for the algorithm returns an error
  matching the new `signingkey.ErrNoKey`; any other error is an outage.
- An outage is answered as one. A cipher, session-store or user-store failure that is not a refusal,
  and a key set that cannot be obtained, fail the request as a dependency failure (500 by default),
  are not logged as an undecryptable session and are not charged to the source's throttle. New
  `seal.ErrUnavailable` and `session.ErrCipherUnavailable` carry a remote cipher's retryable failure.
- A credential is issued before anything is stored or spent, so a credential that cannot be issued
  stores, spends, removes and revokes nothing.
- A request whose own context ended is not refused: it fails with the context's error.

**Re-authentication** (`reauthentication`).

- **BREAKING** The MFA begin and verify endpoints refuse a session that owes no second-factor
  challenge, with `ErrNoMFAChallengePending`. Re-proof has its own endpoints.
- **BREAKING** A chain that has the MFA slot and passkeys must enable re-authentication; construction
  fails and names the option. A chain that gave MFA a shared challenge store must give
  re-authentication one too.
- **BREAKING** The sessions table gains one column. A strict rotation that lost a race keeps the old
  session, marked, for its 30-second in-flight window instead of deleting it, so a losing rotation or
  renewal answers 409 on every replica that shares the store, not 401.
- Recovery-code regeneration, passkey registration and removal, and the recency guard judge one
  shared "authentication time", which a re-proof refreshes as a second factor does.
- The default re-proof policy is "strongest factor held"; `RequireSecondFactorForReauthentication()`
  makes it second factor only. Re-proof paths are checked against every endpoint the chain answers.

**Security gaps** (`close-security-gaps`).

- **BREAKING** `httpsec.Request` gains `Host()` and `Secure()`, and every adapter implements them. A
  consumer's own `Request` implementation must add them.
- **BREAKING** `NewReuseGuard` is removed; `password.Policy`'s `NoReuse` rule replaces it.
- **BREAKING** A consumer's own `session.Store` implements the new session-listing and revocation
  methods.

**Pre-release fixes** (`pre-release-api-fixes`).

- **BREAKING** The token subject is the user's identifier by default; an option on the generator, on
  the JWT authenticator and on the chain's bearer keeps the username. Issuing with an empty subject
  fails. The chain reloads a signed bearer's user by the session's user reference and refuses a token
  whose subject is not that reference. This breaks any reader of `sub`, a reader of
  `Principal.Username` behind the standalone `JWTAuthenticator` (empty by default), a consumer's own
  `token.Generator` (it gains a method reporting its subject mode), a `JWTAuthenticator` given a
  generator of the other mode as its verifier, and an authentication provider that returns no user
  identifier. A chain whose generators disagree with its bearer fails to build.
- **BREAKING** A signing key retires when its tokens can have expired, and the key manager deletes it
  from the store one grace later, one key lifetime by default, with options to change the grace or
  keep retired keys. `signingkey.KeyStore` gains a delete method, which a consumer's own key store
  must implement.
- **BREAKING** `passkey.CredentialStore` loses `DeleteAwaitingSavedCodes`, which the library no longer
  calls.
- **BREAKING** `EnrolmentStore.Confirm` refuses an enrolment whose device is proven, decided by its
  one write; a consumer's own store that implements `DeviceProofStore` must do the same.
- `ErrConfig` in `notify` names the SMTP send with no sender address, which it already wrapped.

**Session signals** (`session-signals`).

- **BREAKING** `httpsec.ResponseWriter` gains a required `Stream` method, implemented by the net/http,
  gin and fiber adapters. An adapter of the consumer's own must add it, or report that it cannot
  stream.

**OpenID Provider** (`oidc-provider`).

- **BREAKING** `token` gains a typed issuer, with the claims an access token and an ID token need,
  and enforces `typ`.
- Provider endpoints render the error bodies the protocols require, a departure from the chain's
  bare-status default.
- The provider's tables arrive in a security-state migration, and new conformance suites cover its
  stores.

**Endpoint paths** (`endpoint-inventory-base-path`). **BREAKING** for `httpsec`.

- **BREAKING** The default endpoint paths are regrouped by what each endpoint does:
  `/sign-in/{password,magic-link,passkey}`, `/sign-out`,
  `/sso/{login,callback,handoff,backchannel-logout}/...` for signing in at other providers,
  `/oauth2/*` only for scrty as a provider, `/passkeys`, `/mfa/challenge/{m}` and
  `/reauth/challenge/{m}`. The magic-link confirm page default moves to `/sign-in/magic-link/confirm`.
  Option names do not change.
- **BREAKING** Every path setting must be absolute, not the root, clean, and free of characters that
  need escaping; with `WithBasePath` set, every path setting is relative to it, and a base path that is
  malformed, moves nothing or is repeated in a per-feature path is refused at construction.
- **BREAKING** One collision check covers the whole chain, within and across features. Paths may be
  shared only by declaration, and a collision names both settings, both paths and what it would break.
- **BREAKING** New construction-time refusals, each with a waiver: an OIDC provider's redirect URL path
  must end with the resolved callback path and the provider's name
  (`WithoutOIDCRedirectPathCheck`); under a base path the provider's issuer must cover it
  (`WithoutOIDCIssuerBasePathCheck`); under a base path a consumer route left at an endpoint's
  pre-base path is refused (`WithoutBasePathRouteCheck`).

**Hardening** (`pre-release-hardening`).

- **BREAKING** `onetime.Store` gains `InsertWithin(ctx, tok, since, limit) (bool, error)`, and
  `onetime.Tokens` gains `IssueWithin`, which reports the new `onetime.ErrIssueLimitReached`
  (answered 429). Every consumer-written one-time store must implement it.
- **BREAKING** `passkey.CredentialStore` gains `InsertWithin(ctx, cred, limit) (bool, error)`.
- **BREAKING** The MFA enrolment store's `Confirm` and `AcceptStep` take the enrolment generation and
  write only on it.
- **BREAKING** `apikey.Store.Revoke` returns `(bool, error)`: whether this call revoked the key.
  `apikey.Keys.Rotate` refuses a revoked or expired key with the new `apikey.ErrRotationRefused`
  (answered 409).
- **BREAKING** `seal.MFASecretAAD` takes `(gen id.ID, user identity.UserID)` and binds the enrolment
  generation. TOTP secrets sealed before this release no longer open: affected users enrol their
  authenticator again.
- **BREAKING** Stored password hashes are bounded: scrypt `p ≤ 16`, `(N + p)·128·r ≤ 1 GiB` and a
  power-of-two `N ≥ 2`; bcrypt cost `≤ 16`; Argon2id memory `≤ 1 GiB`, iterations and threads `≤ 16`,
  salt and key `≤ 64` bytes. A hash above them no longer matches, and encoders refuse such parameters
  at construction. bcrypt refuses a password containing NUL. Affected users reset their password. The
  OIDC password-claim cost band tops out at 16.
- **BREAKING** Account recovery refuses an issued code paired with an email-channel MFA proof, and
  the way-back check no longer counts that pairing.
- **BREAKING** The recovery cool-down matches its marked routes ignoring ASCII case and trailing
  slashes, with `HEAD` as `GET`, so on net/http and gin it also holds a differently cased route.
- A refused magic-link redemption answers 401; it answered 500. `apikey.ErrKeyNotFound` answers 404.
- A TOTP period and a token lifetime must be whole seconds, at least one; OIDC clock-skew leeway is
  bounded at 5 minutes and logout-token max age at 1 hour; OIDC redirect allowlist entries and a
  requested `next` are bounded at 2048 bytes; a rate-limit flow name may not contain `:`; magic-link
  and passkey-ceremony cookie TTLs must be whole seconds; the passkey relying-party ID must be a
  lowercase DNS name. Each is refused at construction.
- Ownership and resource guards in `httpsec`, `fibersec` and `ginsec` panic at wiring on a nil
  checker, extractor or `Guards`.
- `fibersec` keeps a route's own error and status, and runs the chain on a context cancelled when the
  request's handling ends (fiber gives no disconnect signal).
- Security-state stores pin READ COMMITTED for every transaction they open; recovery-code replace,
  the streak add and the bounded inserts refuse a caller's stronger transaction with the new
  `store.ErrIsolationTooStrong`. User-wide session deletes stop after 64 passes with
  `session.ErrDeleteDidNotSettle`.
- The default lockout attempt store, the outage hold and the log sampler are bounded and fail closed
  when full (`lockout.WithAttemptStoreMaxIdentifiers`, `logsample.WithMaxKeys`).
- Signing keys: construction, reload and housekeeping share one publishing rule; a future-dated key
  never signs.
- Policies deny a zero `Input.Now` (idle timeout, password age, enrolment path) and
  `Engine.EvaluatePhase` denies a nil input; they allowed before.
- A nested `authenticate.FirstOf` whose delegates skip lets the outer one try its next delegate.
- Default login, magic-link, MFA begin and verify, and passkey login responses carry
  `Cache-Control: no-store`.
- A WebAuthn backed-up state without backup eligibility is refused at registration and assertion.
- SMTP bodies normalise bare CR and bare LF to CRLF.
- New sentinels: `password.ErrContainsNUL`, `lockout.ErrAttemptStoreFull`,
  `onetime.ErrIssueLimitReached`, `apikey.ErrRotationRefused`, `session.ErrDeleteDidNotSettle`,
  `store.ErrIsolationTooStrong`, `signingkey.ErrNoKey`, `seal.ErrUnavailable`,
  `session.ErrCipherUnavailable` and `authenticate.ErrUnavailable`.

### Fixed

- A queued sender whose wrapped sender ends its goroutine (`runtime.Goexit`, as `t.FailNow` does) lost
  that worker, and once every worker was gone it accepted messages it never delivered. The worker is
  now replaced.
- A device proof landing inside the single-call confirm of an MFA enrolment left the enrolment
  confirmed without the emailed code.
- A bearer whose resolution ended in a per-request policy's throttle now records its credential, so
  the session-signal stream's cross-site check judges that request as a bearer, as it judges the same
  request unthrottled.

### Security

- A signed bearer no longer authenticates whoever now holds the session owner's former username; a
  disabled user's sessions are refused.
- One stored scrypt or bcrypt record can no longer exhaust memory or CPU.
- The recovery cool-down can no longer be bypassed on fiber by changing a path's case or adding
  trailing slashes.
- Issuance and passkey limits hold under concurrent requests.
- A token minted for one service no longer verifies at another that shares its keys, because a
  verifier now enforces an issuer and an audience unless each is waived.
- API keys can be refused when their owner is inactive or gone (`httpsec.WithAPIKeyOwners`).
- A user-store outage during a password login no longer places a hold on a real account.
- The limit on saved recovery codes holds when the codes are presented concurrently.

[Unreleased]: https://github.com/kartaladev/scrty/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/kartaladev/scrty/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/kartaladev/scrty/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/kartaladev/scrty/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/kartaladev/scrty/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kartaladev/scrty/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/kartaladev/scrty/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/kartaladev/scrty/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/kartaladev/scrty/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/kartaladev/scrty/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kartaladev/scrty/releases/tag/v0.1.0
