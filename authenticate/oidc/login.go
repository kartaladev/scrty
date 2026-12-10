package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/origin"
	"github.com/kartaladev/scrty/internal/porterr"
)

// Authorization is where to send a browser to start a login, and the flow it
// started.
type Authorization struct {
	// RedirectURL is the provider's authorization endpoint with every
	// parameter of the request.
	RedirectURL string

	// Handle is the opaque flow handle, for the flow cookie.
	Handle string

	// ExpiresAt is when the flow expires, for the cookie's Max-Age.
	ExpiresAt time.Time
}

// AuthorizeOption customises one login start. A nil option is ignored.
type AuthorizeOption func(*authorizeRequest) error

// authorizeRequest is what the AuthorizeOptions of one start resolved.
type authorizeRequest struct {
	handoffChallenge string
}

// WithAuthorizeHandoffChallenge records challenge, the handoff_challenge a
// client sent to start the login, in the flow. The callback returns it as
// CallbackResult.HandoffChallenge, and the caller binds the handoff code to it
// with VerifierBinding in place of a cookie. Without the option the flow
// carries no challenge, and the code is bound by cookie.
//
// The challenge must be the unpadded base64url SHA-256 of the client's
// verifier, as VerifierBinding requires; any other value, the empty string
// included, refuses the start with ErrInvalidHandoffChallenge before a flow is
// stored. Whether a start may carry a challenge at all is the caller's
// decision: the library does not offer verifier binding unless the caller
// passes this option.
func WithAuthorizeHandoffChallenge(challenge string) AuthorizeOption {
	return func(r *authorizeRequest) error {
		if _, err := VerifierBinding(challenge); err != nil {
			return err
		}
		r.handoffChallenge = challenge
		return nil
	}
}

// Authorize starts a login at the named provider for a client that asked to
// land on next afterwards.
//
// It draws a fresh state, nonce and PKCE verifier of 32 bytes each from the
// manager's random source, stores them in a flow that expires after the flow
// TTL (DefaultFlowTTL unless WithFlowTTL), and returns the provider's
// authorization endpoint carrying the client id, the redirect URL, the
// provider's scopes, the state, the nonce and an S256 code challenge, plus
// acr_values when the provider's Assurance lists RequestACR (none by default;
// see WithProviderAssurance). The verifier never leaves the flow store. Next
// is stored verbatim and untrusted; allowlisting it is the caller's job. A next
// longer than 2048 bytes is not stored: no allowlist entry can be that long,
// so the login proceeds as if none was requested and ends at the default
// destination. The bound is fixed.
//
// A handoff challenge given with WithAuthorizeHandoffChallenge is stored in
// the flow and returned by the callback.
//
// A name the registry does not hold is ErrUnknownProvider, a malformed handoff
// challenge is ErrInvalidHandoffChallenge, and an unusable provider is
// ErrDiscoveryFailed; none of them stores a flow. A flow store
// refusal, such as ErrFlowStoreFull, comes back wrapped with fixed library
// text; the store's own error stays reachable by identity, so a consumer who
// wants its own detail logs it inside their own implementation of FlowStore.
func (m *RelyingParty) Authorize(ctx context.Context, provider, next string, opts ...AuthorizeOption) (Authorization, error) {
	p, ok := m.registry.Lookup(provider)
	if !ok {
		return Authorization{}, ErrUnknownProvider
	}
	var req authorizeRequest
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&req); err != nil {
			return Authorization{}, err
		}
	}
	md, err := m.metadataFor(ctx, p.Name)
	if err != nil {
		return Authorization{}, err
	}
	endpoint, err := url.Parse(md.AuthorizationEndpoint)
	if err != nil {
		return Authorization{}, fmt.Errorf("%w: provider %q: unusable authorization endpoint", ErrDiscoveryFailed, p.Name)
	}

	if len(next) > origin.MaxEntryLen {
		next = ""
	}

	var secrets [3]string // state, nonce, verifier
	for i := range secrets {
		secrets[i], err = randomURLToken(m.random, flowSecretBytes)
		err = porterr.SanitizeTo(ctx, m.log, err, porterr.ErrUnwalkable)
		if err != nil {
			return Authorization{}, err
		}
	}
	state, nonce, verifier := secrets[0], secrets[1], secrets[2]

	expires := m.clock.Now().Add(m.flowTTL)
	handle, err := m.flows.Begin(ctx, Flow{
		Provider: p.Name, State: state, Nonce: nonce, Verifier: verifier, Next: next,
		HandoffChallenge: req.handoffChallenge, ExpiresAt: expires,
	})
	err = porterr.SanitizeTo(ctx, m.log, err, porterr.ErrUnwalkable)
	if err != nil {
		return Authorization{}, diag.Wrap(err, "oidc: storing the login flow")
	}

	q := endpoint.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", p.RedirectURL)
	q.Set("scope", strings.Join(p.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", s256Challenge(verifier))
	q.Set("code_challenge_method", "S256")
	if a, _ := m.assuranceFor(p.Name); len(a.RequestACR) > 0 {
		q.Set("acr_values", strings.Join(a.RequestACR, " "))
	}
	endpoint.RawQuery = q.Encode()

	return Authorization{RedirectURL: endpoint.String(), Handle: handle, ExpiresAt: expires}, nil
}

// errForeignFlow refuses a flow the store completed for another provider or
// state, which breaks the FlowStore contract. Unlike ErrInvalidState, the
// store has consumed the flow.
var errForeignFlow = fmt.Errorf("%w: the flow store completed a flow other than the one presented", ErrInvalidState)

// CallbackParams are the parameters of an authorization response, as the
// provider redirected the user back with them, together with the flow handle
// the caller kept from Authorize. Callback takes a code response, and
// AbortFlowNext and AbortFlow an error response, with Code empty.
type CallbackParams struct {
	// Provider is the name of the provider the response is for, as
	// registered.
	Provider string

	// Code is the response's authorization code. It is empty for an error
	// response.
	Code string

	// State is the response's state, which must match the flow's.
	State string

	// Handle names the flow, as Authorize returned it.
	Handle string

	// Issuer is the response's "iss" parameter (RFC 9207), as received. A
	// non-empty Issuer counts as present, whatever IssuerPresent says.
	//
	// It holds one value, so a caller must refuse a response that repeats
	// "iss" (for a parsed query q, len(q["iss"]) > 1) before calling, as
	// httpsec does: passing the first of several would check only that one.
	Issuer string

	// IssuerPresent marks an "iss" that is present but empty ("iss="), which
	// a caller reading the query's key set can tell apart from no "iss" at
	// all. The parameter is absent only when IssuerPresent is false and
	// Issuer is empty.
	IssuerPresent bool
}

// Callback completes a login the provider has redirected back with a code.
//
// It completes the flow params.Handle names, bound to params.Provider and
// params.State, then exchanges params.Code with the flow's PKCE verifier,
// verifies the ID token against the flow's nonce and resolves the identity
// through the broker: by BrokerUpstream, with the token response's access
// token as an Upstream, when the broker implements UpstreamBroker and its
// AcceptsUpstream reports true for the provider, and by Broker otherwise. The
// access token lives only in that Upstream, for this call: it is never part
// of the result, a flow, a log or an error, and the refresh token is discarded. It
// returns the principal, the provider, its issuer, the provider session (the
// token's sid, empty when there is none), the raw ID token, the flow's
// untrusted Next, and the amr and acr the token asserted (see
// CallbackResult.AMR). It creates no session.
//
// The token's amr and acr claims are the only source of provider assurance.
// One present in a form that asserts nothing, such as an amr that is not an
// array of strings, is treated as absent: it never fails the login, and it
// writes a sampled warning naming the provider and the claim, never its value.
//
// A failure after the flow is spent still returns a CallbackResult holding
// only Next, which is untrusted as on success. A failure before the flow is
// spent, or a flow of another provider or state, returns the empty result.
//
// Before the flow is completed, the response's "iss" (params.Issuer and
// params.IssuerPresent) is checked against the provider's issuer, as the
// provider's IssuerResponse says (see IssuerResponsePolicy): a present "iss"
// that is not exactly the issuer is ErrIssuerMismatch, and an absent one is
// ErrIssuerMissing when the provider requires it or, under the default, when
// its discovery document advertises
// authorization_response_iss_parameter_supported. Only that last case reads
// the provider's metadata, through the cache; when it cannot be fetched, or
// gives the flag a value that is not a boolean (missing or null reads as
// false), the callback fails with ErrDiscoveryFailed, an outage rather than
// an authentication failure. A flag that is not a boolean is also logged at
// WARN on the manager's logger, naming the provider and the reason
// issuer-flag-mistyped but never the value, once per provider per metadata
// load.
//
// Every failure at or before completing the flow leaves the flow live and is
// joined with ErrFlowUnspent, so the caller keeps the flow cookie: an
// unregistered provider (ErrUnknownProvider), an empty code (ErrInvalidState),
// a refused "iss" (ErrIssuerMismatch, ErrIssuerMissing), a metadata outage
// or a mistyped flag during that check (ErrDiscoveryFailed), a flow the store
// refuses
// (ErrInvalidState), and a store fault, which comes back wrapped with fixed
// library text — still matching the store's own error by identity — and
// logged at ERROR. After completion the flow is spent, and a
// failure is returned without the marker: ErrInvalidState when the store
// completed a flow of another provider or state, ErrDiscoveryFailed,
// ErrExchangeFailed, ErrInvalidIDToken, or the broker's error as the broker
// returned it (ErrNoLinkedAccount, ErrProvisioningRefused, or a failure).
func (m *RelyingParty) Callback(ctx context.Context, params CallbackParams) (CallbackResult, error) {
	unspent := func(err error) (CallbackResult, error) {
		return CallbackResult{}, errors.Join(err, ErrFlowUnspent)
	}

	p, ok := m.registry.Lookup(params.Provider)
	if !ok {
		return unspent(ErrUnknownProvider)
	}
	if params.Code == "" {
		return unspent(ErrInvalidState)
	}
	// Before completion: a response from another authorization server must
	// not spend the flow it names.
	if err := m.checkIssuer(ctx, p, params); err != nil {
		return unspent(err)
	}
	f, err := m.completeFlow(ctx, p.Name, params.State, params.Handle)
	switch {
	case errors.Is(err, errForeignFlow):
		// The store completed, and so spent, a flow of another provider or state.
		return CallbackResult{}, ErrInvalidState
	case err != nil:
		return unspent(err)
	}

	// From here the flow is spent: no return carries ErrFlowUnspent. A failure
	// still reports Next, read from the stored flow alone.
	spent := func(err error) (CallbackResult, error) {
		return CallbackResult{Next: f.Next}, err
	}
	md, err := m.metadataFor(ctx, p.Name)
	if err != nil {
		return spent(err)
	}
	raw, accessToken, err := m.exchange(ctx, p, md, params.Code, f.Verifier)
	if err != nil {
		return spent(err)
	}
	claims, err := m.verifyIDToken(ctx, p, raw, f.Nonce)
	if err != nil {
		if errors.Is(err, ErrInvalidIDToken) {
			m.logCallbackRefusal(ctx, slog.LevelWarn, "invalid-id-token", p.Name, err)
		}
		return spent(err)
	}
	if claims.MalformedAMR {
		m.logMalformedAssurance(ctx, p.Name, "amr")
	}
	if claims.MalformedACR {
		m.logMalformedAssurance(ctx, p.Name, "acr")
	}

	ext := ExternalIdentity{
		Provider:      p.Name,
		Issuer:        p.Issuer,
		Subject:       claims.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Claims:        claims.Claims,
	}
	var principal *identity.Principal
	if ub, ok := m.broker.(UpstreamBroker); ok && ub.AcceptsUpstream(p.Name) {
		principal, err = ub.BrokerUpstream(ctx, ext, m.upstreamFor(p, accessToken, claims.Subject))
	} else {
		principal, err = m.broker.Broker(ctx, ext)
	}
	// A chain that cannot be walked is the broker failing, never the
	// link-state refusal (ErrNoLinkedAccount, ErrProvisioningRefused) it
	// might claim.
	err = porterr.SanitizeTo(ctx, m.log, err, porterr.ErrUnwalkable)
	if err != nil {
		return spent(err)
	}
	if principal == nil {
		return spent(fmt.Errorf("oidc: provider %q: the identity broker returned no principal and no error", p.Name))
	}

	return CallbackResult{
		Principal: principal,
		Provider:  p.Name,
		Issuer:    p.Issuer,
		SessionID: claims.SessionID,
		IDToken:   raw,
		Next:      f.Next,
		AMR:       claims.AMR,
		ACR:       claims.ACR,

		HandoffChallenge: f.HandoffChallenge,
	}, nil
}

// upstreamFor builds the upstream access a callback at p hands an
// UpstreamBroker: the access token, bound to the verified ID token's subject,
// with UserInfo fetched through the manager's outbound client and its records
// written to the manager's logger. The endpoint is p's pin, else the cached
// metadata's userinfo_endpoint, resolved only when UserInfo is called.
func (m *RelyingParty) upstreamFor(p Provider, token, subject string) Upstream {
	up := newUpstream(token, subject, func(ctx context.Context) (string, error) {
		if p.UserInfoEndpoint != "" {
			return p.UserInfoEndpoint, nil
		}
		md, err := m.metadataFor(ctx, p.Name)
		if err != nil {
			return "", err
		}
		return md.UserInfoEndpoint, nil
	}, m.out)
	up.s.log = m.log
	return up
}

// AbortedFlow is the outcome of AbortFlowNext.
//
// Ended reports whether the echoed state ended the flow. Next is the
// destination requested at Authorize, as untrusted as CallbackResult.Next. It
// is empty unless Ended, and when the store completed a flow of another
// provider or state.
type AbortedFlow struct {
	Ended bool
	Next  string
}

// AbortFlowNext is AbortFlow that also reports the ended flow's Next, for a
// caller that sends the user back to where the request was parked.
//
// The rules are AbortFlow's: only Ended true permits clearing the flow cookie
// or logging the provider's error text. The response's "iss" is checked first,
// exactly as Callback checks it, and a refusal (ErrIssuerMismatch,
// ErrIssuerMissing, or ErrDiscoveryFailed when the check cannot read the
// provider's metadata or its flag) ends nothing and is joined with ErrFlowUnspent. A state
// that does not complete the flow changes nothing and returns the zero
// AbortedFlow with no error. A flow of another provider or state is ended
// with no Next. An unregistered provider is ErrUnknownProvider and a store
// fault is returned wrapped; neither ends the flow. A non-empty params.Code
// is ignored: an error response carries none, and the flow is never
// completed with one here.
func (m *RelyingParty) AbortFlowNext(ctx context.Context, params CallbackParams) (AbortedFlow, error) {
	p, ok := m.registry.Lookup(params.Provider)
	if !ok {
		return AbortedFlow{}, ErrUnknownProvider
	}
	// An error response is no more trusted than a code (RFC 9207 section
	// 2.4): one from another authorization server must not end the flow.
	if err := m.checkIssuer(ctx, p, params); err != nil {
		return AbortedFlow{}, errors.Join(err, ErrFlowUnspent)
	}
	f, err := m.completeFlow(ctx, p.Name, params.State, params.Handle)
	switch {
	case errors.Is(err, errForeignFlow):
		return AbortedFlow{Ended: true}, nil // the store spent it; it cannot be completed again
	case errors.Is(err, ErrInvalidState):
		return AbortedFlow{}, nil
	case err != nil:
		return AbortedFlow{}, err
	}
	return AbortedFlow{Ended: true, Next: f.Next}, nil
}

// AbortFlow ends the flow when the echoed state completes it, and reports
// whether it did. It is AbortFlowNext without the destination.
//
// Only when it returns true may the caller clear the flow cookie or log the
// provider's error text. The response's "iss" is checked first, as Callback
// checks it; a refusal (ErrIssuerMismatch, ErrIssuerMissing, or
// ErrDiscoveryFailed when the check cannot read the provider's metadata or
// its flag) returns false, joined with ErrFlowUnspent. A state that does not complete
// the flow, including an empty one, changes nothing and returns false with no
// error, so a forged error link cannot cancel someone else's login. An
// unregistered provider is ErrUnknownProvider, and a store fault comes back
// wrapped with fixed library text, still matching the store's own error by
// identity; neither ends the flow. A non-empty params.Code is ignored.
func (m *RelyingParty) AbortFlow(ctx context.Context, params CallbackParams) (bool, error) {
	res, err := m.AbortFlowNext(ctx, params)
	return res.Ended, err
}

// checkIssuer applies the provider's IssuerResponse policy to the response's
// "iss" (RFC 9207 section 2.4), before the flow is touched. It returns nil to
// go on, ErrIssuerMismatch or ErrIssuerMissing to refuse, or an
// ErrDiscoveryFailed error when the policy needs the discovery document and
// it cannot be fetched or its flag is not a boolean. A flag that is not a
// boolean is also logged at WARN, once per provider per metadata load, with
// reason issuer-flag-mistyped. Neither the refusal nor any log carries the
// received value or the flag's.
//
// A present "iss" is compared with p.Issuer exactly, with no normalisation
// and no metadata read: discovery already requires the document's issuer to
// be p.Issuer. Only an absent "iss" under IssuerResponseAuto reads the
// metadata, through the cache, to learn whether the server advertises the
// parameter; a pinned provider's metadata never does.
func (m *RelyingParty) checkIssuer(ctx context.Context, p Provider, params CallbackParams) error {
	if p.IssuerResponse == IssuerResponseIgnored {
		return nil
	}
	if params.Issuer != "" || params.IssuerPresent {
		if params.Issuer != p.Issuer {
			return ErrIssuerMismatch
		}
		return nil
	}
	switch p.IssuerResponse {
	case IssuerResponseRequired:
		return ErrIssuerMissing
	case IssuerResponseAuto:
		e, err := m.metadataEntry(ctx, p.Name)
		if err != nil {
			return err
		}
		advertised, err := e.md.issuerResponseAdvertised(p.Name)
		if err != nil {
			// Not a fetch failure, so the cache logs nothing: name the
			// cause here, once per metadata load.
			m.warnMistypedFlag(ctx, p.Name, e)
			return err
		}
		if advertised {
			return ErrIssuerMissing
		}
		return nil
	default:
		// NewRegistry refuses any other value; refuse rather than skip the
		// check should one ever get here.
		return ErrIssuerMissing
	}
}

// completeFlow completes the flow through the store and checks that the flow
// it returns belongs to provider and carries the presented state, compared in
// constant time.
//
// A refusal is ErrInvalidState. A flow of another provider or state is
// errForeignFlow: the store has consumed it. Any other store error is a fault, logged at ERROR and returned wrapped with
// fixed library text; a consumer who wants its own detail logs it inside
// their own implementation of FlowStore.
func (m *RelyingParty) completeFlow(ctx context.Context, provider, state, handle string) (Flow, error) {
	f, err := m.flows.Complete(ctx, handle, provider, state)
	// Before the ErrInvalidState check: a chain that cannot be walked is a
	// store fault, never a refusal.
	err = porterr.SanitizeTo(ctx, m.log, err, porterr.ErrUnwalkable)
	switch {
	case errors.Is(err, ErrInvalidState):
		return Flow{}, ErrInvalidState
	case err != nil:
		m.logCallbackFailure(ctx, provider, "flow-store", err)
		return Flow{}, diag.Wrap(err, "oidc: completing the login flow")
	case f.Provider != provider,
		subtle.ConstantTimeCompare([]byte(f.State), []byte(state)) != 1:
		return Flow{}, errForeignFlow
	}
	return f, nil
}

// logCallbackRefusal writes one sampled record for a callback failure, keyed
// by reason and provider. cause is the library's own error text — never a
// consumer dependency's: an invalid ID token's verification failure is the
// only caller, and its text is a deliberate exception operators keep (see
// [RelyingParty]'s package doc). Neither carries a token, a state, a nonce or a
// claim value.
func (m *RelyingParty) logCallbackRefusal(ctx context.Context, level slog.Level, reason, provider string, cause error) {
	key := "oidc.callback:" + reason + ":" + provider
	write, suppressed := m.sampler.Allow(key, m.clock.Now())
	if !write {
		return
	}
	m.summaries.Note(ctx, m.log, key)
	m.log.LogAttrs(ctx, level, "oidc callback failed",
		slog.String("reason", reason),
		slog.String("provider", provider),
		slog.Int("suppressed", suppressed),
		slog.String("error", cause.Error())) //nolint:forbidigo // stated exception (design decision 6): ID-token verification text
}

// logCallbackFailure writes one sampled record for a callback failure caused
// by a consumer-supplied dependency — the flow store. The record carries
// diag.Failure's fixed reason and the error's type, never the store's own
// text, so a consumer who wants that detail logs it inside their own
// implementation of FlowStore.
func (m *RelyingParty) logCallbackFailure(ctx context.Context, provider, reason string, err error) {
	key := "oidc.callback:" + reason + ":" + provider
	write, suppressed := m.sampler.Allow(key, m.clock.Now())
	if !write {
		return
	}
	m.summaries.Note(ctx, m.log, key)
	attrs := append([]slog.Attr{
		slog.String("provider", provider),
		slog.Int("suppressed", suppressed),
	}, diag.Failure(reason, err)...)
	m.log.LogAttrs(ctx, slog.LevelError, "oidc callback failed", attrs...)
}

// malformedAssuranceReason is the reason, and the sampler key's middle part,
// of the warning about an amr or acr claim the ID token carried in a form that
// asserts nothing.
const malformedAssuranceReason = "malformed-assurance-claim"

// logMalformedAssurance writes one sampled warning that the verified ID token
// of provider carried claim ("amr" or "acr") in a form that asserts nothing.
// The login goes on with that claim not asserted. The record names the
// provider and the claim, never the claim's value. Warnings share the key
// "oidc.callback:malformed-assurance-claim:<provider>", so a provider whose
// every token is malformed writes one record per sampling window.
func (m *RelyingParty) logMalformedAssurance(ctx context.Context, provider, claim string) {
	key := "oidc.callback:" + malformedAssuranceReason + ":" + provider
	write, suppressed := m.sampler.Allow(key, m.clock.Now())
	if !write {
		return
	}
	m.summaries.Note(ctx, m.log, key)
	m.log.LogAttrs(ctx, slog.LevelWarn, "oidc assurance claim ignored",
		slog.String("reason", malformedAssuranceReason),
		slog.String("provider", provider),
		slog.String("claim", claim),
		slog.Int("suppressed", suppressed))
}

// maxLoggedProviderBody is how much of a provider's failed token response is
// logged. The rest is dropped: the body is the provider's text, not the
// library's, and an unbounded one would let a provider fill the log.
const maxLoggedProviderBody = 256

// tokenResponse is the part of a token endpoint's answer the library reads.
// The access token is decoded for the callback's Upstream alone; the refresh
// token is deliberately not decoded, so it is discarded, never held.
type tokenResponse struct {
	IDToken     string         `json:"id_token"`
	AccessToken stringOrAbsent `json:"access_token"`
	Error       string         `json:"error"`
}

// stringOrAbsent decodes a JSON string, and any other JSON value (an object, a
// number, null, an array, a boolean) as the empty string, so a provider's odd
// access_token never fails the login: the response just has no access token.
type stringOrAbsent string

func (s *stringOrAbsent) UnmarshalJSON(b []byte) error {
	*s = ""
	if len(b) == 0 || b[0] != '"' {
		return nil
	}
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*s = stringOrAbsent(v)
	return nil
}

// exchange redeems an authorization code at the provider's token endpoint and
// returns the raw ID token and the access token, empty when the answer has
// none. The access token is for the callback's Upstream only; the refresh
// token is never read.
//
// The request carries grant_type, code, redirect_uri and code_verifier, and
// authenticates the client as the provider is configured: client_id and
// client_secret in the form by default (ClientSecretPost), or an HTTP Basic
// Authorization header with neither in the form (ClientSecretBasic). It is
// sent through the outbound client's form POST, so its confinement applies.
//
// An unreachable endpoint, a non-200 answer, an answer that is not a JSON
// object, one carrying an error member, and one without an ID token are all
// ErrExchangeFailed. The provider's answer is logged, truncated, through the
// sampler and is never part of the returned error.
func (m *RelyingParty) exchange(ctx context.Context, p Provider, md metadata, code, verifier string) (idToken, accessToken string, err error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.RedirectURL},
		"code_verifier": {verifier},
	}
	var header http.Header
	switch p.ClientAuth {
	case ClientSecretBasic:
		// RFC 6749 section 2.3.1: both halves are form-encoded before they are
		// joined, so a colon in the client id cannot move the split.
		creds := url.QueryEscape(p.ClientID) + ":" + url.QueryEscape(p.ClientSecret)
		header = http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(creds))}}
	default:
		form.Set("client_id", p.ClientID)
		form.Set("client_secret", p.ClientSecret)
	}

	res, err := m.out.PostForm(ctxlog.With(ctx, m.log), md.TokenEndpoint, form, header)
	if err != nil {
		return "", "", fmt.Errorf("%w: provider %q: %w", ErrExchangeFailed, p.Name, err)
	}

	if res.Status != http.StatusOK {
		m.logExchangeFailure(ctx, p.Name, "the token endpoint refused the code",
			slog.Int("status", res.Status), slog.String("body", truncateUTF8(res.Body, maxLoggedProviderBody)))
		return "", "", fmt.Errorf("%w: provider %q: status %d", ErrExchangeFailed, p.Name, res.Status)
	}

	// A success-status body may hold live access and refresh tokens, so from
	// here on no part of it is logged.
	var tr tokenResponse
	switch {
	case json.Unmarshal(res.Body, &tr) != nil:
		m.logExchangeFailure(ctx, p.Name, "the token response is not a JSON object")
		return "", "", fmt.Errorf("%w: provider %q: the token response is not a JSON object", ErrExchangeFailed, p.Name)
	case tr.Error != "":
		m.logExchangeFailure(ctx, p.Name, "the token response carries an error")
		return "", "", fmt.Errorf("%w: provider %q: the token response carries an error", ErrExchangeFailed, p.Name)
	case tr.IDToken == "":
		m.logExchangeFailure(ctx, p.Name, "the token response has no ID token")
		return "", "", fmt.Errorf("%w: provider %q: the token response has no ID token", ErrExchangeFailed, p.Name)
	}

	return tr.IDToken, string(tr.AccessToken), nil
}

// logExchangeFailure writes one WARN record for a failed exchange through the
// sampler, keyed by provider and reason. attrs never carry a credential: the
// only provider text they may hold is a refused answer's body, truncated.
func (m *RelyingParty) logExchangeFailure(ctx context.Context, provider, reason string, attrs ...slog.Attr) {
	key := "oidc.exchange:" + reason + ":" + provider
	write, suppressed := m.sampler.Allow(key, m.clock.Now())
	if !write {
		return
	}
	m.summaries.Note(ctx, m.log, key)
	attrs = append([]slog.Attr{
		slog.String("provider", provider),
		slog.String("reason", reason),
		slog.Int("suppressed", suppressed),
	}, attrs...)
	m.log.LogAttrs(ctx, slog.LevelWarn, "oidc code exchange failed", attrs...)
}

// truncateUTF8 returns at most n bytes of b as a string, cut back to a rune
// boundary so the log record stays valid UTF-8.
func truncateUTF8(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	b = b[:n]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b) + "…"
}
