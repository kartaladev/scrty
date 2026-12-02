package oidcprovider

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"time"

	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/oplineage"
	"github.com/kartaladev/scrty/outbound"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token/onetime"
)

// AudienceRule selects which audience a client assertion may name.
type AudienceRule uint8

const (
	// AudienceIssuerOnly accepts the provider's issuer identifier as the sole
	// audience. It is the default.
	AudienceIssuerOnly AudienceRule = iota

	// AudienceIssuerOrTokenEndpoint also accepts the token endpoint URL, the issuer
	// followed by /oauth2/token (or the URL WithAssertionTokenEndpoint names), for
	// clients built to OIDC Core's older recommendation. It accepts the ambiguity CVE-2025-27370 describes.
	AudienceIssuerOrTokenEndpoint
)

// RequestBounds limits the size in bytes of authorization parameters, which
// anyone can park, and which are stored and reflected in redirects. A zero field
// keeps its default, and a negative one fails construction. Every other parameter the
// provider reads is held to a fixed 4 KiB, and at most 10 resource values are read.
type RequestBounds struct {
	// State bounds state. The default is 2048.
	State int
	// Nonce bounds nonce. The default is 2048.
	Nonce int
	// LoginHint bounds login_hint. The default is 2048.
	LoginHint int
	// Resource bounds each resource. The default is 2048.
	Resource int
	// Scope bounds scope. The default is 4096.
	Scope int
	// IDTokenHint bounds id_token_hint, a signed token that grows with the claims its
	// issuer adds. The default is 8192, a proposed value that has not been measured
	// against real claim sets; widen it if a genuine hint is refused.
	IDTokenHint int
}

type config struct {
	loopbackHTTPIssuer bool
	// device is set by WithDeviceAuthorization, and nil leaves the device grant off.
	device             *deviceConfig
	browserSessions    bool
	logoutConfirmation bool
	// dpopEnabled says the chain verifies DPoP proofs, so a request's dpop_jkt can be honoured.
	dpopEnabled     bool
	bounds          RequestBounds
	pendingLifetime time.Duration
	// expiredGrace is how long past its expiry a parked request is still answered, with
	// access_denied, rather than refused as an unknown handle. Zero answers none.
	expiredGrace time.Duration
	// pendingCeiling is the number of live parked requests at which a new one is refused, and
	// zero sets none.
	pendingCeiling    int
	pendingCeilingSet bool
	// revokeRefusesJWT answers a revocation of the caller's own valid JWT access token with
	// unsupported_token_type, rather than success with nothing revoked.
	revokeRefusesJWT  bool
	codeLifetime      time.Duration
	assertionAudience AudienceRule
	// assertionTokenEndpoint is the audience URL AudienceIssuerOrTokenEndpoint accepts.
	// New fills it in from the issuer when the option is not given.
	assertionTokenEndpoint    string
	assertionTokenEndpointSet bool
	assertionMax              time.Duration
	keysRefetchCooldown       time.Duration
	keysTTL                   time.Duration
	assertionIDs              AssertionIDStore
	assertionIDsSet           bool
	pendingRequests           PendingRequestStore
	pendingRequestsSet        bool
	codes                     CodeStore
	codesSet                  bool
	consents                  ConsentStore
	consentsSet               bool
	grants                    GrantStore
	grantsSet                 bool
	codeTokens                onetime.Store
	codeTokensSet             bool
	accessTokens              AccessTokenStore
	accessTokensSet           bool
	browserStore              BrowserSessionStore
	browserStoreSet           bool
	lineage                   RefreshTokenStore
	lineageSet                bool
	// successorKey is what a refresh token's successor is derived under, behind a pointer so that
	// a provider printed prints no key. It is nil only with a window of zero, which reads no key.
	successorKey    *successorKey
	successorKeySet bool
	// successorWindow is how long after its rotation a token presented again is answered the same
	// successor, and zero means never.
	successorWindow time.Duration
	outbound        *outbound.Client
	outboundSet     bool
	claimSource     ClaimSource
	claimSourceSet  bool
	// logoutNotices watches the clients of each ended sign-in leave for delivery, and nothing but a test
	// sets it.
	logoutNotices     func(context.Context, []ClientToNotify)
	logoutDelivery    LogoutDelivery
	logoutDeliverySet bool
	logoutOutbound    []outbound.Option
	logoutOutboundSet bool
	// privateDestinations turns off the destination policy on the provider's own outbound clients, and
	// the check that a consumer's carries one.
	privateDestinations bool
	logoutWorkers       int
	logoutQueue         int
	logoutTimeout       time.Duration
	// logoutFailed is told each failed delivery, once its log line has been written, and nothing but a test
	// sets it.
	logoutFailed func(context.Context, logoutFailure)
	// events is the provider's own security-event sink, which a chain's delivery replaces on a request
	// the chain reports for.
	events eventsink.Own
	clock  clock.Clock
	logger *slog.Logger
	random io.Reader
	// ids names the records the provider creates. validate builds it, over the clock and
	// randomness the options gave, unless the consumer gave a generator in idsGiven.
	ids      id.Generator
	idsGiven id.Generator
	idsSet   bool
}

// The defaults New applies and the bounds it enforces, each named on its option.
const (
	defaultPendingLifetime     = 10 * time.Minute
	maxPendingLifetime         = 30 * time.Minute
	defaultPendingRequestGrace = 10 * time.Minute
	maxPendingRequestGrace     = 30 * time.Minute
	defaultCodeLifetime        = 60 * time.Second
	maxCodeLifetime            = 10 * time.Minute
	defaultAssertionMax        = 5 * time.Minute
	maxAssertionMax            = time.Hour
	defaultKeysRefetchCooldown = 30 * time.Second
	defaultKeysTTL             = 15 * time.Minute
	defaultParamBound          = 2048
	defaultScopeBound          = 4096
	defaultIDTokenHintBound    = 8192
)

func defaultConfig() config {
	return config{
		browserSessions:     true,
		pendingLifetime:     defaultPendingLifetime,
		expiredGrace:        defaultPendingRequestGrace,
		codeLifetime:        defaultCodeLifetime,
		assertionAudience:   AudienceIssuerOnly,
		assertionMax:        defaultAssertionMax,
		keysRefetchCooldown: defaultKeysRefetchCooldown,
		keysTTL:             defaultKeysTTL,
		successorWindow:     defaultSuccessorWindow,
		logoutWorkers:       defaultLogoutWorkers,
		logoutQueue:         defaultLogoutQueue,
		logoutTimeout:       defaultLogoutTimeout,
		clock:               clock.System(),
		logger:              ctxlog.Routing(),
		random:              rand.Reader,
	}
}

// validate refuses a setting that cannot work, and fills in the bounds left at
// zero.
func (c *config) validate() error {
	if err := checkBound("WithPendingRequestLifetime", c.pendingLifetime, maxPendingLifetime); err != nil {
		return err
	}
	if c.expiredGrace < 0 || c.expiredGrace > maxPendingRequestGrace {
		return fmt.Errorf("%w: WithPendingRequestGrace: must be between 0 and %s, got %s", ErrConfig, maxPendingRequestGrace, c.expiredGrace)
	}
	if err := checkBound("WithCodeLifetime", c.codeLifetime, maxCodeLifetime); err != nil {
		return err
	}
	if err := checkBound("WithClientAssertionMaxLifetime", c.assertionMax, maxAssertionMax); err != nil {
		return err
	}
	if c.assertionAudience > AudienceIssuerOrTokenEndpoint {
		return fmt.Errorf("%w: WithClientAssertionAudience: unknown rule %d", ErrConfig, c.assertionAudience)
	}
	if c.assertionTokenEndpointSet && c.assertionAudience != AudienceIssuerOrTokenEndpoint {
		return fmt.Errorf("%w: WithAssertionTokenEndpoint: has no meaning unless WithClientAssertionAudience(AudienceIssuerOrTokenEndpoint) is given", ErrConfig)
	}
	if c.keysRefetchCooldown <= 0 {
		return fmt.Errorf("%w: WithClientKeysRefetchCooldown: must be positive", ErrConfig)
	}
	if c.keysTTL <= 0 {
		return fmt.Errorf("%w: WithClientKeysTTL: must be positive", ErrConfig)
	}
	if c.assertionIDsSet && nilcheck.IsNil(c.assertionIDs) {
		return fmt.Errorf("%w: WithAssertionIDStore: must not be nil", ErrConfig)
	}
	if c.pendingRequestsSet && nilcheck.IsNil(c.pendingRequests) {
		return fmt.Errorf("%w: WithPendingRequestStore: must not be nil", ErrConfig)
	}
	if err := c.validateCeiling(); err != nil {
		return err
	}
	if c.codesSet && nilcheck.IsNil(c.codes) {
		return fmt.Errorf("%w: WithCodeStore: must not be nil", ErrConfig)
	}
	if c.consentsSet && nilcheck.IsNil(c.consents) {
		return fmt.Errorf("%w: WithConsentStore: must not be nil", ErrConfig)
	}
	if c.grantsSet && nilcheck.IsNil(c.grants) {
		return fmt.Errorf("%w: WithGrantStore: must not be nil", ErrConfig)
	}
	if c.codeTokensSet && nilcheck.IsNil(c.codeTokens) {
		return fmt.Errorf("%w: WithCodeTokenStore: must not be nil", ErrConfig)
	}
	if c.accessTokensSet && nilcheck.IsNil(c.accessTokens) {
		return fmt.Errorf("%w: WithAccessTokenStore: must not be nil", ErrConfig)
	}
	if c.browserStoreSet && nilcheck.IsNil(c.browserStore) {
		return fmt.Errorf("%w: WithBrowserSessionStore: must not be nil", ErrConfig)
	}
	if c.browserStoreSet && !c.browserSessions {
		return fmt.Errorf("%w: WithBrowserSessionStore: has no meaning under WithoutBrowserSessions", ErrConfig)
	}
	if c.lineageSet && oplineage.Sessions(c.lineage) == nil {
		return fmt.Errorf("%w: WithRefreshTokenStore: must be built by a scrty store adapter, and not be the zero value", ErrConfig)
	}
	if c.successorKeySet && len(c.successorKey.key) < minSuccessorKeyBytes {
		return fmt.Errorf("%w: WithRefreshSuccessorKey: must be at least %d bytes", ErrConfig, minSuccessorKeyBytes)
	}
	if c.successorWindow < 0 || c.successorWindow > session.MaxRenewalGrace {
		return fmt.Errorf("%w: WithRefreshSuccessorWindow: must be between 0 and %s", ErrConfig, session.MaxRenewalGrace)
	}
	if c.lineageSet && !c.successorKeySet && c.successorWindow != 0 {
		return fmt.Errorf("%w: WithRefreshTokenStore: a durable store outlives a drawn key, as a restart or another replica derives a different successor: give WithRefreshSuccessorKey the same key on every replica, or WithRefreshSuccessorWindow(0) to derive none", ErrConfig)
	}
	if c.successorKeySet && c.successorWindow == 0 {
		return fmt.Errorf("%w: WithRefreshSuccessorKey: has no meaning under WithRefreshSuccessorWindow(0), which derives nothing", ErrConfig)
	}
	if c.outboundSet && c.outbound == nil {
		return fmt.Errorf("%w: WithOutbound: must not be nil", ErrConfig)
	}
	if c.outboundSet && !c.privateDestinations && !c.outbound.HasDialPolicy() {
		return fmt.Errorf("%w: WithOutbound: the client must judge the addresses it connects to (outbound.WithDialPolicy), or WithPrivateClientDestinations must allow any", ErrConfig)
	}
	if err := c.validateLogoutDelivery(); err != nil {
		return err
	}
	if c.claimSourceSet && nilcheck.IsNil(c.claimSource) {
		return fmt.Errorf("%w: WithClaimSource: must not be nil", ErrConfig)
	}
	if err := c.events.Err("WithSecurityEvents"); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if nilcheck.IsNil(c.clock) {
		return fmt.Errorf("%w: WithClock: must not be nil", ErrConfig)
	}
	if nilcheck.IsNil(c.logger) {
		return fmt.Errorf("%w: WithLogger: must not be nil", ErrConfig)
	}
	if c.idsSet && nilcheck.IsNil(c.idsGiven) {
		return fmt.Errorf("%w: WithIDGenerator: must not be nil", ErrConfig)
	}
	if nilcheck.IsNil(c.random) {
		return fmt.Errorf("%w: WithRandom: must not be nil", ErrConfig)
	}
	c.ids = id.NewV7Generator(id.WithClock(c.clock), id.WithRandom(c.random))
	if c.idsSet {
		c.ids = c.idsGiven
	}
	if err := c.drawSuccessorKey(); err != nil {
		return err
	}

	return c.bounds.resolve()
}

// validateCeiling refuses a ceiling that is not positive. It runs after the store is known not to
// be nil.
func (c *config) validateCeiling() error {
	if !c.pendingCeilingSet {
		return nil
	}
	if c.pendingCeiling <= 0 {
		return fmt.Errorf("%w: WithPendingRequestLimit: must be positive, got %d", ErrConfig, c.pendingCeiling)
	}

	return nil
}

// destinationPolicy is the option that keeps the provider's own outbound clients to public addresses, and
// nothing under WithPrivateClientDestinations.
func (c *config) destinationPolicy() []outbound.Option {
	if c.privateDestinations {
		return nil
	}

	return []outbound.Option{outbound.WithDialPolicy(outbound.PublicDestinationsOnly())}
}

func (c *config) validateLogoutDelivery() error {
	if c.logoutDeliverySet && nilcheck.IsNil(c.logoutDelivery) {
		return fmt.Errorf("%w: WithLogoutDelivery: must not be nil", ErrConfig)
	}
	if c.logoutDeliverySet && c.logoutOutboundSet {
		return fmt.Errorf("%w: WithLogoutOutbound: has no meaning beside WithLogoutDelivery, which posts nothing through it", ErrConfig)
	}
	if c.logoutWorkers <= 0 || c.logoutQueue <= 0 {
		return fmt.Errorf("%w: WithLogoutDeliveryPool: workers and queue must be positive, got %d and %d", ErrConfig, c.logoutWorkers, c.logoutQueue)
	}
	if c.logoutTimeout <= 0 {
		return fmt.Errorf("%w: WithLogoutDeliveryTimeout: must be positive, got %s", ErrConfig, c.logoutTimeout)
	}

	return nil
}

func checkBound(option string, d, limit time.Duration) error {
	if d <= 0 || d > limit {
		return fmt.Errorf("%w: %s: must be positive and at most %s, got %s", ErrConfig, option, limit, d)
	}

	return nil
}

// resolve fills in the fields left at zero, and refuses a negative one.
func (b *RequestBounds) resolve() error {
	fields := []struct {
		value *int
		def   int
	}{
		{&b.State, defaultParamBound},
		{&b.Nonce, defaultParamBound},
		{&b.LoginHint, defaultParamBound},
		{&b.Resource, defaultParamBound},
		{&b.Scope, defaultScopeBound},
		{&b.IDTokenHint, defaultIDTokenHintBound},
	}
	for _, f := range fields {
		switch {
		case *f.value < 0:
			return fmt.Errorf("%w: WithRequestBounds: a bound must not be negative", ErrConfig)
		case *f.value == 0:
			*f.value = f.def
		}
	}

	return nil
}

// Option customises New. A nil option is skipped, so a consumer may build the
// slice conditionally.
type Option func(*config)

// WithLoopbackHTTPIssuer permits an http issuer on a loopback host, for local
// development. The default requires https, and no non-loopback host is ever
// accepted over http. It is not for production: a plain http issuer sends tokens
// and credentials in the clear, and the OpenID conformance Config plan refuses
// one, so a provider using this option cannot be certified.
func WithLoopbackHTTPIssuer() Option {
	return func(c *config) { c.loopbackHTTPIssuer = true }
}

// WithoutBrowserSessions turns off the provider's browser session, which is on
// by default. Every request then shows the login page, prompt=none always
// answers login_required, and every logout asks. This fails the Basic OP plan.
func WithoutBrowserSessions() Option {
	return func(c *config) { c.browserSessions = false }
}

// WithLogoutConfirmation asks the user at every logout. The default skips the
// question when a valid hint names the browser's own sign-in.
func WithLogoutConfirmation() Option {
	return func(c *config) { c.logoutConfirmation = true }
}

// WithDPoP states that the chain verifies DPoP proofs (httpsec.EnableDPoP), so an
// authorization request may name a dpop_jkt. The default is off, and such a request is
// answered invalid_request, because ignoring the parameter would leave a client holding an
// unbound code it believes is bound.
func WithDPoP() Option {
	return func(c *config) { c.dpopEnabled = true }
}

// WithRequestBounds replaces the default parameter bounds. See RequestBounds.
func WithRequestBounds(bounds RequestBounds) Option {
	return func(c *config) { c.bounds = bounds }
}

// WithPendingRequestLifetime replaces how long a parked authorization request
// lives. The default is 10 minutes, and the value must be positive and at most
// 30 minutes.
func WithPendingRequestLifetime(lifetime time.Duration) Option {
	return func(c *config) { c.pendingLifetime = lifetime }
}

// WithPendingRequestGrace replaces how long past its expiry a parked request is still answered
// at its redirect URI, with access_denied, rather than refused as an unknown handle. The default
// is 10 minutes. The value must be between 0 and 30 minutes, or New fails matching ErrConfig;
// zero answers no expired request.
//
// The window is [ExpiresAt, ExpiresAt+grace). Resume and EndPending answer within it;
// PendingRequest never shows an expired request. ExpiryTasks keeps a request until the window
// has passed.
func WithPendingRequestGrace(grace time.Duration) Option {
	return func(c *config) { c.expiredGrace = grace }
}

// WithPendingRequestLimit caps the live parked requests at limit, which must be positive or New
// fails matching ErrConfig. The default is no limit.
//
// At limit or more live requests, Authorize answers a new one at its redirect URI with
// temporarily_unavailable and parks nothing; a count that fails is answered with server_error.
// Device and logout requests are counted but never refused. The limit protects the store, not
// availability: a flood that reaches it refuses genuine users too. Count and insert are not
// atomic, so concurrent parks can overshoot limit.
//
// The limit trusts the pending-request store's CountLive.
func WithPendingRequestLimit(limit int) Option {
	return func(c *config) { c.pendingCeiling, c.pendingCeilingSet = limit, true }
}

// WithStrictRevocation answers the revocation of the calling client's own valid JWT access token
// with 400 and unsupported_token_type (RFC 7009 section 2.2.1). The default answers success with
// nothing revoked, which reads no key.
//
// Valid means what VerifyAccessToken accepts, which costs a key and a grant read. Anything else
// is answered success as by default. A key source or grant store that fails fails matching
// ErrDependency.
func WithStrictRevocation() Option {
	return func(c *config) { c.revokeRefusesJWT = true }
}

// WithCodeLifetime replaces how long an authorization code lives. The default is
// 60 seconds, and the value must be positive and at most 10 minutes.
func WithCodeLifetime(lifetime time.Duration) Option {
	return func(c *config) { c.codeLifetime = lifetime }
}

// WithClientAssertionAudience replaces the assertion audience rule. The default
// is AudienceIssuerOnly. An unknown rule fails construction. Under every rule an
// assertion names one audience.
func WithClientAssertionAudience(rule AudienceRule) Option {
	return func(c *config) { c.assertionAudience = rule }
}

// WithClientAssertionMaxLifetime replaces how far ahead an assertion's exp may
// lie. The default is 5 minutes, and the value must be positive and at most 1
// hour.
func WithClientAssertionMaxLifetime(lifetime time.Duration) Option {
	return func(c *config) { c.assertionMax = lifetime }
}

// WithClientKeysRefetchCooldown replaces how often an unknown kid may refetch a
// client's jwks_uri, and how long a failed fetch is answered before it is tried again.
// The default is 30 seconds, and the value must be positive.
func WithClientKeysRefetchCooldown(cooldown time.Duration) Option {
	return func(c *config) { c.keysRefetchCooldown = cooldown }
}

// WithOutbound replaces the client that fetches clients' key sets, and so what confines
// those fetches. The default is outbound.New with the built-in destination policy
// (outbound.PublicDestinationsOnly) and outbound's other defaults: https only, redirects staying on
// the origin, and the time and size bounds it names. It must not be nil, and must carry a dial policy
// (outbound.WithDialPolicy), so that a client's registration cannot point the provider at its own
// network: a client without one fails construction, unless WithPrivateClientDestinations is given.
//
// It also posts logout tokens, so that they stay inside what it confines, unless WithLogoutOutbound
// gives delivery a client of its own. A logout token follows no redirect whatever this client's cap is, as
// a copy of it carries the POST. The limit: its own time bound still applies, so a WithLogoutDeliveryTimeout
// longer than that ends a post under the reason "post" and not "timeout".
func WithOutbound(client *outbound.Client) Option {
	return func(c *config) { c.outbound, c.outboundSet = client, true }
}

// WithClaimSource replaces where UserInfo reads a user's claims. The default reads the user just
// loaded from Deps.Users, releasing name and preferred_username for the scope profile, and for the
// scope email a username that is exactly an email address (mail.ParseAddress accepts it and returns
// it unchanged, so a display form such as "Ada <ada@example.com>" does not count) as email, with
// email_verified always false, because a username proves nothing about who controls that address.
// The address is never used to look up a user. A consumer with a verified email, phone, address or
// claims of its own supplies them here, and its values, email_verified true included, are answered
// unchanged. See ClaimSource. It must not be nil.
func WithClaimSource(source ClaimSource) Option {
	return func(c *config) { c.claimSource, c.claimSourceSet = source, true }
}

// WithLogoutDelivery replaces how a logout token reaches a client, such as with a queue that retries.
// The default posts it to the client's BackChannelLogoutURI as a form, once, through a client that
// follows no redirect, and counts 200 and 204 as success. A consumer's delivery still runs on the
// provider's pool and within its bound. It must not be nil, and given with WithLogoutOutbound, which it
// would not use, it fails construction. It is the consumer's code, so the provider's destination policy
// does not apply to it: a delivery that must not reach private addresses guards its own connections.
func WithLogoutDelivery(delivery LogoutDelivery) Option {
	return func(c *config) { c.logoutDelivery, c.logoutDeliverySet = delivery, true }
}

// WithLogoutOutbound confines the default delivery, with the options of the outbound client it builds
// for itself: a transport (outbound.WithHTTPClient), the origins it may reach, a response bound. The
// default is outbound.New with a transport keeping no connection and following no proxy, a time bound past
// the delivery's, and the built-in destination policy (outbound.PublicDestinationsOnly), and with
// WithOutbound given, that client instead. The policy is applied before these options, so a transport given
// here is guarded too, and one that cannot be (a proxy, a dial function of its own, as httptest's
// Server.Client sets, or a RoundTripper that is no *http.Transport) fails construction; an
// outbound.WithDialPolicy given here replaces the built-in policy. WithPrivateClientDestinations leaves the
// policy out, and these options apply as given. A follow-no-redirect cap is applied last, so
// outbound.WithMaxRedirects given here cannot bring redirects back. Options the outbound client refuses fail
// construction.
func WithLogoutOutbound(opts ...outbound.Option) Option {
	return func(c *config) { c.logoutOutbound, c.logoutOutboundSet = opts, true }
}

// WithPrivateClientDestinations lets the provider connect to any address a client's registration names,
// for deployments whose relying parties live on an internal network. The default it replaces: the key-set
// fetches and the default logout delivery connect only to globally reachable addresses
// (outbound.PublicDestinationsOnly), so a Client.JWKSURI or Client.BackChannelLogoutURI that resolves to a
// loopback, private, link-local or cloud-metadata address is refused at connect time, and a client given
// by WithOutbound must carry a dial policy, and a transport given by WithLogoutOutbound must be one the policy
// can guard.
//
// With it, neither client is given the policy, and neither consumer client is checked for one. What it
// gives up: whoever can register a client, or change one, can make the provider send requests into the
// network it runs in. Where the relying parties can be listed, prefer keeping the policy and confining the
// clients with outbound.WithAllowedOrigins, or a consumer outbound.WithDialPolicy that allows only the
// internal addresses they live at.
//
// The provider's own clients never follow proxy environment variables, with or without it. A consumer who
// needs a proxy passes its own client to WithOutbound, which this option accepts without a dial policy.
func WithPrivateClientDestinations() Option {
	return func(c *config) { c.privateDestinations = true }
}

// WithLogoutDeliveryPool replaces how many deliveries run at once and how many may wait. The defaults
// are 8 and 1024, and both must be positive. A delivery finding the queue full is dropped, logged and
// reported as failed, and its logout is unaffected. A client that registered no URI takes a place too,
// because what a client registered is read only when it is told.
func WithLogoutDeliveryPool(workers, queue int) Option {
	return func(c *config) { c.logoutWorkers, c.logoutQueue = workers, queue }
}

// WithLogoutDeliveryTimeout replaces the bound on one delivery, reading the client and signing the token
// included. The default is 5 seconds, and it must be positive. At the bound the delivery is reported as
// failed, and its worker takes the next. A consumer's call ignoring its context keeps a goroutine until
// it returns, with at most twice the workers' calls left behind: with that many, a delivery fails at
// once, reported as busy, rather than start another. A post through a client given by WithOutbound is also
// held to that client's own time bound.
func WithLogoutDeliveryTimeout(timeout time.Duration) Option {
	return func(c *config) { c.logoutTimeout = timeout }
}

// WithClock replaces the time source. The default is clock.System(), and it must
// not be nil.
func WithClock(clk clock.Clock) Option {
	return func(c *config) { c.clock = clk }
}

// WithIDGenerator replaces the generator that names the records the provider creates: pending
// requests, grant families, access-token records and the tokens' identifiers. The default is
// id.NewV7Generator over the provider's clock and randomness, and the generator must not be
// nil. The identifiers it generates must be non-zero and unique. Identifiers are not secrets,
// and the provider never relies on one to be unguessable.
func WithIDGenerator(ids id.Generator) Option {
	return func(c *config) { c.idsGiven = ids; c.idsSet = true }
}

// WithLogger replaces the logger. The default is the logger of the chain handling the request,
// else slog.Default() when the record is written. A nil logger, typed nil included, fails
// construction with ErrConfig. With a logger given, the provider's records, and those of the token issuing,
// verification and outbound calls it makes on a request, go to it rather than to the chain's.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) { c.logger = logger }
}

// WithRandom replaces the source of random bytes. The default is crypto/rand's
// Reader, and it must not be nil.
func WithRandom(src io.Reader) Option {
	return func(c *config) { c.random = src }
}

// WithRefreshSuccessorKey sets the key a rotated refresh token's successor is derived under, as
// HMAC-SHA256(key, family, presented secret), so that a token presented again inside the
// same-successor window (WithRefreshSuccessorWindow) is answered the one successor it already has,
// with no write. Two tabs presenting one token at once therefore both hold a live token. It must be
// at least 32 bytes, or New fails with an error matching ErrConfig, and it is copied. It is a secret:
// under it, a successor can only be had by presenting the token to the provider, and its holder can
// compute the live head from any past token, offline, with nothing fired. It serves this purpose
// alone: do not reuse another secret of the application's for it, or use it for anything else.
//
// The default is 32 random bytes drawn once in New from the provider's random source (WithRandom),
// which needs no configuration and fits a provider alone over its default stores, which end with the
// process as that key does. A source that cannot supply them fails New with an error matching ErrConfig.
// Given WithRefreshTokenStore, whose records outlive a restart and which replicas share, no default is
// drawn and the key is required: New fails with an error matching ErrConfig unless every replica is given
// the same key, or WithRefreshSuccessorWindow(0). With a window of zero, no successor is derived and no
// default drawn, so a key given together with WithRefreshSuccessorWindow(0) is a contradiction: New fails
// with an error matching ErrConfig, whichever option comes first.
//
// The limit: with no shared key, or after the key changes, a provider derives a different successor,
// finds no match, and rotates the token again: the client receives tokens with the grant live, under a
// successor drawn at random, and the successor issued before is knocked out, so a holder presenting it
// next reads as reuse. Replicas given different keys are not told apart, as a provider cannot know what
// another holds.
func WithRefreshSuccessorKey(key []byte) Option {
	return func(c *config) {
		c.successorKey, c.successorKeySet = &successorKey{key: slices.Clone(key)}, true
	}
}

// WithAssertionIDStore replaces where accepted client assertion identifiers are
// recorded. The default is a MemoryAssertionIDStore of the provider's own, which forgets
// what has expired by the provider's clock on a write, at most once per minute. It is
// lost with the process and not shared between instances, so a deployment of more than
// one instance needs a shared store to refuse a replay across them. A store given here is
// the consumer's to sweep, through DeleteExpired. It must not be nil.
func WithAssertionIDStore(store AssertionIDStore) Option {
	return func(c *config) { c.assertionIDs, c.assertionIDsSet = store, true }
}

// WithClientKeysTTL replaces how long a key set fetched from a client's jwks_uri is
// used before it is fetched again, which bounds how long a key the client has
// withdrawn keeps authenticating it. The default is 15 minutes, and the value must be
// positive.
func WithClientKeysTTL(ttl time.Duration) Option {
	return func(c *config) { c.keysTTL = ttl }
}

// WithAssertionTokenEndpoint replaces the token endpoint URL that
// AudienceIssuerOrTokenEndpoint accepts as an assertion's audience. The default is the
// issuer followed by /oauth2/token, which holds only while the chain serves the token
// endpoint there; a chain that moves it must say so here, or its clients' assertions
// are refused. The chain checks the two agree: httpsec.EnableOIDCProvider compares
// AssertionTokenEndpoint with the path it serves.
//
// The value must be an absolute URL on the issuer's origin with no query, fragment or
// user information, and it is meaningful only under AudienceIssuerOrTokenEndpoint.
// Given under the default issuer-only rule, it fails construction rather than being
// ignored.
func WithAssertionTokenEndpoint(url string) Option {
	return func(c *config) { c.assertionTokenEndpoint, c.assertionTokenEndpointSet = url, true }
}

// WithPendingRequestStore replaces where parked requests are kept. The default is a
// MemoryPendingRequestStore, which is lost with the process and not shared between
// instances. It must not be nil.
func WithPendingRequestStore(store PendingRequestStore) Option {
	return func(c *config) { c.pendingRequests, c.pendingRequestsSet = store, true }
}

// WithCodeStore replaces where code records are kept. The default is a MemoryCodeStore,
// which is lost with the process and not shared between instances, and which keeps a code
// until a minute past its expiry. It must not be nil.
// New gives it to the grant store through GrantStore.UseCodes.
//
// A valid replay's detection and an end's reach to an exchange in flight need a code kept
// until a minute past its expiry. A store, or a consumer sweeping it through DeleteExpired
// sooner, gives that up. To retain longer, WithCodeTokenStore's store must retain as long too.
func WithCodeStore(store CodeStore) Option {
	return func(c *config) { c.codes, c.codesSet = store, true }
}

// WithConsentStore replaces where consents are kept. The default is a
// MemoryConsentStore, which is lost with the process and not shared between instances.
// It must not be nil.
func WithConsentStore(store ConsentStore) Option {
	return func(c *config) { c.consents, c.consentsSet = store, true }
}

// WithGrantStore replaces where grants are kept. The default is a MemoryGrantStore,
// which is lost with the process and not shared between instances. It must not be nil.
// New calls its UseCodes with the provider's code store, or with a union of it and the
// provider's device store when the device grant is on, and returns its refusal: a grant
// store reads that one source for good. Providers sharing a grant store must therefore
// share the code store (WithCodeStore) and the device store (WithDeviceAuthorizationStore),
// and enable the device grant alike, or the later New fails with an error matching
// ErrConfig. Two device providers each on their own default memory device store cannot
// share a grant store.
func WithGrantStore(store GrantStore) Option {
	return func(c *config) { c.grants, c.grantsSet = store, true }
}

// WithCodeTokenStore replaces where authorization codes' one-time tokens are kept, which
// is what decides a code's single spend. The default is an onetime.MemoryStore of the
// provider's own, which is lost with the process and not shared between instances, and
// which keeps a code until a minute past its expiry, forgetting it after that on a write,
// at most once per minute. A store given here is the consumer's to purge. It must not be nil.
//
// A valid replay's detection and an end's reach to an exchange in flight need a code kept
// until a minute past its expiry. A consumer purging sooner gives that up. The code store
// given through WithCodeStore must retain the same window, so for a longer one both stores
// must retain together.
func WithCodeTokenStore(store onetime.Store) Option {
	return func(c *config) { c.codeTokens, c.codeTokensSet = store, true }
}

// WithAccessTokenStore replaces where opaque access tokens are kept. The default is a
// MemoryAccessTokenStore, which is lost with the process and not shared between
// instances. It must not be nil.
func WithAccessTokenStore(store AccessTokenStore) Option {
	return func(c *config) { c.accessTokens, c.accessTokensSet = store, true }
}

// WithBrowserSessionStore replaces where browser sessions are kept. The default is a
// MemoryBrowserSessionStore, which is lost with the process and not shared between
// instances. It must not be nil, and given with WithoutBrowserSessions, which uses no
// such store, it fails construction rather than being ignored.
func WithBrowserSessionStore(store BrowserSessionStore) Option {
	return func(c *config) { c.browserStore, c.browserStoreSet = store, true }
}

// WithRefreshTokenStore replaces where refresh-token lineages are kept. The default is
// a private session.MemoryStore of the provider's own, which is lost with the process
// and not shared between instances. A SQL adapter's NewRefreshTokenStore builds a
// durable one, and nothing outside scrty can build one from a session.Store. The zero
// RefreshTokenStore holds nothing, and fails construction. A store given here is taken to
// outlive the process and to be shared by replicas, even with one replica today, so it also
// needs WithRefreshSuccessorKey, the same on each, or WithRefreshSuccessorWindow(0): otherwise
// New fails with an error matching ErrConfig.
func WithRefreshTokenStore(store RefreshTokenStore) Option {
	return func(c *config) { c.lineage, c.lineageSet = store, true }
}

// WithRefreshSuccessorWindow sets how long after its rotation a refresh token presented again is
// answered the same successor, or the head that successor has rotated to, with no write. Measured on
// the provider's clock, it is what lets two tabs racing one token both hold a live one.
//
// The default is 10 seconds, a proposed value: the race it answers had faded by 100 ms in the
// measurements, and a tab with shared storage holds the new token after that. It is short on purpose.
// The same successor removes the divergence reuse detection relies on, so a wider window lets a thief
// staying inside it go undetected, for as long as it stays. One missing it diverges, and is caught.
//
// After the window, inside the client's grace, a token presented again is rotated again under a
// random successor, with the grant live, and the one issued before is knocked out. A client's grace
// (Client.RefreshGrace) still bounds the window: past it the token is reuse, whatever this says.
//
// Zero turns the same successor off, so that every rotation may use a random successor, and two tabs
// racing one token must then keep the one answered last. It derives nothing, so a key given with it
// (WithRefreshSuccessorKey) makes New fail with an error matching ErrConfig, whichever option comes
// first. A negative value, or one over session.MaxRenewalGrace, makes New fail with an error
// matching ErrConfig.
//
// A replica whose clock lags the one that rotated by the window or more does not stretch it: a
// rotation stamped that far from the provider's clock, either way, ends the window.
//
// The limit: a token's own idle deadline still rules. A superseded token presented inside the window
// or its grace that also falls past the idle deadline stored with it is refused, with nothing
// revoked, so a retry or a second tab loses out there. It needs a client dormant for about the idle
// timeout, 30 days by default, and this option does not reach it.
func WithRefreshSuccessorWindow(window time.Duration) Option {
	return func(c *config) { c.successorWindow = window }
}
