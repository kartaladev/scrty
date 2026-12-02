package oidcprovider

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/origin"
	"github.com/kartaladev/scrty/internal/stdtransport"
	"github.com/kartaladev/scrty/outbound"
	"github.com/kartaladev/scrty/token"
	"github.com/kartaladev/scrty/token/signingkey"
)

//go:generate mockgen -destination=keysource_mock_test.go -package=oidcprovider_test -typed github.com/kartaladev/scrty/token/signingkey KeySource
//go:generate mockgen -destination=userloader_mock_test.go -package=oidcprovider_test -typed github.com/kartaladev/scrty/identity UserLoader

// Deps holds what New requires.
type Deps struct {
	// Issuer is the provider's issuer identifier: an https URL with no query, fragment
	// or user information. It is required. WithLoopbackHTTPIssuer also permits http on
	// a loopback host.
	Issuer string

	// Clients are the configured clients, kept in an in-memory registry, which is the
	// default. Exactly one of Clients and Registry is set.
	Clients []Client

	// Registry replaces the in-memory registry, and its clients are validated as they
	// are read. Exactly one of Clients and Registry is set.
	Registry ClientRegistry

	// Keys signs what the provider issues. It is required, and the provider does not
	// generate keys of its own. It must be the source the chain's JWKS endpoint publishes.
	// New builds an issuer per algorithm it lists, RS256 alone for a source that lists none,
	// so a username-mode generator cannot reach the provider. A source reporting its lifetimes
	// has a usable window, its key lifetime minus its rotation, and a client whose ID or access
	// token lasts longer fails construction, naming the client and the setting. A window shorter
	// than the 5 minutes a token lasts by default is fine when every client fits it; one that
	// leaves no window at all fails construction, naming Keys.
	Keys signingkey.KeySource

	// Users loads the users tokens describe. It is required.
	Users identity.UserLoader

	// LoginURL and ConsentURL are the consumer's pages. Both are required,
	// absolute and on the issuer's origin.
	LoginURL, ConsentURL string

	// LogoutURL and LoggedOutURL are the consumer's logout pages: the one that asks
	// the user to confirm, and the one shown once signed out. Both are required,
	// absolute and on the issuer's origin.
	LogoutURL, LoggedOutURL string
}

// Provider is the embedded OpenID Provider. Build one with New.
type Provider struct {
	cfg config
	// keyFetchTransport is the proxy-free transport the default key-set fetch client was built on, and
	// nil when the destination policy is on or the consumer gave the client.
	keyFetchTransport *http.Transport
	issuer            string
	keys              signingkey.KeySource
	users             identity.UserLoader

	// issuers signs what the provider issues, one per algorithm the keys hold.
	issuers map[signingkey.Alg]*token.Issuer
	// accessVerifier reads the provider's own JWT access tokens.
	accessVerifier *token.JWTVerifier

	registry ClientRegistry
	limits   keyLimits

	keySets *clientKeySets
	stores  providerStores

	// logoutDelivery tells a client that a sign-in has ended.
	logoutDelivery LogoutDelivery
	// logouts runs the deliveries.
	logouts *logoutPool

	loginURL, consentURL, logoutURL, loggedOutURL string
}

// New builds a Provider. A wiring mistake fails with an error matching ErrConfig
// that names the setting. Every field of Deps is required, apart from the one of
// Clients and Registry left unset.
//
// With no options: an https issuer, browser sessions on, logout asking only when no
// valid hint names the browser's own sign-in, pending requests living 10 minutes, codes
// 60 seconds, client assertions at most 5 minutes with the issuer as their sole audience,
// assertion identifiers, pending requests, code records and their one-time tokens,
// consents, grants, refresh-token lineages, opaque access tokens and browser sessions
// kept in memory, client key sets fetched through a default outbound.Client that connects to public
// addresses only (WithPrivateClientDestinations), kept 15 minutes and
// refetched for an unknown kid at most every 30 seconds, the system clock, the logger of the chain handling the request (else slog.Default when the record is written)
// and crypto/rand. UserInfo reads its claims from Deps.Users. A refresh token's successors are derived under a key drawn here from that
// source, and New fails with an error matching ErrConfig if the source cannot supply it. ID and
// access tokens last 5 minutes, and an access token is a JWT, each settable per client. Each option
// names its default and its bound.
//
// New starts no goroutine, and there is nothing to start for the defaults to work: back-channel
// delivery, on at most 8 workers with a queue of 1024 and 5 seconds per delivery, starts itself at the
// first ended sign-in, and its workers leave when the queue is empty. Shutdown stops it.
func New(deps Deps, opts ...Option) (*Provider, error) {
	cfg := defaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := deps.validate(&cfg); err != nil {
		return nil, err
	}

	if cfg.assertionAudience == AudienceIssuerOrTokenEndpoint && !cfg.assertionTokenEndpointSet {
		cfg.assertionTokenEndpoint = strings.TrimSuffix(deps.Issuer, "/") + tokenEndpointPath
	}

	limits := limitsOf(deps.Keys)
	limits.issuer = deps.Issuer
	limits.deviceEnabled = cfg.device != nil
	registry, err := deps.buildRegistry(limits)
	if err != nil {
		return nil, err
	}

	out := cfg.outbound
	var keyFetchTransport *http.Transport
	if !cfg.outboundSet {
		var fetchOpts []outbound.Option
		fetchOpts, keyFetchTransport = cfg.keyFetchOptions()
		if out, err = outbound.New(fetchOpts...); err != nil {
			return nil, fmt.Errorf("%w: the default outbound client: %w", ErrConfig, err)
		}
	}
	stores, err := cfg.buildStores()
	if err != nil {
		return nil, err
	}

	issuers, err := buildIssuers(deps.Keys, limits, deps.Issuer, cfg.clock)
	if err != nil {
		return nil, err
	}
	accessVerifier, err := buildAccessVerifier(deps.Keys, deps.Issuer, &cfg)
	if err != nil {
		return nil, err
	}
	logoutDelivery, err := cfg.buildLogoutDelivery()
	if err != nil {
		return nil, err
	}

	p := &Provider{
		cfg:               cfg,
		keyFetchTransport: keyFetchTransport,
		issuers:           issuers,
		accessVerifier:    accessVerifier,
		stores:            stores,
		registry:          registry,
		limits:            limits,
		keySets: &clientKeySets{
			out:      out,
			logger:   cfg.logger,
			clock:    cfg.clock,
			ttl:      cfg.keysTTL,
			cooldown: cfg.keysRefetchCooldown,
		},
		logoutDelivery: logoutDelivery,
		issuer:         deps.Issuer,
		keys:           deps.Keys,
		users:          deps.Users,
		loginURL:       deps.LoginURL,
		consentURL:     deps.ConsentURL,
		logoutURL:      deps.LogoutURL,
		loggedOutURL:   deps.LoggedOutURL,
	}
	p.logouts = newLogoutPool(&cfg, p)

	return p, nil
}

// buildRegistry returns the registry to read clients from. Everything the library
// can see is checked here, because nothing else could report it before traffic. Only
// a consumer's own registry is left to be checked as it is read.
func (d *Deps) buildRegistry(limits keyLimits) (ClientRegistry, error) {
	if len(d.Clients) == 0 {
		if memory, ok := d.Registry.(*MemoryRegistry); ok {
			if err := memory.checkConfigured(limits); err != nil {
				return nil, err
			}
		}

		return d.Registry, nil
	}

	memory, err := NewMemoryRegistry(d.Clients)
	if err != nil {
		return nil, err
	}
	if err := memory.checkConfigured(limits); err != nil {
		return nil, err
	}
	// This registry is not handed out, so nothing could ever generate these clients
	// a secret.
	for _, c := range d.Clients {
		if rc := memory.clients[c.ID]; rc.usesSecret() && len(rc.Secrets) == 0 {
			return nil, rc.refuse("Secret", "a configured client using a secret must supply it; a MemoryRegistry passed as Registry can generate one")
		}
	}

	return memory, nil
}

func (d *Deps) validate(cfg *config) error {
	if err := validateIssuer(d.Issuer, cfg.loopbackHTTPIssuer); err != nil {
		return err
	}
	if nilcheck.IsNil(d.Keys) {
		return fmt.Errorf("%w: Keys: a key source is required", ErrConfig)
	}
	if nilcheck.IsNil(d.Users) {
		return fmt.Errorf("%w: Users: a user loader is required", ErrConfig)
	}

	hasRegistry := !nilcheck.IsNil(d.Registry)
	switch {
	case len(d.Clients) > 0 && hasRegistry:
		return fmt.Errorf("%w: Clients and Registry: set exactly one, got both", ErrConfig)
	case len(d.Clients) == 0 && !hasRegistry:
		return fmt.Errorf("%w: Clients and Registry: set exactly one, got neither", ErrConfig)
	}

	if cfg.assertionTokenEndpointSet {
		if err := validateTokenEndpoint(cfg.assertionTokenEndpoint, d.Issuer); err != nil {
			return err
		}
	}

	if cfg.device != nil {
		if err := cfg.device.validate(d.Issuer, cfg.random, cfg.clock, cfg.logger); err != nil {
			return err
		}
	}

	return d.validatePages()
}

// validateTokenEndpoint requires an audience URL on the issuer's origin that a client
// can compare exactly, so no query, fragment or user information.
func validateTokenEndpoint(raw, issuer string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || !origin.Same(raw, issuer) {
		return fmt.Errorf("%w: WithAssertionTokenEndpoint: must be an absolute URL on the issuer's origin", ErrConfig)
	}
	if u.User != nil || strings.ContainsAny(raw, "?#") {
		return fmt.Errorf("%w: WithAssertionTokenEndpoint: must have no query, fragment or user information", ErrConfig)
	}

	return nil
}

func (d *Deps) validatePages() error {
	if err := validatePage("LoginURL", d.LoginURL, d.Issuer); err != nil {
		return err
	}
	if err := validatePage("ConsentURL", d.ConsentURL, d.Issuer); err != nil {
		return err
	}

	if err := validatePage("LogoutURL", d.LogoutURL, d.Issuer); err != nil {
		return err
	}

	return validatePage("LoggedOutURL", d.LoggedOutURL, d.Issuer)
}

// validateIssuer takes no query or fragment, even an empty one, because the
// issuer is compared as a string and has paths appended to it. Neither message
// repeats the value, which could hold a credential in its user information.
func validateIssuer(raw string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%w: Issuer: must be an absolute URL", ErrConfig)
	}
	if strings.ContainsAny(raw, "?#") {
		return fmt.Errorf("%w: Issuer: must have no query or fragment", ErrConfig)
	}
	if u.User != nil {
		return fmt.Errorf("%w: Issuer: must have no user information", ErrConfig)
	}

	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && allowLoopbackHTTP && isLoopbackHost(u.Hostname()):
		return nil
	case allowLoopbackHTTP:
		return fmt.Errorf("%w: Issuer: must use https, or http on a loopback host", ErrConfig)
	default:
		return fmt.Errorf("%w: Issuer: must use https (WithLoopbackHTTPIssuer permits http on a loopback host)", ErrConfig)
	}
}

// validatePage requires a page on the issuer's origin (R9): the flow's cookies
// carry the __Host- prefix, so a page on any other origin could never read them.
func validatePage(name, raw, issuer string) error {
	if raw == "" {
		return fmt.Errorf("%w: %s: is required", ErrConfig, name)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %s: must be an absolute URL", ErrConfig, name)
	}
	if u.User != nil || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: %s: must have no user information or fragment", ErrConfig, name)
	}
	if !origin.Same(raw, issuer) {
		return fmt.Errorf("%w: %s: must be absolute and on the issuer's origin", ErrConfig, name)
	}

	return nil
}

// isLoopbackHost reports whether host names this machine: the name localhost,
// or a loopback IP literal.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)

	return err == nil && addr.Unmap().IsLoopback()
}

// LoginURL returns the consumer's login page, exactly as Deps.LoginURL gave it: the
// page a parked request is sent to as LoginURL?req=<handle>. It is read-only and
// changes nothing; a caller recognising that destination compares against it.
//
// The chain's server-side completion of a federated sign-in
// (httpsec.WithOIDCProviderCompletion) is one such caller. It treats a login whose
// destination is exactly this URL carrying one handle alone as started for that
// parked request, and anything short of an exact match as an ordinary destination,
// so a login URL meant for it carries no query of its own.
func (p *Provider) LoginURL() string { return p.loginURL }

// UserLoader returns the loader the provider was built with, Deps.Users, exactly as given. A
// resource server judging the provider's own access tokens loads their subjects through it, so
// both read users from one place.
func (p *Provider) UserLoader() identity.UserLoader { return p.users }

// keyFetchOptions builds the default key-set fetch client. Under the destination policy outbound itself
// removes the proxy from the transport it guards. Without the policy it would keep http.DefaultTransport's
// proxy from the environment, so the client is built on a transport that has none, which is returned too.
func (c *config) keyFetchOptions() ([]outbound.Option, *http.Transport) {
	if !c.privateDestinations {
		return c.destinationPolicy(), nil
	}
	tr := proxylessTransport()

	return []outbound.Option{outbound.WithHTTPClient(&http.Client{Transport: tr})}, tr
}

// proxylessTransport is a copy of http.DefaultTransport that follows no proxy environment variable.
func proxylessTransport() *http.Transport {
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok || tr == nil {
		tr = stdtransport.New()
	}
	clone := tr.Clone()
	clone.Proxy = nil

	return clone
}
