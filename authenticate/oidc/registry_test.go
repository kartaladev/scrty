package oidc_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/oidc"
)

// mutate returns a provider list of one: base, changed by fn.
func mutate(base func() oidc.Provider, fn func(*oidc.Provider)) func() []oidc.Provider {
	return func() []oidc.Provider {
		p := base()
		fn(&p)
		return []oidc.Provider{p}
	}
}

func TestNewRegistry(t *testing.T) {
	t.Parallel()

	const clientSecret = "s3cr3t-value-0123456789abcdef0123456789"
	valid := func() oidc.Provider {
		return oidc.Provider{
			Name: "corp", Issuer: "https://idp.example", ClientID: "client",
			ClientSecret: clientSecret, RedirectURL: "https://app.example/sso/callback/corp",
		}
	}
	pinned := func(p *oidc.Provider) {
		p.AuthorizationEndpoint = "https://idp.example/authorize"
		p.TokenEndpoint = "https://idp.example/token"
		p.JWKSURI = "https://idp.example/jwks"
	}

	type testCase struct {
		name      string
		providers func() []oidc.Provider
		assert    func(t *testing.T, r *oidc.Registry, err error)
	}

	refused := func(fragments ...string) func(t *testing.T, r *oidc.Registry, err error) {
		return func(t *testing.T, r *oidc.Registry, err error) {
			require.ErrorIs(t, err, oidc.ErrConfig)
			assert.Nil(t, r)
			for _, f := range fragments {
				assert.Contains(t, err.Error(), f)
			}
			assert.NotContains(t, err.Error(), clientSecret, "a refusal never carries the client secret")
		}
	}
	accepted := func(t *testing.T, r *oidc.Registry, err error) {
		require.NoError(t, err)
		require.NotNil(t, r)
	}

	cases := []testCase{
		{name: "a valid provider is accepted", providers: func() []oidc.Provider { return []oidc.Provider{valid()} },
			assert: func(t *testing.T, r *oidc.Registry, err error) {
				require.NoError(t, err)
				p, ok := r.Lookup("corp")
				require.True(t, ok)
				assert.Equal(t, oidc.DefaultScopes(), p.Scopes, "nil scopes resolve to the default")
				assert.Equal(t, []string{"RS256"}, p.SigningAlgs, "nil algorithms resolve to RS256")
				assert.Equal(t, oidc.ClientSecretPost, p.ClientAuth, "the zero auth method is client_secret_post")
				_, ok = r.Lookup("other")
				assert.False(t, ok, "an unregistered name is not found")
			}},
		{name: "names keep registration order",
			providers: func() []oidc.Provider {
				a, b := valid(), valid()
				a.Name, b.Name = "zeta", "alpha"
				return []oidc.Provider{a, b}
			},
			assert: func(t *testing.T, r *oidc.Registry, err error) {
				require.NoError(t, err)
				require.Equal(t, []string{"zeta", "alpha"}, r.Names())
				r.Names()[0] = "mutated"
				assert.Equal(t, []string{"zeta", "alpha"}, r.Names(), "the caller's copy does not alias the registry")
			}},
		{name: "a looked-up provider does not alias the registry",
			providers: mutate(valid, func(p *oidc.Provider) { p.Scopes = []string{"openid", "groups"} }),
			assert: func(t *testing.T, r *oidc.Registry, err error) {
				require.NoError(t, err)
				p, ok := r.Lookup("corp")
				require.True(t, ok)
				p.Scopes[1] = "mutated"
				p.SigningAlgs[0] = "none"
				again, _ := r.Lookup("corp")
				assert.Equal(t, []string{"openid", "groups"}, again.Scopes)
				assert.Equal(t, []string{"RS256"}, again.SigningAlgs)
			}},
		{name: "no provider", providers: func() []oidc.Provider { return nil }, assert: refused("no provider")},
		{name: "duplicate name", providers: func() []oidc.Provider { return []oidc.Provider{valid(), valid()} }, assert: refused("corp", "duplicate")},
		{name: "empty name", providers: mutate(valid, func(p *oidc.Provider) { p.Name = "" }), assert: refused("name")},
		{name: "name with a slash", providers: mutate(valid, func(p *oidc.Provider) { p.Name = "a/b" }), assert: refused("a/b")},
		{name: "name that needs escaping in a path", providers: mutate(valid, func(p *oidc.Provider) { p.Name = "a b" }), assert: refused("a b")},
		{name: "name that is a dot segment", providers: mutate(valid, func(p *oidc.Provider) { p.Name = ".." }), assert: refused("..")},
		{name: "missing issuer", providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "" }), assert: refused("corp", "issuer")},
		{name: "missing client id", providers: mutate(valid, func(p *oidc.Provider) { p.ClientID = "" }), assert: refused("corp", "client id")},
		{name: "missing redirect URL", providers: mutate(valid, func(p *oidc.Provider) { p.RedirectURL = "" }), assert: refused("corp", "redirect URL")},
		{name: "issuer without a host", providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "https:///realms/dev" }), assert: refused("corp", "issuer")},
		{name: "issuer with a port and no host name", providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "https://:8443/realms/dev" }), assert: refused("corp", "issuer")},
		{name: "relative issuer", providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "/realms/dev" }), assert: refused("corp", "issuer")},
		{name: "issuer with credentials", providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "https://u:p@idp.example" }), assert: refused("corp", "issuer")},
		{name: "unparsable issuer", providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "https://idp.example/%zz" }), assert: refused("corp", "issuer")},
		{name: "issuer with a query", providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "https://idp.example?x=1" }), assert: refused("corp", "issuer", "query")},
		{name: "issuer with a fragment", providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "https://idp.example#f" }), assert: refused("corp", "issuer", "fragment")},
		{name: "redirect URL with a fragment", providers: mutate(valid, func(p *oidc.Provider) { p.RedirectURL = "https://app.example/cb#f" }), assert: refused("corp", "redirect URL", "fragment")},
		{name: "pinned endpoint with a port and no host name",
			providers: mutate(valid, func(p *oidc.Provider) { pinned(p); p.JWKSURI = "https://:8443/jwks" }),
			assert:    refused("corp", "key-set")},
		{name: "end-session endpoint with credentials",
			providers: mutate(valid, func(p *oidc.Provider) { p.EndSessionEndpoint = "https://u:p@idp.example/logout" }),
			assert:    refused("corp", "end-session")},
		{name: "plain-text URLs are left to the manager's scheme check",
			providers: mutate(valid, func(p *oidc.Provider) {
				p.Issuer = "http://localhost:8080/realms/dev"
				p.RedirectURL = "http://localhost:3000/sso/callback/corp"
				p.AuthorizationEndpoint = "http://localhost:8080/authorize"
				p.TokenEndpoint = "http://localhost:8080/token"
				p.JWKSURI = "http://localhost:8080/jwks"
				p.EndSessionEndpoint = "http://localhost:8080/logout"
			}),
			assert: accepted},
		{name: "configured scopes without openid", providers: mutate(valid, func(p *oidc.Provider) { p.Scopes = []string{"profile", "email"} }), assert: refused("corp", "openid")},
		{name: "configured empty scopes", providers: mutate(valid, func(p *oidc.Provider) { p.Scopes = []string{} }), assert: refused("corp", "openid")},
		{name: "HS256 with an empty client secret",
			providers: mutate(valid, func(p *oidc.Provider) { p.SigningAlgs = []string{"RS256", "HS256"}; p.ClientSecret = "" }),
			assert:    refused("corp", "HS256")},
		{name: "a redirect URL with a query is accepted",
			providers: mutate(valid, func(p *oidc.Provider) { p.RedirectURL = "https://app.example/cb?tenant=a" }),
			assert:    accepted},
		{name: "partial endpoint pin", providers: mutate(valid, func(p *oidc.Provider) { p.TokenEndpoint = "https://idp.example/token" }), assert: refused("corp", "pin")},
		{name: "two of three endpoints pinned",
			providers: mutate(valid, func(p *oidc.Provider) { pinned(p); p.AuthorizationEndpoint = "" }),
			assert:    refused("corp", "pin")},
		{name: "algorithm none", providers: mutate(valid, func(p *oidc.Provider) { p.SigningAlgs = []string{"RS256", "none"} }), assert: refused("corp", "none")},
		{name: "empty algorithm list", providers: mutate(valid, func(p *oidc.Provider) { p.SigningAlgs = []string{} }), assert: refused("corp", "algorithm")},
		{name: "unknown algorithm", providers: mutate(valid, func(p *oidc.Provider) { p.SigningAlgs = []string{"RS257"} }), assert: refused("corp", "RS257")},
		{name: "unknown client authentication method",
			providers: mutate(valid, func(p *oidc.Provider) { p.ClientAuth = oidc.ClientAuthMethod(9) }),
			assert:    refused("corp", "client authentication")},
		{name: "internal development provider is accepted",
			providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "https://localhost:8443/realms/dev" }),
			assert:    accepted},
		{name: "private-network provider is accepted",
			providers: mutate(valid, func(p *oidc.Provider) { p.Issuer = "https://10.0.0.5/realms/corp" }),
			assert:    accepted},
		{name: "all three endpoints pinned is accepted", providers: mutate(valid, pinned), assert: accepted},
		{name: "relative userinfo endpoint",
			providers: mutate(valid, func(p *oidc.Provider) { p.UserInfoEndpoint = "/userinfo" }),
			assert:    refused("corp", "userinfo endpoint")},
		{name: "userinfo endpoint with credentials",
			providers: mutate(valid, func(p *oidc.Provider) { p.UserInfoEndpoint = "https://u:p@idp.example/userinfo" }),
			assert:    refused("corp", "userinfo endpoint")},
		{name: "userinfo endpoint alone is accepted, outside the all-three pin rule",
			providers: mutate(valid, func(p *oidc.Provider) { p.UserInfoEndpoint = "https://idp.example/userinfo" }),
			assert:    accepted},
		{name: "end-session endpoint alone is accepted",
			providers: mutate(valid, func(p *oidc.Provider) { p.EndSessionEndpoint = "https://idp.example/logout" }),
			assert:    accepted},
		{name: "HS256 listed explicitly is accepted",
			providers: mutate(valid, func(p *oidc.Provider) { p.SigningAlgs = []string{"HS256"} }),
			assert:    accepted},
		{name: "client_secret_basic is accepted",
			providers: mutate(valid, func(p *oidc.Provider) { p.ClientAuth = oidc.ClientSecretBasic }),
			assert:    accepted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := oidc.NewRegistry(tc.providers()...)
			tc.assert(t, r, err)
		})
	}
}

func TestDefaultScopes_ReturnsACopy(t *testing.T) {
	t.Parallel()

	first := oidc.DefaultScopes()
	first[0] = "changed"

	assert.Equal(t, []string{"openid", "profile", "email"}, oidc.DefaultScopes())
}

func TestRegistry_RefusesShortHMACSecret(t *testing.T) {
	t.Parallel()

	secretOf := func(n int) string { return strings.Repeat("k", n) }
	build := func(secret string, algs ...string) func() []oidc.Provider {
		return func() []oidc.Provider {
			return []oidc.Provider{{
				Name: "corp", Issuer: "https://idp.example", ClientID: "client",
				ClientSecret: secret, SigningAlgs: algs,
				RedirectURL: "https://app.example/sso/callback/corp",
			}}
		}
	}

	type testCase struct {
		name      string
		providers func() []oidc.Provider
		assert    func(t *testing.T, r *oidc.Registry, err error)
	}
	refused := func(secret string, fragments ...string) func(t *testing.T, r *oidc.Registry, err error) {
		return func(t *testing.T, r *oidc.Registry, err error) {
			require.ErrorIs(t, err, oidc.ErrConfig)
			assert.Nil(t, r)
			assert.Contains(t, err.Error(), "corp")
			for _, f := range fragments {
				assert.Contains(t, err.Error(), f)
			}
			if secret != "" {
				assert.NotContains(t, err.Error(), secret, "a refusal never carries the client secret")
			}
		}
	}
	accepted := func(t *testing.T, r *oidc.Registry, err error) {
		require.NoError(t, err)
		require.NotNil(t, r)
	}

	short5 := secretOf(5)
	short31 := secretOf(31)
	short47 := secretOf(47)
	short63 := secretOf(63)
	cases := []testCase{
		{name: "HS256 with 5 bytes", providers: build(short5, "HS256"), assert: refused(short5, "HS256", "32")},
		{name: "HS256 with 31 bytes", providers: build(short31, "HS256"), assert: refused(short31, "32")},
		{name: "HS256 with 32 bytes", providers: build(secretOf(32), "HS256"), assert: accepted},
		{name: "HS384 with 47 bytes", providers: build(short47, "HS384"), assert: refused(short47, "HS384", "48")},
		{name: "HS384 with 48 bytes", providers: build(secretOf(48), "HS384"), assert: accepted},
		{name: "HS512 with 63 bytes", providers: build(short63, "HS512"), assert: refused(short63, "HS512", "64")},
		{name: "HS512 with 64 bytes", providers: build(secretOf(64), "HS512"), assert: accepted},
		{name: "the largest requirement among the listed algorithms applies",
			providers: build(secretOf(48), "HS256", "HS512"), assert: refused(secretOf(48), "HS512", "64")},
		{name: "an asymmetric algorithm only ignores the secret length",
			providers: build(short5, "RS256"), assert: accepted},
		{name: "the default algorithms ignore the secret length",
			providers: build(short5), assert: accepted},
		{name: "the length is counted in bytes, not runes",
			providers: build(strings.Repeat("é", 16), "HS256"), assert: accepted},
		{name: "surrounding spaces are counted as given",
			providers: build("  "+secretOf(30), "HS256"), assert: accepted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := oidc.NewRegistry(tc.providers()...)
			tc.assert(t, r, err)
		})
	}
}

func TestNewRegistry_RefusesUnknownIssuerResponse(t *testing.T) {
	t.Parallel()

	build := func(policy oidc.IssuerResponsePolicy) oidc.Provider {
		return oidc.Provider{
			Name: "corp", Issuer: "https://idp.example", ClientID: "client",
			RedirectURL: "https://app.example/sso/callback/corp", IssuerResponse: policy,
		}
	}

	type testCase struct {
		name   string
		policy oidc.IssuerResponsePolicy
		assert func(t *testing.T, r *oidc.Registry, err error)
	}
	refused := func(t *testing.T, r *oidc.Registry, err error) {
		require.ErrorIs(t, err, oidc.ErrConfig, "built without error")
		assert.Nil(t, r)
		assert.Contains(t, err.Error(), "corp")
		assert.Contains(t, err.Error(), "issuer response")
	}
	acceptedAs := func(want oidc.IssuerResponsePolicy) func(t *testing.T, r *oidc.Registry, err error) {
		return func(t *testing.T, r *oidc.Registry, err error) {
			require.NoError(t, err)
			p, ok := r.Lookup("corp")
			require.True(t, ok)
			assert.Equal(t, want, p.IssuerResponse, "the setting is kept as given")
		}
	}

	cases := []testCase{
		{name: "the zero value is Auto", policy: 0, assert: acceptedAs(oidc.IssuerResponseAuto)},
		{name: "Required is accepted", policy: oidc.IssuerResponseRequired, assert: acceptedAs(oidc.IssuerResponseRequired)},
		{name: "Ignored is accepted", policy: oidc.IssuerResponseIgnored, assert: acceptedAs(oidc.IssuerResponseIgnored)},
		{name: "one past the last setting", policy: oidc.IssuerResponseIgnored + 1, assert: refused},
		{name: "a negative value", policy: -1, assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := oidc.NewRegistry(build(tc.policy))
			tc.assert(t, r, err)
		})
	}
}

func TestNewRegistry_SharedIssuer(t *testing.T) {
	t.Parallel()

	const issuer = "https://idp.example"
	discovered := func(name, iss string) oidc.Provider {
		return oidc.Provider{
			Name: name, Issuer: iss, ClientID: "client-" + name,
			RedirectURL: "https://app.example/sso/callback/" + name,
		}
	}
	pinned := func(name, iss string, edit ...func(*oidc.Provider)) oidc.Provider {
		p := discovered(name, iss)
		p.AuthorizationEndpoint = iss + "/authorize"
		p.TokenEndpoint = iss + "/token"
		p.JWKSURI = iss + "/jwks"
		for _, e := range edit {
			e(&p)
		}
		return p
	}

	type testCase struct {
		name      string
		providers []oidc.Provider
		assert    func(t *testing.T, r *oidc.Registry, err error)
	}
	// refused asserts a refusal naming both providers and which endpoint
	// differs, but not the differing value itself.
	refused := func(first, second, differs, value string) func(t *testing.T, r *oidc.Registry, err error) {
		return func(t *testing.T, r *oidc.Registry, err error) {
			require.ErrorIs(t, err, oidc.ErrConfig, "built without error")
			assert.Nil(t, r)
			assert.Contains(t, err.Error(), `"`+first+`"`, "the refusal names the first provider")
			assert.Contains(t, err.Error(), `"`+second+`"`, "the refusal names the second provider")
			assert.Contains(t, err.Error(), issuer)
			assert.Contains(t, err.Error(), "a different "+differs, "the refusal names the endpoint that differs")
			assert.NotContains(t, err.Error(), value, "the refusal never carries the differing endpoint's value")
		}
	}
	accepted := func(names ...string) func(t *testing.T, r *oidc.Registry, err error) {
		return func(t *testing.T, r *oidc.Registry, err error) {
			require.NoError(t, err)
			require.NotNil(t, r)
			assert.Equal(t, names, r.Names())
		}
	}

	cases := []testCase{
		{name: "a different pinned token endpoint is two servers claiming one issuer",
			providers: []oidc.Provider{
				pinned("a", issuer),
				pinned("b", issuer, func(p *oidc.Provider) { p.TokenEndpoint = "https://other.example/token" }),
			},
			assert: refused("a", "b", "token endpoint", "other.example")},
		{name: "a different pinned authorization endpoint conflicts",
			providers: []oidc.Provider{
				pinned("a", issuer),
				pinned("b", issuer, func(p *oidc.Provider) { p.AuthorizationEndpoint = "https://other.example/authorize" }),
			},
			assert: refused("a", "b", "authorization endpoint", "other.example")},
		{name: "a different pinned key-set URI conflicts",
			providers: []oidc.Provider{
				pinned("a", issuer),
				pinned("b", issuer, func(p *oidc.Provider) { p.JWKSURI = "https://other.example/jwks" }),
			},
			assert: refused("a", "b", "key-set URI", "other.example")},
		{name: "the conflict is found past an unrelated and a discovered provider",
			providers: []oidc.Provider{
				pinned("a", issuer), discovered("c", "https://c.example"), discovered("d", issuer),
				pinned("b", issuer, func(p *oidc.Provider) { p.JWKSURI = "https://other.example/jwks" }),
			},
			assert: refused("a", "b", "key-set URI", "other.example")},
		{name: "endpoints are compared as given, so a spelled-out default port conflicts",
			providers: []oidc.Provider{
				pinned("a", issuer),
				pinned("b", issuer, func(p *oidc.Provider) { p.TokenEndpoint = "https://idp.example:443/token" }),
			},
			assert: refused("a", "b", "token endpoint", ":443")},
		{name: "every endpoint that differs is named",
			providers: []oidc.Provider{
				pinned("a", issuer),
				pinned("b", issuer, func(p *oidc.Provider) {
					p.TokenEndpoint = "https://other.example/token"
					p.JWKSURI = "https://other.example/jwks"
				}),
			},
			assert: refused("a", "b", "token endpoint and key-set URI", "other.example")},
		{name: "two discovered registrations at one server are accepted",
			providers: []oidc.Provider{discovered("a", issuer), discovered("b", issuer)},
			assert:    accepted("a", "b")},
		{name: "two registrations pinning the same metadata are accepted",
			providers: []oidc.Provider{pinned("a", issuer), pinned("b", issuer)},
			assert:    accepted("a", "b")},
		{name: "a discovered and a pinned registration at one issuer are accepted",
			providers: []oidc.Provider{discovered("a", issuer), pinned("b", issuer)},
			assert:    accepted("a", "b")},
		{name: "issuers differing only by a trailing slash are different issuers, whatever they pin",
			providers: []oidc.Provider{
				pinned("a", issuer),
				pinned("b", issuer+"/", func(p *oidc.Provider) { p.TokenEndpoint = "https://other.example/token" }),
			},
			assert: accepted("a", "b")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := oidc.NewRegistry(tc.providers...)
			tc.assert(t, r, err)
		})
	}
}
