package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// errTokenRefused marks a provider token that parseProviderJWT judged and
// refused, as opposed to one it could not judge (a key set that could not be
// fetched, a canceled context). Each verifier turns it into its own sentinel.
var errTokenRefused = errors.New("oidc: provider token refused")

// refused returns a refusal of a provider token with a cause for logs. The
// cause names the rule that failed, never a claim value.
func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errTokenRefused, fmt.Sprintf(format, args...))
}

// idClaims is what a verified ID token asserts, as the callback needs it.
type idClaims struct {
	Subject, SessionID, Email string
	EmailVerified             bool

	// Claims holds every claim of the token, decoded from its payload and
	// otherwise unchanged.
	Claims map[string]any

	// AMR and ACR are the assurance the token asserted; see readAssurance.
	AMR []string
	ACR string

	// MalformedAMR and MalformedACR report a claim present in a form that
	// asserts nothing, for the callback's warning.
	MalformedAMR, MalformedACR bool
}

// verifyIDToken verifies raw as an ID token of p for the flow whose nonce is
// given, and returns what it asserts.
//
// Beyond parseProviderJWT's checks it requires exp, a string nonce equal to
// the flow's (compared in constant time; an empty flow nonce fails closed) and
// a non-empty sub. Every refusal wraps ErrInvalidIDToken with the failed rule;
// a key set that could not be fetched is returned as ErrDiscoveryFailed, and a
// context error as itself.
func (m *RelyingParty) verifyIDToken(ctx context.Context, p Provider, raw, nonce string) (idClaims, error) {
	c, err := m.checkIDToken(ctx, p, raw, nonce)
	if errors.Is(err, errTokenRefused) {
		return idClaims{}, fmt.Errorf("%w: %w", ErrInvalidIDToken, err)
	}
	if err != nil {
		return idClaims{}, err
	}
	return c, nil
}

func (m *RelyingParty) checkIDToken(ctx context.Context, p Provider, raw, nonce string) (idClaims, error) {
	tok, err := m.parseProviderJWT(ctx, p, raw, true)
	if err != nil {
		return idClaims{}, err
	}

	got, _ := stringField(tok, "nonce")
	if nonce == "" || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return idClaims{}, refused("nonce does not match the flow")
	}
	sub, ok := tok.Subject()
	if !ok || sub == "" {
		return idClaims{}, refused("no subject")
	}

	claims, err := payloadClaims(raw)
	if err != nil {
		return idClaims{}, err
	}
	c := idClaims{Subject: sub, Claims: claims}
	c.SessionID, _ = stringField(tok, "sid")
	c.Email, _ = stringField(tok, "email")
	verified, _ := tok.Field("email_verified")
	c.EmailVerified = verified == true // a JSON true only; "true" is not verified
	c.AMR, c.ACR, c.MalformedAMR, c.MalformedACR = readAssurance(tok)

	return c, nil
}

// readAssurance reads the amr and acr claims of a verified token, the only
// source of provider assurance.
//
// amr must be an array whose every element is a string; its values are
// returned in order with later duplicates removed. acr must be a string, and
// an empty one asserts nothing. An absent claim and an empty amr array assert
// nothing and are not malformed. Any other form asserts nothing and is
// reported as malformed: badAMR or badACR. A string holding a NUL byte or
// invalid UTF-8 is malformed too, because no durable store can keep it. A
// partly valid amr, such as ["mfa", 1], is discarded whole rather than read
// as ["mfa"], so a value the provider wrote in an unexpected shape never
// counts as evidence.
func readAssurance(tok jwt.Token) (amr []string, acr string, badAMR, badACR bool) {
	if v, ok := tok.Field("amr"); ok {
		amr, ok = stringSet(v)
		badAMR = !ok
	}
	if v, ok := tok.Field("acr"); ok {
		acr, ok = v.(string)
		if !ok || !storable(acr) {
			acr, badACR = "", true
		}
	}
	return amr, acr, badAMR, badACR
}

// storable reports whether s is a value every durable store can hold: valid
// UTF-8 without a NUL byte. A claim value that is not would make the handoff
// store refuse the record, failing the login, so it reads as malformed
// instead.
func storable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// stringSet returns v's values in order without duplicates when v is an
// array of strings, nil for an empty one, and reports false otherwise.
func stringSet(v any) (set []string, ok bool) {
	elems, ok := v.([]any)
	if !ok {
		return nil, false
	}
	for _, e := range elems {
		s, ok := e.(string)
		if !ok || !storable(s) {
			return nil, false
		}
		if !slices.Contains(set, s) {
			set = append(set, s)
		}
	}
	return set, true
}

// parseProviderJWT verifies a token p signed and returns it for the caller's
// own claim checks. It is shared by the ID-token and logout-token verifiers,
// which differ on nonce, sub, events and jti and check those themselves.
//
// It requires a compact JWS with one signature, whose header algorithm is in
// p.SigningAlgs. An asymmetric algorithm needs a kid naming a key in the
// provider's key set that fits that algorithm; a symmetric one (listed only
// when the consumer chose it) is verified with p.ClientSecret and never
// consults the key set. Then the issuer must equal p.Issuer exactly, the
// audience must contain p.ClientID, and an azp, which several audiences
// require, must equal p.ClientID. exp, iat and nbf are judged against the
// manager's clock within its skew (WithClockSkew). idToken makes exp and iat
// mandatory, as OpenID Connect Core 1.0 §2 requires of an ID token; the
// logout-token verifier requires iat itself and leaves exp optional.
//
// A refusal wraps errTokenRefused, including a kid the key set does not hold.
// A key set that cannot be fetched is returned as ErrDiscoveryFailed, and a
// context error as itself: neither is a verdict on the token.
func (m *RelyingParty) parseProviderJWT(ctx context.Context, p Provider, raw string, idToken bool) (jwt.Token, error) {
	if !compactJWS(raw) {
		return nil, refused("not a compact JWS")
	}
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, refused("unreadable header")
	}
	hdr := msg.Signatures()[0].ProtectedHeaders()
	algValue, ok := hdr.Algorithm()
	if !ok || !slices.Contains(p.SigningAlgs, algValue.String()) {
		return nil, refused("signature algorithm not accepted for the provider")
	}
	alg, ok := jwa.LookupSignatureAlgorithm(algValue.String())
	if !ok {
		return nil, refused("signature algorithm not accepted for the provider")
	}

	var key any
	if slices.Contains(symmetricAlgs, alg.String()) {
		key = []byte(p.ClientSecret)
	} else {
		kid, ok := hdr.KeyID()
		if !ok || kid == "" {
			return nil, refused("no key id")
		}
		set, err := m.keysFor(ctx, p.Name, kid)
		switch {
		case errors.Is(err, errUnknownSigningKey):
			return nil, refused("unknown signing key")
		case err != nil:
			return nil, err
		}
		k, ok := set.LookupKeyID(kid)
		if !ok || !signsWith(k, []string{alg.String()}) {
			return nil, refused("the signing key does not fit the algorithm")
		}
		key = k
	}

	opts := []jwt.ParseOption{
		jwt.WithKey(alg, key),
		jwt.WithValidate(true),
		jwt.WithIssuer(p.Issuer),
		jwt.WithAudience(p.ClientID),
		jwt.WithAcceptableSkew(m.skew),
		jwt.WithClock(jwt.ClockFunc(m.clock.Now)),
		// Judged at the clock's own resolution, whatever process-wide
		// truncation another package may have set.
		jwt.WithTruncation(0),
	}
	if idToken {
		opts = append(opts,
			jwt.WithRequiredClaim(jwt.ExpirationKey),
			jwt.WithRequiredClaim(jwt.IssuedAtKey))
	}
	tok, err := jwt.Parse([]byte(raw), opts...)
	if err != nil {
		return nil, refused("%s", jwtRule(err))
	}

	// Presence is decided on the raw claim, so an azp that is not a string
	// is refused rather than read as absent.
	aud, _ := tok.Audience()
	rawAzp, hasAzp := tok.Field("azp")
	azp, isString := rawAzp.(string)
	if (len(aud) > 1 && !hasAzp) || (hasAzp && (!isString || azp != p.ClientID)) {
		return nil, refused("authorized party is not the client")
	}
	return tok, nil
}

// jwtRule names the rule a jwt.Parse failure broke. It never returns the
// library's own text, which can repeat a malformed claim's value.
func jwtRule(err error) string {
	switch {
	case errors.Is(err, jwt.InvalidIssuerError{}):
		return "issuer is not the provider"
	case errors.Is(err, jwt.InvalidAudienceError{}):
		return "audience does not name the client"
	case errors.Is(err, jwt.MissingRequiredClaimError{}):
		return "a required claim is missing"
	case errors.Is(err, jwt.TokenExpiredError{}):
		return "the token has expired"
	case errors.Is(err, jwt.TokenNotYetValidError{}):
		return "the token is not yet valid"
	case errors.Is(err, jwt.InvalidIssuedAtError{}):
		return "the token was issued in the future"
	default:
		return "the token failed parsing or validation"
	}
}

// stringField returns the named claim when it is a string, and whether it is.
func stringField(tok jwt.Token, name string) (string, bool) {
	v, ok := tok.Field(name)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// payloadClaims decodes a verified compact JWS's payload as a JSON object, so
// the claims reach the consumer as the provider wrote them.
func payloadClaims(raw string) (map[string]any, error) {
	parts := strings.Split(raw, ".")
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, refused("unreadable payload")
	}
	var claims map[string]any
	if err := json.Unmarshal(b, &claims); err != nil || claims == nil {
		return nil, refused("the payload is not a JSON object")
	}
	return claims, nil
}

// compactJWS reports whether raw is exactly three base64url segments with a
// non-empty header and signature: the one presentation of a signed token
// accepted, so an unsigned or JSON-serialised one is refused before parsing.
func compactJWS(raw string) bool {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return false
	}
	for _, s := range parts {
		for i := range len(s) {
			switch c := s[i]; {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

// claimAt returns the value at a dotted path through nested claim objects,
// such as "realm_access.roles", and whether the path resolved. Each segment
// but the last must name an object. A claim whose own name contains a dot is
// not reachable by path.
func claimAt(claims map[string]any, path string) (any, bool) {
	cur := any(claims)
	for seg := range strings.SplitSeq(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = obj[seg]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// stringClaimAt returns the non-empty string at a dotted path, and whether
// there is one.
func stringClaimAt(claims map[string]any, path string) (string, bool) {
	v, ok := claimAt(claims, path)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok && s != ""
}
