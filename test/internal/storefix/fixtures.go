package storefix

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/apikey"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token/onetime"
	"github.com/kartaladev/scrty/token/signingkey"
)

// NewID mints a fresh identifier, failing t when the generator fails.
func NewID(t *testing.T) id.ID {
	t.Helper()

	v, err := id.NewV7Generator().NewID()
	require.NoError(t, err)

	return v
}

// GeneratorFunc is a consumer's id generator.
type GeneratorFunc func() (id.ID, error)

// NewID calls g.
func (g GeneratorFunc) NewID() (id.ID, error) { return g() }

// Clock is a clock a test advances by hand. It is safe for concurrent use.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a clock reading start.
func NewClock(start time.Time) *Clock { return &Clock{now: start} }

// Now reads the clock.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock on by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// APIKey is the API key numbered n, issued to principal.
func APIKey(n int, principal identity.UserID) apikey.Key {
	digest := sha256.Sum256(fmt.Appendf(nil, "api-key-%d", n))

	return apikey.Key{
		ID:           id.MustParse(fmt.Sprintf("01926a4e-0000-7000-8000-%012x", 0x300000+n)),
		Principal:    principal,
		Name:         fmt.Sprintf("key %d", n),
		Scopes:       []string{"read"},
		SecretDigest: digest[:],
		CreatedAt:    time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC),
	}
}

// RaceToken is the i-th one-time token a race seeds, unspent and valid for an
// hour.
func RaceToken(i int) onetime.Token {
	secret := sha256.Sum256(fmt.Appendf(nil, "secret-%d", i))
	issued := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)

	return onetime.Token{
		ID:         id.MustParse(fmt.Sprintf("01926a4e-0000-7000-8000-%012x", 0x100000+i)),
		Purpose:    "race",
		Subject:    fmt.Sprintf("subject-%d", i),
		SecretHash: secret[:],
		IssuedAt:   issued,
		ExpiresAt:  issued.Add(time.Hour),
	}
}

// SessionAAD is the additional data package session binds a provider ID
// token to, followed by the session identifier.
const SessionAAD = "scrty/session:external-id-token:"

// Digest is the key a session is stored under.
func Digest(sid string) []byte {
	sum := sha256.Sum256([]byte(sid))
	return sum[:]
}

// SessionFamily is the family DurableSession puts session sid in: one of its
// own, derived from sid, since a store holds no session without a family.
func SessionFamily(sid string) id.ID {
	sum := sha256.Sum256([]byte("family:" + sid))
	return id.ID(sum[:16])
}

// DurableSession returns a federated session with identifier sid, holding a
// provider ID token, valid from now for an hour.
func DurableSession(sid string, now time.Time) *session.Session {
	return &session.Session{
		ID:                sid,
		UserID:            identity.UserID("u-" + sid),
		FamilyID:          SessionFamily(sid),
		FamilyCreatedAt:   now,
		CreatedAt:         now,
		LastAccessedAt:    now,
		IdleExpiresAt:     now.Add(5 * time.Minute),
		AbsoluteExpiresAt: now.Add(time.Hour),
		ExternalProvider:  "corp",
		ExternalIssuer:    "https://idp.example",
		ExternalSessionID: "sid-" + sid,
		ExternalIDToken:   "ID-TOKEN-" + sid,
		Data:              map[string]string{"tenant": "t-9"},
	}
}

// SaveUpsertsStore creates a session its Save does not find, so a save racing
// a logout writes the revoked session back.
type SaveUpsertsStore struct{ session.Store }

// Save saves sess, creating it when the store does not find it.
func (s SaveUpsertsStore) Save(ctx context.Context, sess *session.Session) error {
	err := s.Store.Save(ctx, sess)
	if errors.Is(err, session.ErrNotFound) {
		return s.Create(ctx, sess)
	}
	return err
}

// FamilyReadAnswersNothingStore carries a family read that disagrees with its
// listing, as a query on the wrong column would: it answers no session at all.
type FamilyReadAnswersNothingStore struct{ session.Store }

// ListByFamily answers nothing, whatever is stored.
func (FamilyReadAnswersNothingStore) ListByFamily(context.Context, identity.UserID, id.ID, time.Time) ([]*session.Session, error) {
	return []*session.Session{}, nil
}

// FamilyReadListsStore answers a family read through its listing, which agrees
// with the listing and so does what the family read exists not to do: another
// family's row that will not decode fails it.
type FamilyReadListsStore struct{ session.Store }

// ListByFamily lists the user and keeps the family's sessions.
func (s FamilyReadListsStore) ListByFamily(ctx context.Context, user identity.UserID, family id.ID, now time.Time) ([]*session.Session, error) {
	listed, err := s.ListByUser(ctx, user, now)
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(listed, func(l *session.Session) bool { return l.FamilyID != family }), nil
}

// EnrolmentBegun is when every MFA enrolment here was begun.
var EnrolmentBegun = time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)

// EnrolmentGen is the enrolment generation every enrolment here is begun on,
// and so the one a confirmation or an accepted step names.
var EnrolmentGen = id.MustParse("01926a4e-0000-7000-8000-0000000000e0")

// Pending is a pending enrolment of user carrying secret, begun on
// EnrolmentGen.
func Pending(user identity.UserID, secret string) mfa.Enrolment {
	return mfa.Enrolment{User: user, Secret: []byte(secret), CreatedAt: EnrolmentBegun, Generation: EnrolmentGen}
}

// KeyCreated is when every signing key here was generated; kids break the
// tie.
var KeyCreated = time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)

// SigningKey is a record for kid holding private material private.
func SigningKey(kid string, private []byte) signingkey.Record {
	return signingkey.Record{
		Kid:       kid,
		Alg:       "ES256",
		Private:   private,
		PublicJWK: []byte(`{"kty":"EC","kid":"` + kid + `"}`),
		CreatedAt: KeyCreated,
	}
}

// OIDCStart is when every OIDC record here was made.
var OIDCStart = time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)

// Flow is a flow for provider and state, expiring ten minutes after
// OIDCStart.
func Flow(provider, state string) oidc.Flow {
	return oidc.Flow{
		Provider: provider, State: state, Nonce: "nonce-" + state, Verifier: "verifier-" + state,
		Next: "/next?of=" + state, ExpiresAt: OIDCStart.Add(10 * time.Minute),
	}
}

// Handoff is a record for tokenID under a fresh id, bound to the cookie binder
// "binder-of-"+tokenID, issued at OIDCStart and expiring a minute later.
func Handoff(t *testing.T, tokenID string) oidc.HandoffRecord {
	t.Helper()

	sum := sha256.Sum256([]byte("secret-of-" + tokenID))

	return oidc.HandoffRecord{
		ID: NewID(t), TokenID: tokenID, SecretHash: sum[:], UserID: "u-" + identity.UserID(tokenID),
		Provider: "corp", Issuer: "https://corp.example", SessionID: "sid-" + tokenID,
		IDToken: "header.payload.signature", Next: "/home",
		Binding:   oidc.CookieBinding("binder-of-" + tokenID),
		CreatedAt: OIDCStart, ExpiresAt: OIDCStart.Add(time.Minute),
	}
}

// Link is a link of provider's subject at issuer to user, under a fresh id.
func Link(t *testing.T, provider, issuer, subject string, user identity.UserID) oidc.Link {
	t.Helper()

	return oidc.Link{
		ID: NewID(t), Provider: provider, Issuer: issuer, Subject: subject,
		UserID: user, Username: "user-of-" + subject, Email: subject + "@example.com", CreatedAt: OIDCStart,
	}
}
