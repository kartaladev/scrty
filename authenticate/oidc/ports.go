package oidc

import (
	"context"
	"time"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/id"
)

//go:generate mockgen -source=ports.go -package=oidc_test -destination=ports_mock_test.go -typed

// Flow is one authorization attempt, from Authorize to Callback.
//
// Every field but ExpiresAt is secret or untrusted: State, Nonce and Verifier
// bind the attempt, and Next is the destination the client asked for, not yet
// allowlisted. HandoffChallenge is the handoff challenge the client sent at
// the start, or empty; the handoff code issued at the callback is bound to it.
// A store must keep it with the flow and return it from Complete: one that
// drops it turns a verifier-bound login into a cookie-bound one, which the
// client that sent the challenge cannot redeem. None of them is ever logged.
type Flow struct {
	Provider, State, Nonce, Verifier, Next string
	HandoffChallenge                       string
	ExpiresAt                              time.Time
}

// FlowStore holds login flows between Authorize and Callback.
//
// When a consumer supplies none, the RelyingParty uses an in-memory store, which
// holds flows for one process only.
type FlowStore interface {
	// Begin stores flow and returns the opaque handle that later names it.
	Begin(ctx context.Context, flow Flow) (handle string, err error)

	// Complete decides existence, the provider and state bindings, single
	// completion and expiry in one indivisible operation. Every refusal is
	// ErrInvalidState and leaves the flow as it was.
	//
	// A flow is expired from its ExpiresAt instant on. A durable store may
	// judge that instant at its own storage precision rather than to the
	// nanosecond; the conformance suite in test/oidc pins the boundary to
	// within one second either side of ExpiresAt so such a store still
	// conforms.
	Complete(ctx context.Context, handle, provider, state string) (Flow, error)

	// DeleteExpired removes flows that expired before the cutoff and returns
	// how many it removed. A zero cutoff is refused with
	// ErrRetainSinceRequired.
	DeleteExpired(ctx context.Context, before time.Time) (int, error)
}

// ExternalIdentity is a verified identity as the provider asserted it.
//
// Claims holds every claim of the verified ID token, unchanged. Their meaning
// belongs to the consumer; the library reads only the ones it documents.
type ExternalIdentity struct {
	Provider, Issuer, Subject, Email string
	EmailVerified                    bool
	Claims                           map[string]any
}

// IdentityBroker resolves a verified external identity to one of the
// application's own users.
//
// It is required: NewRelyingParty refuses a nil broker. The library's own broker
// resolves through a LinkStore; a consumer may supply any other.
//
// A broker that also has a method Links() LinkStore exposes the store it
// resolves through, and a back-channel logout token naming only a subject is
// resolved to a user through that store. A consumer broker without one leaves
// such a token unresolved: it ends no session, and the endpoint logs a
// warning.
type IdentityBroker interface {
	// Broker returns the principal ext resolves to, or an error:
	// ErrNoLinkedAccount or ErrProvisioningRefused for a refusal, anything
	// else for a failure.
	Broker(ctx context.Context, ext ExternalIdentity) (*identity.Principal, error)
}

// UpstreamBroker is implemented by an IdentityBroker that also asks for the
// provider's upstream access: the access token the token endpoint issued
// beside the ID token, and the UserInfo fetch it allows.
//
// It is optional, and it is scoped by provider. RelyingParty.Callback calls
// BrokerUpstream in place of Broker only when the broker it was given
// implements this interface and AcceptsUpstream reports true for the
// login's provider; for any other provider, and for a broker that does not
// implement it, Callback calls Broker, so every existing broker is called
// exactly as before. The principal and error follow Broker's contract:
// ErrNoLinkedAccount or ErrProvisioningRefused for a refusal, anything else
// for a failure.
//
// The library's *Broker accepts upstream access only for the providers that
// WithBrokerSignInHook hooks. A consumer type that embeds the library
// broker by pointer, under a name other than Broker (a type alias such as
// "type libraryBroker = oidc.Broker", embedded as *libraryBroker), and overrides
// Broker, to audit or refuse more, keeps that override on every
// unhooked provider; on a hooked provider the promoted BrokerUpstream runs and
// the override does not, so such a wrapper overrides BrokerUpstream too when
// it means to intercept hooked sign-ins.
//
// The verified identity is what the login is decided on: up carries no
// assurance, and UserInfo members are the provider's statements, not verified
// claims.
type UpstreamBroker interface {
	// AcceptsUpstream reports whether a login through provider is brokered
	// by BrokerUpstream. False sends it to Broker, without upstream access.
	AcceptsUpstream(provider string) bool
	// BrokerUpstream returns the principal ext resolves to. up holds the
	// access token of the callback's token response; see Upstream.
	BrokerUpstream(ctx context.Context, ext ExternalIdentity, up Upstream) (*identity.Principal, error)
}

// Link binds one provider's subject to one of the application's users.
//
// The key is Provider, Issuer and Subject together. Username and Email are a
// record of what they were when the link was made, never used to resolve it.
type Link struct {
	// ID identifies this link, never its external identity or user
	// reference. It is minted by the caller, not the store: the library's
	// own Broker mints one (WithBrokerIDGenerator names its source, default
	// id.NewV7Generator) before every Insert. It must be unique and
	// non-zero; a store may refuse a zero ID rather than mint one of its
	// own, since a store cannot tell a zero value that was never meant as
	// an identifier from a genuine one.
	ID                        id.ID
	Provider, Issuer, Subject string
	UserID                    identity.UserID
	Username, Email           string
	CreatedAt                 time.Time
}

// LinkStore holds the links between external identities and users.
//
// NewBroker requires one and refuses a nil store as a missing port. The
// library's own implementation is NewMemoryLinkStore, which holds links for
// one process only.
type LinkStore interface {
	// FindByExternal returns the link for the external identity, or
	// ErrLinkNotFound. It returns a pointer so a nil from a non-conforming
	// store can be refused rather than dereferenced.
	FindByExternal(ctx context.Context, provider, issuer, subject string) (*Link, error)

	// Insert stores link, or returns ErrLinkExists when its external identity is
	// already linked. link.ID must be unique and non-zero (see Link.ID); a
	// store may refuse a zero ID.
	Insert(ctx context.Context, link Link) error

	// DeleteByUser removes every link to user and returns how many it removed.
	DeleteByUser(ctx context.Context, user identity.UserID) (int, error)

	// ListByUser returns every link whose user reference equals user byte for
	// byte, with their stored fields unchanged, in a slice the caller owns. A
	// user with no link yields an empty list and a nil error, never
	// ErrLinkNotFound. A sign-in hook's one-link rule lists through it (see
	// WithBrokerSignInHook).
	//
	// A store that embeds another LinkStore and overrides FindByExternal,
	// Insert or DeleteByUser inherits the embedded ListByUser, which lists the
	// embedded store and not the override, so the one-link rule judges links
	// the override never saw. Such a store overrides ListByUser and DeleteLink
	// too.
	ListByUser(ctx context.Context, user identity.UserID) ([]Link, error)

	// DeleteLink removes the stored link whose ID and provider, issuer and
	// subject all equal link's, and reports whether it removed one. No other
	// link is touched. The other fields of link are not compared. A link
	// that is not stored, or is stored under another ID, is no error: it
	// returns false and a nil error. A store may refuse a zero ID with an
	// error, as Insert may; it never removes a link for one. A sign-in hook's
	// one-link rule removes a link it inserted against the rule through it,
	// which DeleteByUser, removing every link the user holds, cannot do.
	//
	// A store that overrides Insert or ListByUser overrides DeleteLink too: an
	// inherited DeleteLink removes from the embedded store, so a link the
	// override inserted stays, and the rule it was removed for stays broken.
	DeleteLink(ctx context.Context, link Link) (bool, error)
}

// HandoffRecord is one issued handoff code, as its store holds it.
//
// The code itself is never stored: TokenID finds the record and SecretHash
// verifies the secret half. Binding names the client the code was issued to.
// IDToken is kept for RP-initiated logout.
type HandoffRecord struct {
	// ID identifies this record, never TokenID or the secret it hashes. It
	// is minted by the caller, not the store: the library's own
	// Handoff mints one (WithHandoffIDGenerator names its source,
	// default id.NewV7Generator) before every Insert. It must be unique and
	// non-zero; a store may refuse a zero ID rather than mint one of its
	// own, since a store cannot tell a zero value that was never meant as
	// an identifier from a genuine one.
	ID                                         id.ID
	TokenID                                    string
	SecretHash                                 []byte
	UserID                                     identity.UserID
	Provider, Issuer, SessionID, IDToken, Next string

	// AMR and ACR are the assurance the verified ID token asserted: its amr
	// values in order without duplicates, and its acr. Either may be empty,
	// meaning nothing was asserted. They are not credentials and need no
	// sealing. A store returns AMR as a slice the caller owns.
	AMR []string
	ACR string

	// Binding is what the code is bound to: its kind and a digest, never the
	// cookie binder or the verifier itself. A store keeps both and returns
	// Digest as a slice the caller owns. A record returned with no binding,
	// such as a row stored before bindings existed, is refused at redemption.
	Binding HandoffBinding

	ExpiresAt, CreatedAt time.Time
	ConsumedAt           *time.Time
}

// HandoffStore holds issued handoff codes until they are redeemed or expire.
//
// NewHandoff requires one and refuses a nil store as a missing port. The
// library's own implementation is NewMemoryHandoffStore, which holds codes for
// one process only.
type HandoffStore interface {
	// Insert stores rec. rec.ID must be unique and non-zero (see
	// HandoffRecord.ID); a store may refuse a zero ID. rec.Binding is stored
	// with it and returned unchanged by FindByTokenID. A record whose binding
	// is not valid — a kind other than BindingCookie or BindingVerifier, or a
	// digest that is not 32 bytes — is refused with ErrHandoffUnbound and
	// nothing is stored: no store holds an unbound code.
	Insert(ctx context.Context, rec HandoffRecord) error

	// FindByTokenID returns the record, or ErrHandoffNotFound. It returns a
	// pointer so a nil from a non-conforming store can be refused rather than
	// dereferenced.
	FindByTokenID(ctx context.Context, tokenID string) (*HandoffRecord, error)

	// Consume marks an unconsumed record consumed at the given time; a
	// consumed or missing one is ErrHandoffNotFound. Exactly one of racing
	// calls succeeds.
	Consume(ctx context.Context, tokenID string, at time.Time) error

	// DeleteExpired removes records that expired before the cutoff and returns
	// how many it removed. A zero cutoff is refused with
	// ErrRetainSinceRequired.
	DeleteExpired(ctx context.Context, before time.Time) (int, error)
}

// CallbackResult is a completed, verified and brokered login.
//
// Next is the destination the client requested at Authorize, untrusted until
// the caller allowlists it. IDToken is kept for RP-initiated logout and is
// never logged.
type CallbackResult struct {
	Principal                            *identity.Principal
	Provider, Issuer, SessionID, IDToken string
	Next                                 string

	// HandoffChallenge is the handoff challenge the login was started with
	// (WithAuthorizeHandoffChallenge), as the flow store returned it, or empty
	// when it carried none. Authorize validated it before storing it, but the
	// value has since passed through the flow store, which may be the
	// consumer's own, and Callback does not validate it again. A caller issuing
	// a handoff binds the code with VerifierBinding of it when it is set, and
	// must treat VerifierBinding's error as a failed login rather than fall
	// back to another binding; with no challenge it binds with CookieBinding.
	HandoffChallenge string

	// AMR and ACR are the assurance the verified ID token asserted: its amr
	// values in order without duplicates, and its acr. Either may be empty,
	// meaning nothing was asserted. They are read from the verified ID token
	// alone.
	//
	// A handoff issued for this result carries them to the redemption, which
	// records them on the session it creates. A consumer whose callback
	// success handler creates the session itself must create it with all
	// three of session.WithFirstFactor(factor.OIDC),
	// session.WithExternalSession (the provider, issuer, session ID and ID
	// token of this result) and session.WithFederatedAssurance (AMR and ACR).
	// Per-request evidence is minted only from a session that records the
	// federated first factor and its provider and issuer beside the assurance.
	// With any of them missing the session carries no assurance, and a user
	// required to use a second factor is then challenged or refused as though
	// the provider had asserted nothing.
	AMR []string
	ACR string
}
