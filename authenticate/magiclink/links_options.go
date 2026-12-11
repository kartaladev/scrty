package magiclink

import (
	"io"
	"log/slog"
)

// Option customises the Links at construction.
//
// Every option replaces a default that already works, so a consumer who passes
// none gets a manager that behaves safely. A nil option is ignored.
type Option func(*Links)

// WithConfirmPath sets the path on the link base URL that the emailed link
// points at — the page that posts the token back.
//
// The default is "/sign-in/magic-link/confirm". This is the consumer's own page,
// served by the application at the link base URL, not an endpoint of the
// HTTP chain: httpsec's base path (httpsec.WithBasePath) does not move it, and
// the default is not under any base path. The endpoint the page posts the token
// to, the redeem endpoint, is the chain's and does move; it is set with
// httpsec.WithMagicLinkConsumePath. The path must be host-relative:
// anything absolute or protocol-relative would send the recipient of a live
// sign-in link somewhere other than the consumer's own application, so it
// fails construction with ErrConfig. So does a path holding a "?" or a "#":
// the link appends its own token query, and a fragment would hide it from the
// server.
func WithConfirmPath(path string) Option {
	return func(m *Links) { m.confirmPath = path }
}

// WithIssuanceLimit sets how many links one user may be issued within the
// token manager's issuance window.
//
// The default is 5. A limit below 1 fails construction with ErrConfig: it
// would refuse every request, which is a wiring mistake rather than a policy.
//
// The limit holds under a burst of concurrent requests, on one process or
// across replicas: it is decided by one bounded insert in the token store
// (onetime.Store.InsertWithin), not by a count followed by an issue.
//
// The window itself belongs to the token manager, configured there with
// onetime.WithIssuanceWindow, so a one-time credential's timing is set in one
// place.
func WithIssuanceLimit(limit int) Option {
	return func(m *Links) { m.issuanceLimit = limit }
}

// WithAddressResolver replaces how a submitted address becomes a user.
//
// The default passes the address to the user loader as a username, exactly as
// submitted — never trimmed, never case-folded. A consumer whose addresses are
// not usernames supplies a resolver, which then becomes the only path: the
// default lookup no longer runs at all.
//
// A nil resolver is ignored and the default is kept.
func WithAddressResolver(resolver AddressResolver) Option {
	return func(m *Links) {
		if resolver != nil {
			m.resolver = resolver
		}
	}
}

// WithRenderer replaces the message the library sends.
//
// The default is a neutral plain-text message that contains the link, says it
// expires shortly and can be used once, and names no product, brand or
// organisation. A nil renderer fails construction with ErrConfig rather than
// silently restoring the default: a consumer who passed one meant to replace
// the wording, and sending the library's own instead is not what they asked
// for.
//
// Whatever a renderer returns, the recipient is forced to the submitted
// address.
func WithRenderer(renderer Renderer) Option {
	return func(m *Links) { m.renderer = renderer }
}

// WithSameDeviceBinding turns same-device binding on or off.
//
// The default is on: a link is issued bound to a value returned in
// RequestResult, and redemption requires that value back, so a link read out
// of a mailbox on another device does not sign anyone in. A consumer who needs
// a link to be followable from any device turns it off, and redemption then
// ignores any binding presented.
func WithSameDeviceBinding(enabled bool) Option {
	return func(m *Links) { m.binding = enabled }
}

// WithSynchronousDelivery accepts a sender that waits for delivery.
//
// The default is to refuse one. A sender that waits puts the mail server's
// response time into the caller's response time, and a request for an address
// that has an account then takes measurably longer than one for an address
// that does not — which reveals exactly what the uniform result of Request
// exists to hide. Passing this option accepts that channel: response time then
// reveals which addresses have accounts.
//
// The alternative is to wrap the sender in notify.NewQueuedSender, which
// declares itself non-blocking and needs no option here.
func WithSynchronousDelivery() Option {
	return func(m *Links) { m.acceptSyncDelivery = true }
}

// WithLogger replaces the logger. The default is the logger of the chain
// handling the request, else slog.Default() when the record is written.
//
// Everything Request refuses and everything Redeem refuses is reported here
// and nowhere else, so a manager with no usable logger reports nothing at all.
// A nil logger is refused by New with ErrConfig: the default is the routing one,
// so "do not configure this" is spelt by leaving the option out.
//
// No record written by this package carries the token, the binding value or
// the submitted address. A dependency failure — the token store's count or
// issue, the sender, the address resolver or the redemption user loader — is
// recorded by a fixed reason and the error's Go type, never by the error's own
// text; a consumer who wants that detail logs it inside their own
// implementation of the port.
func WithLogger(logger *slog.Logger) Option {
	return func(m *Links) {
		m.loggerGiven = true
		m.logger = logger
	}
}

// WithRandom replaces the source the binding value is drawn from. The default
// is crypto/rand.Reader.
//
// It exists so a test can make the source fail and watch the request refuse
// without sending anything. A nil source fails construction with ErrConfig.
func WithRandom(src io.Reader) Option {
	return func(m *Links) { m.random = src }
}
