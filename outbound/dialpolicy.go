package outbound

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/stdtransport"
)

// ErrDestinationRefused is wrapped by the error a request fails with when the
// client's dial policy refused an address it was about to connect to. It wraps
// ErrRefused, so a caller that only asks whether a request was refused needs
// nothing new.
//
// The error a request returns for it carries the method and the URL the caller
// gave, and never the address the URL's host resolved to: an answer that names
// an internal address would tell whoever chose the URL what is behind the
// provider. A URL whose host is an IP literal shows that literal, which the
// caller already holds.
var ErrDestinationRefused = fmt.Errorf("%w: destination not allowed", ErrRefused)

// DialPolicy judges an address the client is about to connect to: nil allows
// the connection, and any error refuses it.
//
// It is called after the URL's host has been resolved and before each
// connection attempt, once for every candidate address, fallbacks included, so a
// name that resolves to something else by the time of the connect (DNS
// rebinding) is judged by what it resolved to then. network is "tcp4" or
// "tcp6". ctx is the dial's context and carries the request's values.
//
// A policy may be called concurrently, for one request and for many, and must
// be safe for that. It runs on the dial's path, so it should return promptly
// and honour ctx: the dial waits for it, bounded only by the dialer's 30-second
// timeout and only if the policy honours ctx. net/http detaches a dial from the
// request that started it, so cancelling the request does not cancel ctx: the
// request returns at once while the policy may still be running. A policy that
// panics refuses the connection: the panic is recovered and one ERROR record
// is written, for each refused connection attempt rather than each request, to
// the logger the request context carries, without the address or the panic
// value. A name with several candidate addresses can therefore log more than
// once for one request.
//
// The error a policy returns is not passed on to the caller, who sees
// ErrDestinationRefused alone; a policy that needs its reasons kept records
// them itself.
type DialPolicy func(ctx context.Context, network string, addr netip.AddrPort) error

// WithDialPolicy judges every address the client connects to by p. Default: no
// policy, so the client connects wherever the URL's host resolves, confined
// only by URL as the other options describe. PublicDestinationsOnly is the
// built-in policy; a consumer function, such as an allowlist of internal
// addresses, replaces it. A nil policy fails construction.
//
// The policy is installed on a transport the client owns, so it cannot be
// skipped by what the consumer passes, and these are its limits:
//
//   - With no WithHTTPClient, or one whose Transport is nil, the transport is
//     built with net/http's documented defaults and no proxy: the stock
//     http.DefaultTransport sets a dial function of its own, which cannot be
//     guarded, so it is never cloned. Only an *http.Transport an application
//     put in its place, with no dial hook, is cloned, without its proxy.
//   - A WithHTTPClient client's Transport is cloned, and must be an
//     *http.Transport that sets no Dial, DialContext, DialTLS or DialTLSContext of
//     its own, which the policy could neither wrap nor silently replace; an
//     httptest server's Client() sets DialContext, so it is refused. Anything
//     else fails construction. The http.Client is not mutated, but the clone
//     runs net/http's one-time HTTP/2 setup on the consumer's own Transport
//     during New, so afterwards it behaves as a used transport: a later change
//     to its TLSNextProto is ignored. A Transport must be fully configured
//     before it is given to New.
//   - A proxy is refused. Through a proxy the client connects only to the proxy,
//     so the policy would judge the proxy's address and never the destination's.
//     The transport a policy is installed on therefore sends nothing through a
//     proxy, whatever the environment says, and a WithHTTPClient Transport with a
//     Proxy fails construction. A consumer who needs a proxy goes without the
//     policy for that client and relies on the proxy's own egress rules.
//   - HTTP/2 stays as the transport had it. A consumer's Transport speaks HTTP/2
//     under a policy exactly when net/http enabled it for that Transport: it set
//     ForceAttemptHTTP2, or set neither TLSClientConfig nor TLSNextProto, or set
//     a TLSNextProto with an "h2" entry. This is judged from what the consumer
//     configured, so a Transport the application has already used, whose
//     TLSNextProto and TLSClientConfig net/http filled in, is judged as it was
//     configured. One with its own TLSClientConfig and no ForceAttemptHTTP2, or
//     with a TLSNextProto that has no "h2" entry, keeps speaking HTTP/1. The
//     transport the library builds keeps HTTP/2, even from an application's
//     replacement default that had turned it off, unless its Protocols says
//     otherwise (Clone copies Protocols).
//     A Transport.Protocols the consumer set takes precedence over all of this,
//     as in net/http, and the clone keeps it (Clone copies it).
//   - A TLSNextProto entry of the consumer's is never used: each would be handed
//     the connection the policy judged and return a RoundTripper the policy
//     cannot see into, and an "h2" entry such as golang.org/x/net/http2 installs
//     sends requests over the original Transport's connections, which the
//     policy never judged. HTTP/2 is net/http's own, set up for the policy
//     client's transport alone, so settings made through such an entry do not
//     apply to it.
//   - http.Transport.Clone does not copy a consumer Transport's RegisterProtocol
//     registrations, such as HTTP/3 or another alternative round tripper, so a
//     policy client does not use them.
//   - The policy is fixed when New builds the client. A connection kept alive was
//     judged when it was made.
func WithDialPolicy(policy DialPolicy) Option {
	return func(c *config) {
		c.policy = policy
		c.policySet = true
	}
}

// PublicDestinationsOnly returns the built-in dial policy, which allows only
// globally reachable unicast addresses. It refuses, in this order:
//
//   - an invalid address, and any address with a zone, which names a local
//     interface;
//   - after an IPv4-mapped IPv6 address is unmapped, and an address in the
//     well-known NAT64 prefix 64:ff9b::/96 is decoded to the IPv4 address it
//     carries, any IPv6 address outside the global unicast space 2000::/3, so
//     that a special-purpose block assigned later is refused rather than allowed;
//   - multicast and unspecified addresses, and the blocks the IANA IPv4 and IPv6
//     Special-Purpose Address Registries list as not globally reachable:
//     loopback, private, shared, link-local (the cloud metadata address
//     169.254.169.254 among them), documentation, benchmarking and reserved
//     space. Teredo, 6to4 and local-use NAT64 are refused whole, because they can
//     carry any IPv4 address, and so are the few globally reachable anycast
//     exceptions inside 192.0.0.0/24 and 2001::/23.
//
// An operator's own RFC 6052 network-specific NAT64 prefix inside 2000::/3 is
// not decoded, because the library cannot know it: such an address is judged as
// the IPv6 address it is. A consumer whose network uses one supplies a
// DialPolicy that decodes its own prefix and delegates the decoded address to
// PublicDestinationsOnly().
//
// It reads nothing but its argument, so it is safe for concurrent use. It is a
// block-list behind an allow-list for IPv6, and is defence in depth beside
// WithAllowedOrigins, which remains the stronger control wherever the
// destinations can be listed.
func PublicDestinationsOnly() DialPolicy {
	return publicDestinationsOnly
}

// publicDestinationsOnly is the built-in policy. It reads nothing but its
// argument, so it is safe for any number of concurrent dials.
func publicDestinationsOnly(_ context.Context, _ string, addrPort netip.AddrPort) error {
	if !isPublic(addrPort.Addr()) {
		return ErrDestinationRefused
	}

	return nil
}

// isPublic reports whether addr is a globally reachable unicast address.
func isPublic(addr netip.Addr) bool {
	// A zone names a local interface, so a zoned address is never a
	// destination on the internet, whatever its digits say.
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}

	addr = addr.Unmap()
	if wellKnownNAT64.Contains(addr) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte(b[12:16]))
	}

	// Allow-only for IPv6: anything outside global unicast is refused, so a
	// block the table does not know fails safe.
	if addr.Is6() && !globalUnicast.Contains(addr) {
		return false
	}

	if addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}

	for _, p := range refusedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}

	return true
}

// withResolver sets the resolver the dialer of a policy-guarded transport
// looks names up with. It is a test seam: it lets a test make a name resolve to
// chosen loopback addresses, so that judging each candidate is shown against
// the dialer the client really uses. Default: the system resolver.
func withResolver(r *net.Resolver) Option {
	return func(c *config) { c.resolver = r }
}

// HasDialPolicy reports whether the client judges every address it connects to
// by a policy given with WithDialPolicy. A component that hands its requests to
// a client built elsewhere asks this to refuse, at construction, a client that
// would not guard its destinations.
func (c *Client) HasDialPolicy() bool {
	return c != nil && c.policy != nil
}

// The dialer values a policy-guarded transport uses. They are
// http.DefaultTransport's own, so installing a policy changes nothing about how
// long a connection may take to open or how it is kept alive.
const (
	policyDialTimeout   = 30 * time.Second
	policyDialKeepAlive = 30 * time.Second
)

// guardClient returns a copy of hc whose transport judges every address it
// connects to by policy, or ErrConfig when hc's transport cannot be guarded.
// Neither hc nor its transport is mutated.
func guardClient(hc *http.Client, policy DialPolicy, resolver *net.Resolver) (*http.Client, error) {
	var tr *http.Transport

	switch rt := hc.Transport.(type) {
	case nil:
		tr = libraryTransport()
	case *http.Transport:
		if rt == nil {
			return nil, fmt.Errorf(
				"%w: WithDialPolicy cannot guard the WithHTTPClient client: its Transport is a nil *http.Transport",
				ErrConfig)
		}
		if err := guardable(rt); err != nil {
			return nil, err
		}
		// Clone runs net/http's one-time HTTP/2 setup on rt under rt's own
		// sync.Once, so what rt's setup wrote is read only after it, never
		// while an application request may be writing it.
		tr = rt.Clone()
		if hadHTTP2(rt, tr) {
			ownHTTP2(tr)
		} else if tr.TLSNextProto != nil {
			// The consumer turned HTTP/2 off with a TLSNextProto of its own.
			// An empty map keeps it off, and drops the consumer's other
			// entries, each of which would be handed a judged connection and
			// return a RoundTripper the policy cannot see into.
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
	default:
		return nil, fmt.Errorf(
			"%w: WithDialPolicy cannot guard the WithHTTPClient client: its Transport is a %T, "+
				"and a policy can only be installed on an *http.Transport", ErrConfig, rt)
	}

	dialer := &net.Dialer{
		Timeout:        policyDialTimeout,
		KeepAlive:      policyDialKeepAlive,
		Resolver:       resolver,
		ControlContext: controlBy(policy),
	}
	tr.Proxy = nil
	tr.DialContext = dialer.DialContext

	copied := *hc
	copied.Transport = tr

	return &copied, nil
}

// ownDialHook names the first dial hook tr sets, or returns "" when it sets
// none. Each hook, deprecated ones included, bypasses the dialer a policy is
// installed on.
func ownDialHook(tr *http.Transport) string {
	switch {
	case tr.DialTLSContext != nil:
		return "DialTLSContext"
	case tr.DialTLS != nil: //nolint:staticcheck // A deprecated hook still bypasses the dialer.
		return "DialTLS"
	case tr.DialContext != nil:
		return "DialContext"
	case tr.Dial != nil: //nolint:staticcheck // A deprecated hook still bypasses the dialer.
		return "Dial"
	}

	return ""
}

// guardable refuses a consumer transport that would bypass a policy.
func guardable(tr *http.Transport) error {
	if own := ownDialHook(tr); own != "" {
		return fmt.Errorf(
			"%w: WithDialPolicy cannot guard the WithHTTPClient client: its Transport sets its own %s, "+
				"which the policy can neither wrap nor replace without changing where the client connects",
			ErrConfig, own)
	}

	if tr.Proxy != nil {
		return fmt.Errorf(
			"%w: WithDialPolicy cannot guard the WithHTTPClient client: its Transport sets a Proxy, "+
				"and through a proxy the policy would judge the proxy's address, never the destination's; "+
				"remove the proxy, or the policy for this client",
			ErrConfig)
	}

	return nil
}

// libraryTransport is the transport a policy is installed on when the consumer
// gave none. The stock http.DefaultTransport sets a dial function of its own,
// which a policy can neither wrap nor replace, so it is not cloned: the
// transport is built by internal/stdtransport, with net/http's documented
// defaults and no proxy. A clone of http.DefaultTransport, whose proxy
// guardClient removes, is used only when an application has replaced the
// default with an *http.Transport that sets no dial hook. When the default is
// not an *http.Transport, or sets a dial hook, the stdtransport transport is
// used. That is not a weaker guard: the consumer did not hand this client that
// transport, and the policy is what the client was asked for.
//
// Either way the transport keeps HTTP/2, built for it alone by net/http, even
// where the replacement default had turned HTTP/2 off or brought an HTTP/2
// implementation of its own, unless its Protocols says otherwise (Clone copies
// Protocols).
func libraryTransport() *http.Transport {
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil && ownDialHook(dt) == "" {
		tr := dt.Clone()
		ownHTTP2(tr)

		return tr
	}

	return stdtransport.New()
}

// hadHTTP2 reports whether net/http enabled HTTP/2 for the consumer's
// transport orig, judged from what the consumer configured. clone is
// orig.Clone(), which has already run orig's one-time HTTP/2 setup, so orig's
// TLSNextProto is read only after net/http's sync.Once has written it.
//
// Clone copies TLSNextProto only when the consumer set it, so a non-nil
// clone.TLSNextProto is the consumer's own map: HTTP/2 was on exactly when it
// holds an "h2" entry, as net/http decides. A nil one means the consumer left
// TLSNextProto nil, and net/http's setup then puts its own "h2" entry into
// orig.TLSNextProto exactly when it enables HTTP/2 for orig: when the consumer
// forced it, set Protocols to include it, or set neither TLSClientConfig nor a
// dial hook. The TLSClientConfig net/http fills in on the same occasion is
// never consulted.
func hadHTTP2(orig, clone *http.Transport) bool {
	if clone.TLSNextProto != nil {
		return clone.TLSNextProto["h2"] != nil
	}

	return orig.TLSNextProto["h2"] != nil
}

// ownHTTP2 makes tr negotiate HTTP/2 with net/http's own implementation, set up
// on tr alone when tr is first used. Installing a DialContext turns off
// net/http's automatic HTTP/2, so it is forced back on.
//
// Any TLSNextProto is dropped: an "h2" entry the consumer installed, such as one
// golang.org/x/net/http2 binds to the original transport, would be handed the
// connection the policy judged and return a RoundTripper that may send the
// request over a connection from the original transport's pool, which the
// policy never judged.
func ownHTTP2(tr *http.Transport) {
	tr.TLSNextProto = nil
	tr.ForceAttemptHTTP2 = true
}

// controlBy is the dialer's ControlContext: it runs after the socket is made
// and before it connects, once for each candidate address, and refuses the
// connection unless policy allows the address.
func controlBy(policy DialPolicy) func(ctx context.Context, network, address string, _ syscall.RawConn) error {
	return func(ctx context.Context, network, address string, _ syscall.RawConn) error {
		addr, err := netip.ParseAddrPort(address)
		if err != nil {
			// An address that cannot be read cannot be judged, and what cannot be
			// judged is not connected to.
			return fmt.Errorf("%w: the address to connect to could not be read", ErrDestinationRefused)
		}

		return judge(ctx, policy, network, addr)
	}
}

// judge asks policy about addr, and turns its refusal or its panic into
// ErrDestinationRefused.
//
// The policy's own error is not wrapped. The caller never sees it, because the
// refusal a request returns is built fresh so that no resolved address leaks,
// and leaving it unwalked means a consumer error whose chain cannot be walked
// never reaches errors.Is on the request's path.
func judge(ctx context.Context, policy DialPolicy, network string, addr netip.AddrPort) (err error) {
	defer func() {
		if r := recover(); r != nil {
			// The panic value is not logged: it is the consumer's, and may well
			// name the address the policy was judging.
			ctxlog.From(ctx).LogAttrs(ctx, slog.LevelError,
				"outbound: the dial policy panicked, so the connection was refused",
				slog.String("panic_type", fmt.Sprintf("%T", r)))
			err = fmt.Errorf("%w: the dial policy panicked", ErrDestinationRefused)
		}
	}()

	if policy(ctx, network, addr) != nil {
		return fmt.Errorf("%w: the dial policy refused it", ErrDestinationRefused)
	}

	return nil
}
