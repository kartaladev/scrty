package magiclink

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/origin"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/token/onetime"
)

const (
	defaultConfirmPath   = "/sign-in/magic-link/confirm"
	defaultIssuanceLimit = 5

	// bindingNonceBytes is how much randomness a binding value carries. Its
	// base64 raw-URL encoding is BindingNonceLength characters long.
	bindingNonceBytes = 16
)

// ErrConfig is wrapped by every error New returns for a wiring mistake.
// A magic-link manager that cannot be built is a fault the consumer sees from
// the constructor, never a surprise on the first request that needs it.
var ErrConfig = errors.New("magiclink: invalid configuration")

// ErrInvalidLink is the single error every refused redemption returns.
//
// A malformed, unknown, expired, consumed or wrong-purpose token, a wrong
// secret, a wrong binding, a user who is gone, disabled or does not match the
// link, and a failure of the token store or the user loader are all this one
// error. A caller cannot tell them apart, and neither can whoever is holding
// the link. The cause is logged server-side instead.
//
// Only two redemption errors are not this one: a consumer refusal check's own
// error, returned unchanged when its chain can be walked and replaced by the
// library's fixed error when it cannot, and a policy denial the consumer's
// check reports.
var ErrInvalidLink = errors.New("magiclink: invalid link")

// BindingNonceLength is the length of RequestResult.BindingNonce whenever
// same-device binding is on.
//
// It is fixed, and the same whether a link was issued or not, so that a caller
// showing the client something derived from the nonce — a cookie set on every
// response, say — shows a value of one shape whatever happened. A caller that
// has to produce its own stand-in, for a manager with binding disabled or for
// a request it refused before reaching the manager, builds one of this length.
const BindingNonceLength = 22

// RequestResult is everything Request tells its caller.
//
// There is deliberately almost nothing in it, and there is no error beside it.
// A caller that cannot see which branch a request took cannot leak it to the
// client, even by accident.
type RequestResult struct {
	// BindingNonce is the same-device binding value, to be handed back to
	// Redeem by the device that asked for the link.
	//
	// With binding on it is always BindingNonceLength long, on every branch:
	// when a link went out it is what the link is bound to, and when none did
	// it is a decoy that binds nothing, so the two cannot be told apart. It is
	// empty only when WithSameDeviceBinding(false) was given, or when the
	// random source itself failed — an outage in which nothing was issued for
	// anybody, and which therefore still says nothing about the address.
	BindingNonce string
}

// Redemption is who a spent link authenticates.
//
// Its zero value is what every refused redemption returns, so a caller that
// ignores the error still establishes nothing.
type Redemption struct {
	// Principal is the user the link was minted for, loaded by the reference
	// recorded on the link rather than by any address or username.
	Principal identity.Principal

	// PasswordChangedAt is the loaded user's password-change time, carried so
	// that a consumer's refusal check can apply a password-age policy without
	// loading the user a second time.
	PasswordChangedAt time.Time
}

// Check is a consumer's refusal check, run against the resolved principal
// before the link is spent.
//
// A check must have no side effects. Several racing redemptions of one link
// each run every check, and only one of them goes on to consume, so a check
// that wrote something would write it once per racing attempt rather than once
// per sign-in.
//
// A caller may also issue the credential the link will sign in with between
// the checks and the consume, as the library's HTTP endpoint does, from a
// check of its own run after the consumer's: issuing writes no state, so a
// credential that cannot be issued leaves the link redeemable. A redemption
// that then loses the consume to a racing one discards what it issued: the
// session that credential names is never stored. Only the atomic consume
// decides which redemption signs in.
//
// The first check that returns an error stops the redemption, later checks do
// not run, and the error is returned to the caller unchanged — it is the
// consumer's contract with their own caller, and the library has no business
// rewriting it. The one exception is an error whose chain cannot be walked (a
// cycle, a fan-out past the bound, a panicking Unwrap): the library cannot
// inspect it, so its fixed error is returned in its place.
type Check func(ctx context.Context, principal identity.Principal, passwordChangedAt time.Time) error

// AddressResolver turns a submitted address into the user it belongs to.
//
// With none supplied, the library passes the address to the user loader as a
// username, exactly as it was submitted. A resolver that reports
// identity.ErrUserNotFound says there is no such account; any other error says
// the lookup failed. Neither reaches the caller of Request.
type AddressResolver func(ctx context.Context, address string) (*identity.Details, error)

// Links runs the magic-link flow: it issues and sends links, and redeems
// them.
//
// Build one with New. A Links value holds no mutable state after
// construction, and is safe for concurrent use as far as the token store, user
// loader and sender it was given are.
type Links struct {
	tokens *onetime.Tokens
	users  identity.UserLoader
	sender notify.Sender

	baseURL       string
	confirmPath   string
	issuanceLimit int
	resolver      AddressResolver
	renderer      Renderer
	binding       bool
	random        io.Reader
	logger        *slog.Logger
	loggerGiven   bool

	acceptSyncDelivery bool
}

// New builds the magic-link flow.
//
// linkBaseURL is where the emailed link points — the origin of the page that
// will post the token back. It is required and must be absolute https, with
// one exception: http on a loopback host, for local development. An emailed
// link that is host-relative cannot be followed at all, and one over cleartext
// carries a live credential past anyone on the path. It is an origin and
// nothing more: a scheme, a host and an optional port.
//
// The confirm page is the consumer's own page, which the emailed link points at;
// it is not an endpoint of the HTTP chain, so a base path set on the chain does
// not move it, while the redeem endpoint the page posts to does move.
//
// Defaults, each replaceable: /sign-in/magic-link/confirm (WithConfirmPath), 5 links
// per user per the token manager's issuance window (WithIssuanceLimit), the
// submitted address passed to the user loader as a username
// (WithAddressResolver), a neutral plain-text message naming no product
// (WithRenderer), same-device binding on (WithSameDeviceBinding), crypto/rand
// for the binding value (WithRandom), the chain's logger, else slog.Default,
// for the log (WithLogger), and delivery that must not block
// (WithSynchronousDelivery accepts one that does).
//
// The link's lifetime is the token manager's TTL, configured there rather than
// here: there is one place a one-time credential's lifetime is set.
//
// Every refusal below wraps ErrConfig, so a wiring mistake is seen here and
// never on the first request that needs it.
func New(
	tokens *onetime.Tokens,
	users identity.UserLoader,
	sender notify.Sender,
	linkBaseURL string,
	opts ...Option,
) (*Links, error) {
	m := &Links{
		tokens:        tokens,
		users:         users,
		sender:        sender,
		confirmPath:   defaultConfirmPath,
		issuanceLimit: defaultIssuanceLimit,
		renderer:      defaultRenderer,
		binding:       true,
		random:        rand.Reader,
		logger:        ctxlog.Routing(),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}

	if m.tokens == nil {
		return nil, fmt.Errorf("%w: a one-time token manager is required", ErrConfig)
	}
	if nilcheck.IsNil(m.users) {
		return nil, fmt.Errorf("%w: %w", ErrConfig, identity.MissingPort("user loader"))
	}
	if nilcheck.IsNil(m.sender) {
		return nil, fmt.Errorf("%w: a message sender is required", ErrConfig)
	}
	if err := requireNonBlocking(m.sender, m.acceptSyncDelivery); err != nil {
		return nil, err
	}

	baseURL, err := normalizeBaseURL(linkBaseURL)
	if err != nil {
		return nil, err
	}
	m.baseURL = baseURL

	if err := validateConfirmPath(m.confirmPath); err != nil {
		return nil, err
	}
	if m.issuanceLimit < 1 {
		return nil, fmt.Errorf(
			"%w: WithIssuanceLimit was given %d, which would refuse every request; it must be at least 1",
			ErrConfig, m.issuanceLimit)
	}
	if m.renderer == nil {
		return nil, fmt.Errorf("%w: WithRenderer was given no renderer", ErrConfig)
	}
	if nilcheck.IsNil(m.random) {
		return nil, fmt.Errorf("%w: WithRandom was given no random source", ErrConfig)
	}

	if m.loggerGiven && m.logger == nil {
		return nil, fmt.Errorf("%w: WithLogger was given no logger", ErrConfig)
	}

	if m.resolver == nil {
		m.resolver = m.loadByUsername
	}

	return m, nil
}

// requireNonBlocking refuses a sender that would put delivery time into the
// caller's response.
//
// A request that waited for the mail server would take measurably longer for
// an address that has an account than for one that does not, which is the one
// thing the whole request path is built not to reveal. The refusal is at
// construction because the alternative — documenting that deployments should
// wrap their sender — closes the channel only for the deployments that
// remember.
func requireNonBlocking(sender notify.Sender, accepted bool) error {
	if accepted {
		return nil
	}

	nb, ok := sender.(notify.NonBlocking)
	if !ok || !nb.NonBlocking() {
		return fmt.Errorf(
			"%w: this sender waits for delivery, and synchronous delivery reveals which "+
				"addresses have accounts; wrap it in notify.NewQueuedSender, or accept the "+
				"channel with WithSynchronousDelivery", ErrConfig)
	}

	return nil
}

// normalizeBaseURL checks the link base URL and returns it with no trailing
// slash, so the confirmation path can simply be appended.
//
// The scheme and host rules are the ones the redirect allowlist already
// applies to a declared origin, reused rather than restated: https everywhere,
// http only where the request never leaves the machine.
func normalizeBaseURL(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf(
			"%w: a link base URL is required; a host-relative link in an email cannot be followed",
			ErrConfig)
	}

	// NewAllowlist validates a declared origin: absolute, no userinfo, no
	// path, query or fragment, https or http on a loopback host.
	if _, err := origin.NewAllowlist(nil, []string{raw}, "", "the link base URL"); err != nil {
		return "", fmt.Errorf("%w: %w", ErrConfig, err)
	}

	scheme, host, port, ok := origin.Normalize(raw)
	if !ok {
		return "", fmt.Errorf("%w: the link base URL %q is not an absolute http or https origin",
			ErrConfig, raw)
	}

	// Normalize hands back an IPv6 literal without its brackets, which a URL
	// needs back before a port can be told from the address. JoinHostPort adds
	// them itself when a port follows, so the host is bracketed by hand only
	// when it stands alone.
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}

	return scheme + "://" + host, nil
}

// validateConfirmPath accepts a host-relative path and nothing else.
//
// The link carries a live credential, so where it points is not somewhere a
// configuration mistake may quietly widen. A second slash or a backslash after
// the first character is refused because a browser reads either as the start
// of a host, a '?' or '#' is refused because the link adds its own query and a
// fragment would hide it from the server, and whitespace and control characters are refused because they
// are how those shapes are smuggled past a reader.
func validateConfirmPath(path string) error {
	switch {
	case path == "":
		return fmt.Errorf("%w: WithConfirmPath was given an empty path", ErrConfig)
	case !strings.HasPrefix(path, "/"):
		return fmt.Errorf(
			"%w: WithConfirmPath entry %q is not host-relative; the link points at the "+
				"configured base URL and nowhere else", ErrConfig, path)
	case len(path) > 1 && (path[1] == '/' || path[1] == '\\'):
		return fmt.Errorf(
			"%w: WithConfirmPath entry %q is not host-relative: a browser reads a second "+
				"slash or a backslash here as the start of a host", ErrConfig, path)
	case strings.ContainsAny(path, "?#"):
		return fmt.Errorf(
			"%w: WithConfirmPath entry %q contains a query or a fragment; the link appends its own "+
				"token query, and a fragment would swallow it", ErrConfig, path)
	case strings.ContainsFunc(path, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}):
		return fmt.Errorf("%w: WithConfirmPath entry %q contains whitespace or a control character",
			ErrConfig, path)
	}

	return nil
}

// loadByUsername is the default AddressResolver: the submitted address is the
// username, passed on exactly as it arrived — never trimmed, never case-folded.
func (m *Links) loadByUsername(ctx context.Context, address string) (*identity.Details, error) {
	return m.users.LoadByUsername(ctx, address)
}

// BindingEnabled reports whether links are bound to the device that asked for
// them. It is true unless WithSameDeviceBinding(false) was given.
func (m *Links) BindingEnabled() bool { return m.binding }

// TTL is how long an issued link stays redeemable.
//
// It is the token manager's time-to-live rather than a setting of this
// package: a one-time credential's lifetime is configured in one place, with
// onetime.WithTokenTTL.
func (m *Links) TTL() time.Duration { return m.tokens.TokenTTL() }

// Request issues and sends a sign-in link for the submitted address.
//
// It returns no error, and every branch returns a result of the same shape.
// That is the point: an unknown address, a disabled user, a loader outage, a
// reached issuance limit, a failed token write and a failed send are
// indistinguishable to the caller, so a caller cannot leak the difference to
// the client even by accident. Each cause is logged server-side, and no record
// carries the submitted address.
//
// next is the redirect target to carry through the link. It is passed on as
// the caller supplied it: sanitising it against a redirect allowlist belongs
// to whoever accepted it from the client, which knows what the client is
// allowed to reach.
//
// A small timing difference remains: the store read and the token insert run
// only for an address that resolves. The non-blocking sender removes the
// largest part of it — the delivery — and the rest is documented rather than
// closed here.
func (m *Links) Request(ctx context.Context, address, next string) RequestResult {
	// The binding value is drawn before anything about the address is known,
	// so the shape of what is returned cannot depend on what is learned
	// afterwards. When no link goes out it is a decoy binding nothing, and the
	// caller sets the same cookie it would have set for a real one.
	var result RequestResult

	if m.binding {
		nonce, err := m.newBindingNonce(ctx)
		if err != nil {
			m.logger.LogAttrs(ctx, slog.LevelError,
				"magiclink: the random source failed and no link was issued",
				diag.Failure("random-source", err)...)

			return RequestResult{}
		}

		result.BindingNonce = nonce
	}

	details, ok := m.resolve(ctx, address)
	if !ok {
		return result
	}

	// D7: the link records the user reference, not the address it was asked
	// for. An address is a reusable handle; a reference is not.
	subject := string(details.ID)

	var issueOpts []onetime.IssueOption
	if result.BindingNonce != "" {
		issueOpts = append(issueOpts, onetime.WithBinding(result.BindingNonce))
	}

	// One bounded issue, not a count and then an issue: of a burst of
	// requests for one user, on this process or on another replica, no more
	// than the limit are issued a link.
	presented, _, err := m.tokens.IssueWithin(ctx, subject, m.issuanceLimit, issueOpts...)
	switch {
	case errors.Is(err, onetime.ErrIssueLimitReached):
		m.logger.LogAttrs(ctx, slog.LevelDebug, "magiclink: issuance limit reached",
			slog.Int("limit", m.issuanceLimit))

		return result
	case err != nil:
		m.logger.LogAttrs(ctx, slog.LevelError,
			"magiclink: the link could not be issued", diag.Failure("token-issue", err)...)

		return result
	}

	msg := m.renderer(m.buildLink(presented, next), next)

	// Forced, whatever the renderer returned. A renderer is for wording; a
	// renderer that could choose the recipient could mail a live sign-in link
	// for one account to another address.
	msg.To = address

	err = m.sender.Send(ctx, msg)
	err = porterr.SanitizeTo(ctx, m.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		m.logger.LogAttrs(ctx, slog.LevelError,
			"magiclink: the sign-in message could not be sent", diag.Failure("sender", err)...)
	}

	return result
}

// resolve turns a submitted address into user details, or reports that the
// request goes no further.
//
// Every refusal is logged and none is returned: the caller of Request is not
// told which of them happened. No record quotes the address — a debug line
// that did would put every address anyone typed into the log, which is the
// enumeration this flow exists to prevent, moved one layer down.
func (m *Links) resolve(ctx context.Context, address string) (*identity.Details, bool) {
	details, err := m.resolver(ctx, address)
	// Before the not-found check: a hostile chain that wraps ErrUserNotFound
	// is an outage, never an unknown address.
	err = porterr.SanitizeTo(ctx, m.logger, err, porterr.ErrUnwalkable)

	switch {
	case errors.Is(err, identity.ErrUserNotFound):
		m.logger.LogAttrs(ctx, slog.LevelDebug, "magiclink: no account for the submitted address")

		return nil, false
	case err != nil:
		m.logger.LogAttrs(ctx, slog.LevelError,
			"magiclink: the submitted address could not be resolved", diag.Failure("resolver", err)...)

		return nil, false
	case details == nil || !details.Active:
		m.logger.LogAttrs(ctx, slog.LevelDebug, "magiclink: the account is not active")

		return nil, false
	case details.ID == "":
		// Without a reference there is nothing to mint the link against, and a
		// link that recorded an empty subject would be one no redemption could
		// bind to a user.
		m.logger.LogAttrs(ctx, slog.LevelError, "magiclink: the resolved account carries no user reference")

		return nil, false
	}

	return details, true
}

// newBindingNonce draws the value a link is bound to.
//
// The source is the consumer's port (WithRandom): its error is sanitized before
// anything reads it, so a hostile one is answered as any other failed read.
func (m *Links) newBindingNonce(ctx context.Context) (string, error) {
	raw := make([]byte, bindingNonceBytes)

	_, err := io.ReadFull(m.random, raw)
	err = porterr.SanitizeTo(ctx, m.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		return "", fmt.Errorf("magiclink: read random source: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// buildLink assembles the URL the message carries.
//
// next is query-escaped, so a target with its own query string arrives intact
// rather than merging into the link's own parameters.
func (m *Links) buildLink(token, next string) string {
	q := url.Values{}
	q.Set("token", token)
	q.Set("next", next)

	return m.baseURL + m.confirmPath + "?" + q.Encode()
}

// Renderer turns a link and its redirect target into the message to send.
//
// Whatever it returns, the recipient is forced to the address that was
// submitted: a renderer is for wording, not for choosing who receives a live
// sign-in link.
//
// When a consumer supplies none, the library uses its own: a plain-text message
// carrying the link and saying that it expires shortly and can be used once,
// naming no product, brand or organisation. WithRenderer replaces it.
type Renderer func(link, next string) notify.Message

// defaultRenderer writes a neutral plain-text message.
//
// It names no product, brand or organisation, because scrty does not know the
// consumer's and must not invent one. A consumer who wants their name in the
// message supplies a Renderer through WithRenderer.
//
// It leaves From empty, so the sender's own configured address is used.
func defaultRenderer(link, _ string) notify.Message {
	return notify.Message{
		Subject: "Your sign-in link",
		TextBody: "Use this link to sign in:\n\n" + link +
			"\n\nIt expires shortly and can be used once." +
			"\n\nIf you did not ask to sign in, you can ignore this message.\n",
	}
}

// Redeem spends a link and reports who it authenticates.
//
// The order is the one-time-token capability's: the token is checked, the
// refusal checks run, and the token is consumed last and atomically. Account
// resolution is placed inside that ordering as the first refusal check, so a
// user who has been deleted, disabled or reassigned costs the holder nothing —
// the link stays redeemable until it expires — and of several racing
// redemptions of one link at most one succeeds.
//
// bindingNonce is the value RequestResult carried back from the device that
// asked for the link. It is ignored when WithSameDeviceBinding(false) was
// given.
//
// Expiry is judged again at the spend: a link whose expiry passes while the
// checks run, a slow check or the step that issues the caller's credential
// included, is refused as ErrInvalidLink and stays unspent.
//
// Every failure except a consumer check's is ErrInvalidLink: a caller cannot
// tell a wrong token from a disabled user from a store outage. A consumer
// check's error is returned unchanged, or as the library's fixed error when
// its chain cannot be walked.
func (m *Links) Redeem(ctx context.Context, token, bindingNonce string, checks ...Check) (Redemption, error) {
	var (
		resolved Redemption

		// refusal holds whatever a check returned. onetime.Redeem hands that
		// error straight back, and capturing it here is what lets a consumer's
		// own error be told apart from the capability's own refusals without
		// guessing from an error's shape.
		refusal error
	)

	all := make([]onetime.Check, 0, len(checks)+1)

	// The account resolver goes first. Placing it here rather than before the
	// call is what puts it under the capability's ordering guarantee: it runs
	// before the consume, and its refusal leaves the token unspent.
	all = append(all, func(ctx context.Context, tok onetime.Token) error {
		details, err := m.resolveRedemption(ctx, tok)
		if err != nil {
			refusal = err

			return err
		}

		// Only the grants in force now are kept: an expired or future
		// primary grant leaves the principal with no active role. The flow
		// has no clock of its own, so it reads the system's.
		principal := identity.PrincipalFromDetailsAt(details, time.Now())
		resolved = Redemption{Principal: *principal, PasswordChangedAt: details.PasswordChangedAt}

		return nil
	})

	for _, check := range checks {
		if check == nil {
			continue
		}

		all = append(all, func(ctx context.Context, _ onetime.Token) error {
			err := check(ctx, resolved.Principal, resolved.PasswordChangedAt)
			// redemptionError reads it with errors.Is: a hostile chain becomes
			// the sanitizer's fault, returned as the check's error, never
			// ErrInvalidLink.
			err = porterr.SanitizeTo(ctx, m.logger, err, porterr.ErrUnwalkable)
			if err != nil {
				refusal = err

				return err
			}

			return nil
		})
	}

	if !m.binding {
		bindingNonce = ""
	}

	if _, err := m.tokens.Redeem(ctx, token, bindingNonce, all...); err != nil {
		return Redemption{}, m.redemptionError(ctx, err, refusal)
	}

	return resolved, nil
}

// resolveRedemption loads the user the link was minted for.
//
// D7: the token's subject is the user reference, and the reference is what is
// loaded. A username or an address is a reusable handle — reissued to somebody
// else, it would let a link minted for the first person authenticate the
// second — so the recorded reference is the only thing trusted here, and a
// loader that answers with a different one is refused rather than believed.
func (m *Links) resolveRedemption(ctx context.Context, tok onetime.Token) (*identity.Details, error) {
	user := identity.UserID(tok.Subject)

	details, err := m.users.LoadByUserID(ctx, user)
	err = porterr.SanitizeTo(ctx, m.logger, err, porterr.ErrUnwalkable)

	switch {
	case errors.Is(err, identity.ErrUserNotFound):
		m.logger.LogAttrs(ctx, slog.LevelDebug, "magiclink: the link's user no longer exists")

		return nil, ErrInvalidLink
	case err != nil:
		m.logger.LogAttrs(ctx, slog.LevelError,
			"magiclink: the link's user could not be loaded", diag.Failure("user-loader", err)...)

		return nil, ErrInvalidLink
	case details == nil || !details.Active:
		m.logger.LogAttrs(ctx, slog.LevelDebug, "magiclink: the link's user is not active")

		return nil, ErrInvalidLink
	case details.ID != user:
		m.logger.LogAttrs(ctx, slog.LevelError,
			"magiclink: the loader returned a different user than the link records")

		return nil, ErrInvalidLink
	}

	return details, nil
}

// redemptionError maps a failure from the token capability to what the caller
// sees.
//
// A consumer's own check error passes through as the check returned it, already
// sanitized: unchanged when its chain can be walked, the library's fixed error
// when it cannot. Everything else becomes ErrInvalidLink, logged at debug for
// the traffic that is simply wrong and at error for the traffic that means
// something is broken. No record here carries the presented token or the
// binding value.
func (m *Links) redemptionError(ctx context.Context, err, refusal error) error {
	switch {
	case err == nil:
		return nil

	case refusal != nil:
		// A check refused, and onetime.Redeem returned its error verbatim.
		if errors.Is(refusal, ErrInvalidLink) {
			// One of this package's own refusals, already logged where it was
			// decided.
			return ErrInvalidLink
		}

		return refusal

	case errors.Is(err, onetime.ErrInvalidToken):
		// The capability reports a wrong, expired, consumed, wrongly bound or
		// unreadable token identically, and so does this package. A store
		// failure behind it was logged there, at error.
		m.logger.LogAttrs(ctx, slog.LevelDebug, "magiclink: the presented link is not redeemable")

		return ErrInvalidLink

	default:
		// Defensive: onetime.Redeem's documented contract returns only
		// ErrInvalidToken or a check's own error, both handled above, so this
		// branch is unreachable today. diag.Failure keeps it safe if that
		// contract ever widens.
		m.logger.LogAttrs(ctx, slog.LevelError,
			"magiclink: redeeming the link failed", diag.Failure("token-store", err)...)

		return ErrInvalidLink
	}
}

// PurgeExpired deletes the magic-link tokens that are expired and also older
// than the issuance window, and reports how many it removed. It follows the
// one-time manager's rule exactly: a token still inside the issuance window is
// kept even when expired, so a purge never lowers the count that
// WithIssuanceLimit decides on, and only this flow's own purpose is touched.
//
// A token store that cannot purge yields an error matching
// onetime.ErrReapUnsupported. Nothing calls it on a timer; ExpiryTask wraps it
// for a sweep.
func (m *Links) PurgeExpired(ctx context.Context) (int, error) {
	return m.tokens.PurgeExpired(ctx)
}

// ExpiryTask returns the task that deletes the expired magic-link tokens of links by
// purging the token manager it wraps, exactly as links.PurgeExpired does.
//
// The task is named "magiclink-tokens". It sets no Interval, because only the
// deployment knows its cadence, and it accepts no cutoff: the token manager
// derives its own from its issuance window. It never deletes a token still
// inside that window, expired or not, so a sweep cannot free issuance quota.
// A store that cannot purge yields an error matching
// expiry.ErrPurgeUnsupported.
func ExpiryTask(links *Links) expiry.Task {
	return onetime.ExpiryTaskNamed("magiclink-tokens", links.tokens)
}
