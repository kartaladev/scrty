package authenticate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/idgen"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/pkg/logsample"
)

//go:generate mockgen -destination=userloader_mock_test.go -package=authenticate_test -typed github.com/kartaladev/scrty/identity UserLoader
//go:generate mockgen -destination=encoder_mock_test.go -package=authenticate_test -typed github.com/kartaladev/scrty/authenticate/password Encoder
//go:generate mockgen -destination=idgenerator_mock_test.go -package=authenticate_test -typed github.com/kartaladev/scrty/pkg/id Generator

// referencePassword is the input the reference hash is produced from.
//
// Its value is of no consequence and it is not a secret: nothing is ever
// authenticated against it, and it exists only so that a username the store
// does not know still costs one full verification. Only the hash it produces is
// kept.
const referencePassword = "scrty reference password"

// PasswordOption configures the username-and-password provider.
//
// A nil option is skipped, so a consumer who builds the slice conditionally
// need not filter it first.
type PasswordOption func(*UsernamePasswordAuthenticator)

// WithPasswordEncoder replaces the password encoder.
//
// The default is scrty's default encoder, Argon2id with this library's
// parameters. Supply this when the stored hashes were produced by another
// algorithm, or by the same one with different parameters.
//
// Every password.Encoder recognises hashes (password.Recognizer): a stored
// hash it does not recognise costs the same as an unknown username, one
// verification against the reference hash, and the login fails. An encoder
// that recognises nothing therefore admits no one.
//
// Every password.Encoder also reports upgrades (password.Upgrader), so a
// stored hash it calls outdated is replaced at login when the caller asks with
// RequestPasswordUpgrade; without the request nothing is ever re-encoded. An
// encoder that always reports an upgrade has every successful login
// re-encoded.
//
// A nil encoder is a configuration error rather than a silent return to the
// default: a caller passing one meant to supply an encoder, and hashing under
// an algorithm they did not choose would fail to verify every credential their
// store holds.
func WithPasswordEncoder(enc password.Encoder) PasswordOption {
	return func(a *UsernamePasswordAuthenticator) { a.enc = enc; a.encSet = true }
}

// WithPasswordIDGenerator replaces the generator that names each successful
// authentication.
//
// The default is id.NewV7Generator, whose identifiers strictly increase, so a
// consumer's own records can be ordered by the authentication that produced
// them. Supply this when those records are keyed by identifiers of the
// consumer's own kind, so the two sides agree without a translation table.
//
// A nil generator is a configuration error rather than a silent return to the
// default, for the same reason a nil encoder is: the caller meant to inject
// one, and correlation that quietly used another generator's identifiers would
// look like it worked until the records were joined.
func WithPasswordIDGenerator(ids id.Generator) PasswordOption {
	return func(a *UsernamePasswordAuthenticator) { a.ids = ids; a.idsSet = true }
}

// WithPasswordLogInterval sets how often one refusal reason may be
// recorded.
//
// The default is one minute. It governs this provider's refusal logs and
// nothing else: an option that also moved, say, a rate limiter's or a policy's
// interval would make one number mean two things, and tuning either would
// silently retune the other.
//
// An interval of zero or less records every refusal. That is the documented
// override for a deployment that ships its logs somewhere that wants the whole
// stream — and the stated cost is that an attacker choosing the traffic then
// chooses the log volume.
func WithPasswordLogInterval(interval time.Duration) PasswordOption {
	return func(a *UsernamePasswordAuthenticator) { a.logEvery = interval; a.logEverySet = true }
}

// WithPasswordLogger replaces the logger. The default is the logger of the
// chain handling the request, else slog.Default() when the record is written.
//
// A nil logger, typed nil included, fails construction with [ErrConfig]: the
// default needs no option, so a nil here is a wiring mistake.
func WithPasswordLogger(logger *slog.Logger) PasswordOption {
	return func(a *UsernamePasswordAuthenticator) { a.logger = logger; a.loggerSet = true }
}

// WithPasswordUsernameInRefusalLogs writes the submitted username in refusal records,
// which by default carry the reason only.
//
// Users type email addresses, and sometimes passwords, into the username
// field, and every unknown username then reaches the log.
func WithPasswordUsernameInRefusalLogs() PasswordOption {
	return func(a *UsernamePasswordAuthenticator) { a.logUsername = true }
}

// The reasons a refusal is recorded under. They are the sampler's keys, so each
// is held back independently: a flood of unknown usernames, or of clients
// hanging up, cannot bury the one record saying the user store is down.
// reasonUserLoadFailed also names the user loader in diag.Failure's record, so
// its value is the word an operator sees, not a synonym for it.
const (
	reasonUnknownUser    = "unknown-user"
	reasonUserLoadFailed = "user-loader"
	// reasonCallerEnded names a load the caller's own context ended. It is not
	// an outage, so it has a key of its own.
	reasonCallerEnded = "caller-ended"

	reasonWrongPassword   = "wrong-password"
	reasonAccountInactive = "account-inactive"
	// reasonNoPasswordHash and reasonUnrecognisedHash name a known user whose
	// stored hash the encoder cannot verify: none at all, or one it does not
	// recognise.
	reasonNoPasswordHash   = "no-password-hash"
	reasonUnrecognisedHash = "unrecognised-hash"
)

// defaultRefusalLogInterval is how often one refusal reason is recorded when no
// interval is configured.
const defaultRefusalLogInterval = time.Minute

// UsernamePasswordAuthenticator resolves a username and password against a user
// loader. It is an Authenticator, a DecoyVerifier, VerificationSlots and a
// logsample.Flusher.
//
// Build it with NewUsernamePasswordAuthenticator; the zero value is not
// usable, because it has no user loader, no encoder and no reference hash.
// Every field is fixed at construction, so it is safe for concurrent use.
type UsernamePasswordAuthenticator struct {
	users identity.UserLoader

	enc    password.Encoder
	encSet bool

	ids    id.Generator
	idsSet bool

	logger      *slog.Logger
	loggerSet   bool // WithPasswordLogger was applied
	logEvery    time.Duration
	logEverySet bool

	// logUsername writes the submitted username into a refusal record. Off by
	// default; set by WithPasswordUsernameInRefusalLogs.
	logUsername bool

	// emailLogin is set by WithEmailLogin; emails is the user loader's email
	// port, and nil unless emailLogin is set.
	emailLogin bool
	emails     identity.EmailLoader

	// refusals holds back repeated refusal records. Its reporter writes to the
	// same logger, so nothing it suppresses is lost.
	refusals *logsample.Sampler
	// summaries remembers where each reason's last record went, so its
	// summary goes there and nowhere else.
	summaries ctxlog.Summaries

	// reference is the hash an unknown username is verified against, so that
	// path costs the same as a known one. It is produced once, at construction.
	reference []byte

	// slots and maxWait are the derivation bound WithPasswordVerificationLimit
	// sets; slotsSet records that it was applied.
	slots    int
	maxWait  time.Duration
	slotsSet bool
	// sem holds one token per derivation in flight; its capacity is slots.
	sem chan struct{}
}

// NewUsernamePasswordAuthenticator returns a provider that resolves
// identity.UsernamePassword credentials against users.
//
// The user loader is required and has no default. scrty never substitutes an
// empty or in-memory user store for one that was not supplied: a provider that
// did would refuse every caller while looking correctly wired.
//
// Defaults: scrty's default password encoder, and id.NewV7Generator for the
// identifier each success carries. WithPasswordEncoder and
// WithPasswordIDGenerator name and replace them.
//
// Login by email is off by default, so the presented identifier is loaded as a
// username only. WithEmailLogin turns it on, and requires users to implement
// identity.EmailLoader too; construction fails with ErrConfig when it does not.
//
// The reference hash every unknown username is verified against is produced
// here, by the configured encoder, and construction fails when it cannot be. A
// literal hash in the source would be in one algorithm's format, and an encoder
// for another algorithm reports no match for it without doing any work — which
// is precisely the timing difference this reference hash exists to remove.
//
// A refusal record caused by the user loader carries a fixed reason and the
// error's Go type, never its text: log inside your own implementation of the
// user loader for full detail. Refusal records omit the submitted username
// unless WithPasswordUsernameInRefusalLogs is set; see its documentation for why that
// is not the default.
func NewUsernamePasswordAuthenticator(
	users identity.UserLoader,
	opts ...PasswordOption,
) (*UsernamePasswordAuthenticator, error) {
	if nilcheck.IsNil(users) {
		return nil, fmt.Errorf("%w: %w", ErrConfig, identity.MissingPort("user loader"))
	}

	a := &UsernamePasswordAuthenticator{users: users}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}

	if err := a.configureSlots(); err != nil {
		return nil, err
	}

	if a.emailLogin {
		emails, ok := users.(identity.EmailLoader)
		if !ok {
			return nil, fmt.Errorf("%w: login by email needs a user loader that also implements identity.EmailLoader", ErrConfig)
		}
		a.emails = emails
	}

	if a.encSet && nilcheck.IsNil(a.enc) {
		return nil, fmt.Errorf("%w: the password encoder is nil", ErrConfig)
	}
	if a.enc == nil {
		enc, err := password.NewArgon2idEncoder()
		if err != nil {
			return nil, fmt.Errorf("%w: building the default password encoder: %w", ErrConfig, err)
		}
		a.enc = enc
	}

	if a.idsSet && nilcheck.IsNil(a.ids) {
		return nil, fmt.Errorf("%w: the authentication identifier generator is nil", ErrConfig)
	}
	if a.ids == nil {
		a.ids = id.NewV7Generator()
	}

	if a.loggerSet && nilcheck.IsNil(a.logger) {
		return nil, fmt.Errorf("%w: the logger is nil; WithPasswordLogger needs a logger", ErrConfig)
	}
	if a.logger == nil {
		a.logger = ctxlog.Routing()
	}
	if !a.logEverySet {
		a.logEvery = defaultRefusalLogInterval
	}
	a.refusals = logsample.New(a.logEvery, logsample.WithReporter(a.reportSuppressed))

	reference, err := a.enc.Encode(referencePassword)
	// The encoder is the consumer's, and so is its error, which a caller
	// checks once it comes back wrapped. Construction has no request context;
	// a.logger is already set.
	err = porterr.SanitizeTo(context.Background(), a.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		// ErrConfig already matched regardless of cause: every failure of
		// this probe is a construction error, so it is named as a kind here
		// rather than left to match only when it happens to be the cause.
		return nil, diag.Wrap(err, fmt.Sprintf("%s: encoding the timing-equalisation reference hash", ErrConfig), ErrConfig)
	}
	a.reference = reference

	return a, nil
}

// Authenticate resolves a username and password against the user loader.
//
// Every refusal of the credential returns the bare ErrAuthenticationFailed,
// with nothing wrapped and nothing added, so an unknown username, a wrong
// password and a wrong password on an inactive account are one answer rather
// than three. What separates them goes to the log, where an operator sees it
// and a caller does not.
//
// The one refusal with more beneath it is a correct password on an inactive
// account: ErrAuthenticationFailed joined with ErrAccountInactive. Active is
// read only after the password verifies, so the extra error reveals nothing to
// anyone without the password, and costs the same single verification.
//
// A user loader that fails with anything other than identity.ErrUserNotFound
// is not a refusal: the credential was never judged. That returns the bare
// ErrUnavailable, with none of the loader's text, and an error-level record
// naming the failure's Go type. It costs the same verification against the
// reference hash as an unknown username, so its timing tells nothing either.
// See ErrUnavailable for what it reveals and how httpsec answers it.
//
// The one load failure that is not an outage is the caller's own: when ctx has
// ended and the loader's error is, or wraps, ctx's own error or its cause, the
// store did not fail, the caller left. That returns the uniform failure joined
// with ctx's error, and with its cause when that differs, so the error matches
// ErrAuthenticationFailed and ctx.Err() alike, and nothing of the loader's own
// error. A caller that charges refusals can charge it, so a client that hangs
// up mid-login cannot spend password work that nothing counts, and can tell
// from the error that no password was compared. A loader that fails with some
// other error after the caller left, or with a deadline of its own while the
// caller still waits, is still unavailable.
//
// A username the store does not know is still verified, against the reference
// hash built at construction. Returning early there would make the unknown-user
// path measurably faster than the wrong-password one, which turns the login
// endpoint into a way to enumerate accounts without ever guessing a password.
//
// So is a known user without a usable hash: one whose stored hash is empty, or
// one the encoder does not recognise (password.Recognizer).
// Match refuses either without deriving anything, so it would be as fast, and
// as telling, as an early return. The provider spends exactly one verification
// against the reference hash instead — never that and the stored one, which
// would make a wrong password twice as slow as an unknown user — and refuses
// whatever its verdict: the reference password is a constant, and matching it
// admits no one.
//
// With WithEmailLogin, the identifier is resolved as that option describes, and
// an identifier found as neither a username nor a verified email is refused as
// an unknown username is. When ctx carries a ResolvedIdentifier this provider
// returned for the same credentials (see WithResolved), it is authenticated
// without loading the user again.
//
// The principal of a success is dated at the authentication's Time
// (identity.PrincipalFromDetailsAt): only the grants in force then are kept,
// and when the primary grant is not, the principal has no active role.
//
// The attempt runs under one of the authenticator's derivation slots
// (WithPasswordVerificationLimit), taken before the user is loaded, unless ctx
// already holds one (VerificationSlots). Without one it waits for a slot,
// bounded only by ctx, and is never refused as busy. A ctx that ends while
// waiting returns the uniform failure joined with ctx's error, as a load the
// caller's end cut short does: nothing was loaded and no password compared.
//
// Only *identity.UsernamePassword is handled; anything else is skipped. That is
// the stated limit: a consumer whose transport carries a password in a type of
// its own converts to identity.NewUsernamePassword, or writes an Authenticator
// of its own. Accepting any credential that merely looked like a username and a
// password would mean guessing at where the secret is and whether cleanup wipes
// it, and a wrong guess there leaves the password resident after a success.
func (a *UsernamePasswordAuthenticator) Authenticate(ctx context.Context, credentials identity.Credentials) (*Authentication, error) {
	creds, ok := credentials.(*identity.UsernamePassword)
	if !ok || creds == nil {
		// A typed nil is not credentials of any kind: dereferencing it panics, so
		// it is refused as unsupported like any kind this provider does not handle.
		return nil, ErrUnsupportedCredentials
	}

	// One slot covers the whole attempt, the load included, so every path's
	// single derivation runs under it. Under a slot the caller already holds
	// (AcquireVerification) none is taken.
	release, err := a.waitSlot(ctx)
	if err != nil {
		// No password was compared and nothing was loaded: the caller left
		// while waiting, which reads as a load the caller's own end cut short.
		return nil, endedByCaller(ctx)
	}
	defer release()

	// The encoder port takes a string, so this copy of the secret cannot be
	// wiped the way the credential's own buffer can. It is confined to this
	// call and dies with it; widening its lifetime would widen what a memory
	// dump reaches.
	presented := string(creds.Password)

	r, carried := a.resolvedFrom(ctx)
	if carried && !r.names(creds.Username) {
		// Deliberately unused: the verification is the point, not its verdict.
		_ = a.enc.Match(presented, a.reference)

		// Not routine: the caller resolved one identifier and presented
		// another, so a lockout keyed on the first would not cover the second.
		a.refuse(ctx, slog.LevelError, reasonResolvedMismatch, creds.Username,
			slog.String("reason", reasonResolvedMismatch))

		return nil, ErrAuthenticationFailed
	}
	if !carried {
		r = a.resolve(ctx, creds.Username)
	}

	if r.outcome != resolvedUser {
		// Every refusal before a stored hash is read costs one verification
		// against the reference hash, so an unknown identifier, a conflict and
		// an outage take as long as a wrong password. Deliberately unused.
		_ = a.enc.Match(presented, a.reference)

		switch r.outcome {
		case resolvedUnavailable, resolvedEnded:
			// Recorded where the lookup failed. Bare, or joined with the
			// caller's own context error: nothing of the loader's text.
			return nil, r.err
		case resolvedConflict:
			// Recorded and reported where the conflict was found.
			return nil, ErrAuthenticationFailed
		default:
			// Routine: someone mistyped a username, or is guessing at them.
			a.refuse(ctx, slog.LevelDebug, reasonUnknownUser, creds.Username,
				slog.String("reason", reasonUnknownUser))

			return nil, ErrAuthenticationFailed
		}
	}

	details := r.details

	if reason, level, usable := a.usableHash(details.Password); !usable {
		// Deliberately unused, and never consulted: the reference password is a
		// library constant, so admitting on this verdict would let anyone who
		// reads the source into every account without a usable hash. One
		// verification, as an unknown username costs, and not two.
		_ = a.enc.Match(presented, a.reference)

		a.refuse(ctx, level, reason, creds.Username, slog.String("reason", reason))

		return nil, ErrAuthenticationFailed
	}

	if !a.enc.Match(presented, details.Password) {
		a.refuse(ctx, slog.LevelDebug, reasonWrongPassword, creds.Username,
			slog.String("reason", reasonWrongPassword))

		return nil, ErrAuthenticationFailed
	}

	// Only now. Reading Active first would answer "is this account disabled?"
	// for any username, without the password — which is the same enumeration
	// the reference hash above exists to prevent, by another route.
	if !details.Active {
		// Worth an operator's attention: whoever this is holds the account's
		// current password, so a disabled account is all that is stopping them.
		a.refuse(ctx, slog.LevelWarn, reasonAccountInactive, creds.Username,
			slog.String("reason", reasonAccountInactive))

		// Joined beneath the uniform failure, never in its place: every caller
		// matching ErrAuthenticationFailed refuses it as before, and only one
		// that asks for ErrAccountInactive learns more — which is no more than
		// the caller already proved by presenting the right password.
		return nil, errors.Join(ErrAuthenticationFailed, ErrAccountInactive)
	}

	// Named before the wipe, so a generator that cannot mint an identifier
	// leaves the caller holding the credentials it presented rather than a
	// wiped buffer and an error.
	eventID, err := idgen.New(a.ids)
	err = porterr.SanitizeTo(ctx, a.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		return nil, fmt.Errorf("authenticate: naming the authentication: %w", err)
	}

	// The caller is authenticated, so nothing needs the secret again. Wiping
	// here rather than leaving it to the caller means the shortest possible
	// window in which a heap dump, a core file or a crash report could carry
	// it. Refusals deliberately do not wipe: the caller still owns credentials
	// nothing accepted, and may want to present them to another provider.
	//
	// The error is reported rather than ignored: a cleanup that could not wipe
	// leaves the secret resident, and a caller relying on the wipe must hear
	// about it. It is not an authentication failure — the caller was resolved.
	if err := creds.Cleanup(); err != nil {
		return nil, fmt.Errorf("authenticate: wiping the presented password: %w", err)
	}

	a.prepareUpgrade(ctx, details, presented)

	// One instant names the authentication and dates its principal: only the
	// grants in force at it are kept, and an expired or future primary grant
	// leaves the principal with no active role rather than promoting another.
	now := time.Now()

	return &Authentication{
		ID:                eventID,
		Credentials:       creds,
		Principal:         identity.PrincipalFromDetailsAt(details, now),
		Time:              now,
		PasswordChangedAt: details.PasswordChangedAt,
	}, nil
}

// endedByCaller is the uniform failure for a load ctx's own end cut short:
// ErrAuthenticationFailed joined with ctx's error, and with its cause when
// that is a different error. It carries nothing of the loader's own error,
// whose text may quote what the store holds.
//
// The cause is consumer input, read under the bounded walk: one the walk gives
// up on is left out, as it may hang or panic whoever reads the returned error
// next. The hang-up check that led here read the same cause and recorded its
// abort, so this read records none.
func endedByCaller(ctx context.Context) error {
	return errors.Join(append([]error{ErrAuthenticationFailed}, contextErrs(ctx)...)...)
}

// usableHash reports whether the stored hash is one the encoder would verify,
// and when it is not, the refusal reason and level to record it under.
//
// An empty hash is unusable: the user has no password, typically because the
// account was created by federated login. A non-empty hash is unusable when the
// encoder does not recognise it — a hash in another algorithm's format,
// malformed, or demanding more work than the encoder allows.
//
// Either way Match would refuse without deriving anything, and the refusal
// would be measurably faster than a wrong password; the caller spends the
// reference verification instead.
func (a *UsernamePasswordAuthenticator) usableHash(stored []byte) (reason string, level slog.Level, usable bool) {
	if len(stored) == 0 {
		// Routine: a federated user tried the password form.
		return reasonNoPasswordHash, slog.LevelDebug, false
	}

	if !a.enc.Recognizes(stored) {
		// Not routine: the store holds a hash the configured encoder cannot
		// verify, so this user cannot log in until an operator migrates it or
		// configures the matching encoder.
		return reasonUnrecognisedHash, slog.LevelWarn, false
	}

	return "", 0, true
}

// refuse records one refusal, through the sampler.
//
// The record never carries the presented password, and never says more than
// the reason it is keyed by: what a refusal reveals belongs in the log, not in
// the error, and a record that quoted the secret would move the secret into
// every system the logs are shipped to. It also never carries the submitted
// username, unless the consumer set WithPasswordUsernameInRefusalLogs: users type
// email addresses, and sometimes passwords, into that field, and every
// unknown username would otherwise reach the log.
//
// reason both keys the sampler and, where a caller does not supply its own
// "reason" attribute in recordAttrs, is not written on the caller's behalf:
// every call site names what it records, so a record built from
// diag.Failure carries the one reason word that helper chose.
func (a *UsernamePasswordAuthenticator) refuse(ctx context.Context, level slog.Level, reason, username string, recordAttrs ...slog.Attr) {
	write, suppressed := a.refusals.Allow(reason, time.Now())
	if !write {
		return
	}

	a.summaries.Note(ctx, a.logger, reason)

	attrs := append([]slog.Attr{}, recordAttrs...)
	if a.logUsername {
		attrs = append(attrs, slog.String("username", username))
	}
	attrs = append(attrs, slog.Int("suppressed", suppressed))

	a.logger.LogAttrs(ctx, level, "authentication refused", attrs...)
}

// reportSuppressed writes the count of refusals the sampler held back and is
// about to forget.
//
// Without it, a burst that never recurs takes its count with it, and the logs
// say one refusal happened where there were fifty. It runs on the goroutine
// whose Allow or FlushRefusalLogs call triggered it, so it only logs.
func (a *UsernamePasswordAuthenticator) reportSuppressed(reason string, suppressed int) {
	a.summaries.For(a.logger, reason).LogAttrs(context.Background(), slog.LevelInfo, "authentication refusals suppressed",
		slog.String("reason", reason),
		slog.Int("suppressed", suppressed))
}

// FlushRefusalLogs reports every refusal held back but not yet counted, then
// forgets every reason, so the next refusal of each is written.
//
// It reports no error: this provider's reporter only writes a log record, which
// cannot fail in a way it could report. The error is in the signature because
// logsample.Flusher is implemented by components whose reporters can.
func (a *UsernamePasswordAuthenticator) FlushRefusalLogs() error {
	a.refusals.Flush()

	return nil
}

// VerifyDecoy verifies the presented password against the reference hash built
// at construction, through the configured encoder, and discards the verdict.
//
// It never loads the user, so a slow user store cannot tell a decoy from a
// real verification, or reveal whether an account exists. It reports handled
// only for *identity.UsernamePassword; any other credentials are declined
// without any hashing.
//
// The verification runs under one of the authenticator's derivation slots, or
// under the one ctx already holds (VerificationSlots). Without one it waits,
// bounded only by ctx; a ctx that ends while waiting reports handled without
// hashing, because the caller it would have equalised has gone.
func (a *UsernamePasswordAuthenticator) VerifyDecoy(ctx context.Context, credentials identity.Credentials) bool {
	creds, ok := credentials.(*identity.UsernamePassword)
	if !ok || creds == nil {
		return false
	}

	// Under a slot the caller already holds none is taken. A caller whose
	// context ends while waiting has left, so nothing is left to equalise.
	release, err := a.waitSlot(ctx)
	if err != nil {
		return true
	}
	defer release()

	// Deliberately unused: the verification is the point, not its verdict.
	_ = a.enc.Match(string(creds.Password), a.reference)

	return true
}

var (
	_ Authenticator     = (*UsernamePasswordAuthenticator)(nil)
	_ DecoyVerifier     = (*UsernamePasswordAuthenticator)(nil)
	_ logsample.Flusher = (*UsernamePasswordAuthenticator)(nil)
)
