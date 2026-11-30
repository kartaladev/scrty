package recovery

//go:generate mockgen -destination=mfamethod_mock_test.go -package=recovery_test -typed github.com/kartaladev/scrty/authenticate/mfa Method

import (
	"context"
	"fmt"
	"slices"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/porterr"
)

// MFAKind is the Kind of the authenticators MFAEnrolments lists: one reference
// per enrolled method, with the method's name as the identifier, as
// {"mfa", "totp"}.
const MFAKind = "mfa"

const (
	errTextMFALookup  = "recovery: mfa enrolment lookup failed"
	errTextMFARemoval = "recovery: mfa enrolment removal failed"
)

// MFAEnrolments returns the authenticator kind over a set of MFA methods, so a
// recovery resets the user's second factors. Its Kind is MFAKind.
//
// Held lists, in the order the methods are given, every method whose Enrolled
// reports a confirmed enrolment for the user. A lookup that fails is returned
// as an error, never taken as holding nothing, so a recovery is refused rather
// than planned over an incomplete list.
//
// Usable lists what Held lists, with each reference's Channel set to its
// method's declared channel.
//
// Remove removes each named enrolment through that method's RemoveEnrolment,
// in the order of the references, and stops at the first error. A reference to
// a method not in the set is ignored. After a method reports the removal, the
// kind reads that method's Enrolled again, and fails the removal when the user
// is still enrolled, or when that lookup fails: a method that reports a removal
// it did not make would otherwise leave a lost or stolen second factor valid
// after the recovery. A user still enrolled fails with an error matching
// mfa.ErrEnrolmentNotRemoved. The error names the method, never the user.
// Removals already made by earlier references stay made.
//
// Inside a Recoverer the proofs are already spent when the reset runs, so a
// failed reset ends that recovery: the user starts a new one. Only a caller of
// Remove itself can retry it, which removes an absent enrolment without error.
//
// The set is validated by mfa.LookupsFor, so an empty set, a nil method,
// duplicate names or any other wrongly declared method is refused. Every
// refusal wraps ErrConfig.
//
// There is no default set: the library cannot guess which methods a consumer
// serves.
//
// The returned kind holds no logger: the abort records of its port calls go to
// the logger of the chain handling the request, else slog.Default() when the
// record is written, not to WithLogger.
func MFAEnrolments(methods ...mfa.Method) (AuthenticatorKind, error) {
	if _, err := mfa.LookupsFor(methods...); err != nil {
		return nil, fmt.Errorf("%w: mfa enrolments: %w", ErrConfig, err)
	}

	return mfaKind{methods: slices.Clone(methods)}, nil
}

// mfaKind is the AuthenticatorKind over a validated set of MFA methods.
type mfaKind struct {
	methods []mfa.Method
}

func (mfaKind) Kind() string { return MFAKind }

func (k mfaKind) Held(ctx context.Context, user identity.UserID) ([]AuthenticatorRef, error) {
	return k.enrolled(ctx, user, false)
}

// Usable lists the same enrolments as Held, every one of which can
// authenticate, each with Channel set to its method's declared channel, so the
// way-back check can tell an email-channel method from the rest.
func (k mfaKind) Usable(ctx context.Context, user identity.UserID) ([]AuthenticatorRef, error) {
	return k.enrolled(ctx, user, true)
}

// enrolled lists user's confirmed enrolments in configuration order, with each
// method's channel when withChannel is set.
func (k mfaKind) enrolled(ctx context.Context, user identity.UserID, withChannel bool) ([]AuthenticatorRef, error) {
	var refs []AuthenticatorRef

	for _, m := range k.methods {
		enrolled, err := m.Enrolled(ctx, user)
		err = porterr.SanitizeTo(ctx, nil, err, porterr.ErrUnwalkable)
		if err != nil {
			return nil, diag.Wrap(err, errTextMFALookup)
		}

		if enrolled {
			ref := AuthenticatorRef{Kind: MFAKind, ID: m.Name()}
			if withChannel {
				ref.Channel = m.Channel()
			}

			refs = append(refs, ref)
		}
	}

	return refs, nil
}

func (k mfaKind) Remove(ctx context.Context, user identity.UserID, refs []AuthenticatorRef) error {
	for _, ref := range refs {
		if ref.Kind != MFAKind {
			continue
		}

		m, ok := k.method(ref.ID)
		if !ok {
			continue
		}

		if err := removeConfirmed(ctx, m, user); err != nil {
			return err
		}
	}

	return nil
}

// method returns the method of the set named name.
func (k mfaKind) method(name string) (mfa.Method, bool) {
	i := slices.IndexFunc(k.methods, func(m mfa.Method) bool { return m.Name() == name })
	if i < 0 {
		return nil, false
	}

	return k.methods[i], true
}

// removeConfirmed removes user's enrolment through m, then reads m's Enrolled
// again: a removal is done only once the method no longer reports the user
// enrolled, and a user still enrolled is mfa.ErrEnrolmentNotRemoved. A lookup
// that cannot confirm it is a failure too, never taken as the enrolment gone.
// Each error names the method, which is a constant identifier the set was
// validated with, and never the user.
func removeConfirmed(ctx context.Context, m mfa.Method, user identity.UserID) error {
	err := porterr.SanitizeTo(ctx, nil, m.RemoveEnrolment(ctx, user), porterr.ErrUnwalkable)
	if err != nil {
		return diag.Wrap(err, errTextMFARemoval)
	}

	enrolled, err := m.Enrolled(ctx, user)
	err = porterr.SanitizeTo(ctx, nil, err, porterr.ErrUnwalkable)
	if err != nil {
		return diag.Wrap(err, fmt.Sprintf("recovery: mfa method %q could not confirm the enrolment was removed", m.Name()))
	}

	if enrolled {
		return diag.Wrap(mfa.ErrEnrolmentNotRemoved,
			fmt.Sprintf("recovery: mfa method %q reported the enrolment removed, but it is still enrolled", m.Name()))
	}

	return nil
}
