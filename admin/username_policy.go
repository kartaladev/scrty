package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
)

// UsernamePolicy decides whether a new username is acceptable. Users runs it
// after its own fixed checks, which no policy can relax: the username is not
// blank, has no leading or trailing white space, is valid UTF-8, holds no
// control character and is within MaxTextBytes.
//
// It runs on Users.Create, and on Users.Update when the change names a
// username that differs, byte for byte, from the stored one. It does not run
// when an update re-sends the stored username, on Importer.Import, or on
// just-in-time provisioning through the identity store, whose username is
// whatever the provisioning caller passes (the OIDC broker passes the
// provider's email claim). A consumer who wants this policy there checks the
// email with DefaultUsernamePolicy, or its own, in its admission rule or by
// wrapping the provisioner.
//
// A policy decides what a username may look like; it cannot make two
// usernames that differ only in letter case coexist, which the store refuses
// whatever the policy (UserStore).
//
// CheckUsername returns nil to accept the username. A non-nil error refuses
// it: the call fails with an error matching ErrInvalidInput, and only that
// reason, even when the policy's error matches another of this package's
// reasons. The policy's own text never reaches the result, since it may quote
// the username; the policy's error stays reachable with errors.As, except as
// an AlreadyExistsError. A policy that panics is not recovered. A policy is
// called concurrently when Users is, so it must be safe for concurrent use.
type UsernamePolicy interface {
	CheckUsername(username string) error
}

// DefaultUsernamePolicy returns the policy Users applies when
// WithUsernamePolicy is not given. It refuses a username that holds a Unicode
// format character (category Cf, such as U+200B ZERO WIDTH SPACE, U+200D ZERO
// WIDTH JOINER, U+2060 WORD JOINER, U+FEFF or U+00AD SOFT HYPHEN) anywhere, or
// that is not in Unicode Normalization Form C, so two usernames that look the
// same to a person are not two accounts. It also refuses text that is not
// valid UTF-8, so it can be applied on its own, for example to rows before
// they are imported.
//
// Its refusals match ErrInvalidInput and name the rule broken, never the
// username. It does not catch every invisible or blank character. For
// example, it accepts U+3164 HANGUL FILLER, U+034F COMBINING GRAPHEME JOINER,
// variation selectors, U+2028 and U+2029 or a no-break space inside the name,
// U+2800 BRAILLE PATTERN BLANK, private-use characters and a leading combining
// mark. It does not fold compatibility variants either: it checks NFC, not
// NFKC, so fullwidth letters stay distinct and `ａｌｉｃｅ` can sit beside
// `alice`. Nor does it detect lookalikes across scripts. A consumer policy
// can refuse all of those. Names in scripts that need U+200C or
// U+200D, such as some Indic and Persian names, are refused; a consumer policy
// can allow them.
func DefaultUsernamePolicy() UsernamePolicy { return defaultUsernamePolicy{} }

// defaultUsernamePolicy is DefaultUsernamePolicy's policy. Its errors carry
// fixed text, so Users passes them through unredacted.
type defaultUsernamePolicy struct{}

func (defaultUsernamePolicy) CheckUsername(username string) error {
	switch {
	case !utf8.ValidString(username):
		return invalid("username is not valid UTF-8")
	case strings.ContainsFunc(username, isFormatChar):
		return invalid("username contains an invisible format character (Unicode category Cf)")
	case !norm.NFC.IsNormalString(username):
		return invalid("username is not in Unicode Normalization Form C")
	}

	return nil
}

func isFormatChar(r rune) bool { return unicode.Is(unicode.Cf, r) }

// WithUsernamePolicy sets the policy a new username is checked against, on
// top of the fixed checks Users always makes (see UsernamePolicy). Use it to
// allow U+200D where a script needs it, to restrict usernames to ASCII, or to
// add a confusables check. A nil policy, typed nil included, and the option
// given twice, fail NewUsers with an error matching ErrConfig.
//
// Default: DefaultUsernamePolicy.
func WithUsernamePolicy(policy UsernamePolicy) UsersOption {
	return usersOption(func(c *usersConfig) error {
		if nilcheck.IsNil(policy) {
			return fmt.Errorf("%w: username policy is nil; leave admin.WithUsernamePolicy out for the default", ErrConfig)
		}

		if c.usernamePolicy != nil {
			return fmt.Errorf("%w: admin.WithUsernamePolicy was given twice", ErrConfig)
		}

		c.usernamePolicy = policy

		return nil
	})
}

// checkUsername runs the configured policy on a username that passed the
// fixed checks. A consumer policy's refusal is redacted (usernameRefusedError).
func (u *Users) checkUsername(ctx context.Context, username string) error {
	policy := u.cfg.usernamePolicy

	err := policy.CheckUsername(username)
	if err == nil {
		return nil
	}

	if _, ok := policy.(defaultUsernamePolicy); ok {
		return err
	}

	return &usernameRefusedError{cause: porterr.SanitizeTo(ctx, u.cfg.logger, err, porterr.ErrUnwalkable)}
}

// usernameRefusedError is a consumer policy's refusal. Its text is fixed, as
// the cause's may quote the username, and it matches ErrInvalidInput alone:
// it has no Unwrap, so errors.Is never reaches the cause. errors.As does,
// except for AlreadyExistsError, which would name a second reason. The cause
// has been walked once (porterr), so asking it is bounded.
type usernameRefusedError struct{ cause error }

func (e *usernameRefusedError) Error() string {
	return "admin: invalid input: the username policy refused the username"
}

func (e *usernameRefusedError) Is(target error) bool { return target == ErrInvalidInput }

func (e *usernameRefusedError) As(target any) bool {
	switch target.(type) {
	case *AlreadyExistsError, **AlreadyExistsError:
		return false
	}

	return errors.As(e.cause, target)
}
