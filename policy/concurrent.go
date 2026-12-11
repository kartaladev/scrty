package policy

import (
	"context"
	"errors"
	"fmt"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
)

//go:generate mockgen -source=concurrent.go -package=policy_test -destination=concurrent_mock_test.go -typed

// ErrTooManySessions is the reason a ConcurrentSessions denies with: the
// user is at the cap, or nothing could say whether they are.
//
// The two are deliberately one error to the caller. Telling them apart would
// mean deciding, on the login path, whether an outage is a good enough reason
// to hand out a session the cap may not allow. The cause of a failed count is
// still there to be matched — the reason wraps it, through errors.Is and
// errors.As — so an operator can see an outage without a caller having to act
// on it. The reason's text is fixed and never repeats the counter's error; a
// consumer who wants that text logs it inside their own SessionCounter.
var ErrTooManySessions = errors.New("policy: too many concurrent sessions")

// SessionCounter reports how many unexpired sessions a user holds.
//
// It is declared here, with the one method the policy needs, rather than taken
// from the session package: a session.Store satisfies it exactly as it stands,
// so a consumer passes the store they already have, and neither package has to
// import the other. A consumer counting sessions somewhere else — a read
// replica, a cache, a service of their own — implements this and nothing more.
type SessionCounter interface {
	// CountActiveByUser counts this user's unexpired sessions. The reference
	// is the consumer's own and is matched exactly as it was supplied.
	//
	// Expired sessions must not be counted, whether or not anything has swept
	// them: a session that will never be served again is not one the user is
	// holding, and counting it would refuse a login on the strength of a row
	// nobody can use.
	//
	// Superseded sessions must not be counted either: a renewal keeps its
	// predecessor only to judge a late presentation as reuse, so a renewed
	// sign-in counts once however often it is renewed.
	CountActiveByUser(ctx context.Context, user identity.UserID) (int, error)
}

// ConcurrentSessions caps how many sessions one user may hold at once,
// refusing the login that would go past the cap.
//
// It is opt-in: there is no default maximum, so a deployment that has not
// registered this policy is not quietly capped at a number this library chose.
//
// It fails closed. A count that cannot be made is a denial, not an allowance,
// because the alternative is that an unreachable store lifts the cap for
// exactly as long as it is unreachable.
//
// # Limits, stated
//
// The count and the session that follows it are not one atomic step, so a
// burst of simultaneous logins by one user can leave them holding more than
// the maximum: each login may count before any of them has stored a session.
// The cap bounds how many sessions a user accumulates, which is what it is for;
// making it exact would mean a lock across every login in the deployment.
//
// An enrolment-only session, one confined to the second-factor enrolment path
// (WithMFAEnrolmentPath), is a session like any other to the count: it counts
// against the cap until its lowered absolute deadline, 15 minutes by default,
// or until it is logged out. So whoever holds a required user's password can
// occupy that user's slots by beginning enrolments that are never confirmed,
// each for at most that lifetime.
//
// A ConcurrentSessions is safe for concurrent use and holds no state
// between logins.
type ConcurrentSessions struct {
	counter     SessionCounter
	maxSessions int
}

// Compile-time proof that this policy is one an Engine can hold.
var _ Policy = (*ConcurrentSessions)(nil)

// NewConcurrentSessions returns a policy that refuses a login by a user
// already holding maxSessions unexpired sessions, counted through counter.
//
// maxSessions is a required argument and has no default. A cap is a decision
// about a deployment's users, not something a library can guess, and a policy
// registered with a maximum nobody chose would either refuse logins that should
// stand or permit a number the consumer never agreed to.
//
// An absent counter — nil, or a non-nil interface holding a nil pointer, which
// is what an unchecked constructor result hands over — is a configuration error
// wrapping ErrConfig, as is a maximum of zero or less: a cap of zero refuses
// every login, since every user already holds at least none.
func NewConcurrentSessions(counter SessionCounter, maxSessions int) (*ConcurrentSessions, error) {
	p := &ConcurrentSessions{counter: counter, maxSessions: maxSessions}

	if p.maxSessions <= 0 {
		return nil, fmt.Errorf(
			"%w: maximum number of sessions must be positive, got %d, or the "+
				"policy would refuse every login: every user already holds at "+
				"least none",
			ErrConfig, p.maxSessions)
	}
	if nilcheck.IsNil(p.counter) {
		return nil, fmt.Errorf(
			"%w: session counter must not be nil, or no count can be made and "+
				"the policy would refuse every login it was registered to cap",
			ErrConfig)
	}

	return p, nil
}

// Name identifies this policy in logs and in configuration errors.
func (p *ConcurrentSessions) Name() string { return "concurrent-session" }

// Phases reports that this policy runs once a login has succeeded and before a
// session is established, which is the only moment at which refusing costs the
// user nothing they already had.
func (p *ConcurrentSessions) Phases() []Phase { return []Phase{PostAuthentication} }

// Evaluate denies with ErrTooManySessions when the user already holds the
// maximum, and allows otherwise.
//
// The comparison is at or above the maximum, not past it: the session this
// login would establish is the one that must not be created, so a user holding
// three of a permitted three is refused a fourth.
//
// A re-authentication (in.Reauthenticating), which every re-proof is, by
// password and by second factor alike, and which second-factor verification's
// re-judgement of its pending session is too, is judged past the maximum, not
// at it. It creates no session: the session it re-proves is already the user's and is
// among those counted, so a user holding three of a permitted three may
// re-prove any of them, and one a lowered cap left above the maximum may not.
// Judging it as a login would refuse every re-proof by a user at the cap, so a
// deployment allowing one session per user could never re-prove at all.
//
// A count that fails denies, with a reason of fixed text wrapping both
// ErrTooManySessions and the cause, so a caller can refuse on the first and an
// operator can match the second by identity or type. The counter's error text
// is not repeated in the reason.
func (p *ConcurrentSessions) Evaluate(ctx context.Context, in *Input) Decision {
	count, err := p.counter.CountActiveByUser(ctx, in.User)
	err = porterr.SanitizeTo(ctx, nil, err, porterr.ErrUnwalkable)

	if err == nil && count < 0 {
		// A count below zero is no count: reading it as under the cap would
		// lift the cap for as long as the counter misbehaves.
		err = fmt.Errorf("the counter returned the impossible count %d", count)
	}

	if err != nil {
		return Decision{
			Outcome: Deny,
			Reason: diag.Wrap(err,
				"policy: too many concurrent sessions: counting the user's sessions failed",
				ErrTooManySessions),
		}
	}

	over := count >= p.maxSessions
	if in.Reauthenticating {
		over = count > p.maxSessions
	}

	if over {
		return Decision{Outcome: Deny, Reason: ErrTooManySessions}
	}

	return Decision{}
}
