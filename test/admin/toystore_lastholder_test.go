//go:build admin_stub

package admintest_test

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ascii"
	admintest "github.com/kartaladev/scrty/test/admin"
)

// The toy store's last-holder defects.
const (
	// A judged write refuses whenever no holder is left after it, without
	// checking whether one existed before, so an installation with no holder
	// yet is blocked.
	defectLastHolderAfterOnly defect = "last-holder-after-only"
	// Judged writes take no serialisation point: each judges holders on its
	// own, so the suite's hold never sees them wait.
	defectLastHolderUnlocked defect = "last-holder-unlocked"
)

// noHolderMessage is what the toy store logs, once per privilege per
// protected view, when a judged write finds a protected privilege with no
// holder.
const noHolderMessage = "last-holder: protected privilege has no holder"

var (
	_ admintest.ProtectionFixture = toyFixture{}
	_ admintest.ProtectedFixture  = toyFixture{}
)

// toyProtection is the last-holder protection of one protected view of the
// toy store.
type toyProtection struct {
	// privileges are the protected privileges, names folded as the
	// authorizer folds them, without duplicates, in key order.
	privileges []admin.ProtectedPrivilege
	// reported[i] is set once privileges[i] was logged as having no holder.
	reported []atomic.Bool

	logMu sync.Mutex
	log   []slog.Record
}

// toyHoldPoint is the toy store's serialisation point of judged writes,
// shared by every view of one store: one point for every privilege, which a
// toy store, judging one case's privileges only, can afford.
type toyHoldPoint struct {
	mu sync.Mutex
	// waiting counts the judged writes waiting for mu.
	waiting atomic.Int64
}

func protectionKey(p admin.ProtectedPrivilege) string {
	return p.Group + "/" + p.Resource + "/" + p.Privilege
}

func foldName(s string) string { return ascii.ToLower(ascii.TrimSpace(s)) }

// WithProtection returns a view of the store sharing its records, locks and
// serialisation point, whose judged writes protect ps.
func (f toyFixture) WithProtection(ps ...admin.ProtectedPrivilege) (admintest.Fixture, error) {
	if len(ps) == 0 {
		return nil, admin.ErrConfig
	}

	byKey := map[string]admin.ProtectedPrivilege{}

	for _, p := range ps {
		p = admin.ProtectedPrivilege{Group: foldName(p.Group), Resource: foldName(p.Resource), Privilege: foldName(p.Privilege)}
		if p.Group == "" || p.Resource == "" || p.Privilege == "" {
			return nil, admin.ErrConfig
		}

		byKey[protectionKey(p)] = p
	}

	privileges := slices.SortedFunc(maps.Values(byKey), func(a, b admin.ProtectedPrivilege) int {
		return cmp.Compare(protectionKey(a), protectionKey(b))
	})

	view := *f.s
	view.protect = &toyProtection{privileges: privileges, reported: make([]atomic.Bool, len(privileges))}

	return toyFixture{s: &view}, nil
}

// toyHold is the serialisation point HoldProtection took.
type toyHold struct {
	point *toyHoldPoint
	once  sync.Once
}

func (h *toyHold) Waiting(context.Context) (int, error) { return int(h.point.waiting.Load()), nil }

func (h *toyHold) Release() error {
	h.once.Do(h.point.mu.Unlock)

	return nil
}

// HoldProtection takes the store's serialisation point, which every judged
// write of every privilege takes.
func (f toyFixture) HoldProtection(ctx context.Context, _ admin.ProtectedPrivilege) (admintest.ProtectionHold, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f.s.point.mu.Lock()

	return &toyHold{point: f.s.point}, nil
}

// ProtectionLog returns what the protected view logged.
func (f toyFixture) ProtectionLog() []slog.Record {
	p := f.s.protect
	if p == nil {
		return nil
	}

	p.logMu.Lock()
	defer p.logMu.Unlock()

	out := make([]slog.Record, 0, len(p.log))
	for _, r := range p.log {
		out = append(out, r.Clone())
	}

	return out
}

// judges reports whether a write, judged as the condition says, runs under
// the protection.
func (s *toyStore) judges(judged bool) bool { return judged && s.protect != nil }

// judge runs write as a judged write: it takes the serialisation point, then
// the store's lock, checks every protected privilege for a holder, runs write
// on a view whose own lock is free (the store's is held for it), and checks
// again. A privilege that had a holder and has none after is refused with
// admin.LastHolderError and the write is undone.
func (s *toyStore) judge(write func(in *toyStore) error) error {
	if s.d != defectLastHolderUnlocked {
		s.point.waiting.Add(1)
		s.point.mu.Lock()
		s.point.waiting.Add(-1)

		defer s.point.mu.Unlock()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	p := s.protect
	before := make([]bool, len(p.privileges))

	for i, pp := range p.privileges {
		before[i] = s.holderExists(pp)
		if !before[i] {
			p.reportNoHolder(i)
		}
	}

	snap := s.snapshot()

	in := *s
	in.mu, in.protect = &sync.Mutex{}, nil

	if err := write(&in); err != nil {
		return err
	}

	for i, pp := range p.privileges {
		if (before[i] || s.d == defectLastHolderAfterOnly) && !s.holderExists(pp) {
			s.restore(snap)

			return admin.LastHolderError(pp)
		}
	}

	return nil
}

func (p *toyProtection) reportNoHolder(i int) {
	if !p.reported[i].CompareAndSwap(false, true) {
		return
	}

	r := slog.NewRecord(time.Now(), slog.LevelWarn, noHolderMessage, 0)
	r.AddAttrs(slog.String("privilege", protectionKey(p.privileges[i])))

	p.logMu.Lock()
	p.log = append(p.log, r)
	p.logMu.Unlock()
}

// holderExists reports whether any user holds p at the store's clock, as the
// default authorizer would judge a request: an active, live user whose first
// primary grant in force has a non-blank role that is a super role or grants
// p with scope all. Call it holding s.mu.
func (s *toyStore) holderExists(p admin.ProtectedPrivilege) bool {
	at := s.clock()

	for _, u := range s.users {
		if u.deleted || !u.active {
			continue
		}

		i := slices.IndexFunc(u.grants, func(g *identity.AssignedRole) bool {
			return g.Primary && (g.StartDate.IsZero() || !g.StartDate.After(at)) &&
				(g.ValidUntil.IsZero() || g.ValidUntil.After(at))
		})
		if i < 0 || strings.TrimSpace(u.grants[i].Name) == "" {
			continue
		}

		if g := u.grants[i]; g.SuperRole || s.grantsPrivilege(g.Name, p) {
			return true
		}
	}

	return false
}

func (s *toyStore) grantsPrivilege(role string, p admin.ProtectedPrivilege) bool {
	r, ok := s.roles[role]
	if !ok {
		return false
	}

	return slices.ContainsFunc(r.grants, func(g admin.Grant) bool {
		return g.Granted && (g.Scope == "" || g.Scope == identity.ScopeAll) &&
			foldName(g.Group) == p.Group && foldName(g.Resource) == p.Resource && foldName(g.Privilege) == p.Privilege
	})
}

// toySnapshot is the records a judged write may change, copied deeply.
type toySnapshot struct {
	users map[identity.UserID]toyUser
	roles map[string]toyRole
	held  map[string]toyReservation
}

func cloneGrants(gs []*identity.AssignedRole) []*identity.AssignedRole {
	out := make([]*identity.AssignedRole, 0, len(gs))
	for _, g := range gs {
		c := *g
		out = append(out, &c)
	}

	return out
}

func (s *toyStore) snapshot() toySnapshot {
	snap := toySnapshot{
		users: make(map[identity.UserID]toyUser, len(s.users)),
		roles: make(map[string]toyRole, len(s.roles)),
		held:  maps.Clone(s.held),
	}

	for id, u := range s.users {
		c := *u
		c.grants, c.attrs, c.history = cloneGrants(u.grants), maps.Clone(u.attrs), slices.Clone(u.history)
		snap.users[id] = c
	}

	for name, r := range s.roles {
		c := *r
		c.grants = slices.Clone(r.grants)
		c.role.Labels = slices.Clone(r.role.Labels)
		snap.roles[name] = c
	}

	return snap
}

// restore puts the records back as snap holds them, in the maps every view
// shares.
func (s *toyStore) restore(snap toySnapshot) {
	for id := range s.users {
		if u, ok := snap.users[id]; ok {
			*s.users[id] = u
		} else {
			delete(s.users, id)
		}
	}

	for name := range s.roles {
		if _, ok := snap.roles[name]; !ok {
			delete(s.roles, name)
		}
	}

	for name, r := range snap.roles {
		if cur, ok := s.roles[name]; ok {
			*cur = r
		} else {
			s.roles[name] = &r
		}
	}

	clear(s.held)
	maps.Copy(s.held, snap.held)
}
