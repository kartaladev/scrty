package gormstore

import (
	"context"
	"time"

	"gorm.io/gorm"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/internal/idgen"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
)

// FlowStore keeps OIDC login flows, between Authorize and Callback, in the
// scrty_oidc_flows table the migrate package creates. It implements oidc.FlowStore,
// and is safe for concurrent use.
//
// Begin mints the flow's handle from crypto/rand: 32 bytes, base64url
// without padding. Complete is one statement that completes the flow only
// where its handle, provider and non-empty state all match, it is not yet
// completed and it has not expired by the store's clock, so of concurrent
// completions exactly one succeeds, and every refusal is oidc.ErrInvalidState
// and leaves the flow completable as it was.
type FlowStore struct{ c *config }

// NewFlowStore returns a durable flow store on db.
//
// Complete judges expiry with the store's clock: a flow is expired from its
// ExpiresAt instant on. It honours WithTxResolver, WithClock (default
// clock.System()) and WithIDGenerator (default id.NewV7Generator, for the rows'
// primary keys), and refuses any other option.
//
// Limits, stated: PostgreSQL text cannot hold a NUL byte or invalid UTF-8. A
// flow whose provider, state, nonce, verifier, next location or handoff
// challenge holds either is refused with an error that names the field, never
// the value, and nothing is written; a completion with such a value is
// refused as oidc.ErrInvalidState. A flow begun with no handoff challenge
// stores NULL and completes with none. The flow's values are stored as given: they are
// single-use and short-lived, and are not sealed. Stored times are UTC,
// truncated to the microsecond. The table has no size cap: counting rows
// before a Begin would be a second statement and a race, so it is bounded by
// DeleteExpired and by the consumer's rate limiting of the authorize
// endpoint.
func NewFlowStore(db *gorm.DB, opts ...Option) (*FlowStore, error) {
	c, err := newConfig(db, opts, optIDGenerator, optClock)
	if err != nil {
		return nil, err
	}

	return &FlowStore{c: c}, nil
}

// Begin stores flow and returns the handle the store minted for it: one INSERT.
func (s *FlowStore) Begin(ctx context.Context, flow oidc.Flow) (string, error) {
	const op = "begin login flow"

	if err := storekit.CheckStorable(
		storekit.Text("provider", flow.Provider), storekit.Text("state", flow.State), storekit.Text("nonce", flow.Nonce),
		storekit.Text("verifier", flow.Verifier), storekit.Text("next location", flow.Next),
		storekit.Text("handoff challenge", flow.HandoffChallenge),
	); err != nil {
		return "", failed(op, err)
	}
	rowID, err := idgen.New(s.c.ids)
	if err != nil {
		return "", failed(op, err)
	}
	handle, err := storekit.NewFlowHandle()
	if err != nil {
		return "", failed(op, err)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return "", failed(op, err)
	}
	err = q.Create(&flowRow{
		ID:        rowID,
		Handle:    handle,
		Provider:  flow.Provider,
		State:     flow.State,
		Nonce:     flow.Nonce,
		Verifier:  flow.Verifier,
		Next:      flow.Next,
		ExpiresAt: storekit.Time(flow.ExpiresAt),

		HandoffChallenge: storekit.NullableText(flow.HandoffChallenge),
	}).Error
	if err != nil {
		return "", failed(op, err)
	}

	return handle, nil
}

// Complete completes the flow named by handle and returns it, or refuses
// with oidc.ErrInvalidState: one UPDATE … RETURNING, run as the shared
// pgschema.FlowComplete statement because gorm's builder does not return an
// updated row into a fresh value, whose zero rows is the refusal.
func (s *FlowStore) Complete(ctx context.Context, handle, provider, state string) (oidc.Flow, error) {
	const op = "complete login flow"

	if !storekit.Storable(handle, provider, state) {
		return oidc.Flow{}, oidc.ErrInvalidState
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return oidc.Flow{}, failed(op, err)
	}
	var row flowRow
	res := q.Raw(pgschema.FlowComplete, handle, provider, state, storekit.Time(s.c.clock.Now())).Scan(&row)
	if res.Error != nil {
		return oidc.Flow{}, failed(op, res.Error)
	}
	if res.RowsAffected == 0 {
		return oidc.Flow{}, oidc.ErrInvalidState
	}

	return oidc.Flow{
		Provider:  row.Provider,
		State:     row.State,
		Nonce:     row.Nonce,
		Verifier:  row.Verifier,
		Next:      row.Next,
		ExpiresAt: row.ExpiresAt.UTC(),

		HandoffChallenge: storekit.TextOrEmpty(row.HandoffChallenge),
	}, nil
}

// DeleteExpired removes flows that expired strictly before before and
// reports how many it removed: one DELETE. A zero cutoff is refused with
// oidc.ErrRetainSinceRequired, and nothing is deleted.
func (s *FlowStore) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	if before.IsZero() {
		return 0, oidc.ErrRetainSinceRequired
	}

	return deleteWhere[flowRow](ctx, s.c, "purge expired login flows", "expires_at < ?", storekit.Time(before))
}

var _ oidc.FlowStore = (*FlowStore)(nil)
