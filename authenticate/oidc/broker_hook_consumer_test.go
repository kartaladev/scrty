package oidc_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/identity"
)

// consumerLinkStore is a consumer's own link store, written against the
// LinkStore port alone: it wraps a memory store, counts the listings and the
// removals, and may run afterFirstList once, to stand in for a sign-in that
// races this one.
type consumerLinkStore struct {
	inner          *oidc.MemoryLinkStore
	lists          atomic.Int32
	deleted        []oidc.Link
	afterFirstList func(context.Context)
}

func (s *consumerLinkStore) FindByExternal(ctx context.Context, provider, issuer, subject string) (*oidc.Link, error) {
	return s.inner.FindByExternal(ctx, provider, issuer, subject)
}

func (s *consumerLinkStore) Insert(ctx context.Context, l oidc.Link) error {
	return s.inner.Insert(ctx, l)
}

func (s *consumerLinkStore) DeleteByUser(ctx context.Context, u identity.UserID) (int, error) {
	return s.inner.DeleteByUser(ctx, u)
}

func (s *consumerLinkStore) ListByUser(ctx context.Context, u identity.UserID) ([]oidc.Link, error) {
	links, err := s.inner.ListByUser(ctx, u)
	if s.lists.Add(1) == 1 && s.afterFirstList != nil {
		s.afterFirstList(ctx)
	}
	return links, err
}

func (s *consumerLinkStore) DeleteLink(ctx context.Context, l oidc.Link) (bool, error) {
	s.deleted = append(s.deleted, l)
	return s.inner.DeleteLink(ctx, l)
}

// A sign-in hook over a consumer's link store, with several links per user
// not allowed, builds; its one-link rule lists through that store, and removes
// a link it inserted against the rule through that store's DeleteLink.
func TestNewBroker_HookOverConsumerLinkStore(t *testing.T) {
	t.Parallel()

	const rivalSubject = "s-9"

	tests := []struct {
		name    string
		arrange func(links *consumerLinkStore)
		assert  func(t *testing.T, links *consumerLinkStore, p *identity.Principal, err error)
	}{
		{
			name:    "the one-link rule lists through the consumer's store",
			arrange: func(*consumerLinkStore) {},
			assert: func(t *testing.T, links *consumerLinkStore, p *identity.Principal, err error) {
				require.NoError(t, err)
				assert.Equal(t, identity.UserID("u-1"), p.ID)
				assert.Positive(t, links.lists.Load())
				assert.Empty(t, links.deleted, "nothing was inserted against the rule")
			},
		},
		{
			// Failure provoked: a racing sign-in links the same user to another
			// identity of the provider between this login's check and its insert.
			name: "a link inserted against the one-link rule is removed through the consumer's DeleteLink",
			arrange: func(links *consumerLinkStore) {
				links.afterFirstList = func(ctx context.Context) {
					err := links.inner.Insert(ctx, oidc.Link{
						Provider: "corp", Issuer: brokerCorpIssuer, Subject: rivalSubject, UserID: "u-1",
					})
					if err != nil {
						panic(err)
					}
				}
			},
			assert: func(t *testing.T, links *consumerLinkStore, p *identity.Principal, err error) {
				require.ErrorIs(t, err, oidc.ErrNoLinkedAccount)
				assert.Nil(t, p)
				require.Len(t, links.deleted, 1, "the removal goes through the consumer's store")
				assert.Equal(t, "s-1", links.deleted[0].Subject)

				_, err = links.inner.FindByExternal(t.Context(), "corp", brokerCorpIssuer, "s-1")
				assert.ErrorIs(t, err, oidc.ErrLinkNotFound, "the link this login inserted is gone")
				_, err = links.inner.FindByExternal(t.Context(), "corp", brokerCorpIssuer, rivalSubject)
				assert.NoError(t, err, "the other identity's link stays")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			links := &consumerLinkStore{inner: oidc.NewMemoryLinkStore()}
			tt.arrange(links)
			users := NewMockUserLoader(ctrl)
			users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, u identity.UserID) (*identity.Details, error) {
					return &identity.Details{ID: u, Username: "user-" + string(u), Active: true}, nil
				}).AnyTimes()
			hook := func(context.Context, oidc.ExternalIdentity, oidc.Upstream, identity.UserID) (oidc.SignInDecision, error) {
				return oidc.SignInDecision{User: "u-1"}, nil
			}

			b, err := oidc.NewBroker(links, users, oidc.WithBrokerSignInHook("corp", hook))
			require.NoError(t, err)

			p, err := b.BrokerUpstream(t.Context(), brokerCorpIdentity(), oidc.NewUpstreamForTest("at", "s-1", nil, nil))
			tt.assert(t, links, p, err)
		})
	}
}
