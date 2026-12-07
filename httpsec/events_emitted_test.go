package httpsec_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authenticate/passkey"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/recovery"
	"github.com/kartaladev/scrty/session"
)

// reportedElsewhere names the events TestSecurityEvents_Emitted has no row
// for, and where each is pinned instead.
var reportedElsewhere = map[string]string{
	event.AuthnLoginLock:    "the lockout observer's report (TestSecurityEvents_Observers)",
	event.AuthnTokenReuse:   "the session-reuse observer's report (TestSecurityEvents_Observers)",
	event.SigningKeyRotated: "token/signingkey TestSecurityEvents_SigningKeyRotated",

	// The OpenID provider decides these below any chain of its own, and they carry no factor or session.
	event.GrantCreated:         providerEventsPinned,
	event.ConsentGiven:         providerEventsPinned,
	event.ConsentDenied:        providerEventsPinned,
	event.ConsentRevoked:       providerEventsPinned,
	event.ClientAuthRefused:    providerEventsPinned,
	event.CodeReplayed:         providerEventsPinned,
	event.RefreshReused:        providerEventsPinned,
	event.GrantRevoked:         providerEventsPinned,
	event.LogoutDeliveryFailed: providerEventsPinned,
	event.GrantEndFailed:       providerEventsPinned,

	// The device grant's events, pinned by oidcprovider's TestDeviceEvents.
	event.DeviceAuthorizationIssued:   providerEventsPinned,
	event.DeviceAuthorizationClaimed:  providerEventsPinned,
	event.DeviceAuthorizationApproved: providerEventsPinned,
	event.DeviceAuthorizationDenied:   providerEventsPinned,
	event.DeviceCodeExchanged:         providerEventsPinned,
	event.DeviceCodeReplayed:          providerEventsPinned,
	event.UserCodeEntryThrottled:      providerEventsPinned,

	// The administration services report these, below any chain: an administrator's change
	// is made through a service call, not through a request the chain authenticates, so the
	// chain has no flow that decides them.
	event.UserCreated:                 administrationEventsPinned,
	event.UserUpdated:                 administrationEventsPinned,
	event.UserArchived:                administrationEventsPinned,
	event.UserDeleted:                 administrationEventsPinned,
	event.UserReactivated:             administrationEventsPinned,
	event.UserImported:                administrationEventsPinned,
	event.IdentifierConflict:          administrationEventsPinned,
	event.PrivilegePermissionsChanged: administrationEventsPinned,
	event.AuthzChange:                 administrationEventsPinned,
	event.AuthzAdmin:                  administrationEventsPinned,
	event.GroupCreated:                administrationEventsPinned,
	event.GroupUpdated:                administrationEventsPinned,
	event.GroupDeleted:                administrationEventsPinned,
	event.OrganizationCreated:         administrationEventsPinned,
	event.OrganizationUpdated:         administrationEventsPinned,
	event.OrganizationDeleted:         administrationEventsPinned,
}

// administrationEventsPinned is where the administration services' events are pinned.
const administrationEventsPinned = "the administration services' own event tests, not the chain's"

// providerEventsPinned is where the OpenID provider's events are pinned.
const providerEventsPinned = "oidcprovider TestProvider_Events, and TestProvider_Events_ThroughChain through a chain"

// refusingGrantText is what refusingGrantRevoker says, which no event may repeat.
const refusingGrantText = "the grant store holds row 42 and cannot reach it"

// refusingGrantRevoker is a provider whose grants cannot be revoked.
type refusingGrantRevoker struct{}

func (refusingGrantRevoker) RevokeUserGrants(context.Context, identity.UserID, string) error {
	return errors.New(refusingGrantText)
}

// accessToken is the access_token member of a JSON success document.
func accessToken(t *testing.T, out served) string {
	t.Helper()

	require.NoError(t, out.err)

	var doc struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(out.rec.Body.Bytes(), &doc))
	require.NotEmpty(t, doc.AccessToken)

	return doc.AccessToken
}

// TestSecurityEvents_Emitted pins one row per event name: each runs the flow
// that decides the outcome, and asserts the event's name, outcome, user,
// resolved client address, first factor and session digest, and that no event
// the flow reported carries any secret the flow's requests carried or were
// handed.
func TestSecurityEvents_Emitted(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		run    func(t *testing.T) emittedRun
		assert func(t *testing.T, run emittedRun)
	}

	// worldRun is a run in the events world: the client behind its proxy.
	worldRun := func(w *eventsWorld, user identity.UserID, kind factor.Kind, sid string, secrets ...string) emittedRun {
		return emittedRun{
			events: w.rec.all(), clientIP: eventsClient, user: user, factor: kind,
			session: sid, secrets: append(secrets, e2ePassword),
		}
	}

	signedInRun := func(t *testing.T) emittedRun {
		w := newEventsWorld(t)
		tok := w.signedIn(t)

		return worldRun(w, e2eUser, factor.Password, tok, tok)
	}

	cases := []testCase{
		{
			name:   event.AuthnLoginSuccess,
			run:    signedInRun,
			assert: emitted(event.AuthnLoginSuccess, event.OutcomeSuccess),
		},
		{
			name: event.AuthnLoginSuccessAfterFail,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				require.Error(t, w.login(t, "wrong guess").err)
				tok := w.signedIn(t)

				return worldRun(w, e2eUser, factor.Password, tok, tok, "wrong guess")
			},
			assert: emitted(event.AuthnLoginSuccessAfterFail, event.OutcomeSuccess),
		},
		{
			name: event.AuthnLoginFail,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				require.Error(t, w.login(t, "wrong guess").err)

				return worldRun(w, "", factor.Password, "", "wrong guess")
			},
			assert: emitted(event.AuthnLoginFail, event.OutcomeFailure),
		},
		{
			name: event.AuthnLoginFailMax,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				for range 10 {
					_ = w.login(t, "wrong guess")
					if len(w.rec.named(event.AuthnLoginFailMax)) > 0 {
						break
					}
				}

				return worldRun(w, "", factor.Password, "", "wrong guess")
			},
			assert: emitted(event.AuthnLoginFailMax, event.OutcomeFailure),
		},
		{
			name: event.AuthnPasswordChange,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				out := w.send(t, http.MethodPost, eventsChangePath, tok,
					url.Values{"current": {e2ePassword}, "new": {"a brand new passphrase"}}, nil)
				require.NoError(t, out.err)

				return worldRun(w, e2eUser, factor.Password, tok, tok, "a brand new passphrase")
			},
			assert: emitted(event.AuthnPasswordChange, event.OutcomeSuccess),
		},
		{
			name: event.AuthnPasswordChangeFail,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				out := w.send(t, http.MethodPost, eventsChangePath, tok,
					url.Values{"current": {e2ePassword}, "new": {eventsRejectedPassword}}, nil)
				require.Error(t, out.err)

				return worldRun(w, e2eUser, factor.Password, tok, tok, eventsRejectedPassword)
			},
			assert: emitted(event.AuthnPasswordChangeFail, event.OutcomeFailure),
		},
		{
			name:   event.AuthnTokenCreated,
			run:    signedInRun,
			assert: emitted(event.AuthnTokenCreated, event.OutcomeSuccess),
		},
		{
			name: event.AuthnTokenRevoked,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				require.NoError(t, w.send(t, http.MethodPost, httpsec.DefaultLogoutPath, tok, nil, nil).err)

				return worldRun(w, e2eUser, factor.Password, tok, tok)
			},
			assert: emitted(event.AuthnTokenRevoked, event.OutcomeSuccess),
		},
		{
			name:   event.SessionCreated,
			run:    signedInRun,
			assert: emitted(event.SessionCreated, event.OutcomeSuccess),
		},
		{
			name: event.SessionRenewed,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				successor := accessToken(t, w.send(t, http.MethodPost, httpsec.DefaultSessionRenewalPath, tok, nil, nil))

				return worldRun(w, e2eUser, factor.Password, successor, tok, successor)
			},
			assert: emitted(event.SessionRenewed, event.OutcomeSuccess),
		},
		{
			name: event.SessionExpired,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				w.clk.Advance(31 * time.Minute)
				require.Error(t, w.send(t, http.MethodGet, "/api/orders", tok, nil, nil).err)

				return worldRun(w, e2eUser, factor.Password, tok, tok)
			},
			assert: emitted(event.SessionExpired, event.OutcomeFailure),
		},
		{
			name: event.SessionUseAfterExpire,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				w.clk.Advance(31 * 24 * time.Hour)
				require.Error(t, w.send(t, http.MethodGet, "/api/orders", tok, nil, nil).err)

				return worldRun(w, "", "", "", tok)
			},
			assert: emitted(event.SessionUseAfterExpire, event.OutcomeFailure),
		},
		{
			name: event.SessionLogout,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				require.NoError(t, w.send(t, http.MethodPost, httpsec.DefaultLogoutPath, tok, nil, nil).err)

				return worldRun(w, e2eUser, factor.Password, tok, tok)
			},
			assert: emitted(event.SessionLogout, event.OutcomeSuccess),
		},
		{
			name: event.AuthzFail,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				require.Error(t, w.send(t, http.MethodGet, "/admin/users", tok, nil, nil).err)

				return worldRun(w, e2eUser, factor.Password, tok, tok)
			},
			assert: emitted(event.AuthzFail, event.OutcomeFailure),
		},
		{
			name: event.MFAVerified,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				d := newE2EDeployment(t)
				d.enrolOpts = append(d.enrolOpts, httpsec.WithoutEnrolmentEmailConfirmation())
				d.extra = append(d.extra, httpsec.EnableSecurityEvents(rec.sink))
				d.build(t)

				pending := enrolmentChallenged(t, d.login(t))
				rotated := d.enrolAndVerify(t, pending, false)

				return emittedRun{
					events: rec.all(), clientIP: e2eSource, user: e2eUser, factor: factor.Password,
					session: strings.TrimPrefix(rotated, mfaTokenPrefix), secrets: []string{pending, rotated, e2ePassword},
				}
			},
			assert: emitted(event.MFAVerified, event.OutcomeSuccess),
		},
		{
			name: event.MFAVerifyFail,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				d := newE2EDeployment(t)
				d.enrolOpts = append(d.enrolOpts, httpsec.WithoutEnrolmentEmailConfirmation())
				d.extra = append(d.extra, httpsec.EnableSecurityEvents(rec.sink))
				d.build(t)

				d.enrolAndVerify(t, enrolmentChallenged(t, d.login(t)), false)

				// A later sign-in owes the factor the user now holds.
				challenged := challengedFor(t, d.login(t), policy.ChallengeMFA)
				before := len(rec.all())

				refused := d.send(t, testMFAVerifyPath, challenged, url.Values{"code": {"000000"}})
				require.ErrorIs(t, refused.err, mfa.ErrInvalidCode)

				return emittedRun{
					events: rec.all()[before:], clientIP: e2eSource, user: e2eUser, factor: factor.Password,
					session: strings.TrimPrefix(challenged, mfaTokenPrefix), secrets: []string{challenged, "000000"},
				}
			},
			assert: emitted(event.MFAVerifyFail, event.OutcomeFailure),
		},
		{
			name: event.MFAEnrolled,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				d := newE2EDeployment(t)
				d.enrolOpts = append(d.enrolOpts, httpsec.WithoutEnrolmentEmailConfirmation())
				d.extra = append(d.extra, httpsec.EnableSecurityEvents(rec.sink))
				d.build(t)

				pending := enrolmentChallenged(t, d.login(t))
				d.enrolAndVerify(t, pending, false)

				return emittedRun{
					events: rec.all(), clientIP: e2eSource, user: e2eUser, factor: factor.Password,
					session: strings.TrimPrefix(pending, mfaTokenPrefix), secrets: []string{pending, e2ePassword},
				}
			},
			assert: emitted(event.MFAEnrolled, event.OutcomeSuccess),
		},
		{
			name: event.MFARemoved,
			run: func(t *testing.T) emittedRun {
				totp, err := mfa.NewTOTP(mfa.NewMemoryEnrolmentStore(), "Example")
				require.NoError(t, err)

				w := newEventsWorld(t)
				w.handler = func(ex *httpsec.Exchange) error {
					return mfa.ResetEnrolment(ex.Context(), e2eUser,
						mfa.ResetDeps{Enrolments: []mfa.Method{totp}},
						mfa.WithoutResetSessionRevocation(), mfa.WithoutResetNotification())
				}
				tok := w.signedIn(t)
				require.NoError(t, w.send(t, http.MethodPost, "/admin-tools/reset", tok, nil, nil).err)

				return worldRun(w, e2eUser, "", "", tok)
			},
			assert: emitted(event.MFARemoved, event.OutcomeSuccess),
		},
		{
			name: event.PasskeyRegistered,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				h := newPasskeyHarness(t)
				h.extra = append(h.extra, httpsec.EnableSecurityEvents(rec.sink))
				s := h.sessionIn(t, factor.Password, session.MFANone)

				require.NoError(t, h.register(t, h.build(t, s), "cred-1").err)

				return emittedRun{
					events: rec.all(), clientIP: "192.0.2.1", user: testMFAUser, factor: factor.Password,
					session: s.ID, secrets: []string{s.ID},
				}
			},
			assert: emitted(event.PasskeyRegistered, event.OutcomeSuccess),
		},
		{
			name: event.PasskeyRemoved,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				h := newPasskeyHarness(t)
				h.extra = append(h.extra, httpsec.EnableSecurityEvents(rec.sink))
				seedPasskey(t, h, testMFAUser, "cred-own", passkey.StateActive)
				gone := seedPasskey(t, h, testMFAUser, "cred-gone", passkey.StateSuspended)
				s := h.sessionIn(t, factor.Password, session.MFANone)

				out := serve(t, h.build(t, s), managePost(t, passkeyRemovePath, url.Values{"id": {gone.ID.String()}}))
				require.NoError(t, out.err)

				return emittedRun{
					events: rec.all(), clientIP: "192.0.2.1", user: testMFAUser, factor: factor.Password,
					session: s.ID, secrets: []string{s.ID},
				}
			},
			assert: emitted(event.PasskeyRemoved, event.OutcomeSuccess),
		},
		{
			name: event.GrantRevokeFailed,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				d := newPwlDeployment(t)
				d.pkOpts = append(d.pkOpts, passkey.WithGrantRevoker(refusingGrantRevoker{}))
				d.extra = append(d.extra, httpsec.EnableSecurityEvents(rec.sink))
				d.build(t)

				handle := d.seedCounted(t, e2eUser, "cred-1", passkey.StateActive, 5)
				out := d.login(t, "cred-1", handle)
				require.ErrorIs(t, out.err, passkey.ErrCloneSuspected, "the failure does not change the refusal")

				return emittedRun{events: rec.all(), clientIP: "192.0.2.1", user: e2eUser, secrets: []string{refusingGrantText}}
			},
			assert: emitted(event.GrantRevokeFailed, event.OutcomeFailure),
		},
		{
			name: event.RecoveryStarted,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				h := newRecoveryHarness(t)
				h.chainOpts = append(h.chainOpts, httpsec.EnableSecurityEvents(rec.sink))
				h.build(t)

				issued := h.issued(t)

				return emittedRun{
					events: rec.all(), clientIP: e2eSource, user: e2eUser, secrets: []string{issued},
				}
			},
			assert: emitted(event.RecoveryStarted, event.OutcomeSuccess),
		},
		{
			name: event.RecoveryCompleted,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				h := newRecoveryHarness(t)
				h.chainOpts = append(h.chainOpts, httpsec.EnableSecurityEvents(rec.sink))
				h.build(t)

				saved := h.saved(t)
				tok := accessToken(t, h.complete(t, recoveryForm(
					httpsec.RecoverySavedCodeParam, saved, httpsec.RecoveryPasswordParam, e2ePassword)))

				return emittedRun{
					events: rec.all(), clientIP: e2eSource, user: e2eUser, factor: factor.Recovery,
					session: strings.TrimPrefix(tok, mfaTokenPrefix), secrets: []string{saved, tok, e2ePassword},
				}
			},
			assert: emitted(event.RecoveryCompleted, event.OutcomeSuccess),
		},
		{
			name: event.RecoveryRefused,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				h := newRecoveryHarness(t)
				h.chainOpts = append(h.chainOpts, httpsec.EnableSecurityEvents(rec.sink))
				h.build(t)

				saved := h.saved(t)
				out := h.complete(t, recoveryForm(
					httpsec.RecoverySavedCodeParam, saved, httpsec.RecoveryPasswordParam, "wrong guess"))
				require.ErrorIs(t, out.err, recovery.ErrRefused)

				return emittedRun{
					events: rec.all(), clientIP: e2eSource, secrets: []string{saved, "wrong guess"},
				}
			},
			assert: emitted(event.RecoveryRefused, event.OutcomeFailure),
		},
		{
			name: event.Reauthenticated,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				rotated := accessToken(t, w.send(t, http.MethodPost, httpsec.DefaultReauthenticationPrefix+"/password",
					tok, url.Values{httpsec.DefaultLoginPasswordParam: {e2ePassword}}, nil))

				return worldRun(w, e2eUser, factor.Password, rotated, tok, rotated)
			},
			assert: emitted(event.Reauthenticated, event.OutcomeSuccess),
		},
		{
			name: event.ReauthenticationFail,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				tok := w.signedIn(t)
				require.Error(t, w.send(t, http.MethodPost, httpsec.DefaultReauthenticationPrefix+"/password",
					tok, url.Values{httpsec.DefaultLoginPasswordParam: {"wrong guess"}}, nil).err)

				return worldRun(w, e2eUser, factor.Password, tok, tok, "wrong guess")
			},
			assert: emitted(event.ReauthenticationFail, event.OutcomeFailure),
		},
		{
			name: event.SignInEnded,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				other := w.signedIn(t)
				tok := w.signedIn(t)
				require.NoError(t, w.send(t, http.MethodDelete, httpsec.DefaultSessionManagementPrefix, tok, nil, nil).err)

				return worldRun(w, e2eUser, factor.Password, tok, tok, other)
			},
			assert: emitted(event.SignInEnded, event.OutcomeSuccess),
		},
		{
			name: event.MaliciousCSRF,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				require.ErrorIs(t, w.send(t, http.MethodPost, "/api/orders", "", url.Values{"item": {"1"}},
					map[string]string{"Sec-Fetch-Site": "cross-site"}).err, httpsec.ErrCrossSiteRequest)

				return worldRun(w, "", "", "")
			},
			assert: emitted(event.MaliciousCSRF, event.OutcomeFailure),
		},
		{
			name: event.SessionCookieConflict,
			run: func(t *testing.T) emittedRun {
				w := newDuplicateWorld(t, "", nil)
				out := serve(t, w.chain, sessionCookieRequest(t.Context(), http.MethodGet, w.both(), nil))
				require.ErrorIs(t, out.err, httpsec.ErrDuplicateSessionCookie)

				return emittedRun{events: w.events.all(), clientIP: cookieSource, secrets: []string{w.victim, w.attacker}}
			},
			assert: emitted(event.SessionCookieConflict, event.OutcomeFailure),
		},
		{
			name: event.HostRefused,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t)
				require.ErrorIs(t, w.send(t, http.MethodGet, "/", "", nil,
					map[string]string{"X-Forwarded-Host": "evil.example"}).err, httpsec.ErrHostNotAllowed)

				return worldRun(w, "", "", "", "evil.example")
			},
			assert: emitted(event.HostRefused, event.OutcomeFailure),
		},
		{
			name: event.DPoPRefused,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				world := newDPoPBearerWorld(t)
				sid := world.session("bound-key-thumbprint")
				tok, err := world.gen.GenerateWith(t.Context(), sid, &identity.Principal{ID: "u-1", Username: testUsername})
				require.NoError(t, err)

				chain, err := httpsec.New(httpsec.WithClock(world.clk), httpsec.WithLogger(discardLogger()),
					httpsec.EnableBearerToken(httpsec.BearerTokenDeps{
						Verifier: world.gen, Sessions: world.sessions, Users: world.users,
					}),
					httpsec.EnableSecurityEvents(rec.sink))
				require.NoError(t, err)

				out := serve(t, chain, bearerRequest(t.Context(), "Bearer "+tok))
				require.ErrorIs(t, out.err, httpsec.ErrInvalidDPoPProof)

				return emittedRun{events: rec.all(), clientIP: "192.0.2.1", secrets: []string{tok, sid}}
			},
			assert: emitted(event.DPoPRefused, event.OutcomeFailure),
		},
		{
			name: event.AccessTokenRefused,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				src := &httpsec.StubSource{Name: "provider", Provider: true, Unbound: true, Verify: rsExpired}

				chain, err := httpsec.New(httpsec.WithClock(clockwork.NewFakeClockAt(dpopNow)),
					httpsec.WithLogger(discardLogger()), httpsec.EnableSecurityEvents(rec.sink),
					httpsec.EnableResourceServer("urn:orders", httpsec.WithStubSource(src)))
				require.NoError(t, err)

				out := serve(t, chain, rsRequest(t, "http://example.com/api/orders", "Bearer "+rsToken))
				require.ErrorIs(t, out.err, httpsec.ErrInvalidToken)

				return emittedRun{events: rec.all(), clientIP: "192.0.2.1", secrets: []string{rsToken}}
			},
			assert: emitted(event.AccessTokenRefused, event.OutcomeFailure),
		},
		{
			name: event.CertificateBindingRefused,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				s := newCertServer(t, httpsec.EnableCertificateBinding(), httpsec.EnableSecurityEvents(rec.sink))
				cert := newClientCert(t, "service-c")

				got := s.login(t, []tls.Certificate{cert.tls})
				before := len(rec.all())
				require.Equal(t, http.StatusUnauthorized, s.get(t, got.token, nil))

				return emittedRun{
					events: rec.all()[before:], clientIP: "127.0.0.1", secrets: []string{got.token, cert.thumb},
				}
			},
			assert: emitted(event.CertificateBindingRefused, event.OutcomeFailure),
		},
		{
			name: event.ChallengeRefused,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				v := NewMockChallengeVerifier(gomock.NewController(t))
				v.EXPECT().Verify(gomock.Any(), gomock.Any(), gomock.Any()).Return(httpsec.ChallengeRefuse, nil)

				run := formLoginChallengeRun(t, false,
					httpsec.EnableAutomationChallenge(v), httpsec.EnableSecurityEvents(rec.sink))
				require.ErrorIs(t, run.send(t).err, httpsec.ErrChallengeRequired)

				return emittedRun{events: rec.all(), clientIP: "192.0.2.1", secrets: []string{"wrong"}}
			},
			assert: emitted(event.ChallengeRefused, event.OutcomeFailure),
		},
		{
			name: event.ActiveRoleSwitched,
			run: func(t *testing.T) emittedRun {
				w := newEventsWorld(t, httpsec.WithSwitchableRoles())
				tok := w.signedIn(t)

				var switched error
				w.handler = func(ex *httpsec.Exchange) error {
					// The world's user holds no grant, so clearing the selection is
					// the switch she can make.
					switched = w.chain.SwitchActiveRole(ex.Context(), "")

					return nil
				}

				before := len(w.rec.all())
				out := w.send(t, http.MethodGet, "/orders", tok, nil, nil)
				require.NoError(t, out.err)
				require.NoError(t, switched)

				run := worldRun(w, e2eUser, factor.Password, tok, tok)
				run.events = run.events[before:]

				return run
			},
			assert: func(t *testing.T, run emittedRun) {
				t.Helper()

				emitted(event.ActiveRoleSwitched, event.OutcomeSuccess)(t, run)

				for _, e := range run.events {
					if e.Name == event.ActiveRoleSwitched {
						assert.Equal(t, string(e2eUser), e.Actor, "the user switched her own role")
						assert.Equal(t, []string{"active_role"}, e.Changed, "the field, never a value")
					}
				}
			},
		},
		{
			name: event.ExcessRateLimitExceeded,
			run: func(t *testing.T) emittedRun {
				rec := &eventRecorder{}
				h := newLoginGuardHarness(t)
				c := h.chain(t, []httpsec.LoginOption{httpsec.WithLoginLimiter(exceededLimiter(t))}, nil,
					httpsec.EnableSecurityEvents(rec.sink))

				out := formLoginFrom(t, c, loginGuardSource, "ada", "wrong")
				require.Error(t, out.err)

				return emittedRun{events: rec.all(), clientIP: loginGuardSource, secrets: []string{"wrong"}}
			},
			assert: emitted(event.ExcessRateLimitExceeded, event.OutcomeFailure),
		},
	}

	cases = append(cases, testCase{
		// The endpoints' own refusals of who may administer: the super-role check and a consumer's
		// added requirement, one request each. The store's refusals (super-actor, self) are the
		// handlers' to report.
		name: event.AdminAccessDenied,
		run: func(t *testing.T) emittedRun {
			ops := &identity.AssignedRole{ID: "g-ops", Name: "ops", Primary: true}
			nonSuper := &identity.Principal{ID: "u-ops", Username: "ops@example.com", Roles: []*identity.AssignedRole{ops}, ActiveRole: ops}

			refused := newAdminCookieWorld(t, adminCookieSetup{principal: nonSuper})
			require.Error(t, refused.send(t, http.MethodPost, "/admin/users/42/deactivate").err)

			narrowed := newAdminCookieWorld(t, adminCookieSetup{
				principal: adminSuperPrincipal(),
				admin: []httpsec.AdminOption{httpsec.WithAdminOperation(httpsec.OperationAdminRolesDelete,
					authorize.HasAnyRole("owner"))},
			})
			require.Error(t, narrowed.send(t, http.MethodDelete, "/admin/roles/ops").err)

			return emittedRun{
				events:   append(refused.events.all(), narrowed.events.all()...),
				clientIP: "203.0.113.7", factor: factor.Password,
				session: adminSessionOf(nonSuper, time.Time{}).ID,
				secrets: []string{"ops@example.com", "root@example.com"},
			}
		},
		assert: func(t *testing.T, run emittedRun) {
			t.Helper()

			type want struct {
				user                     identity.UserID
				target, cause, operation string
			}

			for _, w := range []want{
				{"u-ops", "42", "super-actor", httpsec.OperationAdminUsersDeactivate},
				{"u-admin", "ops", "requirement", httpsec.OperationAdminRolesDelete},
			} {
				sub := run
				sub.events = nil
				sub.user = w.user

				for _, e := range run.events {
					if e.Actor == string(w.user) {
						sub.events = append(sub.events, e)
					}
				}

				emitted(event.AdminAccessDenied, event.OutcomeFailure)(t, sub)

				for _, e := range sub.events {
					if e.Name != event.AdminAccessDenied {
						continue
					}

					assert.Equal(t, w.target, e.Target)
					assert.Equal(t, w.cause, e.Cause, "the rule, a fixed word")
					assert.Equal(t, w.operation, e.Operation)
				}
			}
		},
	})

	cases = append(cases, testCase{
		// One successful listing of ada's two sign-ins. The event describes the administrator's own
		// request (address, factor, session digest) and names the listed user only as Target; nothing
		// the listed sign-ins hold may reach it.
		name: event.SessionsListedByAdmin,
		run: func(t *testing.T) emittedRun {
			w := newAdminSessionsWorld(t, adminSessionsSetup{list: adminListing(
				adminStoredSignIn(adminAdaPhone, 3*time.Hour, "198.51.100.9", "Phone/1.0"),
				adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0"),
			)})
			w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)

			out := w.send(t.Context(), t, http.MethodGet, adminSessionsListPath)
			require.NoError(t, out.err)
			require.Equal(t, http.StatusOK, out.status)

			return emittedRun{
				events:   w.events.all(),
				clientIP: "203.0.113.7", user: adminSelf, factor: factor.Password,
				session: adminSessionOf(adminSuperPrincipal(), time.Time{}).ID,
				secrets: []string{
					adminAdaLaptop.String(), adminAdaPhone.String(), "198.51.100.9", "203.0.113.5", "Phone/1.0", "Laptop/2.0",
				},
			}
		},
		assert: func(t *testing.T, run emittedRun) {
			t.Helper()

			emitted(event.SessionsListedByAdmin, event.OutcomeSuccess)(t, run)

			for _, e := range run.events {
				if e.Name == event.SessionsListedByAdmin {
					assert.Equal(t, string(adminSelf), e.Actor, "the administrator")
					assert.Equal(t, string(adminAda), e.Target, "the listed user")
					assert.Empty(t, e.Cause)
					assert.Empty(t, e.Operation)
				}
			}
		},
	})

	cases = append(cases, testCase{
		// A reset the super administrator triggered for ada: the caller's event, naming what was queued.
		name: event.AdminPasswordResetTriggered,
		run: func(t *testing.T) emittedRun {
			w := newAdminResetWorld(t, adminResetSetup{})
			w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
			w.loads(adminAdaDetails(w.clk.Now(), false), nil)
			w.sends(nil)

			require.NoError(t, w.post(t, http.MethodPost, adminResetPath, "").err)

			msgs := w.messages()
			require.Len(t, msgs, 1)

			return emittedRun{
				events:   w.events.all(),
				clientIP: "203.0.113.7", user: adminSelf, factor: "reset",
				session: adminSessionOf(adminSuperPrincipal(), time.Time{}).ID,
				secrets: []string{adminResetEmail, tokenOf(t, msgs[0]), "root@example.com"},
			}
		},
		assert: func(t *testing.T, run emittedRun) {
			t.Helper()

			emitted(event.AdminPasswordResetTriggered, event.OutcomeSuccess)(t, run)

			for _, e := range run.events {
				if e.Name == event.AdminPasswordResetTriggered {
					assert.Equal(t, string(adminSelf), e.Actor)
					assert.Equal(t, string(adminAda), e.Target)
				}
			}
		},
	})

	covered := make([]string, 0, len(cases)+len(reportedElsewhere))
	for _, tc := range cases {
		covered = append(covered, tc.name)
	}
	for name := range reportedElsewhere {
		covered = append(covered, name)
	}
	require.ElementsMatch(t, event.Names(), covered, "one row per event name")

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.run(t))
		})
	}
}
