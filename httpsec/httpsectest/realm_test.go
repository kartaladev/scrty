package httpsectest

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/clock"
)

func TestNewRealm_ReturnsNilAfterFailure(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		act    func(tb testing.TB) any
		assert func(t *testing.T, tb *recordingTB, got any)
	}

	cases := []testCase{
		{
			name: "duplicate user key returns no realm",
			act: func(tb testing.TB) any {
				return NewRealm(tb, User("u"), User("u"))
			},
			assert: func(t *testing.T, tb *recordingTB, got any) {
				assert.Nil(t, got)
				require.Len(t, tb.failures, 1, "every mistake is reported through one Fatalf")
				assert.Contains(t, tb.failures[0], "duplicate user")
			},
		},
		{
			name: "every mistake is listed in the one report",
			act: func(tb testing.TB) any {
				return NewRealm(tb, User("u"), User("u"), Role("r"), Role("r"), DefaultUser("ghost"))
			},
			assert: func(t *testing.T, tb *recordingTB, got any) {
				assert.Nil(t, got)
				require.Len(t, tb.failures, 1)
				assert.Contains(t, tb.failures[0], "duplicate user")
				assert.Contains(t, tb.failures[0], "duplicate role")
				assert.Contains(t, tb.failures[0], "default user")
			},
		},
		{
			name: "an invalid header name returns no realm",
			act: func(tb testing.TB) any {
				return NewRealm(tb, User("u"), WithHeader("X:Who"))
			},
			assert: func(t *testing.T, tb *recordingTB, got any) {
				assert.Nil(t, got)
				require.Len(t, tb.failures, 1)
				assert.Contains(t, tb.failures[0], "header name")
			},
		},
		{
			name: "lookup of an undeclared user returns nil and names the key",
			act: func(tb testing.TB) any {
				realm := NewRealm(t, User("u"))
				require.NotNil(t, realm)

				return realm.lookup(tb, "ghost")
			},
			assert: func(t *testing.T, tb *recordingTB, got any) {
				assert.Nil(t, got)
				require.Len(t, tb.failures, 1)
				assert.Contains(t, tb.failures[0], "ghost")
			},
		},
		{
			name: "lookup on the nil realm of a failed build returns nil",
			act: func(tb testing.TB) any {
				var realm *Realm

				return realm.lookup(tb, "u")
			},
			assert: func(t *testing.T, tb *recordingTB, got any) {
				assert.Nil(t, got)
				assert.Len(t, tb.failures, 1)
			},
		},
		{
			name: "a valid realm reports nothing",
			act: func(tb testing.TB) any {
				return NewRealm(tb, User("u"))
			},
			assert: func(t *testing.T, tb *recordingTB, got any) {
				assert.NotNil(t, got)
				assert.Empty(t, tb.failures)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tb := &recordingTB{TB: t}
			tc.assert(t, tb, tc.act(tb))
		})
	}
}

// constructionCases are the mistakes that must end the consumer's test. They
// run in a child process (see TestChild_NewRealm), because a real FailNow
// stops the goroutine and a fake testing.TB cannot show that.
var constructionCases = []constructionCase{
	{
		name:    "duplicate_user",
		build:   func(t *testing.T) { NewRealm(t, User("u"), User("u")) },
		message: []string{"duplicate user", `"u"`},
	},
	{
		name:    "duplicate_role",
		build:   func(t *testing.T) { NewRealm(t, Role("r"), Role("r")) },
		message: []string{"duplicate role", `"r"`},
	},
	{
		name: "active_role_not_held",
		build: func(t *testing.T) {
			NewRealm(t, Role("a"), Role("b"), User("u", Roles("a"), ActiveRole("b")))
		},
		message: []string{"active role", `"b"`},
	},
	{
		name:    "default_user_undeclared",
		build:   func(t *testing.T) { NewRealm(t, User("u"), DefaultUser("ghost")) },
		message: []string{"default user", `"ghost"`},
	},
	{
		name:    "default_user_given_twice",
		build:   func(t *testing.T) { NewRealm(t, User("a"), User("b"), DefaultUser("a"), DefaultUser("b")) },
		message: []string{"default user", "twice"},
	},
	{
		name:    "reserved_role_prefix",
		build:   func(t *testing.T) { NewRealm(t, Role("httpsectest:x")) },
		message: []string{"reserved", `"httpsectest:x"`},
	},
	{
		name:    "role_named_like_an_implicit_role",
		build:   func(t *testing.T) { NewRealm(t, Role("httpsectest:user:u"), User("u")) },
		message: []string{"reserved"},
	},
	{
		name:    "undeclared_role",
		build:   func(t *testing.T) { NewRealm(t, User("u", Roles("ghost"))) },
		message: []string{"undeclared role", `"ghost"`},
	},
	{
		name:    "role_naming_another_users_implicit_role",
		build:   func(t *testing.T) { NewRealm(t, User("a"), User("b", Roles("httpsectest:user:a"))) },
		message: []string{"undeclared role"},
	},
	{
		name:    "role_listed_twice",
		build:   func(t *testing.T) { NewRealm(t, Role("r"), User("u", Roles("r", "r"))) },
		message: []string{"twice", `"r"`},
	},
	{
		name:    "single_valued_option_twice",
		build:   func(t *testing.T) { NewRealm(t, User("u", ID("a"), ID("b"))) },
		message: []string{"ID given twice"},
	},
	{
		name:    "empty_user_key",
		build:   func(t *testing.T) { NewRealm(t, User("")) },
		message: []string{"user key is empty"},
	},
	{
		name:    "empty_role_name",
		build:   func(t *testing.T) { NewRealm(t, Role("")) },
		message: []string{"role name is empty"},
	},
	{
		name:    "grants_without_a_privilege",
		build:   func(t *testing.T) { NewRealm(t, User("u", Grants("g", "r"))) },
		message: []string{"names no privilege"},
	},
	{
		name:    "grants_with_an_empty_group",
		build:   func(t *testing.T) { NewRealm(t, User("u", Grants("", "r", "read"))) },
		message: []string{"empty group"},
	},
	{
		name:    "empty_id",
		build:   func(t *testing.T) { NewRealm(t, User("u", ID(""))) },
		message: []string{"ID is empty"},
	},
	{
		name:    "nil_entry",
		build:   func(t *testing.T) { NewRealm(t, nil) },
		message: []string{"entry 0 is nil"},
	},
	{
		name:    "empty_header_name",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("")) },
		message: []string{"header name is empty"},
	},
	{
		name:    "invalid_header_name",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("X Who")) },
		message: []string{"header name", "not valid"},
	},
	{
		name:    "header_given_twice",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("X-A"), WithHeader("X-B")) },
		message: []string{"header given twice"},
	},
	{
		name:    "reserved_header_authorization",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("Authorization")) },
		message: []string{"header", "Authorization", "reserved"},
	},
	{
		name:    "reserved_header_proxy_authorization",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("Proxy-Authorization")) },
		message: []string{"header", "Proxy-Authorization", "reserved"},
	},
	{
		name:    "reserved_header_cookie_lower_case",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("cookie")) },
		message: []string{"header", "Cookie", "reserved"},
	},
	{
		name:    "reserved_header_host",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("Host")) },
		message: []string{"header", "Host", "reserved"},
	},
	{
		name:    "reserved_header_hop_by_hop_connection",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("Connection")) },
		message: []string{"header", "Connection", "reserved"},
	},
	{
		name:    "reserved_header_hop_by_hop_te_upper_case",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("TE")) },
		message: []string{"header", "Te", "reserved"},
	},
	{
		name:    "reserved_header_hop_by_hop_keep_alive",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithHeader("keep-alive")) },
		message: []string{"header", "Keep-Alive", "reserved"},
	},
	{
		name:    "nil_user_option",
		build:   func(t *testing.T) { NewRealm(t, User("u", nil)) },
		message: []string{"option 0 is nil"},
	},
}

func TestNewRealm_ConstructionFailures(t *testing.T) {
	t.Parallel()

	runConstructionCases(t, constructionCases)
}

// constructionCase is one construction mistake, built in a child process by
// TestChild_NewRealm, and the texts the failure must name.
type constructionCase = struct {
	name    string
	build   func(t *testing.T)
	message []string
}

// runConstructionCases runs each case in a child process through
// TestChild_NewRealm and asserts the building test failed naming its texts.
func runConstructionCases(t *testing.T, ccs []constructionCase) {
	t.Helper()

	type testCase struct {
		name   string
		assert func(t *testing.T, output string, failed bool)
	}

	cases := make([]testCase, 0, len(ccs))

	for _, cc := range ccs {
		cases = append(cases, testCase{
			name: cc.name,
			assert: func(t *testing.T, output string, failed bool) {
				assert.True(t, failed, "the building test must fail, output:\n%s", output)

				for _, want := range cc.message {
					assert.Contains(t, output, want)
				}
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			output, failed := runChild(t, "TestChild_NewRealm/"+tc.name)
			tc.assert(t, output, failed)
		})
	}
}

// TestChild_NewRealm is run by TestNewRealm_ConstructionFailures and
// TestNewRealm_SessionOptionFailures, once per case, each in a process of its
// own.
func TestChild_NewRealm(t *testing.T) {
	childOnly(t)

	for _, cc := range slices.Concat(constructionCases, sessionConstructionCases) {
		t.Run(cc.name, func(t *testing.T) {
			cc.build(t)
			t.Log("the build returned: Fatalf did not stop this test")
		})
	}
}

func TestUser_Fields(t *testing.T) {
	t.Parallel()

	org := &identity.Organization{ID: "o1", Name: "Org", Group: &identity.Group{ID: "g1", Name: "Grp"}}

	type testCase struct {
		name    string
		entries []Entry
		assert  func(t *testing.T, realm *Realm, p *identity.Principal)
	}

	cases := []testCase{
		{
			name:    "defaults",
			entries: []Entry{User("u")},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				assert.Equal(t, identity.UserID("u"), p.ID)
				assert.Equal(t, "u", p.Username)
				assert.Equal(t, "u", p.Name)
				assert.Nil(t, p.Organization)
				assert.Equal(t, identity.KindUser, p.Kind)
				assert.Empty(t, p.Scopes)
				require.NotNil(t, p.ActiveRole)
				assert.Equal(t, "httpsectest:user:u", p.ActiveRole.Name)
				require.Len(t, p.Roles, 1)
				assert.Same(t, p.Roles[0], p.ActiveRole, "the active role is one of the principal's own roles")
				assert.False(t, p.ActiveRole.SuperRole)
			},
		},
		{
			name:    "ID",
			entries: []Entry{User("u", ID("id-7"))},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				assert.Equal(t, identity.UserID("id-7"), p.ID)
				assert.Equal(t, "u", p.Username)
			},
		},
		{
			name:    "DisplayName",
			entries: []Entry{User("u", DisplayName("Una User"))},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				assert.Equal(t, "Una User", p.Name)
				assert.Equal(t, "u", p.Username)
			},
		},
		{
			name:    "Username",
			entries: []Entry{User("u", Username("una"))},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				assert.Equal(t, "una", p.Username)
				assert.Equal(t, "u", p.Name)
			},
		},
		{
			name:    "Organization",
			entries: []Entry{User("u", Organization(org))},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				require.NotNil(t, p.Organization)
				assert.Equal(t, org, p.Organization)
				assert.NotSame(t, org, p.Organization, "the realm keeps its own copy")
				assert.NotSame(t, org.Group, p.Organization.Group)
			},
		},
		{
			name:    "Roles gives the first role as the active role",
			entries: []Entry{Role("a"), Role("b"), User("u", Roles("a", "b"))},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				require.Len(t, p.Roles, 2)
				assert.Equal(t, "a", p.Roles[0].Name)
				assert.Equal(t, "b", p.Roles[1].Name)
				require.NotNil(t, p.ActiveRole)
				assert.Equal(t, "a", p.ActiveRole.Name)
			},
		},
		{
			name:    "ActiveRole replaces the first role",
			entries: []Entry{Role("a"), Role("b"), User("u", Roles("a", "b"), ActiveRole("b"))},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				require.NotNil(t, p.ActiveRole)
				assert.Equal(t, "b", p.ActiveRole.Name)
				assert.True(t, p.ActiveRole.Primary)
				assert.False(t, p.Roles[0].Primary)
			},
		},
		{
			name:    "SuperRole",
			entries: []Entry{User("u", SuperRole())},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				require.NotNil(t, p.ActiveRole)
				assert.True(t, p.ActiveRole.SuperRole)
			},
		},
		{
			name:    "Service",
			entries: []Entry{User("u", Service())},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				assert.Equal(t, identity.KindService, p.Kind)
				assert.True(t, p.IsService())
			},
		},
		{
			name:    "Scopes",
			entries: []Entry{User("u", Scopes("read:a", "write:a"))},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				assert.Equal(t, []string{"read:a", "write:a"}, p.Scopes)
			},
		},
		{
			name:    "inline Grants alone make the implicit role the only role",
			entries: []Entry{User("u", Grants("master", "vessels", "read"))},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				require.Len(t, p.Roles, 1)
				assert.Equal(t, "httpsectest:user:u", p.ActiveRole.Name)
			},
		},
		{
			name: "inline Grants beside Roles put the implicit role first",
			entries: []Entry{
				Role("a"),
				User("u", Roles("a"), Grants("master", "vessels", "read")),
			},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				require.Len(t, p.Roles, 2)
				assert.Equal(t, "httpsectest:user:u", p.Roles[0].Name)
				assert.Equal(t, "a", p.Roles[1].Name)
				assert.Equal(t, "httpsectest:user:u", p.ActiveRole.Name)
			},
		},
		{
			name: "ActiveRole may name the implicit role",
			entries: []Entry{
				Role("a"),
				User("u", Roles("a"), Grants("master", "vessels", "read"), ActiveRole("a")),
			},
			assert: func(t *testing.T, _ *Realm, p *identity.Principal) {
				assert.Equal(t, "a", p.ActiveRole.Name)
			},
		},
		{
			name:    "roles only: no users, no default, no failure",
			entries: []Entry{Role("r")},
			assert: func(t *testing.T, realm *Realm, p *identity.Principal) {
				assert.Nil(t, p, "there is no user to read")
				assert.Nil(t, realm.defaultUser())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			realm := NewRealm(t, tc.entries...)
			require.NotNil(t, realm)

			var p *identity.Principal

			if d := realm.users["u"]; d != nil {
				p = realm.lookup(t, "u").principal()
				require.NotNil(t, p)
			}

			tc.assert(t, realm, p)
		})
	}
}

func TestDeclaredUser_PrincipalIsFresh(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		spoil  func(p *identity.Principal)
		assert func(t *testing.T, again *identity.Principal)
	}

	cases := []testCase{
		{
			name:  "scopes",
			spoil: func(p *identity.Principal) { p.Scopes[0] = "spoiled" },
			assert: func(t *testing.T, again *identity.Principal) {
				assert.Equal(t, []string{"s"}, again.Scopes)
			},
		},
		{
			name:  "roles",
			spoil: func(p *identity.Principal) { p.ActiveRole.Name = "spoiled"; p.Roles[0] = nil },
			assert: func(t *testing.T, again *identity.Principal) {
				assert.Equal(t, "httpsectest:user:u", again.ActiveRole.Name)
				assert.NotNil(t, again.Roles[0])
			},
		},
		{
			name:  "organization",
			spoil: func(p *identity.Principal) { p.Organization.Name = "spoiled"; p.Organization.Group.Name = "spoiled" },
			assert: func(t *testing.T, again *identity.Principal) {
				assert.Equal(t, "Org", again.Organization.Name)
				assert.Equal(t, "Grp", again.Organization.Group.Name)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			org := &identity.Organization{Name: "Org", Group: &identity.Group{Name: "Grp"}}
			realm := NewRealm(t, User("u", Scopes("s"), Organization(org)))
			require.NotNil(t, realm)

			d := realm.lookup(t, "u")
			require.NotNil(t, d)
			tc.spoil(d.principal())
			tc.assert(t, d.principal())

			org.Name = "spoiled"
			assert.Equal(t, "Org", d.principal().Organization.Name, "the caller's own organization is not aliased")
		})
	}
}

func TestRealm_DefaultUser(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		entries []Entry
		assert  func(t *testing.T, got *declaredUser)
	}

	cases := []testCase{
		{
			name:    "one user is the default",
			entries: []Entry{User("only")},
			assert: func(t *testing.T, got *declaredUser) {
				require.NotNil(t, got)
				assert.Equal(t, "only", got.key)
			},
		},
		{
			name:    "several users and no default",
			entries: []Entry{User("a"), User("b")},
			assert:  func(t *testing.T, got *declaredUser) { assert.Nil(t, got) },
		},
		{
			name:    "DefaultUser names one of several",
			entries: []Entry{User("a"), User("b"), DefaultUser("b")},
			assert: func(t *testing.T, got *declaredUser) {
				require.NotNil(t, got)
				assert.Equal(t, "b", got.key)
			},
		},
		{
			name:    "DefaultUser overrides the single user's default only by naming it",
			entries: []Entry{User("only"), DefaultUser("only")},
			assert: func(t *testing.T, got *declaredUser) {
				require.NotNil(t, got)
				assert.Equal(t, "only", got.key)
			},
		},
		{
			name:    "no users at all",
			entries: []Entry{Role("r")},
			assert:  func(t *testing.T, got *declaredUser) { assert.Nil(t, got) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			realm := NewRealm(t, tc.entries...)
			require.NotNil(t, realm)
			tc.assert(t, realm.defaultUser())
		})
	}

	t.Run("the nil realm has no default", func(t *testing.T) {
		t.Parallel()

		var realm *Realm

		assert.Nil(t, realm.defaultUser())
	})
}

func TestNewRealm_ClockDefaultsToSystem(t *testing.T) {
	t.Parallel()

	realm := NewRealm(t, User("u"))
	require.NotNil(t, realm)
	require.NotNil(t, realm.clock)
	assert.WithinDuration(t, clock.System().Now(), realm.clock.Now(), 5_000_000_000)
}

func TestNewRealm_EntryIsReusable(t *testing.T) {
	t.Parallel()

	// One Entry value in two realms must not share state: a table test holds
	// its entries as values.
	u := User("u", Scopes("s"))

	first := NewRealm(t, u, Role("r", Grants("g", "res", "read")))
	second := NewRealm(t, u, User("v"), Role("r", Grants("g", "res", "read")))

	require.NotNil(t, first)
	require.NotNil(t, second)
	assert.Len(t, first.users, 1)
	assert.Len(t, second.users, 2)

	require.NotNil(t, second.lookup(t, "u"))
	assert.Equal(t, []string{"s"}, second.lookup(t, "u").principal().Scopes, "the second realm's user keeps its declared scopes")

	// Spoiling what one realm hands out leaves the other unchanged.
	p := first.lookup(t, "u").principal()
	p.Scopes[0] = "spoiled"

	privileges, err := first.LoadPrivileges(t.Context(), "r")
	require.NoError(t, err)
	require.NotEmpty(t, privileges)

	privileges[0].Resource = "spoiled"

	assert.Equal(t, []string{"s"}, second.lookup(t, "u").principal().Scopes)
	assert.Equal(t, []string{"s"}, first.lookup(t, "u").principal().Scopes)

	again, err := second.LoadPrivileges(t.Context(), "r")
	require.NoError(t, err)
	require.NotEmpty(t, again)
	assert.Equal(t, "res", again[0].Resource)
}

func TestRealm_DoesNotAliasCallerSlices(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// build returns the entry and a spoil func that edits the caller's slice.
		build  func() (entry Entry, spoil func())
		assert func(t *testing.T, p *identity.Principal)
	}

	cases := []testCase{
		{
			name: "scopes",
			build: func() (Entry, func()) {
				scopes := []string{"s1", "s2"}

				return User("u", Scopes(scopes...)), func() { scopes[0] = "spoiled" }
			},
			assert: func(t *testing.T, p *identity.Principal) {
				assert.Equal(t, []string{"s1", "s2"}, p.Scopes)
			},
		},
		{
			name: "roles",
			build: func() (Entry, func()) {
				names := []string{"r1", "r2"}

				return User("u", Roles(names...)), func() { names[0], names[1] = "r2", "r1" }
			},
			assert: func(t *testing.T, p *identity.Principal) {
				require.Len(t, p.Roles, 2)
				assert.Equal(t, "r1", p.Roles[0].Name)
				assert.Equal(t, "r2", p.Roles[1].Name)
				assert.Equal(t, "r1", p.ActiveRole.Name)
			},
		},
	}

	for _, tc := range cases {
		for _, when := range []string{"before NewRealm", "after NewRealm"} {
			t.Run(tc.name+" edited "+when, func(t *testing.T) {
				t.Parallel()

				entry, spoil := tc.build()

				if when == "before NewRealm" {
					spoil()
				}

				realm := NewRealm(t, Role("r1"), Role("r2"), entry)
				require.NotNil(t, realm)

				if when == "after NewRealm" {
					spoil()
				}

				d := realm.lookup(t, "u")
				require.NotNil(t, d)
				tc.assert(t, d.principal())
			})
		}
	}
}

func TestRealm_ConcurrentReads(t *testing.T) {
	t.Parallel()

	const workers = 64

	realm := NewRealm(t,
		Role("r", Grants("g", "res", "read", "write")),
		User("u", Roles("r"), Scopes("s1", "s2")),
	)
	require.NotNil(t, realm)

	d := realm.lookup(t, "u")
	require.NotNil(t, d)

	var wg sync.WaitGroup

	failures := make(chan string, workers)

	for range workers {
		wg.Add(1)

		go func() {
			defer wg.Done()

			privileges, err := realm.LoadPrivileges(context.Background(), "r")
			if err != nil || len(privileges) != 1 || privileges[0].Resource != "res" {
				failures <- "LoadPrivileges returned a wrong result"

				return
			}

			privileges[0].Resource = "spoiled"
			privileges[0].Privileges[0].Name = "spoiled"

			p := d.principal()
			if len(p.Scopes) != 2 || p.Scopes[0] != "s1" || len(p.Roles) == 0 {
				failures <- "principal returned a wrong result"

				return
			}

			p.Scopes[0] = "spoiled"
			p.Roles[0] = nil
		}()
	}

	wg.Wait()
	close(failures)

	for f := range failures {
		t.Error(f)
	}

	again, err := realm.LoadPrivileges(t.Context(), "r")
	require.NoError(t, err)
	require.NotEmpty(t, again)
	assert.Equal(t, "res", again[0].Resource)
	assert.Equal(t, []string{"s1", "s2"}, d.principal().Scopes)
}
