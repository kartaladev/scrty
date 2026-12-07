package admintest_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	admintest "github.com/kartaladev/scrty/test/admin"
)

// auditPreflightVar names the environment variable that selects the fixture
// the child run hands RunAuditSuite.
const auditPreflightVar = "SCRTY_AUDIT_PREFLIGHT"

// Ports whose store implements admin.AuditInTx and nothing else: the
// preflight only asks for the port, so no case runs and no method is called.
type (
	auditTxUsers       struct{ admin.UserStore }
	auditTxRoles       struct{ admin.RoleStore }
	auditTxAssignments struct{ admin.AssignmentStore }
	loaderStub         struct{ identity.UserLoader }

	// Ports whose store does not implement admin.AuditInTx.
	plainUsers       struct{ admin.UserStore }
	plainRoles       struct{ admin.RoleStore }
	plainAssignments struct{ admin.AssignmentStore }
)

func (auditTxUsers) InAuditedTx(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (auditTxRoles) InAuditedTx(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (auditTxAssignments) InAuditedTx(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

// auditStubFixture is a fixture whose ports are whatever its fields hold, nil
// included, and which offers no hook. The preflight only asks for the ports,
// so no case runs and no method of one is called.
type auditStubFixture struct {
	admintest.Fixture

	users       admin.UserStore
	roles       admin.RoleStore
	assignments admin.AssignmentStore
	loader      identity.UserLoader
}

func (f auditStubFixture) Users() admin.UserStore             { return f.users }
func (f auditStubFixture) Roles() admin.RoleStore             { return f.roles }
func (f auditStubFixture) Assignments() admin.AssignmentStore { return f.assignments }
func (f auditStubFixture) Loader() identity.UserLoader        { return f.loader }

// txFixture is a stubFixture whose every port carries admin.AuditInTx.
func txFixture() auditStubFixture {
	return auditStubFixture{
		users: auditTxUsers{}, roles: auditTxRoles{}, assignments: auditTxAssignments{}, loader: loaderStub{},
	}
}

// guardsOnly adds a write-guard hook and no protection hook.
type guardsOnly struct {
	auditStubFixture

	guards func() (admintest.Fixture, error)
}

func (f guardsOnly) WithGuards() (admintest.Fixture, error) { return f.guards() }

// hooksFixture adds both hooks.
type hooksFixture struct {
	guardsOnly

	protect func() (admintest.Fixture, error)
}

func (f hooksFixture) WithProtection(...admin.ProtectedPrivilege) (admintest.Fixture, error) {
	return f.protect()
}

var errHookBroke = errors.New("the hook broke")

// hooked is a fixture with working hooks, each handing out a fixture whose
// ports all carry admin.AuditInTx, adjusted by the given functions.
func hooked(adjust ...func(*hooksFixture)) admintest.Fixture {
	ok := func() (admintest.Fixture, error) { return txFixture(), nil }
	f := hooksFixture{guardsOnly: guardsOnly{auditStubFixture: txFixture(), guards: ok}, protect: ok}

	for _, a := range adjust {
		a(&f)
	}

	return f
}

// auditPreflightFixtures are the factories RunAuditSuite must refuse before
// any case, keyed by the name TestAuditSuitePreflight gives the child. A nil
// factory is a row of its own.
var auditPreflightFixtures = map[string]admintest.Factory{
	"nil-factory":         nil,
	"factory-returns-nil": func(*testing.T) admintest.Fixture { return nil },
	"users-port-missing": func(*testing.T) admintest.Fixture {
		f := txFixture()
		f.users = nil

		return f
	},
	"users-port-not-audit-in-tx": func(*testing.T) admintest.Fixture {
		f := txFixture()
		f.users = plainUsers{}

		return f
	},
	"roles-port-not-audit-in-tx": func(*testing.T) admintest.Fixture {
		f := txFixture()
		f.roles = plainRoles{}

		return f
	},
	"assignments-port-missing": func(*testing.T) admintest.Fixture {
		f := txFixture()
		f.assignments = nil

		return f
	},
	"loader-missing": func(*testing.T) admintest.Fixture {
		f := txFixture()
		f.loader = nil

		return f
	},
	"no-guard-fixture": func(*testing.T) admintest.Fixture { return txFixture() },
	"guards-unsupported": func(*testing.T) admintest.Fixture {
		return hooked(func(f *hooksFixture) {
			f.guards = func() (admintest.Fixture, error) { return nil, admintest.ErrHookUnsupported }
		})
	},
	"guards-fail": func(*testing.T) admintest.Fixture {
		return hooked(func(f *hooksFixture) {
			f.guards = func() (admintest.Fixture, error) { return nil, errHookBroke }
		})
	},
	"guards-return-nil": func(*testing.T) admintest.Fixture {
		return hooked(func(f *hooksFixture) {
			f.guards = func() (admintest.Fixture, error) { return nil, nil }
		})
	},
	"guarded-users-not-audit-in-tx": func(*testing.T) admintest.Fixture {
		return hooked(func(f *hooksFixture) {
			f.guards = func() (admintest.Fixture, error) {
				g := txFixture()
				g.users = plainUsers{}

				return g, nil
			}
		})
	},
	"no-protection-fixture": func(*testing.T) admintest.Fixture {
		return guardsOnly{
			auditStubFixture: txFixture(),
			guards:           func() (admintest.Fixture, error) { return txFixture(), nil },
		}
	},
	"protection-unsupported": func(*testing.T) admintest.Fixture {
		return hooked(func(f *hooksFixture) {
			f.protect = func() (admintest.Fixture, error) { return nil, admintest.ErrHookUnsupported }
		})
	},
	"protection-fails": func(*testing.T) admintest.Fixture {
		return hooked(func(f *hooksFixture) {
			f.protect = func() (admintest.Fixture, error) { return nil, errHookBroke }
		})
	},
	"protection-returns-nil": func(*testing.T) admintest.Fixture {
		return hooked(func(f *hooksFixture) {
			f.protect = func() (admintest.Fixture, error) { return nil, nil }
		})
	},
	"protected-assignments-not-audit-in-tx": func(*testing.T) admintest.Fixture {
		return hooked(func(f *hooksFixture) {
			f.protect = func() (admintest.Fixture, error) {
				g := txFixture()
				g.assignments = plainAssignments{}

				return g, nil
			}
		})
	},
}

// TestAuditSuiteRefusesFixtureWithoutHooks is the child half of
// TestAuditSuitePreflight: it runs RunAuditSuite over the factory the
// environment names, and so fails by design. Without one named it skips.
func TestAuditSuiteRefusesFixtureWithoutHooks(t *testing.T) {
	name, named := os.LookupEnv(auditPreflightVar)
	if !named {
		t.Skipf("no fixture named in %s; run through TestAuditSuitePreflight", auditPreflightVar)
	}

	factory, ok := auditPreflightFixtures[name]
	require.True(t, ok, "no preflight fixture is named %q", name)

	admintest.RunAuditSuite(t, factory)
}

// TestAuditSuitePreflight checks that the ports and the guard and last-holder
// hooks of the audit part are required: a fixture without any fails the run
// before any case, naming what is missing, rather than skipping its cases.
func TestAuditSuitePreflight(t *testing.T) {
	t.Parallel()

	exe, err := os.Executable()
	require.NoError(t, err, "the test binary must be able to re-execute itself")

	type testCase struct {
		name   string
		assert func(t *testing.T, output string, err error)
	}

	// refused expects the child to fail with want in its output; unsupported
	// also expects the output to name admintest.ErrHookUnsupported.
	refused := func(want string, unsupported bool) func(*testing.T, string, error) {
		return func(t *testing.T, output string, err error) {
			t.Helper()

			require.Error(t, err, "the audit part ran over a fixture missing a requirement:\n%s", output)
			assert.Contains(t, output, want, "the preflight must name what is missing")

			if unsupported {
				assert.Contains(t, output, admintest.ErrHookUnsupported.Error())
			}

			assert.NotContains(t, output, "=== RUN   TestAuditSuiteRefusesFixtureWithoutHooks/",
				"no case may run over a fixture the preflight refuses")
		}
	}

	cases := []testCase{
		{name: "nil-factory", assert: refused("the suite needs a factory", false)},
		{name: "factory-returns-nil", assert: refused("the factory returned no fixture", false)},
		{name: "users-port-missing", assert: refused("the fixture returned no Users port", false)},
		{name: "users-port-not-audit-in-tx", assert: refused("the fixture's Users port does not implement admin.AuditInTx", true)},
		{name: "roles-port-not-audit-in-tx", assert: refused("the fixture's Roles port does not implement admin.AuditInTx", true)},
		{name: "assignments-port-missing", assert: refused("the fixture returned no Assignments port", false)},
		{name: "loader-missing", assert: refused("the fixture returned no Loader port", false)},
		{name: "no-guard-fixture", assert: refused("required hook GuardFixture is missing", true)},
		{name: "guards-unsupported", assert: refused("required hook GuardFixture.WithGuards is unsupported", true)},
		{name: "guards-fail", assert: refused("GuardFixture.WithGuards failed on the audit probe: "+errHookBroke.Error(), false)},
		{name: "guards-return-nil", assert: refused("GuardFixture.WithGuards returned no fixture", false)},
		{name: "guarded-users-not-audit-in-tx", assert: refused("the guarded fixture's Users port does not implement admin.AuditInTx", true)},
		{name: "no-protection-fixture", assert: refused("required hook ProtectionFixture is missing", true)},
		{name: "protection-unsupported", assert: refused("required hook ProtectionFixture.WithProtection is unsupported", true)},
		{name: "protection-fails", assert: refused("ProtectionFixture.WithProtection failed on the audit probe: "+errHookBroke.Error(), false)},
		{name: "protection-returns-nil", assert: refused("ProtectionFixture.WithProtection returned no fixture", false)},
		{
			name:   "protected-assignments-not-audit-in-tx",
			assert: refused("the protected fixture's Assignments port does not implement admin.AuditInTx", true),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			//nolint:gosec // G204: this test binary re-executed with fixed arguments
			cmd := exec.CommandContext(t.Context(), exe,
				"-test.run=^TestAuditSuiteRefusesFixtureWithoutHooks$", "-test.count=1", "-test.v")
			cmd.Env = append(os.Environ(), auditPreflightVar+"="+tc.name)
			out, err := cmd.CombinedOutput()

			tc.assert(t, string(out), err)
		})
	}
}
