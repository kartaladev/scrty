package policy_test

import (
	"context"
	"fmt"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/policy"
)

// exampleUsers is a user loader that finds nobody. The examples in this file
// never log anyone in, so it is never asked.
type exampleUsers struct{}

func (exampleUsers) LoadByUsername(context.Context, string) (*identity.Details, error) {
	return nil, identity.ErrUserNotFound
}

func (exampleUsers) LoadByUserID(context.Context, identity.UserID) (*identity.Details, error) {
	return nil, identity.ErrUserNotFound
}

// exampleManager is the OIDC manager the examples use as the source of
// provider assurance. It implements policy.FederatedAssuranceSource.
func exampleManager() *oidc.RelyingParty {
	registry, err := oidc.NewRegistry(oidc.Provider{ //nolint:gosec // G101: a placeholder secret in an example, not a credential
		Name:         "corp",
		Issuer:       "https://idp.example.com",
		ClientID:     "scrty",
		ClientSecret: "corp-client-secret",
		RedirectURL:  "https://app.example.com/sso/callback/corp",
	})
	if err != nil {
		panic(err)
	}

	broker, err := oidc.NewBroker(oidc.NewMemoryLinkStore(), exampleUsers{})
	if err != nil {
		panic(err)
	}

	manager, err := oidc.NewRelyingParty(registry, broker)
	if err != nil {
		panic(err)
	}

	return manager
}

// ExampleWithMFARequirementFederatedAssurance chooses what the requirement policy does with
// a required user's OIDC login whose provider did not assert a second factor.
// The default, FederatedAssuranceChallenge, challenges for the library's own
// second factor. FederatedAssuranceRefuse refuses the login. FederatedAssuranceExempt
// lets it in on the provider's word alone, whatever the provider asserted: it
// is a bypass of the requirement for OIDC logins, so choose it only when the
// provider is the sole authority for the second factor and you accept that a
// provider that does not enforce one lets required users in without any.
//
// The policy answers, ahead of any login, whether an OIDC login would be
// admitted without a local second factor. Only Exempt admits it: provider
// assurance is known at a login, never before.
func ExampleWithMFARequirementFederatedAssurance() {
	totp, err := mfa.NewTOTP(mfa.NewMemoryEnrolmentStore(), "Example Co")
	if err != nil {
		panic(err)
	}

	lookups, err := mfa.LookupsFor(totp)
	if err != nil {
		panic(err)
	}

	manager := exampleManager()
	ctx := context.Background()

	for _, mode := range []policy.FederatedAssuranceMode{
		policy.FederatedAssuranceChallenge,
		policy.FederatedAssuranceRefuse,
		policy.FederatedAssuranceExempt,
	} {
		source := policy.WithFederatedAssuranceSource(manager)

		requirement, err := policy.NewMFARequirement(nil, lookups,
			policy.WithMFARequiredForAll(),
			policy.WithMFARequirementFederatedAssurance(mode),
			source,
		)
		if err != nil {
			panic(err)
		}

		admits, err := requirement.AdmitsWithoutLocalSecondFactor(ctx, "u-1", factor.OIDC)
		if err != nil {
			panic(err)
		}

		fmt.Println(mode, admits)
	}

	// Output:
	// FederatedAssuranceChallenge false
	// FederatedAssuranceRefuse false
	// FederatedAssuranceExempt true
}

// ExampleWithMFAFederatedChallengeWhenUnmet makes the second-factor challenge
// policy challenge an enrolled user's OIDC login when the provider's
// assurance is not met. By default that policy allows OIDC logins, because the
// requirement policy is the one that governs required users. The option needs
// the source of provider assurance and is refused at construction without it.
func ExampleWithMFAFederatedChallengeWhenUnmet() {
	totp, err := mfa.NewTOTP(mfa.NewMemoryEnrolmentStore(), "Example Co")
	if err != nil {
		panic(err)
	}

	lookups, err := mfa.LookupsFor(totp)
	if err != nil {
		panic(err)
	}

	_, err = policy.NewMFA(lookups, policy.WithMFAFederatedChallengeWhenUnmet(true))
	fmt.Println(err != nil)

	_, err = policy.NewMFA(lookups,
		policy.WithMFAFederatedChallengeWhenUnmet(true),
		policy.WithFederatedAssuranceSource(exampleManager()),
	)
	fmt.Println(err)

	// Output:
	// true
	// <nil>
}

// An attempt key's text is what an attempt store keeps: an account by its user
// identifier, and an identifier that names no account exactly as given. An
// identifier that looks like an account key is still an identifier, and a bare
// username is no key at all.
func ExampleParseAttemptKey() {
	fmt.Println(policy.AccountKey("u-ada"))
	fmt.Println(policy.IdentifierKey("ada"))
	fmt.Println(policy.IdentifierKey("user:u-ada"))

	key, ok := policy.ParseAttemptKey("user:u-ada")
	id, isAccount := key.Account()
	fmt.Println(ok, isAccount, id)

	_, ok = policy.ParseAttemptKey("ada")
	fmt.Println(ok)
	// Output:
	// user:u-ada
	// name:ada
	// name:user:u-ada
	// true true u-ada
	// false
}
