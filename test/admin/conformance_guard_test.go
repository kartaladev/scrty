//go:build admin_stub

package admintest_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	admintest "github.com/kartaladev/scrty/test/admin"
)

// defectVar names the environment variable that selects the defect the toy
// store carries in the child process, and partVar the part of the suite the
// child runs.
const (
	defectVar = "SCRTY_ADMIN_DEFECT"
	partVar   = "SCRTY_ADMIN_PART"
)

// TestBrokenAdminStore runs the suite against the toy store carrying the
// defect named by the environment. It is the child half of
// TestAdminSuiteIsLoadBearing; without a defect named it skips.
func TestBrokenAdminStore(t *testing.T) {
	d, named := os.LookupEnv(defectVar)
	if !named {
		t.Skipf("no defect named in %s; run through TestAdminSuiteIsLoadBearing", defectVar)
	}

	t.Logf("defect under test: %q", d)

	factory := func(t *testing.T) admintest.Fixture {
		t.Helper()

		switch defect(d) {
		case variantNoGroupFixture:
			return plainFixture{newToyFixture(defect(d))}
		case variantNoGuardFixture:
			f := newToyFixture(defect(d))

			return noGuardFixture{Fixture: f, GroupFixture: f}
		}

		return newToyFixture(defect(d))
	}

	switch os.Getenv(partVar) {
	case "users":
		admintest.RunUserSuite(t, factory)
	case "import":
		admintest.RunImportSuite(t, factory)
	case "roles":
		admintest.RunRoleSuite(t, factory)
	case "groups":
		admintest.RunGroupSuite(t, factory)
	case "organizations":
		admintest.RunOrganizationSuite(t, factory)
	case "lastholder":
		admintest.RunLastHolderSuite(t, factory)
	case "writeguards":
		admintest.RunWriteGuardSuite(t, factory(t))
	default:
		admintest.RunConformanceSuite(t, factory)
	}
}

// guard is one run of the suite against the toy store: the defect it
// carries, the part and the case it runs, and the case that must fail.
type guard struct {
	defect defect
	// part is "users", "import", "roles", "groups", "organizations",
	// "lastholder" or "writeguards" to run one part, empty for the whole
	// suite.
	part string
	// run is the -test.run pattern below TestBrokenAdminStore, empty for
	// every case of the part.
	run string
	// failing is the subtest path, below TestBrokenAdminStore, that must
	// fail; empty means the run must pass.
	failing string
}

// guards pairs every defect with the case written to catch it. Each runs only
// that case, so a failure is attributable to it, and the conforming store
// passing the whole suite shows the case fails for the defect and nothing
// else.
var guards = []guard{
	{defect: defectUnlockedCreate, run: "Users/CreateRace", failing: "Users/CreateRace"},
	{defect: defectUnlockedGrantReplace, run: "Roles/ConcurrentGrantReplace", failing: "Roles/ConcurrentGrantReplace"},
	{defect: defectUnlockedAssignment, run: "Roles/ConcurrentAssignment", failing: "Roles/ConcurrentAssignment"},
	{defect: defectUnlockedImport, run: "Import/ImportRace", failing: "Import/ImportRace"},
	{defect: defectImportRaceReportsUpdated, run: "Import/ImportRace", failing: "Import/ImportRace"},
	{defect: defectImportComparesNameOnly, run: "Import/ImportIdempotent", failing: "Import/ImportIdempotent/email"},
	{defect: defectImportComparesRoleCount, run: "Roles/ImportRoles", failing: "Roles/ImportRoles/role_swapped_for_another"},
	{defect: defectImportFoldsIdentifier, run: "Import/ImportIdentifierAsGiven", failing: "Import/ImportIdentifierAsGiven/an_upper-case_UUID"},
	{defect: defectImportRestoresDeleted, run: "Import/ImportDeletedUserRefused", failing: "Import/ImportDeletedUserRefused"},
	{defect: defectImportReportsNoChange, run: "Import/ImportReportsChangedFields",
		failing: "Import/ImportReportsChangedFields/a_new_hash_and_a_new_email_name_both"},
	{defect: defectImportReportsNoChange, run: "Import/ImportChangeRace", failing: "Import/ImportChangeRace"},
	{defect: defectImportComparesOutsideLock, run: "Import/ImportChangeRace", failing: "Import/ImportChangeRace"},
	{defect: defectHandsPrimaryToLast, run: "Roles/RemovePrimaryHandsOver", failing: "Roles/RemovePrimaryHandsOver"},
	{defect: defectHandsPrimaryToLast, run: "Roles/ForcedRoleDelete", failing: "Roles/ForcedRoleDelete"},
	{defect: defectForcedDeleteKeepsVersions, run: "Roles/ForcedRoleDelete", failing: "Roles/ForcedRoleDelete"},
	{defect: defectSuperRoleStaysOnGrants, run: "Roles/SuperRoleReachesHolders", failing: "Roles/SuperRoleReachesHolders"},
	{defect: defectSuperRoleKeepsVersions, run: "Roles/SuperRoleReachesHolders", failing: "Roles/SuperRoleReachesHolders"},
	{defect: defectCountsDeletedHolders, run: "Roles/RoleHeldOnlyByDeletedUsers", failing: "Roles/RoleHeldOnlyByDeletedUsers"},
	{defect: defectIgnoresVersionOnUpdate, run: "Users/StaleUpdate", failing: "Users/StaleUpdate/UpdateUser"},
	{defect: defectKeepsVerificationOnNewEmail, run: "Users/UpdateEmailVerification", failing: "Users/UpdateEmailVerification/a_different_email_clears_the_verification"},
	{defect: defectClearsVerificationOnSameEmail, run: "Users/UpdateEmailVerification", failing: "Users/UpdateEmailVerification/the_stored_email_re-sent_keeps_the_verification"},
	{defect: defectStampsEmailOnCreate, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/a_user_created_with_an_email_reads_as_unknown"},
	{defect: defectStampsEmailOnCaseChange, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/a_change_of_letter_case_only_leaves_a_recorded_time_as_it_was"},
	{defect: defectStampsEmailOnCaseChange, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/a_change_of_letter_case_only_leaves_an_unknown_time_unknown"},
	{defect: defectStampsEmailOnResent, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/the_same_address_re-sent_leaves_a_recorded_time_as_it_was"},
	{defect: defectStampsEmailOnResent, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/clearing_an_email_the_user_does_not_hold_leaves_the_time_unknown"},
	{defect: defectNoStampOnEmailRemoval, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/removing_the_email_stamps"},
	{defect: defectStampsEmailByWallClock, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/a_different_email_stamps_the_store_clock's_time"},
	{defect: defectNeverStampsEmail, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/adding_an_email_to_a_user_with_none_stamps"},
	{defect: defectImportNeverStampsEmail, run: "Import/ImportEmailChangedAt", failing: "Import/ImportEmailChangedAt/an_import_with_a_different_email_stamps_the_store_clock's_time"},
	{defect: defectImportNeverStampsEmail, run: "Import/ImportEmailChangedAt", failing: "Import/ImportEmailChangedAt/an_import_with_the_email_removed_stamps"},
	{defect: defectFoldsEmailUnicode, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/a_Unicode_variant_that_folds_to_the_same_address_(dotted_capital_I)_is_a_change"},
	{defect: defectFoldsEmailUnicode, run: "Users/EmailChangedAt", failing: "Users/EmailChangedAt/a_Unicode_variant_that_folds_to_the_same_address_(Kelvin_sign)_is_a_change"},
	{defect: defectFoldsEmailUnicode, run: "Users/UpdateEmailVerification", failing: "Users/UpdateEmailVerification/a_Unicode_variant_that_folds_to_the_same_address_(dotted_capital_I)_clears_the_verification"},
	{defect: defectFoldsEmailUnicode, run: "Users/UpdateEmailVerification", failing: "Users/UpdateEmailVerification/a_Unicode_variant_that_folds_to_the_same_address_(Kelvin_sign)_clears_the_verification"},
	{defect: defectFoldsEmailUnicode, run: "Import/ImportEmailChangedAt", failing: "Import/ImportEmailChangedAt/an_import_with_a_Unicode_variant_that_folds_to_the_same_address_(dotted_capital_I)_stamps"},
	{defect: defectFoldsEmailUnicode, run: "Import/ImportEmailChangedAt", failing: "Import/ImportEmailChangedAt/an_import_with_a_Unicode_variant_that_folds_to_the_same_address_(Kelvin_sign)_stamps"},
	{defect: defectStampsEmailOnCaseChange, run: "Import/ImportEmailChangedAt", failing: "Import/ImportEmailChangedAt/an_import_changing_the_email_of_case_only_leaves_the_time_unknown"},
	{defect: defectVerifiesNoEmail, run: "Users/UpdateEmailVerification", failing: "Users/UpdateEmailVerification/a_verification_time_for_a_user_with_no_email_is_refused"},
	{defect: defectNoopSetActiveSkipsVersion, run: "Users/StaleUpdate", failing: "Users/StaleUpdate/SetActive_to_the_flag_it_already_has"},
	{defect: defectDropsOrganizationOnCreate, run: "Users/OrganizationRoundTrip", failing: "Users/OrganizationRoundTrip"},
	{defect: defectKeepsOrganizationOnClear, run: "Users/OrganizationRoundTrip", failing: "Users/OrganizationRoundTrip"},
	{defect: defectDropsStartDate, run: "Roles/RemovePrimaryHandsOver", failing: "Roles/RemovePrimaryHandsOver"},
	{defect: defectUndatedUserRoles, run: "Roles/RemovePrimaryHandsOver", failing: "Roles/RemovePrimaryHandsOver"},
	{defect: defectIgnoresForgedCursor, run: "Users/ForgedIdentifiers", failing: "Users/ForgedIdentifiers/a_cursor's_identifier"},
	{defect: defectIgnoresForgedOrganization, run: "Users/ForgedIdentifiers", failing: "Users/ForgedIdentifiers/an_organization_on_create"},
	{defect: defectIgnoresForgedOrganization, run: "Users/ForgedIdentifiers", failing: "Users/ForgedIdentifiers/an_organization_on_update"},
	{defect: defectPagesByBytes, run: "Users/ListPagingOrder", failing: "Users/ListPagingOrder"},
	{defect: defectSetPasswordRecordsHistory, run: "Users/SetPasswordRecordsChange", failing: "Users/SetPasswordRecordsChange"},
	{defect: defectDeleteKeepsHistory, run: "Users/SoftDelete", failing: "Users/SoftDelete"},
	{defect: defectBlindEmailLoader, run: "Users/SoftDelete", failing: "Users/SoftDelete"},
	{defect: defectExactResourceOnReplace, run: "Roles/GrantNames", failing: "Roles/GrantNames/an_empty_list_for_another_spelling_of_a_resource_removes_its_grants"},
	{defect: defectRenameIgnored, run: "Users/Rename", failing: "Users/Rename/Rename"},
	{defect: defectRenameUnchecked, run: "Users/Rename", failing: "Users/Rename/Username_held_by_a_deleted_user"},
	{defect: defectRenameUnchecked, run: "Users/Rename", failing: "Users/Rename/Username_equal_to_another_user's_email"},
	{defect: defectRenameBeforeEmailCheck, run: "Users/Rename", failing: "Users/Rename/One_field_clashes"},
	{defect: defectRenamedFalse, run: "Users/Rename", failing: "Users/Rename/Rename"},
	{defect: defectRenamedTrue, run: "Users/Rename", failing: "Users/Rename/No_username_in_the_update"},
	{defect: defectRenamedTrue, run: "Users/Rename", failing: "Users/Rename/Same_username_again"},
	{defect: defectOffsetTwice, run: "Users/OffsetAndCount/Jump to a page", failing: "Users/OffsetAndCount/Jump_to_a_page"},
	{defect: defectCountDeleted, run: "Users/OffsetAndCount/Deleted users are not counted", failing: "Users/OffsetAndCount/Deleted_users_are_not_counted"},
	{defect: defectOffsetOrder, run: "Users/OffsetAndCount/Consecutive offsets cover every user once, in order", failing: "Users/OffsetAndCount/Consecutive_offsets_cover_every_user_once,_in_order"},
	{defect: defectOffsetUnchecked, run: "Users/OffsetAndCount/Store asked for a negative offset", failing: "Users/OffsetAndCount/Store_asked_for_a_negative_offset"},
	{defect: defectCursorNeedsOffset, run: "Users/OffsetAndCount/Offset zero with a cursor equals the cursor page", failing: "Users/OffsetAndCount/Offset_zero_with_a_cursor_equals_the_cursor_page"},
	{defect: defectDeletedWritable + "UpdateUser", run: "Users/DeletedUserWrites", failing: "Users/DeletedUserWrites/UpdateUser"},
	{defect: defectDeletedWritable + "SetActive", run: "Users/DeletedUserWrites", failing: "Users/DeletedUserWrites/SetActive"},
	{defect: defectDeletedWritable + "SetPassword", run: "Users/DeletedUserWrites", failing: "Users/DeletedUserWrites/SetPassword"},
	{defect: defectDeletedWritable + "CurrentPasswordHash", run: "Users/DeletedUserWrites", failing: "Users/DeletedUserWrites/CurrentPasswordHash"},
	{defect: defectDeletedWritable + "DeleteUser", run: "Users/DeletedUserWrites", failing: "Users/DeletedUserWrites/DeleteUser"},
	{defect: defectDeletedWritable + "RetirePassword", run: "Users/RetireAfterDeletion", failing: "Users/RetireAfterDeletion"},
	{defect: defectDeletedWritable + "ListAssignments", run: "Roles/DeletedUserAssignments", failing: "Roles/DeletedUserAssignments/ListAssignments"},
	{defect: defectDeletedWritable + "AddAssignment", run: "Roles/DeletedUserAssignments", failing: "Roles/DeletedUserAssignments/AddAssignment"},
	{defect: defectDeletedWritable + "RemoveAssignment", run: "Roles/DeletedUserAssignments", failing: "Roles/DeletedUserAssignments/RemoveAssignment"},
	{defect: defectDeletedWritable + "SetPrimary", run: "Roles/DeletedUserAssignments", failing: "Roles/DeletedUserAssignments/SetPrimary"},
	{defect: defectRecordsNoReservation, run: "Users/Reservation/RecordedOnRename", failing: "Users/Reservation/RecordedOnRename"},
	{defect: defectRecordsNoReservation, run: "Import/Reservation/ImportRenameRecords", failing: "Import/Reservation/ImportRenameRecords"},
	{defect: defectNeverLetsReleaserBack, run: "Users/Reservation/ReleaserTakesBack", failing: "Users/Reservation/ReleaserTakesBack"},
	{defect: defectNeverLetsReleaserBack, run: "Import/Reservation/ImportReleaserTakesBack", failing: "Import/Reservation/ImportReleaserTakesBack"},
	{defect: defectIgnoresExpiry, run: "Users/Reservation/Expired", failing: "Users/Reservation/Expired/one_second_past_the_end"},
	{defect: defectIgnoresExpiry, run: "Users/Reservation/Expired", failing: "Users/Reservation/Expired/exactly_at_the_end"},
	{defect: defectHonoursNoReservationOnImport, run: "Import/Reservation/ImportRefused", failing: "Import/Reservation/ImportRefused"},
	{defect: defectHonoursNoReservationOnImport, run: "Import/Reservation/ImportRenameOntoRefused", failing: "Import/Reservation/ImportRenameOntoRefused"},
	{defect: defectExactReservations, run: "Users/Reservation/CaseDiffers", failing: "Users/Reservation/CaseDiffers"},
	{defect: defectExactTakeBack, run: "Users/Reservation/ReleaserTakesBackInAnotherCase", failing: "Users/Reservation/ReleaserTakesBackInAnotherCase"},
	{defect: defectExactUsernames, run: "Users/UsernameCase", failing: "Users/UsernameCase/Create_beside_a_live_user"},
	{defect: defectExactUsernames, run: "Users/UsernameCase", failing: "Users/UsernameCase/Create_beside_a_deleted_user"},
	{defect: defectExactUsernames, run: "Users/Rename/Case variant of another user's username", failing: "Users/Rename/Case_variant_of_another_user's_username"},
	{defect: defectExactUsernames, run: "Import/ImportUsernameCase", failing: "Import/ImportUsernameCase"},
	{defect: defectReservesOnResentUsername, run: "Users/Reservation/ResentReservesNothing", failing: "Users/Reservation/ResentReservesNothing"},
	{defect: defectReservesOnRefusedRename, run: "Users/Reservation/RefusedRenameReservesNothing", failing: "Users/Reservation/RefusedRenameReservesNothing"},
	{defect: defectKeepsReservationOnTakeBack, run: "Users/Reservation/ReleaserTakesBack", failing: "Users/Reservation/ReleaserTakesBack"},
	{defect: defectKeepsReservationOnTakeBack, run: "Import/Reservation/ImportReleaserTakesBack", failing: "Import/Reservation/ImportReleaserTakesBack"},
	{defect: defectReplacesLiveReservation, run: "Users/Reservation/KeepsAnotherUsersLive", failing: "Users/Reservation/KeepsAnotherUsersLive"},
	{defect: defectPurgesBeforeCutoffOnly, run: "Users/Reservation/Purge", failing: "Users/Reservation/Purge"},
	{defect: defectRenameIgnoresReservation, run: "Users/Reservation/RenameOntoRefused", failing: "Users/Reservation/RenameOntoRefused"},
	{defect: defectKeepsEndedReservation, run: "Users/Reservation/ReplacesEnded", failing: "Users/Reservation/ReplacesEnded"},
	{defect: defectSelfReservesOnCaseChange, run: "Users/Reservation/CaseOnlyRenameReservesNothing", failing: "Users/Reservation/CaseOnlyRenameReservesNothing"},
	{defect: defectSelfReservesOnCaseChange, run: "Import/Reservation/ImportCaseOnlyRenameReservesNothing", failing: "Import/Reservation/ImportCaseOnlyRenameReservesNothing"},
	{defect: defectFoldsWithoutExcludingSelf, run: "Users/Rename/Only the case changes", failing: "Users/Rename/Only_the_case_changes"},
	{defect: defectPurgeIgnoresCutoff, run: "Users/Reservation/Purge", failing: "Users/Reservation/Purge"},
	{defect: defectPurgeAcceptsZeroCutoff, run: "Users/Reservation/PurgeZeroCutoff", failing: "Users/Reservation/PurgeZeroCutoff"},
	{defect: defectKeepsReservationOnTakeBack, run: "Users/Reservation/ReleaserTakesBackUnderRelease", failing: "Users/Reservation/ReleaserTakesBackUnderRelease"},
	{defect: defectRecordsNoReservation, run: "Users/Reservation/ReleaserTakesBackUnderRelease", failing: "Users/Reservation/ReleaserTakesBackUnderRelease"},
	{defect: defectIgnoresOrganizationFilter, run: "Users/OrganizationGroupFilters", failing: "Users/OrganizationGroupFilters/organization"},
	{defect: defectIgnoresOrganizationFilter, run: "Users/OrganizationGroupFilters", failing: "Users/OrganizationGroupFilters/unknown_organization"},
	{defect: defectIgnoresGroupFilter, run: "Users/OrganizationGroupFilters", failing: "Users/OrganizationGroupFilters/group"},
	{defect: defectIgnoresGroupFilter, run: "Users/OrganizationGroupFilters", failing: "Users/OrganizationGroupFilters/unknown_group"},
	{defect: defectEitherFilterMatches, run: "Users/OrganizationGroupFilters", failing: "Users/OrganizationGroupFilters/organization_and_group_that_do_not_meet"},
	{defect: defectDeleteIgnoresUsers, run: "Organizations/StillReferenced", failing: "Organizations/StillReferenced/a_live_user"},
	{defect: defectDeleteIgnoresOrganizations, run: "Groups/StillReferenced", failing: "Groups/StillReferenced/named_by_an_organization"},
	{defect: defectDeletedUsersAreReferences, run: "Organizations/StillReferenced", failing: "Organizations/StillReferenced/only_deleted_users"},
	{defect: defectLiveBesideDeletedIgnored, run: "Organizations/StillReferenced", failing: "Organizations/StillReferenced/a_live_user_beside_a_deleted_one"},
	{defect: defectAcceptsUnknownGroup, run: "Organizations/UnknownGroup", failing: "Organizations/UnknownGroup/created_naming_an_unknown_group"},
	{defect: defectAcceptsUnknownGroup, run: "Organizations/UnknownGroup", failing: "Organizations/UnknownGroup/moved_to_an_unknown_group"},
	{defect: defectUnlockedOrganizationDelete, run: "Organizations/DeleteRace", failing: "Organizations/DeleteRace"},
	{defect: defectUnlockedGroupDelete, run: "Groups/DeleteRace", failing: "Groups/DeleteRace"},
	{defect: defectLastHolderAfterOnly, part: "lastholder", run: "FreshInstallation", failing: "FreshInstallation"},
	{defect: defectLastHolderUnlocked, part: "lastholder", run: "Race", failing: "Race"},
	{defect: defectTrustsPrincipalFlag, part: "writeguards", run: "SuperActor/demoted before the write",
		failing: "SuperActor/demoted_before_the_write"},
	{defect: defectFoldsActorRole, part: "writeguards", run: "SuperActor/look-alike role",
		failing: "SuperActor/look-alike_role"},
	{defect: defectUnlockedActorRead, part: "writeguards", run: "Races/DemotionRacesWrite",
		failing: "Races/DemotionRacesWrite"},
	{defect: defectShareThenUpgrade, part: "writeguards", run: "Races/SharedRoleUpdates",
		failing: "Races/SharedRoleUpdates"},
	{defect: defectShareLockFirst, part: "writeguards", run: "Races/CrossRoleUpdates", failing: "Races/CrossRoleUpdates"},
	{defect: defectUnjudgedWrite, part: "writeguards", run: "SuperActor/EveryWrite/" + unjudgedOp,
		failing: "SuperActor/EveryWrite/" + unjudgedOp},
	{defect: defectNoLastSuper, part: "writeguards", run: "LastSuper/deactivate", failing: "LastSuper/deactivate"},
	{defect: defectNoLastSuper, part: "writeguards", run: "Races/LastTwoHoldersRemoved",
		failing: "Races/LastTwoHoldersRemoved"},
	{defect: defectNoSelf, part: "writeguards", run: "Self/update", failing: "Self/update"},
	{defect: defectNoActorTrusted, part: "writeguards", run: "Outside/no actor on a direct port call",
		failing: "Outside/no_actor_on_a_direct_port_call"},
	{defect: defectReadThenLock, part: "writeguards", run: "Races/DemotionQueuedBeforeWrite",
		failing: "Races/DemotionQueuedBeforeWrite"},
	{defect: defectFoldsActorRole, part: "writeguards", run: "SuperActor/look-alike of a super role, not stored",
		failing: "SuperActor/look-alike_of_a_super_role,_not_stored"},
	{defect: defectTrustsPrincipalFlag, part: "writeguards",
		run:     "SuperActor/stored super role behind a principal flag that is not set",
		failing: "SuperActor/stored_super_role_behind_a_principal_flag_that_is_not_set"},
	{defect: defectChecksBeforeJudging, part: "writeguards", run: "SuperActor/EveryWrite/" + checkFirstOp,
		failing: "SuperActor/EveryWrite/" + checkFirstOp},
	{defect: defectFoldedSelfLookup, part: "writeguards", run: "Self/own record under an upper-case identifier",
		failing: "Self/own_record_under_an_upper-case_identifier"},
	{defect: defectNoSelf, part: "writeguards", run: "Self/activation", failing: "Self/activation"},
	{defect: defectLogsSuperAlways, part: "writeguards", run: "LastSuper/no holder yet",
		failing: "LastSuper/no_holder_yet"},
	{defect: defectDecoratedLastSuper, part: "writeguards", run: "LastSuper/deactivate", failing: "LastSuper/deactivate"},
	{defect: defectNoLastSuper, part: "writeguards", run: "LastSuper/serialised/force delete",
		failing: "LastSuper/serialised/force_delete"},
	{defect: defectNoLastSuper, part: "writeguards", run: "LastSuper/serialised/identity-port role sync",
		failing: "LastSuper/serialised/identity-port_role_sync"},
	{defect: defectJudgesIdentityPort, part: "writeguards", run: "Outside/identity-port provisioning not judged",
		failing: "Outside/identity-port_provisioning_not_judged"},
	{defect: defectJudgesIdentityPort, part: "writeguards", run: "Outside/password-history write not judged",
		failing: "Outside/password-history_write_not_judged"},
	{defect: defectAllowsAnyActor, part: "writeguards", run: "CheckActor/non-super", failing: "CheckActor/non-super"},
}

// TestAdminSuiteIsLoadBearing checks the suite itself: the conforming toy
// store passes the whole suite, each part runs with only the ports it needs,
// and for every defect above the case written for it fails by assertion.
// Each run is its own process, because a failing suite reports through its
// own *testing.T.
func TestAdminSuiteIsLoadBearing(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		guard  guard
		assert func(t *testing.T, err error, output string)
	}

	passes := func(why string) func(t *testing.T, err error, output string) {
		return func(t *testing.T, err error, output string) {
			t.Helper()
			require.NoError(t, err, "%s:\n%s", why, output)
			assert.NotContains(t, output, "--- FAIL", "%s:\n%s", why, output)
		}
	}

	cases := []testCase{
		{
			name:   "a conforming store passes the whole suite",
			guard:  guard{defect: defectNone},
			assert: passes("the suite rejected a conforming store, so every defect below may fail for the wrong reason"),
		},
		{
			name:  "the user part runs without role, grant, assignment or import ports",
			guard: guard{defect: variantUserPortsOnly, part: "users"},
			assert: passes("RunUserSuite required a port only the role or import part uses, so a store " +
				"implementing the user port alone cannot run it"),
		},
		{
			name:  "the import part runs without role, grant, assignment or provisioner ports",
			guard: guard{defect: variantImportPortsOnly, part: "import"},
			assert: passes("RunImportSuite required a port only the user or role part uses, so a store " +
				"implementing the import port alone cannot run it"),
		},
		{
			name:  "the role part refuses a fixture without role ports at the preflight",
			guard: guard{defect: variantUserPortsOnly, part: "roles"},
			assert: func(t *testing.T, err error, output string) {
				t.Helper()
				require.Error(t, err, "RunRoleSuite ran without the role ports:\n%s", output)
				assert.Contains(t, output, "admintest: the fixture returned no Roles port", output)
				assert.NotContains(t, output, "=== RUN   TestBrokenAdminStore/", "cases ran without the role ports")
			},
		},
		{
			name:  "the whole suite skips the group and organization parts for a fixture without them",
			guard: guard{defect: variantNoGroupFixture},
			assert: func(t *testing.T, err error, output string) {
				t.Helper()
				require.NoError(t, err, "RunConformanceSuite required the optional group ports:\n%s", output)
				assert.Contains(t, output, "the group and organization parts did not run", output)
				assert.NotContains(t, output, "=== RUN   TestBrokenAdminStore/Groups", "the group part ran without its ports")
			},
		},
		{
			name:   "a conforming store passes the last-holder part",
			guard:  guard{defect: defectNone, part: "lastholder"},
			assert: passes("the last-holder part rejected a conforming store, so its defects below may fail for the wrong reason"),
		},
		{
			name:  "baseline: a conforming store passes the write-guard part",
			guard: guard{defect: defectNone, part: "writeguards"},
			assert: passes("the write-guard part rejected a conforming store, so its defects below may fail " +
				"for the wrong reason"),
		},
		{
			name: "the role-read fault case runs over a fixture whose fault reaches its seeding",
			guard: guard{defect: variantFaultReachesSeeding, part: "writeguards",
				run: "SuperActor/storage failure reading the role"},
			assert: func(t *testing.T, err error, output string) {
				t.Helper()
				passes("the case installed the fault before seeding what it needs, so a fixture whose fault "+
					"reaches its own seeding cannot run it")(t, err, output)
				assert.Contains(t, output, "--- PASS: TestBrokenAdminStore/SuperActor/storage_failure_reading_the_role (",
					"the case did not run to a pass:\n%s", output)
			},
		},
		{
			name:  "the write-guard part refuses a fixture without the guard hook at the preflight",
			guard: guard{defect: variantNoGuardFixture, part: "writeguards"},
			assert: func(t *testing.T, err error, output string) {
				t.Helper()
				require.Error(t, err, "RunWriteGuardSuite ran without the guard hook:\n%s", output)
				assert.Contains(t, output,
					"admintest: required hook GuardFixture is missing: "+admintest.ErrHookUnsupported.Error(), output)
				assert.NotContains(t, output, "=== RUN   TestBrokenAdminStore/", "cases ran without the guard hook")
			},
		},
		{
			name:  "the whole suite neither requires the guard hook nor runs a write-guard case",
			guard: guard{defect: variantNoGuardFixture},
			assert: func(t *testing.T, err error, output string) {
				t.Helper()
				require.NoError(t, err, "RunConformanceSuite failed a fixture without the guard hook:\n%s", output)
				assert.NotContains(t, output, "GuardFixture", "RunConformanceSuite asked for the guard hook")
				assert.NotContains(t, output, "=== RUN   TestBrokenAdminStore/SuperActor", "a write-guard case ran")
				assert.Contains(t, output, "=== RUN   TestBrokenAdminStore/Groups",
					"the fixture's group ports were lost, so the run is not the whole suite")
			},
		},
		{
			name:  "the last-holder part refuses a fixture without protection at the preflight",
			guard: guard{defect: variantNoGroupFixture, part: "lastholder"},
			assert: func(t *testing.T, err error, output string) {
				t.Helper()
				require.Error(t, err, "RunLastHolderSuite ran without protection:\n%s", output)
				assert.Contains(t, output,
					"admintest: required hook ProtectionFixture is missing: "+admintest.ErrHookUnsupported.Error(), output)
				assert.NotContains(t, output, "=== RUN   TestBrokenAdminStore/", "cases ran without protection")
			},
		},
	}

	for _, part := range []string{"groups", "organizations"} {
		cases = append(cases, testCase{
			name:  "the " + part + " part refuses a fixture without group stores at the preflight",
			guard: guard{defect: variantNoGroupFixture, part: part},
			assert: func(t *testing.T, err error, output string) {
				t.Helper()
				require.Error(t, err, "the %s part ran without the group ports:\n%s", part, output)
				assert.Contains(t, output, "admintest: required hook GroupFixture is missing: "+admintest.ErrHookUnsupported.Error(), output)
				assert.NotContains(t, output, "=== RUN   TestBrokenAdminStore/", "cases ran without the group ports")
			},
		})
	}

	for _, g := range guards {
		cases = append(cases, testCase{
			name:  string(g.defect) + " is caught by " + g.failing,
			guard: g,
			assert: func(t *testing.T, err error, output string) {
				t.Helper()
				require.Error(t, err, "the suite passed a store whose %s defect breaks a contract:\n%s", g.defect, output)
				assert.NotContains(t, output, "admintest: required hook",
					"the %s defect stopped the run at the preflight, so no case was shown to catch it", g.defect)
				assert.Contains(t, output, "--- FAIL: TestBrokenAdminStore/"+g.failing+" (",
					"the case written for the %s defect did not fail by assertion:\n%s", g.defect, output)
				assert.NotContains(t, output, "panic:", "the run panicked rather than failing by assertion")
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			output, err := runSuiteInProcess(t, tc.guard)
			tc.assert(t, err, output)
		})
	}
}

// runSuiteInProcess re-executes this test binary, running only the child test
// against the toy store carrying g's defect, and returns its combined output.
func runSuiteInProcess(t *testing.T, g guard) (string, error) {
	t.Helper()

	pattern := "^TestBrokenAdminStore$"
	if g.run != "" {
		parts := strings.Split(g.run, "/")
		for i, p := range parts {
			parts[i] = "^" + p + "$"
		}

		pattern += "/" + strings.Join(parts, "/")
	}

	//nolint:gosec // G204: this test binary re-executed with fixed arguments
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run="+pattern, "-test.count=1", "-test.v",
		"-test.timeout=5m")
	cmd.Env = append(os.Environ(), defectVar+"="+string(g.defect), partVar+"="+g.part)

	out, err := cmd.CombinedOutput()

	assert.NotContains(t, string(out), "--- SKIP: TestBrokenAdminStore ",
		"the child skipped rather than running the suite, so nothing was checked")
	assert.NotContains(t, string(out), "testing: warning: no tests to run",
		"the child's run pattern matched no case, so nothing was checked")

	return string(out), err
}
