package collector

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
	"github.com/locktivity/epack/componentsdk/collectortest/roster"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"
)

const (
	// simRosterPath is the google-cloud sandbox's roster, in the roster v1
	// form the sandbox's roster.json is written in, copied from
	// epack-collector-sandboxes.
	simRosterPath    = "testdata/simulator/google-cloud.roster.json"
	simRecordingPath = "testdata/recordings/google-cloud.json"
)

func simBase(t testing.TB) *roster.Roster {
	t.Helper()
	r, err := roster.Load(simRosterPath)
	if err != nil {
		t.Fatal(err)
	}
	reals, err := r.Realizations()
	if err != nil {
		t.Fatal(err)
	}
	return reals[0].Roster
}

// simRecording loads the sandbox's recording: its answers by operation, the
// answers in the order they were recorded, and the moment it was made, which
// the simulated runs use as now.
func simRecording(t testing.TB) (*simulate.Recorded, []collectortest.Response, time.Time) {
	t.Helper()
	rec, err := simulate.LoadRecorded(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := collectortest.LoadScenario(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		RecordedAt time.Time `json:"recorded_at"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	return rec, sc.Responses, meta.RecordedAt
}

func simHarness(t testing.TB, standing simulate.Differences) simulate.Harness {
	rec, recorded, now := simRecording(t)
	return simulate.Harness{
		Simulate: func(r *roster.Roster, pageSize int) []collectortest.Response {
			return newGoogleCloudSim(r, now, rec, recorded, pageSize)
		},
		Collect: func(t *testing.T, responses []collectortest.Response) componentsdk.InProcessResult {
			return simulate.InProcess(t, Spec("test", "simulator"), Run, componentsdk.InProcessOptions{
				Config: kitConfig(), Secrets: kitSecrets(), Clock: func() time.Time { return now },
			}, responses)
		},
		Artifacts: []simulate.Artifact{
			{Schema: roster.CloudPosture, Path: cloudPath},
			{Schema: roster.AccessPosture, Prefix: "access-posture:", Path: accessPath},
		},
		Standing:   standing,
		Recorded:   rec,
		Unrecorded: simUnrecorded,
		Coverage:   true,
		Uncompared: simUncompared,
	}
}

// simUncompared lists the fields the collector writes that the sandbox
// roster gives Derive no value for, with why.
var simUncompared = map[string]string{
	"/accounts/*/account_id":                                 simUnreadable,
	"access-posture:/scopes/*/id":                            simUnreadable,
	"access-posture:/scopes/*/kind":                          simUnreadable,
	"access-posture:/scopes/*/name":                          simUnreadable,
	"access-posture:/scopes/*/root/root_access_keys_present": simUnreadable,
	"access-posture:/scopes/*/root/root_account_count":       simUnreadable,
	"access-posture:/scopes/*/root/root_accounts_present":    simUnreadable,
	"access-posture:/scopes/*/root/root_mfa_account_count":   simUnreadable,
	"access-posture:/scopes/*/root/root_mfa_coverage_pct":    simUnreadable,
	"access-posture:/scopes/*/sign_in/sso_configured":        simUnreadable,
	"access-posture:/scopes/*/sign_in/sso_required":          simUnreadable,
}

// simUnreadable says why the denied project's entry is not compared.
const simUnreadable = "The collector writes an entry for the project its service account can't read, with its ID and the values that hold for every project; Derive leaves a project the collector can't reach (collector_access false) out."

// simUnrecorded lists the answers the recording can't vouch for, with why.
var simUnrecorded = map[string]string{
	"google-cloud.folder_iam_policy.get bindings: missing field":               "The simulator grants each person's roles on the projects, so the folder's policy keeps no binding, and Google leaves an empty bindings list out.",
	"google-cloud.api_keys.list keys[].restrictions.apiTargets: missing field": "A key limited to an IP range alone has no API targets, which Google leaves out; the sandbox's limited key has both.",
	"google-cloud.firewalls.list items[].denied[].ports: missing field":        "A deny rule for every protocol lists no ports, which Compute Engine leaves out; the sandbox's deny rule names port 22.",
	"google-cloud.buckets.list nextPageToken: unrecorded field":                simOnePage,
	"google-cloud.firewalls.list nextPageToken: unrecorded field":              simOnePage,
	"google-cloud.iam_policies.search nextPageToken: unrecorded field":         simOnePage,
	"google-cloud.service_accounts.list nextPageToken: unrecorded field":       simOnePage,
	"google-cloud.service_account_keys.list nextPageToken: unrecorded field":   simOnePage,
	"google-cloud.api_keys.list nextPageToken: unrecorded field":               simOnePage,
	"google-cloud.memberships.search nextPageToken: unrecorded field":          simOnePage,
	"google-cloud.sql_instances.list nextPageToken: unrecorded field":          simOnePage,
}

// simOnePage says why a paged answer's next page token is not recorded.
const simOnePage = "The sandbox's lists fit one page, so the recording holds no nextPageToken; the smaller-pages rule pages them."

// simScopes lists a pointer for the totals and for each of the sandbox's
// readable projects in access-posture.
func simScopes(pointer string) []string {
	return []string{"access-posture:" + pointer, "access-posture:/scopes/0" + pointer, "access-posture:/scopes/1" + pointer}
}

func simAccounts(pointer string) []string {
	return []string{"/accounts/0" + pointer, "/accounts/1" + pointer}
}

func joined(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// simStanding are the differences every tenant shows: the values Google
// Cloud does not report (access_posture.go and posture.go), the API key
// limited to chosen APIs (judgeAPIKey in credentials.go), and the
// deprecated access key values, which the collector counts over service
// accounts with an active key.
var simStanding = simulate.Same(simulate.Gap, "leaveOut in access_posture.go: MFA and provisioning are set in Cloud Identity or Google Workspace, and sign-ins and last use are in their reports, so the collector leaves these out with unsupported.",
	joined(simScopes("/sign_in/mfa_required"), simScopes("/sign_in/scim_enabled"),
		simScopes("/members/inactive_member_count"), simScopes("/members/inactive_pct"),
		simScopes("/credentials/unused_credential_count"), simScopes("/credentials/unused_pct"))...,
).With(simulate.Same(simulate.Gap, "accessPosture in access_posture.go: OAuth grants to Google Cloud are Google Workspace tokens, so connected_apps is left out with unsupported.",
	"access-posture:/connected_apps/app_count", "access-posture:/connected_apps/apps_present",
)).With(simulate.Same(simulate.Gap, "cloudIAM in posture.go: the deprecated root values name an organization administrator whose MFA no Cloud API reports.",
	joined(simAccounts("/iam/root_access_protected"), simAccounts("/iam/root_mfa_enabled"))...,
)).With(simulate.Same(simulate.Gap, "judgeAPIKey in credentials.go: an API key limited to chosen APIs may or may not write, so it is taken both ways and the write access values are left out with not_read (spec question 10).",
	joined(simScopes("/credentials/write_access_credential_count"), simScopes("/credentials/write_access_pct"))...,
)).With(simulate.Same(simulate.Definition, "cloudIAM in posture.go: the deprecated access key values count the service accounts with an active user-managed key (definitions.yaml#cloud-access-key-users); Derive counts every machine credential.",
	joined(simAccounts("/iam/access_key_user_count"), simAccounts("/iam/access_key_rotation_compliant_pct"))...,
))

func TestSimulatedProjects(t *testing.T) {
	simHarness(t, simStanding).Tenants(t, []simulate.Scenario{{Name: "sandbox", Roster: simBase(t)}})
}

// simRecordingVocabulary are the fields whose values the simulator sets
// from the roster, which must be spelled as Google spells them.
var simRecordingVocabulary = []string{
	"items[].iamConfiguration.publicAccessPrevention", "items[].ipFilter.mode",
	"items[].direction", "items[].settings.availabilityType",
	"effectiveEnablementState",
}

// simRecordingKnown lists the ways the simulator's answers for the sandbox
// roster are known to differ from the recording, with why each is left.
var simRecordingKnown = map[string]string{
	"GET cloudidentity.googleapis.com/v1/groups/sandbox-google-cloud-group-id/memberships:searchTransitiveMemberships?pageSize=500: only recorded (recorded 200, simulated nothing)": simRecordingGroup,
	"GET cloudidentity.googleapis.com/v1/groups:lookup?groupKey.id=user21@example.com: only recorded (recorded 200, simulated nothing)":                                              simRecordingGroup,
	"GET compute.googleapis.com/compute/v1/projects/epack-sbx-main/global/firewalls items[].destinationRanges: missing (recorded list, simulated nothing)":                           simRecordingUncounted,
	"GET compute.googleapis.com/compute/v1/projects/epack-sbx-main/global/firewalls items[].direction: values (recorded EGRESS, simulated nothing)":                                  simRecordingUncounted,
	"GET iam.googleapis.com/v1/organizations/123456789012/roles/epackSandboxIpFilterExempt: only recorded (recorded 200, simulated nothing)":                                         simRecordingOrgRoles,
	"GET iam.googleapis.com/v1/projects/epack-sbx-main/serviceAccounts/user14@example.com/keys?keyTypes=USER_MANAGED: only recorded (recorded 200, simulated nothing)":               simRecordingAccounts,
	"GET iam.googleapis.com/v1/projects/epack-sbx-main/serviceAccounts/user29@example.com/keys?keyTypes=USER_MANAGED: only recorded (recorded 200, simulated nothing)":               simRecordingAccounts,
	"GET iam.googleapis.com/v1/projects/epack-sbx-main/serviceAccounts/user30@example.com/keys?keyTypes=USER_MANAGED: only recorded (recorded 200, simulated nothing)":               simRecordingAccounts,
	"GET iam.googleapis.com/v1/projects/epack-sbx-main/serviceAccounts/user6@example.com/keys?keyTypes=USER_MANAGED: only recorded (recorded 200, simulated nothing)":                simRecordingAccounts,
	"GET iam.googleapis.com/v1/projects/epack-sbx-main/serviceAccounts/user8@example.com/keys?keyTypes=USER_MANAGED: only recorded (recorded 200, simulated nothing)":                simRecordingAccounts,
	"GET iam.googleapis.com/v1/projects/epack-sbx-secured/serviceAccounts/user22@example.com/keys?keyTypes=USER_MANAGED: only recorded (recorded 200, simulated nothing)":            simRecordingAccounts,
	"GET iam.googleapis.com/v1/projects/epack-sbx-secured/serviceAccounts/user32@example.com/keys?keyTypes=USER_MANAGED: only recorded (recorded 200, simulated nothing)":            simRecordingAccounts,
	"GET iam.googleapis.com/v1/roles/accesscontextmanager.policyAdmin: only recorded (recorded 200, simulated nothing)":                                                              simRecordingOrgRoles,
	"GET iam.googleapis.com/v1/roles/iam.organizationRoleAdmin: only recorded (recorded 200, simulated nothing)":                                                                     simRecordingOrgRoles,
	"GET iam.googleapis.com/v1/roles/iam.workloadIdentityPoolAdmin: only recorded (recorded 200, simulated nothing)":                                                                 simRecordingOrgRoles,
	"GET iam.googleapis.com/v1/roles/orgpolicy.policyAdmin: only recorded (recorded 200, simulated nothing)":                                                                         simRecordingOrgRoles,
	"GET iam.googleapis.com/v1/roles/resourcemanager.folderAdmin: only recorded (recorded 200, simulated nothing)":                                                                   simRecordingOrgRoles,
	"GET iam.googleapis.com/v1/roles/resourcemanager.folderEditor: only recorded (recorded 200, simulated nothing)":                                                                  simRecordingOrgRoles,
	"GET iam.googleapis.com/v1/roles/resourcemanager.projectCreator: only recorded (recorded 200, simulated nothing)":                                                                simRecordingOrgRoles,
	"GET iam.googleapis.com/v1/roles/securitycenter.admin: only recorded (recorded 200, simulated nothing)":                                                                          simRecordingOrgRoles,
	"POST cloudresourcemanager.googleapis.com/v3/folders/142811490650:getIamPolicy bindings: missing (recorded list, simulated nothing)":                                             simRecordingFolder,
}

// Why the simulator's answers for the sandbox roster differ from the
// recording.
const (
	simRecordingGroup     = "The recording names the group by its scrubbed address and a fake ID, and the simulator by its roster key."
	simRecordingAccounts  = "The recording names the service accounts by scrubbed addresses, and the simulator by their roster keys and project."
	simRecordingOrgRoles  = "The super admin holds these on the organization, granted by hand (checklist step 3, the roster's grants_by_hand), so its cloud_access gives them on no project and the simulator grants none of them."
	simRecordingUncounted = "The disabled and egress rules are in the roster's firewall_rules_not_counted, which the roster v1 format has no field for, and they count toward no value."
	simRecordingFolder    = "The simulator grants each person's roles on the projects, so the folder's policy keeps no binding."
)

// TestSimulatorMatchesRecording compares the simulator's answers for the
// sandbox's roster with the sandbox's recording, so a field, type, count or
// vocabulary value the simulator gets wrong fails when a new recording
// comes in.
func TestSimulatorMatchesRecording(t *testing.T) {
	simulate.CheckRecording(t, simulate.Recording{
		Path: simRecordingPath,
		Options: collectortest.CompareOptions{
			PageParams: []string{"pageToken"},
			Vocabulary: simRecordingVocabulary,
		},
		Known: simRecordingKnown,
		Simulate: func(t *testing.T, recordedAt time.Time) []collectortest.Response {
			rec, recorded, _ := simRecording(t)
			return newGoogleCloudSim(simBase(t), recordedAt, rec, recorded, 0)
		},
	})
}
