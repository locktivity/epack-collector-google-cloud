package collector

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// TestCollectorKit runs the collector against the scenario recorded from
// the sandbox, then injects faults into each operation's calls, sets each
// field the collector reads to null, drops it, and empties each list, and
// checks the output against the schema, every collection level, and the
// credential and sensitivity rules.
func TestCollectorKit(t *testing.T) {
	collectortest.Run(t, collectortest.Suite{
		Spec:      Spec("test", "collectortest"),
		Run:       Run,
		Config:    kitConfig(),
		Secrets:   kitSecrets(),
		Scenarios: withOIDC(kitRecordings(t, "google-cloud")),
		Operations: []string{
			googlecloud.OpGitHubToken,
			googlecloud.OpExchangeToken,
			googlecloud.OpGenerateAccessToken,
			googlecloud.OpGetProject,
			googlecloud.OpGetAncestry,
			googlecloud.OpGetOrganization,
			googlecloud.OpGetProjectIAMPolicy,
			googlecloud.OpGetFolderIAMPolicy,
			googlecloud.OpGetOrganizationIAMPolicy,
			googlecloud.OpListSinks,
			googlecloud.OpListBuckets,
			googlecloud.OpGetBucket,
			googlecloud.OpSearchIAMPolicies,
			googlecloud.OpGetEffectivePolicy,
			googlecloud.OpListAccessPolicies,
			googlecloud.OpListServicePerimeters,
			googlecloud.OpListFirewalls,
			googlecloud.OpListAllFirewallPolicies,
			googlecloud.OpListSQLInstances,
			googlecloud.OpGetThreatDetection,
			googlecloud.OpGetRole,
			googlecloud.OpLookupGroup,
			googlecloud.OpSearchMemberships,
			googlecloud.OpListServiceAccounts,
			googlecloud.OpListServiceAccountKeys,
			googlecloud.OpListAPIKeys,
			googlecloud.OpListAuditLogEntries,
			googlecloud.OpListFindings,
			googlecloud.OpListLogBuckets,
			googlecloud.OpListAlertPolicies,
			googlecloud.OpListNotificationChannels,
			googlecloud.OpListLogMetrics,
			googlecloud.OpListContacts,
		},
		Required: []string{googlecloud.OpGetProject},
		Semantics: []collectortest.Semantic{
			{Operation: googlecloud.OpListBuckets, Fault: "empty-object", Meaning: "A list answer with no items holds none, as Google's list answers leave an empty list out"},
			{Operation: googlecloud.OpListAccessPolicies, Fault: "empty-object", Meaning: "An organization with no access policy has no perimeters"},
			{Operation: googlecloud.OpListServicePerimeters, Fault: "empty-object", Meaning: "An access policy with no perimeters protects no project"},
			{Operation: googlecloud.OpListSQLInstances, Fault: "empty-object", Meaning: "A project with no instances answers with no items, as the recording's secured project shows"},
			{Operation: googlecloud.OpSearchMemberships, Fault: "empty-object", Meaning: "A group with no members answers with no memberships, as Google's list answers leave an empty list out"},
			{Operation: googlecloud.OpListServiceAccounts, Fault: "empty-object", Meaning: "A project with no service accounts answers with no accounts, as Google's list answers leave an empty list out"},
			{Operation: googlecloud.OpListServiceAccountKeys, Fault: "empty-object", Meaning: "A service account with no user-managed key answers with no keys, as the recording's keyless accounts show"},
			{Operation: googlecloud.OpListAPIKeys, Fault: "empty-object", Meaning: "A project with no API keys answers with no keys, as the recording's secured project shows"},
			{Operation: googlecloud.OpListFirewalls, Fault: "empty-object", Meaning: "A list answer with no items holds none, as Google's list answers leave an empty list out"},
			{Operation: googlecloud.OpListAllFirewallPolicies, Fault: "empty-object", Meaning: "A list answer with no items holds no policies, as Google's list answers leave an empty list out"},
			{Operation: googlecloud.OpListAlertPolicies, Fault: "empty-object", Meaning: "A project with no alert policies answers {}, as the recording's secured project shows"},
			{Operation: googlecloud.OpListNotificationChannels, Fault: "empty-object", Meaning: "A project with no notification channels answers {}, as the recording's secured project shows"},
			{Operation: googlecloud.OpListLogMetrics, Fault: "empty-object", Meaning: "A project with no log-based metrics answers {}, as the recording's secured project shows"},
			{Operation: googlecloud.OpListContacts, Fault: "empty-object", Meaning: "A resource with no Essential Contacts answers {}, as the recording's secured project, folder and organization show"},
			{Operation: googlecloud.OpListFindings, Fault: "empty-object", Meaning: "A project with no open finding answers with no listFindingsResults, as Google's list answers leave an empty list out"},
			{Operation: googlecloud.OpListAuditLogEntries, Fault: "empty-object", Meaning: "A page with no entries and no nextPageToken ends the read, as the recording's last pages show"},
		},
		Populations: []collectortest.Population{
			{Operation: googlecloud.OpListServiceAccounts, List: "/accounts", Reason: "A project may have no service accounts"},
			{Operation: googlecloud.OpListServiceAccountKeys, List: "/keys", Reason: "A service account may have no user-managed key"},
			{Operation: googlecloud.OpListAPIKeys, List: "/keys", Reason: "A project may have no API keys"},
			{Operation: googlecloud.OpListAPIKeys, List: "/keys/*/restrictions/apiTargets", Reason: "A key may be limited to no API"},
			{Operation: googlecloud.OpGetProjectIAMPolicy, List: "/bindings", Reason: "A policy may grant no role"},
			{Operation: googlecloud.OpGetFolderIAMPolicy, List: "/bindings", Reason: "A policy may grant no role"},
			{Operation: googlecloud.OpGetOrganizationIAMPolicy, List: "/bindings", Reason: "A policy may grant no role"},
			{Operation: googlecloud.OpSearchMemberships, List: "/memberships", Reason: "A group may have no members"},
			{Operation: googlecloud.OpListSQLInstances, List: "/items", Reason: "A project may have no Cloud SQL instances"},
			{Operation: googlecloud.OpListSQLInstances, List: "/items/*/settings/ipConfiguration/authorizedNetworks", Reason: "An instance may authorize no network, as the recording's private instance shows"},
			{Operation: googlecloud.OpListFirewalls, List: "/items", Reason: "A project may have no firewall rules"},
			{Operation: googlecloud.OpListFirewalls, List: "/items/*/allowed/*/ports", Reason: "A firewall rule with no ports applies to every port (firewalls reference, ports)"},
			{Operation: googlecloud.OpListAllFirewallPolicies, List: "/items/*/firewallPolicies", Reason: "A project may have no network firewall policies"},
			{Operation: googlecloud.OpListAllFirewallPolicies, List: "/items/*/firewallPolicies/*/associations", Reason: "A policy may be attached to no network"},
			{Operation: googlecloud.OpListAllFirewallPolicies, List: "/items/*/firewallPolicies/*/rules/*/match/layer4Configs/*/ports", Reason: "A policy rule with no ports applies to every port"},
			{Operation: googlecloud.OpListBuckets, List: "/items", Reason: "A project with no buckets has an empty bucket list"},
			{Operation: googlecloud.OpSearchIAMPolicies, List: "/results/*/policy/bindings", Reason: "A policy with no bindings grants no role"},
			{Operation: googlecloud.OpListAccessPolicies, List: "/accessPolicies", Reason: "An organization may hold no access policy"},
			{Operation: googlecloud.OpListServicePerimeters, List: "/servicePerimeters", Reason: "An access policy may hold no perimeter"},
			{Operation: googlecloud.OpListServicePerimeters, List: "/servicePerimeters/*/spec/resources", Reason: "A perimeter configuration may list no project"},
			{Operation: googlecloud.OpListServicePerimeters, List: "/servicePerimeters/*/spec/restrictedServices", Reason: "A perimeter configuration may restrict no service"},
			{Operation: googlecloud.OpGetProjectIAMPolicy, List: "/auditConfigs", Reason: "An empty auditConfigs list turns on no Data Access logs; Google documents setting it empty to turn them off (configure-data-access)"},
			{Operation: googlecloud.OpGetFolderIAMPolicy, List: "/auditConfigs", Reason: "An empty auditConfigs list turns on no Data Access logs; Google documents setting it empty to turn them off (configure-data-access)"},
			{Operation: googlecloud.OpGetOrganizationIAMPolicy, List: "/auditConfigs", Reason: "An empty auditConfigs list turns on no Data Access logs; Google documents setting it empty to turn them off (configure-data-access)"},
			{Operation: googlecloud.OpGetProjectIAMPolicy, List: "/auditConfigs/*/auditLogConfigs/*/exemptedMembers", Reason: "An empty exemption list exempts no one"},
			{Operation: googlecloud.OpListAlertPolicies, List: "/alertPolicies", Reason: "A project may have no alert policies, as the recording's secured project shows"},
			{Operation: googlecloud.OpListAlertPolicies, List: "/alertPolicies/*/notificationChannels", Reason: "An alert policy may send to no channel"},
			{Operation: googlecloud.OpListNotificationChannels, List: "/notificationChannels", Reason: "A project may have no notification channels, as the recording's secured project shows"},
			{Operation: googlecloud.OpListContacts, List: "/contacts", Reason: "A resource may have no Essential Contacts, as the recording's secured project shows"},
			{Operation: googlecloud.OpListFindings, List: "/listFindingsResults", Reason: "A project may have no open finding"},
			{Operation: googlecloud.OpListAuditLogEntries, List: "/entries", Reason: "A window may hold no role change, as the recording's empty pages show"},
			{Operation: googlecloud.OpListAuditLogEntries, List: "/entries/*/protoPayload/serviceData/policyDelta/bindingDeltas", Reason: "A policy write may change no binding, as the recording's audit config change shows"},
		},
		Omissions: []collectortest.Omission{
			{Operation: googlecloud.OpListServiceAccounts, Field: "/accounts", Reason: "Google leaves accounts out of a list with none, as it leaves out every empty list"},
			{Operation: googlecloud.OpListServiceAccountKeys, Field: "/keys", Reason: "Google leaves keys out of a service account with none, as the recording's keyless accounts show"},
			{Operation: googlecloud.OpListServiceAccountKeys, Field: "/keys/*/disabled", Reason: "Google leaves disabled out of an enabled key, as the recording's keys show"},
			{Operation: googlecloud.OpListAPIKeys, Field: "/keys", Reason: "Google leaves keys out of a project with none, as the recording's secured project shows"},
			{Operation: googlecloud.OpListAPIKeys, Field: "/keys/*/restrictions", Reason: "Google leaves restrictions out of a key with none, as the recording's key-open shows"},
			{Operation: googlecloud.OpListAPIKeys, Field: "/keys/*/restrictions/apiTargets", Reason: "Google leaves apiTargets out of a key limited to no API, as it leaves out every empty list"},
			{Operation: googlecloud.OpGetProjectIAMPolicy, Field: "/bindings", Reason: "Google leaves bindings out of a policy that grants no role, as it leaves out every empty list"},
			{Operation: googlecloud.OpGetFolderIAMPolicy, Field: "/bindings", Reason: "Google leaves bindings out of a policy that grants no role, as it leaves out every empty list"},
			{Operation: googlecloud.OpGetOrganizationIAMPolicy, Field: "/bindings", Reason: "Google leaves bindings out of a policy that grants no role, as it leaves out every empty list"},
			{Operation: googlecloud.OpSearchMemberships, Field: "/memberships", Reason: "Google leaves memberships out of a group with none, as it leaves out every empty list"},
			{Operation: googlecloud.OpListSQLInstances, Field: "/items", Reason: "Google leaves items out of an instance list with none, as the recording's secured project shows"},
			{Operation: googlecloud.OpListFirewalls, Field: "/items", Reason: "Google leaves items out of a firewall list with none, as it leaves out every empty list"},
			{Operation: googlecloud.OpListFirewalls, Field: "/items/*/allowed/*/ports", Reason: "Google leaves ports out of a rule that applies to every port, as the recording's allow-all-world rule shows"},
			{Operation: googlecloud.OpListAllFirewallPolicies, Field: "/items/*/firewallPolicies", Reason: "Google leaves firewallPolicies out of a scope with none, as the recording's regional scopes show"},
			{Operation: googlecloud.OpListAllFirewallPolicies, Field: "/items/*/firewallPolicies/*/associations", Reason: "Google leaves associations out of a policy attached to no network, as it leaves out every empty list"},
			{Operation: googlecloud.OpListAllFirewallPolicies, Field: "/items/*/firewallPolicies/*/rules/*/match/layer4Configs/*/ports", Reason: "Google leaves ports out of a rule that applies to every port, as the recording's default rules show"},
			{Operation: googlecloud.OpListBuckets, Field: "/items", Reason: "Google leaves items out of a bucket list with no buckets, as its list answers leave an empty list out"},
			{Operation: googlecloud.OpListBuckets, Field: "/items/*/encryption", Reason: "Google leaves encryption out of a bucket with no default customer-managed key, as the recording's other buckets show"},
			{Operation: googlecloud.OpListBuckets, Field: "/items/*/ipFilter", Reason: "Google leaves ipFilter out of a bucket that never had IP filtering set, as the recording's inherited buckets show"},
			{Operation: googlecloud.OpSearchIAMPolicies, Field: "/results/*/policy/bindings", Reason: "Google leaves bindings out of a policy with none, as it leaves out every empty list"},
			{Operation: googlecloud.OpListAccessPolicies, Field: "/accessPolicies", Reason: "Google leaves accessPolicies out when the organization has none, as it leaves out every empty list"},
			{Operation: googlecloud.OpListServicePerimeters, Field: "/servicePerimeters/*/spec/resources", Reason: "Google leaves resources out of a perimeter configuration that lists no project, as it leaves out every empty list"},
			{Operation: googlecloud.OpListServicePerimeters, Field: "/servicePerimeters/*/spec/restrictedServices", Reason: "Google leaves restrictedServices out of a perimeter configuration that restricts no service, as it leaves out every empty list"},
			{Operation: googlecloud.OpGetProjectIAMPolicy, Field: "/auditConfigs/*/auditLogConfigs/*/exemptedMembers", Reason: "Google leaves exemptedMembers out of a log type that exempts no one, as the recording's folder and organization configs show"},
			{Operation: googlecloud.OpListSinks, Field: "/sinks/*/filter", Reason: "Google leaves filter out of a sink that routes every entry, as the recording's archive-off sink shows"},
			{Operation: googlecloud.OpListSinks, Field: "/sinks/*/disabled", Reason: "Google leaves disabled out of an enabled sink, as the recording's _Required and _Default sinks show"},
			{Operation: googlecloud.OpGetProjectIAMPolicy, Field: "/auditConfigs", Reason: "Google leaves auditConfigs out of a policy that turns on no Data Access logs, as the recording's secured project policy shows"},
			{Operation: googlecloud.OpGetFolderIAMPolicy, Field: "/auditConfigs", Reason: "Google leaves auditConfigs out of a policy that turns on no Data Access logs (configure-data-access, \"Configuration overview\")"},
			{Operation: googlecloud.OpGetOrganizationIAMPolicy, Field: "/auditConfigs", Reason: "Google leaves auditConfigs out of a policy that turns on no Data Access logs (configure-data-access, \"Configuration overview\")"},
			{Operation: googlecloud.OpListLogBuckets, Field: "/buckets/*/locked", Reason: "Google leaves locked out of a log bucket that isn't locked, as the recording's _Default and audit-unlocked buckets show"},
			{Operation: googlecloud.OpListBuckets, Field: "/items/*/retentionPolicy", Reason: "Google leaves retentionPolicy out of a bucket with none, as the recording's buckets other than log-archive show"},
			{Operation: googlecloud.OpListAlertPolicies, Field: "/alertPolicies", Reason: "Google leaves alertPolicies out of a project with none, as the recording's secured project shows"},
			{Operation: googlecloud.OpListAlertPolicies, Field: "/alertPolicies/*/notificationChannels", Reason: "Google leaves notificationChannels out of a policy that sends to no channel, as it leaves out every empty list"},
			{Operation: googlecloud.OpListNotificationChannels, Field: "/notificationChannels", Reason: "Google leaves notificationChannels out of a project with none, as the recording's secured project shows"},
			{Operation: googlecloud.OpListContacts, Field: "/contacts", Reason: "Google leaves contacts out of a resource with none, as the recording's secured project shows"},
			{Operation: googlecloud.OpListFindings, Field: "/listFindingsResults", Reason: "Google leaves listFindingsResults out of a list with no finding, as it leaves out every empty list"},
			{Operation: googlecloud.OpListAuditLogEntries, Field: "/entries", Reason: "Google leaves entries out of a page with none, as the recording's empty pages show"},
			{Operation: googlecloud.OpListAuditLogEntries, Field: "/entries/*/protoPayload/status/code", Reason: "Google leaves code out of a successful call's status, which it writes as {}, as the recording's entries show; a failed call carries its code, as the organization's failed CreateRole shows"},
			{Operation: googlecloud.OpListAuditLogEntries, Field: "/entries/*/protoPayload/serviceData/policyDelta/bindingDeltas", Reason: "Google leaves bindingDeltas out of a policy write that changed no binding, as the recording's audit config change shows"},
		},
		Waivers: []collectortest.Waiver{{
			Check:   collectortest.WaiveOrdered,
			Subject: googlecloud.OpGetAncestry,
			Reason:  "Google's getAncestry reference (https://cloud.google.com/resource-manager/reference/rest/v1/projects/getAncestry) lists the project first and the organization last. The collector takes the first entry as the project and writes the rest in that order, nearest first.",
			Expires: "2027-12-07",
		}, signInWaiver(googlecloud.OpGitHubToken), signInWaiver(googlecloud.OpExchangeToken), signInWaiver(googlecloud.OpGenerateAccessToken)},
		GapOperations: true,
	})
}

// signInWaiver marks one of the sign-in's calls as insensitive. The
// recording signs in with an access token, so the fault matrix never reaches
// these calls, and a failed sign-in fails the whole run.
func signInWaiver(op string) collectortest.Waiver {
	return collectortest.Waiver{
		Check:   collectortest.WaiveInsensitive,
		Subject: op,
		Reason:  "This call is part of the sign-in. Its answer decides only whether the run starts and which token later calls send, so no value in the artifacts changes with it. The oidc refused scenario checks that a refused exchange fails the run with auth_failed.",
		Expires: "2027-12-07",
	}
}

// withOIDC adds two scenarios to the recordings: the first recording's
// responses behind a sign-in with auth_mode oidc, and a sign-in the Security
// Token Service refuses, which must fail with auth_failed. The recording
// signs in with an access token, since a laptop has no GitHub Actions
// token.
func withOIDC(recorded []collectortest.Scenario) []collectortest.Scenario {
	if len(recorded) == 0 {
		return recorded
	}
	base := recorded[0]
	config := map[string]any{
		"auth_mode":                  AuthOIDC,
		"workload_identity_provider": "projects/123456789012/locations/global/workloadIdentityPools/epack/providers/github",
		"service_account":            "epack-collector@epack-sbx-home.iam.gserviceaccount.com",
		"project_ids":                base.Config["project_ids"],
		"level":                      base.Config["level"],
		// The default parallel_reads, so the kit runs the parallel reads
		// under the race detector too.
	}
	secrets := map[string]string{
		githubTokenURLEnv: "https://token.actions.example.com/token?api-version=2.0",
		githubTokenEnv:    "kit-github-request-token",
	}
	github := collectortest.Response{Operation: googlecloud.OpGitHubToken, Body: `{"value": "kit-github-oidc-token"}`}

	signedIn := base
	signedIn.Name = "oidc"
	signedIn.Config, signedIn.Secrets = config, secrets
	signedIn.Responses = append([]collectortest.Response{
		github,
		{Operation: googlecloud.OpExchangeToken, Method: "POST", Body: `{"access_token": "kit-federated-token", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": 3599}`},
		{Operation: googlecloud.OpGenerateAccessToken, Method: "POST", Body: `{"accessToken": "kit-service-account-token", "expireTime": "2026-12-07T21:00:00Z"}`},
	}, base.Responses...)

	refused := signedIn
	refused.Name = "oidc refused"
	refused.Responses = []collectortest.Response{
		github,
		{Operation: googlecloud.OpExchangeToken, Method: "POST", Status: 400, Body: `{"error": "invalid_grant", "error_description": "The given credential is rejected by the attribute condition."}`},
	}
	refused.ExpectFailure = componentsdk.CodeAuthFailed
	return append(recorded, signedIn, refused)
}

// kitRecordings loads the scenarios TestRecord in record_test.go records
// from sandboxes, and logs each one not recorded yet.
func kitRecordings(t *testing.T, names ...string) []collectortest.Scenario {
	t.Helper()
	var out []collectortest.Scenario
	for _, name := range names {
		path := filepath.Join("testdata", "recordings", name+".json")
		sc, err := collectortest.LoadScenario(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			t.Logf("no recording at %s yet", path)
		case err != nil:
			t.Fatal(err)
		default:
			out = append(out, sc)
		}
	}
	return out
}

func TestRunRejectsInvalidConfiguration(t *testing.T) {
	cases := map[string]struct {
		config  map[string]any
		secrets map[string]string
	}{
		"no projects":           {map[string]any{"auth_mode": AuthAccessToken, "level": "audit"}, kitSecrets()},
		"parallel reads zero":   {map[string]any{"auth_mode": AuthAccessToken, "project_ids": []any{"p"}, "parallel_reads": 0}, kitSecrets()},
		"project not a string":  {map[string]any{"auth_mode": AuthAccessToken, "project_ids": []any{42}}, kitSecrets()},
		"oidc with no provider": {map[string]any{"auth_mode": AuthOIDC, "project_ids": []any{"p"}}, kitSecrets()},
		"no token":              {kitConfig(), nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := componentsdk.RunInProcess(Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
				Config:  tc.config,
				Secrets: tc.secrets,
			})
			if res.ExitCode != 2 || res.Failure == nil || res.Failure.Code != componentsdk.CodeConfigInvalid {
				t.Errorf("exit %d, failure %+v; want exit 2 with config_invalid", res.ExitCode, res.Failure)
			}
		})
	}
}

// TestConformanceListsEveryCredential checks that conformance-secrets in
// ci.yaml and CONFORMANCE_SECRETS in the Makefile each list every variable
// the kit passes a credential in. Conformance gives a canary value only to
// the variables they list.
func TestConformanceListsEveryCredential(t *testing.T) {
	want := slices.Sorted(maps.Keys(kitSecrets()))
	for file, key := range map[string]string{
		"../../.github/workflows/ci.yaml": "conformance-secrets:",
		"../../Makefile":                  "CONFORMANCE_SECRETS :=",
	} {
		raw, err := os.ReadFile(filepath.FromSlash(file))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(strings.TrimSpace(line), key); ok {
				got = strings.Fields(strings.Trim(value, ` "'`))
				slices.Sort(got)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s lists %v after %s, want the kit's credentials %v", file, got, key, want)
		}
	}
}
