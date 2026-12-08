package googlecloud

import (
	"net/url"
	"strings"
)

// Operation names, one per API call. They count each call in the collector
// result and key the test kit's fault matrix and the trace map, so rename
// one only on purpose.
const (
	OpGitHubToken              = "google-cloud.github_token.get"
	OpExchangeToken            = "google-cloud.sts_token.exchange"
	OpGenerateAccessToken      = "google-cloud.access_token.generate"
	OpGetProject               = "google-cloud.projects.get"
	OpGetAncestry              = "google-cloud.ancestry.get"
	OpGetOrganization          = "google-cloud.organizations.get"
	OpGetProjectIAMPolicy      = "google-cloud.project_iam_policy.get"
	OpGetFolderIAMPolicy       = "google-cloud.folder_iam_policy.get"
	OpGetOrganizationIAMPolicy = "google-cloud.organization_iam_policy.get"
	OpSearchIAMPolicies        = "google-cloud.iam_policies.search"
	OpGetRole                  = "google-cloud.roles.get"
	OpLookupGroup              = "google-cloud.groups.lookup"
	OpSearchMemberships        = "google-cloud.memberships.search"
	OpListServiceAccounts      = "google-cloud.service_accounts.list"
	OpListServiceAccountKeys   = "google-cloud.service_account_keys.list"
	OpListAPIKeys              = "google-cloud.api_keys.list"
	OpListBuckets              = "google-cloud.buckets.list"
	OpGetBucket                = "google-cloud.buckets.get"
	OpGetEffectivePolicy       = "google-cloud.effective_policy.get"
	OpListAccessPolicies       = "google-cloud.access_policies.list"
	OpListServicePerimeters    = "google-cloud.service_perimeters.list"
	OpListFirewalls            = "google-cloud.firewalls.list"
	OpListAllFirewallPolicies  = "google-cloud.firewall_policies.aggregated_list"
	OpListSQLInstances         = "google-cloud.sql_instances.list"
	OpGetThreatDetection       = "google-cloud.threat_detection.get"
	OpListSinks                = "google-cloud.sinks.list"
)

// permissions is the IAM permission each call needs, in Google's terms. The
// collector result lists it with the call, and a permission_denied gap
// recorded from the call's error names it. Reading a predefined role needs
// no permission, and reading groups needs the Groups Reader admin role in
// Cloud Identity rather than an IAM permission.
var permissions = map[string]string{
	OpGenerateAccessToken:      "iam.serviceAccounts.getAccessToken",
	OpGetProject:               "resourcemanager.projects.get",
	OpGetAncestry:              "resourcemanager.projects.get",
	OpGetOrganization:          "resourcemanager.organizations.get",
	OpGetProjectIAMPolicy:      "resourcemanager.projects.getIamPolicy",
	OpGetFolderIAMPolicy:       "resourcemanager.folders.getIamPolicy",
	OpGetOrganizationIAMPolicy: "resourcemanager.organizations.getIamPolicy",
	OpSearchIAMPolicies:        "cloudasset.assets.searchAllIamPolicies",
	OpGetRole:                  "iam.roles.get",
	OpLookupGroup:              "Groups Reader",
	OpSearchMemberships:        "Groups Reader",
	OpListServiceAccounts:      "iam.serviceAccounts.list",
	OpListServiceAccountKeys:   "iam.serviceAccountKeys.list",
	OpListAPIKeys:              "apikeys.keys.list",
	OpListBuckets:              "storage.buckets.list",
	OpGetBucket:                "storage.buckets.get",
	OpGetEffectivePolicy:       "orgpolicy.policy.get",
	OpListAccessPolicies:       "accesscontextmanager.policies.list",
	OpListServicePerimeters:    "accesscontextmanager.servicePerimeters.list",
	OpListFirewalls:            "compute.firewalls.list",
	OpListAllFirewallPolicies:  "compute.firewallPolicies.list",
	OpListSQLInstances:         "cloudsql.instances.list",
	OpGetThreatDetection:       "securitycentermanagement.securityCenterServices.get",
	OpListSinks:                "logging.sinks.list",
}

// Request URLs, each the exact request the collector sends.

func ProjectURL(project string) string {
	return "https://cloudresourcemanager.googleapis.com/v3/projects/" + url.PathEscape(project)
}

func AncestryURL(project string) string {
	return "https://cloudresourcemanager.googleapis.com/v1/projects/" + url.PathEscape(project) + ":getAncestry"
}

// ResourceURL is the Resource Manager v3 URL of a resource name such as
// organizations/123 or folders/456.
func ResourceURL(name string) string {
	return "https://cloudresourcemanager.googleapis.com/v3/" + name
}

// IAMPolicyURL is the getIamPolicy URL of a project, folder or organization
// resource name.
func IAMPolicyURL(name string) string {
	return ResourceURL(name) + ":getIamPolicy"
}

// IAMPolicyRequest asks for version 3 policies, so conditional bindings come
// back as written rather than refused.
var IAMPolicyRequest = map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}}

func SearchIAMPoliciesURL(project string) string {
	return "https://cloudasset.googleapis.com/v1/projects/" + url.PathEscape(project) + ":searchAllIamPolicies?pageSize=500"
}

// RoleURL reads a role by its full name: roles/viewer,
// projects/p/roles/r, or organizations/o/roles/r.
func RoleURL(role string) string {
	return "https://iam.googleapis.com/v1/" + role
}

func LookupGroupURL(email string) string {
	return "https://cloudidentity.googleapis.com/v1/groups:lookup?groupKey.id=" + url.QueryEscape(email)
}

func MembershipsURL(group string) string {
	return "https://cloudidentity.googleapis.com/v1/" + group + "/memberships:searchTransitiveMemberships?pageSize=500"
}

func ServiceAccountsURL(project string) string {
	return "https://iam.googleapis.com/v1/projects/" + url.PathEscape(project) + "/serviceAccounts?pageSize=100"
}

func ServiceAccountKeysURL(project, email string) string {
	return "https://iam.googleapis.com/v1/projects/" + url.PathEscape(project) + "/serviceAccounts/" + url.PathEscape(email) + "/keys?keyTypes=USER_MANAGED"
}

func APIKeysURL(project string) string {
	return "https://apikeys.googleapis.com/v2/projects/" + url.PathEscape(project) + "/locations/global/keys?pageSize=300"
}

func BucketsURL(project string) string {
	return "https://storage.googleapis.com/storage/v1/b?project=" + url.QueryEscape(project) + "&projection=full&maxResults=1000"
}

func BucketURL(bucket string) string {
	return "https://storage.googleapis.com/storage/v1/b/" + url.PathEscape(bucket) + "?projection=full"
}

func EffectivePolicyURL(project, constraint string) string {
	return "https://orgpolicy.googleapis.com/v2/projects/" + url.PathEscape(project) + "/policies/" + constraint + ":getEffectivePolicy"
}

func AccessPoliciesURL(organizationID string) string {
	return "https://accesscontextmanager.googleapis.com/v1/accessPolicies?parent=" + url.QueryEscape("organizations/"+organizationID)
}

func ServicePerimetersURL(policy string) string {
	return "https://accesscontextmanager.googleapis.com/v1/" + policy + "/servicePerimeters"
}

func computeURL(project, path string) string {
	return "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(project) + path
}

func FirewallsURL(project string) string { return computeURL(project, "/global/firewalls") }

// AllFirewallPoliciesURL lists the project's global and regional network
// firewall policies in one aggregated list. A scope Google could not reach
// is named in unreachables rather than failing the call.
func AllFirewallPoliciesURL(project string) string {
	return computeURL(project, "/aggregated/firewallPolicies") + "?returnPartialSuccess=true"
}

func SQLInstancesURL(project string) string {
	return "https://sqladmin.googleapis.com/v1/projects/" + url.PathEscape(project) + "/instances"
}

func ThreatDetectionURL(project string) string {
	return "https://securitycentermanagement.googleapis.com/v1/projects/" + url.PathEscape(project) + "/locations/global/securityCenterServices/event-threat-detection"
}

func SinksURL(project string) string {
	return "https://logging.googleapis.com/v2/projects/" + url.PathEscape(project) + "/sinks"
}

// GroupEmail returns the email of a group: principal, and false for any
// other principal.
func GroupEmail(principal string) (string, bool) {
	return strings.CutPrefix(principal, "group:")
}
