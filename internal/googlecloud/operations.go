package googlecloud

import (
	"net/url"
	"strconv"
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
	OpListAuditLogEntries      = "google-cloud.audit_log_entries.list"
	OpListLogBuckets           = "google-cloud.log_buckets.list"
	OpListLogMetrics           = "google-cloud.log_metrics.list"
	OpListFindings             = "google-cloud.findings.list"
	OpListAlertPolicies        = "google-cloud.alert_policies.list"
	OpListNotificationChannels = "google-cloud.notification_channels.list"
	OpListContacts             = "google-cloud.essential_contacts.list"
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
	OpListAuditLogEntries:      "logging.views.access",
	OpListLogBuckets:           "logging.buckets.list",
	OpListLogMetrics:           "logging.logMetrics.list",
	OpListFindings:             "securitycenter.findings.list",
	OpListAlertPolicies:        "monitoring.alertPolicies.list",
	OpListNotificationChannels: "monitoring.notificationChannels.list",
	OpListContacts:             "essentialcontacts.contacts.list",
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

// AuditLogEntriesURL lists log entries. entries.list is a POST whose body,
// AuditLogEntriesRequest, names the log view and the filter. fields keeps
// each entry's time, log, resource type and audit payload: Google can't
// select fields inside protoPayload, so the collector decodes only what it
// reads from it.
const AuditLogEntriesURL = "https://logging.googleapis.com/v2/entries:list?fields=entries(timestamp,logName,resource/type,protoPayload),nextPageToken"

// AuditLogEntriesPageSize keeps a page of entries, each of which can carry a
// whole IAM policy twice, well under the client's response limit.
const AuditLogEntriesPageSize = 200

// AuditLogView is the log view that holds a resource's Admin Activity audit
// logs and no application log: the _Required bucket's _AllLogs view.
func AuditLogView(parent string) string {
	return parent + "/locations/global/buckets/_Required/views/_AllLogs"
}

// RoleChangeMethods are the Admin Activity methods that change who holds a
// role, or a custom role: Resource Manager's and other services' IAM policy
// writes, Cloud Storage's bucket policy writes, and IAM's custom role
// changes.
var RoleChangeMethods = []string{
	"SetIamPolicy",
	"storage.setIamPermissions",
	"google.iam.admin.v1.CreateRole",
	"google.iam.admin.v1.UpdateRole",
	"google.iam.admin.v1.DeleteRole",
	"google.iam.admin.v1.UndeleteRole",
}

// AuditLogEntriesRequest is the body of the entries.list request for the
// Admin Activity entries made on parent, a project, folder or organization
// name, at or after since, on the resource types listed, newest first.
func AuditLogEntriesRequest(parent, since string, resourceTypes []string, pageToken string) map[string]any {
	quoted := func(values []string) string {
		q := make([]string, len(values))
		for i, v := range values {
			q[i] = strconv.Quote(v)
		}
		return "(" + strings.Join(q, " OR ") + ")"
	}
	filter := "logName=" + strconv.Quote(parent+"/logs/cloudaudit.googleapis.com%2Factivity") +
		" AND timestamp>=" + strconv.Quote(since) +
		" AND resource.type=" + quoted(resourceTypes) +
		" AND protoPayload.methodName=" + quoted(RoleChangeMethods)
	// pageToken is sent on the first page too, empty, so each page's body
	// differs from the others.
	return map[string]any{
		"resourceNames": []string{AuditLogView(parent)},
		"filter":        filter,
		"orderBy":       "timestamp desc",
		"pageSize":      AuditLogEntriesPageSize,
		"pageToken":     pageToken,
	}
}

// LogBucketsURL lists the project's log buckets in every location.
func LogBucketsURL(project string) string {
	return "https://logging.googleapis.com/v2/projects/" + url.PathEscape(project) + "/locations/-/buckets"
}

// LogMetricsURL lists the project's log-based metrics, with only the fields
// the collector reads.
func LogMetricsURL(project string) string {
	return "https://logging.googleapis.com/v2/projects/" + url.PathEscape(project) + "/metrics?fields=" + url.QueryEscape("metrics(name,filter,disabled),nextPageToken")
}

// OpenFindingsFilter selects the findings Security Command Center holds
// open: active and not muted.
const OpenFindingsFilter = `state="ACTIVE" AND NOT mute="MUTED"`

// FindingsURL lists the project's open findings from every source, with only
// the fields the collector reads. It never asks for a finding's access
// details.
func FindingsURL(project string) string {
	return "https://securitycenter.googleapis.com/v2/projects/" + url.PathEscape(project) + "/sources/-/locations/global/findings?filter=" + url.QueryEscape(OpenFindingsFilter) +
		"&pageSize=1000&fields=" + url.QueryEscape("listFindingsResults(finding(category,severity,findingClass,createTime,resourceName),resource(type)),nextPageToken")
}

// AlertPoliciesURL lists the project's alert policies with their state,
// channels and conditions' filters and queries, and never their
// documentation, labels or change records.
func AlertPoliciesURL(project string) string {
	return "https://monitoring.googleapis.com/v3/projects/" + url.PathEscape(project) + "/alertPolicies?pageSize=1000&fields=" +
		url.QueryEscape("alertPolicies(name,enabled,notificationChannels,conditions(conditionMatchedLog/filter,conditionThreshold/filter,conditionAbsent/filter,conditionMonitoringQueryLanguage/query,conditionPrometheusQueryLanguage/query,conditionSql/query)),nextPageToken")
}

// NotificationChannelsURL lists the project's notification channels without
// their labels, which hold email addresses, phone numbers, webhook URLs and
// tokens.
func NotificationChannelsURL(project string) string {
	return "https://monitoring.googleapis.com/v3/projects/" + url.PathEscape(project) + "/notificationChannels?pageSize=1000&fields=" +
		url.QueryEscape("notificationChannels(name,type,enabled,verificationStatus),nextPageToken")
}

// ContactsURL lists the Essential Contacts set on parent, a project, folder
// or organization name, without their email addresses.
func ContactsURL(parent string) string {
	return "https://essentialcontacts.googleapis.com/v1/" + parent + "/contacts?fields=" +
		url.QueryEscape("contacts(notificationCategorySubscriptions,validationState),nextPageToken")
}

// GroupEmail returns the email of a group: principal, and false for any
// other principal.
func GroupEmail(principal string) (string, bool) {
	return strings.CutPrefix(principal, "group:")
}
