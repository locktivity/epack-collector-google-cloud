package googlecloud

import (
	"net/url"
	"strings"
	"testing"
)

// The names are short and hold no digits, so the SDK's default template
// would keep every one of them.
func TestTemplateRouteDropsCustomerNames(t *testing.T) {
	const (
		project = "acme"
		bucket  = "logs"
		email   = "sa@acme.iam.gserviceaccount.com"
	)
	cases := []struct {
		url, want string
	}{
		{ProjectURL(project), "/v3/projects/{id}"},
		{AncestryURL(project), "/v1/projects/{id}:getAncestry"},
		{ResourceURL("organizations/acmeorg"), "/v3/organizations/{id}"},
		{IAMPolicyURL("projects/" + project), "/v3/projects/{id}:getIamPolicy"},
		{IAMPolicyURL("folders/acmefolder"), "/v3/folders/{id}:getIamPolicy"},
		{IAMPolicyURL("organizations/acmeorg"), "/v3/organizations/{id}:getIamPolicy"},
		{SearchIAMPoliciesURL(project), "/v1/projects/{id}:searchAllIamPolicies"},
		{RoleURL("roles/viewer"), "/v1/roles/viewer"},
		{RoleURL("projects/acme/roles/auditor"), "/v1/projects/{id}/roles/{id}"},
		{RoleURL("organizations/acmeorg/roles/auditor"), "/v1/organizations/{id}/roles/{id}"},
		{LookupGroupURL("admins@acme.com"), "/v1/groups:lookup"},
		{MembershipsURL("groups/acmegroup"), "/v1/groups/{id}/memberships:searchTransitiveMemberships"},
		{ServiceAccountsURL(project), "/v1/projects/{id}/serviceAccounts"},
		{ServiceAccountKeysURL(project, email), "/v1/projects/{id}/serviceAccounts/{id}/keys"},
		{"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + url.PathEscape(email) + ":generateAccessToken", "/v1/projects/-/serviceAccounts/{id}:generateAccessToken"},
		{APIKeysURL(project), "/v2/projects/{id}/locations/global/keys"},
		{BucketsURL(project), "/storage/v1/b"},
		{BucketURL(bucket), "/storage/v1/b/{id}"},
		{EffectivePolicyURL(project, "storage.publicAccessPrevention"), "/v2/projects/{id}/policies/storage.publicAccessPrevention:getEffectivePolicy"},
		{AccessPoliciesURL("acmeorg"), "/v1/accessPolicies"},
		{ServicePerimetersURL("accessPolicies/acmepolicy"), "/v1/accessPolicies/{id}/servicePerimeters"},
		{FirewallsURL(project), "/compute/v1/projects/{id}/global/firewalls"},
		{AllFirewallPoliciesURL(project), "/compute/v1/projects/{id}/aggregated/firewallPolicies"},
		{SQLInstancesURL(project), "/v1/projects/{id}/instances"},
		{ThreatDetectionURL(project), "/v1/projects/{id}/locations/global/securityCenterServices/event-threat-detection"},
		{SinksURL(project), "/v2/projects/{id}/sinks"},
	}
	for _, c := range cases {
		u, err := url.Parse(c.url)
		if err != nil {
			t.Fatal(err)
		}
		got := TemplateRoute(u.Path)
		if got != c.want {
			t.Errorf("TemplateRoute(%q) = %q, want %q", u.Path, got, c.want)
		}
		for _, name := range []string{"acme", "logs", "auditor"} {
			if strings.Contains(got, name) {
				t.Errorf("TemplateRoute(%q) = %q, which holds %q", u.Path, got, name)
			}
		}
	}
}
