package collector

import "testing"

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"user:Ana@Example.com":                       principalPerson,
		"group:admins@example.com":                   principalGroup,
		"serviceAccount:a@p.iam.gserviceaccount.com": principalSkip,
		"projectOwner:p":                             principalSkip,
		"allUsers":                                   principalSkip,
		"allAuthenticatedUsers":                      principalSkip,
		"deleted:user:old@example.com?uid=123":       principalSkip,
		"principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/attribute.repository/r": principalSkip,
		"principal://iam.googleapis.com/locations/global/workforcePools/w/subject/ana":                                 principalUnknown,
		"domain:example.com": principalUnknown,
		"newKind:something":  principalUnknown,
	}
	for member, want := range cases {
		if got, _ := classify(member); got != want {
			t.Errorf("classify(%q) = %s, want %s", member, got, want)
		}
	}
	if _, id := classify("user:Ana@Example.com"); id != "ana@example.com" {
		t.Errorf("classify lower-cases the email, got %q", id)
	}
}

func TestExternal(t *testing.T) {
	if got := external("ana@example.com", "example.com", nil); got.value == nil || *got.value {
		t.Errorf("a member of the organization's domain is external: %+v", got)
	}
	if got := external("bo@example.net", "example.com", nil); got.value == nil || !*got.value {
		t.Errorf("a member of another domain is not external: %+v", got)
	}
	if got := external("no-domain", "example.com", nil); got.value != nil {
		t.Errorf("a principal with no domain was judged: %+v", got)
	}
}
