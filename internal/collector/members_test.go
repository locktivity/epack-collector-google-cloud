package collector

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"
)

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

// An access review matches each member to a person, so the member rows are
// written from the audit level. Who a role change names, and who made it,
// stays at the internal level.
func TestMembersAreNamedFromTheAuditLevel(t *testing.T) {
	_, responses, recordedAt := simRecording(t)
	for level, want := range map[string]struct{ members, changes bool }{
		"trust": {false, false}, "audit": {true, false}, "internal": {true, true},
	} {
		config := kitConfig()
		config["level"] = level
		res := simulate.InProcess(t, Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
			Config: config, Secrets: kitSecrets(), Clock: func() time.Time { return recordedAt },
		}, responses)
		var out struct {
			Access struct {
				Members []Member `json:"members"`
			} `json:"access"`
			Projects []struct {
				Access struct {
					Members []Member `json:"members"`
				} `json:"access"`
				RoleChanges struct {
					Changes []RoleChange `json:"changes"`
				} `json:"role_changes"`
			} `json:"projects"`
		}
		for _, a := range res.Artifacts {
			if a.Path == artifactPath {
				if err := json.Unmarshal(a.Data, &out); err != nil {
					t.Fatal(err)
				}
			}
		}
		if len(out.Projects) == 0 {
			t.Fatalf("at %s, the run wrote no projects", level)
		}
		if got := len(out.Access.Members) > 0; got != want.members {
			t.Errorf("at %s, the totals list members: %v, want %v", level, got, want.members)
		}
		projectMembers, namedChanges := false, false
		for _, p := range out.Projects {
			projectMembers = projectMembers || len(p.Access.Members) > 0
			for _, c := range p.RoleChanges.Changes {
				namedChanges = namedChanges || c.Member != "" || c.MadeBy != ""
			}
		}
		if projectMembers != want.members {
			t.Errorf("at %s, a project lists members: %v, want %v", level, projectMembers, want.members)
		}
		if namedChanges != want.changes {
			t.Errorf("at %s, a role change names someone: %v, want %v", level, namedChanges, want.changes)
		}
	}
}
