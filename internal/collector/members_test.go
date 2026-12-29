package collector

import (
	"encoding/json"
	"slices"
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

func TestReadAccessListsEachRole(t *testing.T) {
	iam, search, people, perms := newPolicies(nil), newAssets(nil), newGroups(nil), newRoles(nil)
	for _, role := range []string{"roles/viewer", "roles/browser"} {
		perms.read.put(role, false, nil)
	}
	people.read.put("team@example.com", groupRead{people: []string{"ana@example.com", "bo@example.com"}}, nil)
	until2027 := &iamCondition{Expression: `request.time < timestamp("2027-01-01T00:00:00Z")`}
	iam.read.put("organizations/1", &iamPolicy{Etag: "e", Bindings: []iamBinding{
		{Role: "roles/browser", Members: []string{"user:ana@example.com"}},
	}}, nil)
	for _, project := range []string{"p", "q"} {
		iam.read.put("projects/"+project, &iamPolicy{Etag: "e", Bindings: []iamBinding{
			{Role: "roles/viewer", Members: []string{"user:Ana@example.com", "group:team@example.com", "serviceAccount:sa@p.iam.gserviceaccount.com"}},
			{Role: "roles/editor", Members: []string{"user:ana@example.com"}, Condition: until2027},
		}}, nil)
		search.read.put(project, map[string][]iamBinding{
			"//cloudresourcemanager.googleapis.com/projects/" + project:           {{Role: "roles/viewer", Members: []string{"user:ana@example.com"}}},
			"//orgpolicy.googleapis.com/projects/1/policies/sql.restrictPublicIp": {{Role: "roles/viewer", Members: []string{"user:ana@example.com"}}},
			"//storage.googleapis.com/" + project + "-bucket":                     {{Role: "roles/storage.objectViewer", Members: []string{"group:team@example.com"}}},
		}, nil)
	}

	read := func(id string) *access {
		a := readAccess(t.Context(), iam, search, people, perms, projectRead{id: id, readable: new(true), ancestors: []string{"organizations/1"}})
		if a.membersErr != nil || a.adminsErr != nil {
			t.Fatalf("project %s: members %v, admins %v", id, a.membersErr, a.adminsErr)
		}
		return a
	}
	inProject := func(id string) []Grant {
		return []Grant{
			{Role: "roles/editor", GrantedOn: "projects/" + id, Conditional: true},
			{Role: "roles/storage.objectViewer", GrantedOn: "//storage.googleapis.com/" + id + "-bucket", Group: "team@example.com"},
			{Role: "roles/viewer", GrantedOn: "projects/" + id},
			{Role: "roles/viewer", GrantedOn: "projects/" + id, Group: "team@example.com"},
		}
	}
	browser := Grant{Role: "roles/browser", GrantedOn: "organizations/1"}

	p := read("p")
	if got, want := p.members["ana@example.com"].sorted(), append([]Grant{browser}, inProject("p")...); !slices.Equal(got, want) {
		t.Errorf("ana's roles in p:\n got %+v\nwant %+v", got, want)
	}
	if got, want := p.members["bo@example.com"].sorted(), []Grant{inProject("p")[1], inProject("p")[3]}; !slices.Equal(got, want) {
		t.Errorf("bo's roles in p:\n got %+v\nwant %+v", got, want)
	}

	totals := newAccess()
	totals.add(p)
	totals.add(read("q"))
	got := totals.members["ana@example.com"].sorted()
	if len(got) != 9 {
		t.Errorf("ana holds %d roles in total, want 9: 4 in each project and the organization's once: %+v", len(got), got)
	}
	if n := len(p.members["ana@example.com"]); n != 5 {
		t.Errorf("adding p to the totals changed p's own roles: %d, want 5", n)
	}
}

func TestBindingValidate(t *testing.T) {
	members := []string{"user:ana@example.com"}
	for name, tc := range map[string]struct {
		binding iamBinding
		ok      bool
	}{
		"complete":                {iamBinding{Role: "roles/viewer", Members: members}, true},
		"with a condition":        {iamBinding{Role: "roles/viewer", Members: members, Condition: &iamCondition{Expression: "true"}}, true},
		"no role":                 {iamBinding{Members: members}, false},
		"no members":              {iamBinding{Role: "roles/viewer"}, false},
		"condition with no terms": {iamBinding{Role: "roles/viewer", Members: members, Condition: &iamCondition{}}, false},
	} {
		if err := tc.binding.validate(); (err == nil) != tc.ok {
			t.Errorf("%s: validate() = %v, want ok %v", name, err, tc.ok)
		}
	}
}
