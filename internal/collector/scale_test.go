package collector

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestJudgmentsAtScale works out the member, admin and network values for
// the largest tenant the spec names: 500 projects under one folder and the
// organization, 20,000 IAM bindings and 5,000 firewall rules. The reads are
// served from the collector's caches, so the test times the collector's own
// work, which must stay a sliver of the run's 15-minute budget.
func TestJudgmentsAtScale(t *testing.T) {
	const projects, bindingsEach, rulesEach = 500, 36, 10

	iam := newPolicies(nil)
	search := newAssets(nil)
	perms := newRoles(nil)
	people := newGroups(nil)
	for _, role := range []string{"roles/viewer", "roles/storage.objectViewer", "organizations/1/roles/auditor"} {
		perms.read.put(role, false, nil)
	}

	shared := func(name string, n int) {
		p := &iamPolicy{Etag: "e"}
		for j := range n {
			p.Bindings = append(p.Bindings, iamBinding{Role: "organizations/1/roles/auditor", Members: []string{fmt.Sprintf("user:shared-%s-%d@example.com", name, j)}})
		}
		iam.read.put(name, p, nil)
	}
	shared("folders/1", 1000)
	shared("organizations/1", 1000)

	reads := make([]projectRead, projects)
	for i := range projects {
		id := fmt.Sprintf("p-%03d", i)
		reads[i] = projectRead{id: id, number: fmt.Sprint(1000 + i), readable: new(true), ancestors: []string{"folders/1", "organizations/1"}}
		p := &iamPolicy{Etag: "e"}
		roles := []string{"roles/owner", "roles/editor", "roles/viewer", "roles/storage.objectViewer"}
		for j := range bindingsEach {
			p.Bindings = append(p.Bindings, iamBinding{
				Role:    roles[j%len(roles)],
				Members: []string{fmt.Sprintf("user:u%d@example.com", (i*bindingsEach+j)%10000), "serviceAccount:sa@" + id + ".iam.gserviceaccount.com"},
			})
		}
		iam.read.put("projects/"+id, p, nil)
		search.read.put(id, map[string][]assetBinding{
			"//cloudresourcemanager.googleapis.com/projects/" + id: nil,
			"//storage.googleapis.com/" + id + "-bucket":           {{Role: "roles/storage.objectViewer", Members: []string{"user:reader@example.com"}}},
		}, nil)
	}
	if total := 2000 + projects*bindingsEach; total != 20000 {
		t.Fatalf("the test builds %d bindings, want 20000", total)
	}

	rules := make([]firewallAnswer, 0, projects*rulesEach)
	for i := range projects * rulesEach {
		disabled, priority := false, 1000
		rules = append(rules, firewallAnswer{
			Name: fmt.Sprintf("r-%d", i), Network: "net", Direction: "INGRESS", Priority: &priority, Disabled: &disabled,
			SourceRanges: []string{"0.0.0.0/0", "10.0.0.0/8"},
			Allowed: []struct {
				IPProtocol string   `json:"IPProtocol"`
				Ports      []string `json:"ports"`
			}{{IPProtocol: "tcp", Ports: []string{"80", "443", fmt.Sprintf("%d-%d", 1000+i%50, 2000+i%50), "22"}}},
		})
	}

	start := time.Now()
	totals := newAccess()
	for _, r := range reads {
		a := readAccess(context.Background(), iam, search, people, perms, r)
		if a.membersErr != nil || a.adminsErr != nil {
			t.Fatalf("project %s: members %v, admins %v", r.id, a.membersErr, a.adminsErr)
		}
		totals.add(a)
	}
	ssh := 0
	for _, a := range rules {
		rule, err := firewallRule(a)
		if err != nil {
			t.Fatal(err)
		}
		if *rule.SSHOpen {
			ssh++
		}
	}
	elapsed := time.Since(start)

	if got, want := len(totals.members), 10000+2000+1; got != want {
		t.Errorf("%d members across the projects, want %d", got, want)
	}
	if got, want := len(totals.admins), 10000/2; got != want {
		t.Errorf("%d admins across the projects, want %d: owners and editors", got, want)
	}
	if ssh != len(rules) {
		t.Errorf("%d of %d rules open to SSH, want all", ssh, len(rules))
	}
	if elapsed > 10*time.Second {
		t.Errorf("%d projects, %d bindings and %d firewall rules took %s, too slow for the run's budget", projects, 20000, len(rules), elapsed)
	}
	t.Logf("%d projects, 20000 bindings and %d firewall rules: %s", projects, len(rules), elapsed)
}
