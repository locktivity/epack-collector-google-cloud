package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk/collectortest"
	"github.com/locktivity/epack/componentsdk/collectortest/roster"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// simBuilt are the operations the simulator answers from the roster. Every
// other answer, such as the projects, their ancestry, the organization, the
// sinks, the effective policies and the perimeters, is replayed as
// recorded, since no normalized value the roster decides comes from it.
var simBuilt = []string{
	googlecloud.OpGetProjectIAMPolicy, googlecloud.OpGetFolderIAMPolicy, googlecloud.OpGetOrganizationIAMPolicy,
	googlecloud.OpSearchIAMPolicies, googlecloud.OpGetRole, googlecloud.OpLookupGroup, googlecloud.OpSearchMemberships,
	googlecloud.OpListBuckets, googlecloud.OpGetBucket,
	googlecloud.OpListFirewalls, googlecloud.OpListAllFirewallPolicies,
	googlecloud.OpListSQLInstances, googlecloud.OpGetThreatDetection,
	googlecloud.OpListServiceAccounts, googlecloud.OpListServiceAccountKeys, googlecloud.OpListAPIKeys,
}

// simDomain is the organization's domain in the recording, and simGuests
// the domain a guest account's address is on.
const (
	simDomain = "example.com"
	simGuests = "example.net"
)

// sim builds one tenant's answers.
type sim struct {
	r        *roster.Roster
	now      time.Time
	rec      *simulate.Recorded
	pageSize int
	out      []collectortest.Response
	// recorded holds the recorded answers by URL, for an answer the roster
	// leaves as it was, such as Compute Engine turned off.
	recorded map[string]collectortest.Response
	// roles are the roles people and groups hold, whose permissions the
	// collector reads.
	roles map[string]bool
}

func newGoogleCloudSim(r *roster.Roster, now time.Time, rec *simulate.Recorded, recorded []collectortest.Response, pageSize int) []collectortest.Response {
	s := &sim{r: r, now: now, rec: rec, pageSize: pageSize, recorded: map[string]collectortest.Response{}, roles: map[string]bool{}}
	for _, res := range recorded {
		if !slices.Contains(simBuilt, res.Operation) {
			s.out = append(s.out, res)
			if res.Operation == googlecloud.OpListAuditLogEntries {
				s.grantedRoles(res.Body)
			}
			continue
		}
		s.recorded[strings.TrimSuffix(res.URL, "?")] = res
	}
	s.hierarchy()
	for _, a := range r.Cloud.Accounts {
		if !a.CollectorAccess {
			continue
		}
		s.project(a)
	}
	s.groups()
	s.rolePermissions()
	return s.out
}

// grantedRoles adds the roles a recorded page of Admin Activity entries
// grants on a project, folder or organization, which the collector reads to
// judge each grant. The roster holds no role changes, so the entries are
// replayed as recorded.
func (s *sim) grantedRoles(body string) {
	var page struct {
		Entries []struct {
			Resource struct {
				Type string `json:"type"`
			} `json:"resource"`
			Payload struct {
				Status struct {
					Code int `json:"code"`
				} `json:"status"`
				ServiceData struct {
					PolicyDelta struct {
						BindingDeltas []struct {
							Action string `json:"action"`
							Role   string `json:"role"`
						} `json:"bindingDeltas"`
					} `json:"policyDelta"`
				} `json:"serviceData"`
			} `json:"protoPayload"`
		} `json:"entries"`
	}
	if json.Unmarshal([]byte(body), &page) != nil {
		return
	}
	for _, e := range page.Entries {
		if e.Payload.Status.Code != 0 || e.Resource.Type == "gcs_bucket" {
			continue
		}
		for _, d := range e.Payload.ServiceData.PolicyDelta.BindingDeltas {
			if d.Action == "ADD" {
				s.roles[d.Role] = true
			}
		}
	}
}

// simID is a stable ID in hex, for names Google makes.
func simID(kind, key string) string {
	sum := sha256.Sum256([]byte(kind + "/" + key))
	return hex.EncodeToString(sum[:8])
}

// short is the last part of a roster key such as main/sa-rotated.
func short(key string) string { return key[strings.LastIndex(key, "/")+1:] }

func (s *sim) email(a roster.Account) string {
	if s.r.Terms.AccountKinds[a.Kind] == "guest" {
		return a.Key + "@" + simGuests
	}
	return a.Key + "@" + simDomain
}

func groupEmail(g roster.Group) string { return g.Key + "@" + simDomain }

func serviceAccountEmail(c roster.MachineCredential, project roster.CloudAccount) string {
	if kind(c.Extra) == "google_made_service_account" {
		return simID("number", project.Key) + "-compute@developer.gserviceaccount.com"
	}
	return short(c.Key) + "@" + project.ID + ".iam.gserviceaccount.com"
}

func kind(e roster.Extra) string {
	var k string
	simulate.Extra(e, "kind", &k)
	return k
}

func (s *sim) add(op, rawURL string, body any) {
	s.out = append(s.out, collectortest.Response{Operation: op, URL: rawURL, Body: simulate.JSON(body)})
}

// list answers a Google list at rawURL in pages of pageSize, each page
// holding its items under key, and nextPageToken on each but the last. A
// page with no items leaves key out, as Google does.
func (s *sim) list(op, rawURL, key string, items []any) {
	size := len(items)
	if s.pageSize > 0 && s.pageSize < size {
		size = s.pageSize
	}
	if size == 0 {
		s.add(op, rawURL, s.envelope(op, key))
		return
	}
	token := ""
	for start := 0; start < len(items); start += size {
		end := min(start+size, len(items))
		body := s.envelope(op, key)
		body[key] = items[start:end]
		if end < len(items) {
			body["nextPageToken"] = fmt.Sprintf("page-%d", end)
		}
		// A URL with no query matches any query, so the first page of a
		// list with none ends in ?, which matches only a request without
		// one, and leaves the later pages to their own answers.
		at := rawURL
		if !strings.Contains(at, "?") {
			at += "?"
		}
		if token != "" {
			u, _ := url.Parse(rawURL)
			q := u.Query()
			q.Set("pageToken", token)
			u.RawQuery = q.Encode()
			at = u.String()
		}
		s.add(op, at, body)
		token = fmt.Sprintf("page-%d", end)
	}
}

// envelope is a recorded page of op without its items or next page token,
// such as Compute Engine's kind, id and selfLink.
func (s *sim) envelope(op, key string) map[string]any {
	body := s.rec.Body(op)
	delete(body, key)
	delete(body, "nextPageToken")
	return body
}

// withoutPeople returns a policy's bindings without its people and groups,
// whose roles the roster gives.
func withoutPeople(body map[string]any) []any {
	var kept []any
	bindings, _ := body["bindings"].([]any)
	for _, b := range bindings {
		binding, _ := b.(map[string]any)
		members, _ := binding["members"].([]any)
		var rest []any
		for _, m := range members {
			if member, _ := m.(string); !strings.HasPrefix(member, "user:") && !strings.HasPrefix(member, "group:") {
				rest = append(rest, member)
			}
		}
		if len(rest) > 0 {
			binding["members"] = rest
			kept = append(kept, binding)
		}
	}
	return kept
}

// hierarchy answers the folder's and the organization's IAM policies as
// recorded less their people, since the simulator grants each person's
// roles on the projects themselves.
func (s *sim) hierarchy() {
	for _, op := range []string{googlecloud.OpGetFolderIAMPolicy, googlecloud.OpGetOrganizationIAMPolicy} {
		for rawURL, res := range s.recorded {
			if res.Operation != op {
				continue
			}
			body := s.bodyOf(res)
			if kept := withoutPeople(body); len(kept) > 0 {
				simulate.Set(body, "bindings", kept)
			} else {
				simulate.Drop(body, "bindings")
			}
			s.out = append(s.out, collectortest.Response{Operation: op, Method: res.Method, URL: rawURL, Body: simulate.JSON(body)})
		}
	}
}

func (s *sim) bodyOf(res collectortest.Response) map[string]any {
	var body map[string]any
	if err := json.Unmarshal([]byte(res.Body), &body); err != nil {
		panic(err)
	}
	return body
}

// recordedAt returns the recorded answer to rawURL, if there is one.
func (s *sim) recordedAt(rawURL string) (collectortest.Response, bool) {
	res, ok := s.recorded[strings.TrimSuffix(rawURL, "?")]
	return res, ok
}

// project answers every call for one readable project.
func (s *sim) project(p roster.CloudAccount) {
	bindings := s.projectBindings(p)
	s.projectPolicy(p, bindings)
	s.assetSearch(p, bindings)
	s.buckets(p)
	s.network(p)
	s.databases(p)
	s.threatDetection(p)
	s.credentials(p)
}

// projectBindings are the roles the roster gives on the project: each
// person's and group's, and each service account's.
func (s *sim) projectBindings(p roster.CloudAccount) []any {
	byRole := map[string][]any{}
	var order []string
	grant := func(role, member string) {
		if _, ok := byRole[role]; !ok {
			order = append(order, role)
		}
		byRole[role] = append(byRole[role], member)
	}
	for _, a := range s.r.Accounts {
		for _, role := range a.CloudAccess[p.Key].Roles {
			grant(role, "user:"+s.email(a))
			s.roles[role] = true
		}
	}
	for _, g := range s.r.Groups {
		for _, role := range g.CloudAccess[p.Key].Roles {
			grant(role, "group:"+groupEmail(g))
			s.roles[role] = true
		}
	}
	for _, c := range s.r.Cloud.Credentials {
		if c.CloudAccount == p.Key && strings.HasPrefix(c.Permissions, "roles/") && isServiceAccount(c) {
			grant(c.Permissions, "serviceAccount:"+serviceAccountEmail(c, p))
		}
	}
	out := make([]any, 0, len(order))
	for _, role := range order {
		out = append(out, map[string]any{"role": role, "members": byRole[role]})
	}
	return out
}

func isServiceAccount(c roster.MachineCredential) bool {
	k := kind(c.Extra)
	return k == "service_account" || k == "google_made_service_account"
}

func (s *sim) projectPolicy(p roster.CloudAccount, bindings []any) {
	rawURL := googlecloud.IAMPolicyURL("projects/" + p.ID)
	body := s.rec.Body(googlecloud.OpGetProjectIAMPolicy)
	if res, ok := s.recordedAt(rawURL); ok {
		body = s.bodyOf(res)
	}
	kept := withoutPeople(body)
	simulate.Set(body, "bindings", append(kept, bindings...))
	s.out = append(s.out, collectortest.Response{Operation: googlecloud.OpGetProjectIAMPolicy, Method: "POST", URL: rawURL, Body: simulate.JSON(body)})
}

// assetSearch answers Cloud Asset Inventory's search: the project's own
// policy and each bucket's, with a person's roles on single resources on
// the bucket the roster names, or the project's first.
func (s *sim) assetSearch(p roster.CloudAccount, bindings []any) {
	legacy := s.rec.Like(googlecloud.OpSearchIAMPolicies, "results", func(item map[string]any) bool {
		return item["assetType"] == "storage.googleapis.com/Bucket"
	})
	self := s.rec.Like(googlecloud.OpSearchIAMPolicies, "results", func(item map[string]any) bool {
		return item["assetType"] == "cloudresourcemanager.googleapis.com/Project"
	})
	simulate.Set(self, "resource", "//cloudresourcemanager.googleapis.com/projects/"+p.ID)
	simulate.Set(self, "project", "projects/"+simID("number", p.Key))
	simulate.Set(self, "policy/bindings", bindings)
	results := []any{self}
	buckets := s.bucketsOf(p)
	extra := map[string][]any{}
	for _, a := range s.r.Accounts {
		for _, role := range a.CloudAccess[p.Key].PartialRoles {
			on := ""
			var grants []struct {
				On   string `json:"on"`
				Role string `json:"role"`
			}
			simulate.Extra(a.Extra, "grants", &grants)
			for _, g := range grants {
				if g.Role == role && strings.HasPrefix(g.On, "bucket:") {
					on = strings.TrimPrefix(g.On, "bucket:")
				}
			}
			if on == "" && len(buckets) > 0 {
				on = buckets[0].Key
			}
			extra[on] = append(extra[on], map[string]any{"role": role, "members": []any{"user:" + s.email(a)}})
		}
	}
	for _, b := range buckets {
		item := deepCopyMap(legacy)
		name := bucketName(b, p)
		simulate.Set(item, "resource", "//storage.googleapis.com/"+name)
		policyBindings := withoutPeople(map[string]any{"bindings": item["policy"].(map[string]any)["bindings"]})
		var kept []any
		for _, pb := range policyBindings {
			members := pb.(map[string]any)["members"].([]any)
			if !slices.Contains(members, any("allUsers")) && !slices.Contains(members, any("allAuthenticatedUsers")) {
				kept = append(kept, pb)
			}
		}
		var grant string
		simulate.Extra(b.Extra, "public_grant", &grant)
		if grant != "" {
			kept = append(kept, map[string]any{"role": "roles/storage.objectViewer", "members": []any{grant}})
		}
		kept = append(kept, extra[b.Key]...)
		simulate.Set(item, "policy/bindings", kept)
		results = append(results, item)
	}
	s.list(googlecloud.OpSearchIAMPolicies, googlecloud.SearchIAMPoliciesURL(p.ID), "results", results)
}

func deepCopyMap(m map[string]any) map[string]any {
	var out map[string]any
	if err := json.Unmarshal([]byte(simulate.JSON(m)), &out); err != nil {
		panic(err)
	}
	return out
}

func (s *sim) bucketsOf(p roster.CloudAccount) []roster.Storage {
	var out []roster.Storage
	for _, b := range s.r.Storage {
		if b.CloudAccount == p.Key {
			out = append(out, b)
		}
	}
	return out
}

func bucketName(b roster.Storage, p roster.CloudAccount) string { return p.ID + "-" + short(b.Key) }

// buckets answers the bucket list and, for each bucket with IP filtering
// on, the bucket's own read. A bucket's public access prevention is the
// roster's Google setting when it names one, and otherwise enforced for a
// bucket that refuses anonymous access and inherited for one that allows it.
func (s *sim) buckets(p roster.CloudAccount) {
	var items []any
	for _, b := range s.bucketsOf(p) {
		var prevention string
		simulate.Extra(b.Extra, "public_access_prevention", &prevention)
		if prevention == "" {
			prevention = "enforced"
			if b.AnonymousAccess {
				prevention = "inherited"
			}
		}
		filtered := b.NetworkAccess == "ip_filter"
		item := s.rec.Like(googlecloud.OpListBuckets, "items", func(item map[string]any) bool { return (item["ipFilter"] != nil) == filtered })
		name := bucketName(b, p)
		simulate.Set(item, "name", name)
		simulate.Set(item, "id", name)
		simulate.Set(item, "iamConfiguration/publicAccessPrevention", prevention)
		if s.r.Terms.KeySources[b.KeySource] == "customer_key" {
			simulate.Set(item, "encryption", map[string]any{"defaultKmsKeyName": "projects/" + p.ID + "/locations/us-central1/keyRings/sim/cryptoKeys/storage"})
		} else {
			simulate.Drop(item, "encryption")
		}
		var retentionDays int
		var retentionLocked bool
		simulate.Extra(b.Extra, "retention_days", &retentionDays)
		simulate.Extra(b.Extra, "retention_locked", &retentionLocked)
		if retentionDays > 0 {
			policy := map[string]any{"retentionPeriod": strconv.Itoa(retentionDays * 86400), "effectiveTime": "2026-12-08T15:55:53.817Z"}
			if retentionLocked {
				policy["isLocked"] = true
			}
			simulate.Set(item, "retentionPolicy", policy)
			simulate.Set(item, "lifecycle", map[string]any{"rule": []any{map[string]any{
				"action": map[string]any{"type": "Delete"}, "condition": map[string]any{"age": retentionDays + 1},
			}}})
		} else {
			simulate.Drop(item, "retentionPolicy")
			simulate.Drop(item, "lifecycle")
		}
		if filtered {
			simulate.Set(item, "ipFilter/mode", "Enabled")
			read := deepCopyMap(item)
			ranges := make([]any, 0, len(b.AllowedSources))
			for _, r := range b.AllowedSources {
				ranges = append(ranges, r)
			}
			simulate.Set(read, "ipFilter/publicNetworkSource/allowedIpCidrRanges", ranges)
			s.add(googlecloud.OpGetBucket, googlecloud.BucketURL(name), read)
		} else {
			simulate.Drop(item, "ipFilter")
		}
		items = append(items, item)
	}
	s.list(googlecloud.OpListBuckets, googlecloud.BucketsURL(p.ID), "items", items)
}

// network answers the firewall rules and the aggregated network firewall
// policies. A project with no security groups whose firewall read the
// sandbox recorded refused, as Compute Engine does where it is off, keeps
// that answer.
func (s *sim) network(p roster.CloudAccount) {
	var rules, policies []roster.SecurityGroup
	for _, g := range s.r.SecurityGroups {
		if g.CloudAccount != p.Key {
			continue
		}
		if kind(g.Extra) == "network_firewall_policy" {
			policies = append(policies, g)
		} else {
			rules = append(rules, g)
		}
	}
	firewallsURL := googlecloud.FirewallsURL(p.ID)
	if res, ok := s.recordedAt(firewallsURL); ok && res.Status == 403 && len(rules)+len(policies) == 0 {
		s.out = append(s.out, res)
		return
	}
	var items []any
	for _, g := range rules {
		for _, rule := range g.Rules {
			items = append(items, s.firewallRule(short(g.Key), rule))
		}
	}
	s.list(googlecloud.OpListFirewalls, firewallsURL, "items", items)

	body := s.rec.Body(googlecloud.OpListAllFirewallPolicies)
	scopes, _ := body["items"].(map[string]any)
	var rendered []any
	for _, g := range policies {
		rendered = append(rendered, s.firewallPolicy(short(g.Key), g))
	}
	if len(rendered) > 0 {
		scopes["global"] = map[string]any{"firewallPolicies": rendered}
	} else {
		scopes["global"] = map[string]any{"warning": map[string]any{"code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope 'global' on this page."}}
	}
	s.add(googlecloud.OpListAllFirewallPolicies, googlecloud.AllFirewallPoliciesURL(p.ID), body)
}

// protocolPortsOf renders a rule's protocol and ports as Compute Engine
// does: all for every protocol, and no ports for every port.
func protocolPortsOf(rule roster.NetworkRule, protocolKey string) map[string]any {
	entry := map[string]any{protocolKey: rule.Protocol}
	if rule.Protocol != "all" && !slices.Contains(rule.Ports, "*") {
		ports := make([]any, 0, len(rule.Ports))
		for _, port := range rule.Ports {
			ports = append(ports, port)
		}
		entry["ports"] = ports
	}
	return entry
}

func (s *sim) firewallRule(name string, rule roster.NetworkRule) map[string]any {
	item := s.rec.Like(googlecloud.OpListFirewalls, "items", func(item map[string]any) bool { return item["direction"] == "INGRESS" })
	simulate.Set(item, "name", name)
	direction := "INGRESS"
	if rule.Direction == "outbound" {
		direction = "EGRESS"
	}
	simulate.Set(item, "direction", direction)
	simulate.Set(item, "priority", rule.Priority)
	simulate.Set(item, "disabled", false)
	for _, field := range []string{"allowed", "denied", "sourceRanges", "sourceTags", "destinationRanges"} {
		simulate.Drop(item, field)
	}
	action := "allowed"
	if rule.Access == "deny" {
		action = "denied"
	}
	simulate.Set(item, action, []any{protocolPortsOf(rule, "IPProtocol")})
	var ranges, tags []any
	for _, source := range rule.Sources {
		if tag, ok := strings.CutPrefix(source, "tag:"); ok {
			tags = append(tags, tag)
		} else {
			ranges = append(ranges, source)
		}
	}
	if len(ranges) > 0 {
		simulate.Set(item, "sourceRanges", ranges)
	}
	if len(tags) > 0 {
		simulate.Set(item, "sourceTags", tags)
	}
	return item
}

// firewallPolicy renders a network firewall policy attached to a network,
// with the roster's rules and the four goto_next rules Google adds to every
// one.
func (s *sim) firewallPolicy(name string, g roster.SecurityGroup) map[string]any {
	recorded := s.rec.Body(googlecloud.OpListAllFirewallPolicies)
	policy := deepCopyMap(recorded["items"].(map[string]any)["global"].(map[string]any)["firewallPolicies"].([]any)[0].(map[string]any))
	simulate.Set(policy, "name", name)
	var template map[string]any
	for _, r := range policy["rules"].([]any) {
		if r.(map[string]any)["action"] != "goto_next" {
			template = r.(map[string]any)
			break
		}
	}
	var rules []any
	for _, rule := range g.Rules {
		direction := "INGRESS"
		if rule.Direction == "outbound" {
			direction = "EGRESS"
		}
		sources := make([]any, 0, len(rule.Sources))
		for _, source := range rule.Sources {
			sources = append(sources, source)
		}
		r := deepCopyMap(template)
		simulate.Set(r, "priority", rule.Priority)
		simulate.Set(r, "action", rule.Access)
		simulate.Set(r, "direction", direction)
		simulate.Set(r, "ruleName", rule.Key)
		simulate.Set(r, "match", map[string]any{"srcIpRanges": sources, "layer4Configs": []any{protocolPortsOf(rule, "ipProtocol")}})
		rules = append(rules, r)
	}
	for _, r := range policy["rules"].([]any) {
		if r.(map[string]any)["action"] == "goto_next" {
			rules = append(rules, r)
		}
	}
	simulate.Set(policy, "rules", rules)
	simulate.Set(policy, "ruleTupleCount", len(rules))
	return policy
}

// databases answers the Cloud SQL instance list.
func (s *sim) databases(p roster.CloudAccount) {
	var items []any
	for _, d := range s.r.Cloud.Databases {
		if d.CloudAccount != p.Key {
			continue
		}
		public := d.NetworkAccess == "public_ip"
		item := s.rec.Like(googlecloud.OpListSQLInstances, "items", func(item map[string]any) bool {
			v, _ := item["settings"].(map[string]any)["ipConfiguration"].(map[string]any)["ipv4Enabled"].(bool)
			return v == public
		})
		simulate.Set(item, "name", short(d.Key))
		simulate.Set(item, "settings/ipConfiguration/ipv4Enabled", public)
		networks := []any{}
		for i, source := range d.AllowedSources {
			networks = append(networks, map[string]any{"value": source, "name": fmt.Sprintf("network-%d", i), "kind": "sql#aclEntry"})
		}
		simulate.Set(item, "settings/ipConfiguration/authorizedNetworks", networks)
		availability := "ZONAL"
		if d.Zones > 1 {
			availability = "REGIONAL"
		}
		simulate.Set(item, "settings/availabilityType", availability)
		simulate.Set(item, "settings/backupConfiguration/enabled", d.BackupRetentionDays != nil)
		if d.BackupRetentionDays != nil {
			simulate.Set(item, "settings/backupConfiguration/backupRetentionSettings/retainedBackups", *d.BackupRetentionDays)
		}
		if s.r.Terms.KeySources[d.KeySource] == "customer_key" {
			simulate.Set(item, "diskEncryptionConfiguration", map[string]any{"kmsKeyName": "projects/" + p.ID + "/locations/us-central1/keyRings/sim/cryptoKeys/sql", "kind": "sql#diskEncryptionConfiguration"})
		} else {
			simulate.Drop(item, "diskEncryptionConfiguration")
		}
		items = append(items, item)
	}
	s.list(googlecloud.OpListSQLInstances, googlecloud.SQLInstancesURL(p.ID), "items", items)
}

// threatDetection answers Event Threat Detection's state: ENABLED where the
// roster turns threat detection on.
func (s *sim) threatDetection(p roster.CloudAccount) {
	rawURL := googlecloud.ThreatDetectionURL(p.ID)
	body := s.rec.Body(googlecloud.OpGetThreatDetection)
	if res, ok := s.recordedAt(rawURL); ok && (res.Status == 0 || res.Status == 200) {
		body = s.bodyOf(res)
	}
	state := "DISABLED"
	if len(p.ThreatDetection) > 0 {
		state = "ENABLED"
	}
	simulate.Set(body, "effectiveEnablementState", state)
	s.add(googlecloud.OpGetThreatDetection, rawURL, body)
}

func (s *sim) days(n int) string {
	return s.now.AddDate(0, 0, n).UTC().Format(time.RFC3339)
}

// credentials answers the service account list, each enabled account's
// user-managed keys, and the API key list.
func (s *sim) credentials(p roster.CloudAccount) {
	var accounts, apiKeys []any
	for _, c := range s.r.Cloud.Credentials {
		if c.CloudAccount != p.Key {
			continue
		}
		switch {
		case isServiceAccount(c):
			email := serviceAccountEmail(c, p)
			item := s.rec.Like(googlecloud.OpListServiceAccounts, "accounts", func(item map[string]any) bool { return item["disabled"] == nil })
			simulate.Set(item, "email", email)
			simulate.Set(item, "displayName", short(c.Key))
			simulate.Set(item, "name", "projects/"+p.ID+"/serviceAccounts/"+email)
			var disabled bool
			simulate.Extra(c.Extra, "disabled", &disabled)
			if disabled || !c.Active {
				simulate.Set(item, "disabled", true)
				accounts = append(accounts, item)
				continue
			}
			simulate.Drop(item, "disabled")
			accounts = append(accounts, item)
			s.keys(p, c, email)
		case kind(c.Extra) == "api_key":
			apiKeys = append(apiKeys, s.apiKey(p, c))
		}
	}
	s.list(googlecloud.OpListServiceAccounts, googlecloud.ServiceAccountsURL(p.ID), "accounts", accounts)
	s.list(googlecloud.OpListAPIKeys, googlecloud.APIKeysURL(p.ID), "keys", apiKeys)
}

// keys answers a service account's user-managed keys from the roster's key
// kind: one Google made, which never expires; one uploaded, valid from its
// age to its expiry; one disabled; or none.
func (s *sim) keys(p roster.CloudAccount, c roster.MachineCredential, email string) {
	var keyKind string
	simulate.Extra(c.Extra, "key", &keyKind)
	var items []any
	if keyKind != "" {
		item := s.rec.Like(googlecloud.OpListServiceAccountKeys, "keys", func(item map[string]any) bool { return item["disabled"] == nil })
		sum := sha256.Sum256([]byte("key/" + c.Key))
		simulate.Set(item, "name", "projects/"+p.ID+"/serviceAccounts/"+email+"/keys/"+hex.EncodeToString(sum[:20]))
		age := 0
		if c.CreatedDaysAgo != nil {
			age = *c.CreatedDaysAgo
		}
		simulate.Set(item, "validAfterTime", s.days(-age))
		simulate.Set(item, "validBeforeTime", neverExpires)
		simulate.Set(item, "keyOrigin", "GOOGLE_PROVIDED")
		simulate.Drop(item, "disabled")
		switch keyKind {
		case "uploaded":
			simulate.Set(item, "keyOrigin", "USER_PROVIDED")
			if c.ExpiresInDays != nil {
				simulate.Set(item, "validBeforeTime", s.days(*c.ExpiresInDays))
			}
		case "disabled":
			simulate.Set(item, "disabled", true)
		}
		if keyKind != "uploaded" && c.ExpiresInDays != nil && *c.ExpiresInDays > 0 {
			simulate.Set(item, "validBeforeTime", s.days(*c.ExpiresInDays))
		}
		items = append(items, item)
	}
	s.list(googlecloud.OpListServiceAccountKeys, googlecloud.ServiceAccountKeysURL(p.ID, email), "keys", items)
}

// apiKey renders an API key: its age, its expiry, and its restrictions, an
// IP limit for the roster's allowed sources and API targets for its
// api_targets.
func (s *sim) apiKey(p roster.CloudAccount, c roster.MachineCredential) map[string]any {
	item := s.rec.Like(googlecloud.OpListAPIKeys, "keys")
	simulate.Set(item, "displayName", short(c.Key))
	simulate.Set(item, "name", "projects/"+simID("number", p.Key)+"/locations/global/keys/"+simulate.UUID("api-key", c.Key))
	simulate.Set(item, "uid", simulate.UUID("api-key-uid", c.Key))
	age := 0
	if c.CreatedDaysAgo != nil {
		age = *c.CreatedDaysAgo
	}
	simulate.Set(item, "createTime", s.days(-age))
	if c.ExpiresInDays != nil && *c.ExpiresInDays > 0 {
		simulate.Set(item, "expireTime", s.days(*c.ExpiresInDays))
	} else {
		simulate.Drop(item, "expireTime")
	}
	var targets []string
	simulate.Extra(c.Extra, "api_targets", &targets)
	restrictions := map[string]any{}
	if len(c.AllowedSources) > 0 {
		ips := make([]any, 0, len(c.AllowedSources))
		for _, ip := range c.AllowedSources {
			ips = append(ips, ip)
		}
		restrictions["serverKeyRestrictions"] = map[string]any{"allowedIps": ips}
	}
	if len(targets) > 0 {
		apis := make([]any, 0, len(targets))
		for _, t := range targets {
			apis = append(apis, map[string]any{"service": t})
		}
		restrictions["apiTargets"] = apis
	}
	if len(restrictions) > 0 {
		simulate.Set(item, "restrictions", restrictions)
	} else {
		simulate.Drop(item, "restrictions")
	}
	return item
}

// groups answers each group's lookup and its members.
func (s *sim) groups() {
	for _, g := range s.r.Groups {
		name := "groups/" + simID("group", g.Key)
		s.add(googlecloud.OpLookupGroup, googlecloud.LookupGroupURL(groupEmail(g)), map[string]any{"name": name})
		var members []any
		for _, key := range g.Members {
			i := slices.IndexFunc(s.r.Accounts, func(a roster.Account) bool { return a.Key == key })
			if i < 0 {
				continue
			}
			m := s.rec.Like(googlecloud.OpSearchMemberships, "memberships")
			simulate.Set(m, "preferredMemberKey", []any{map[string]any{"id": s.email(s.r.Accounts[i])}})
			simulate.Set(m, "member", "users/100000000000000000001")
			members = append(members, m)
		}
		s.list(googlecloud.OpSearchMemberships, googlecloud.MembershipsURL(name), "memberships", members)
	}
}

// rolePermissions answers the roles people and groups hold, other than
// Owner and Editor, which the collector does not read. A role the
// recording holds keeps its permissions; another takes those of a recorded
// role of the same kind in the roster's terms, admin or not.
func (s *sim) rolePermissions() {
	for _, role := range slices.Sorted(maps.Keys(s.roles)) {
		if role == "roles/owner" || role == "roles/editor" {
			continue
		}
		body := s.rec.Like(googlecloud.OpGetRole, "", func(item map[string]any) bool { return item["name"] == role })
		if body["name"] != role {
			admin := s.r.Terms.CloudRoles[role] == "admin"
			body = s.rec.Like(googlecloud.OpGetRole, "", func(item map[string]any) bool {
				perms, _ := item["includedPermissions"].([]any)
				return slices.ContainsFunc(perms, func(p any) bool { return p == "resourcemanager.projects.setIamPolicy" }) == admin
			})
			simulate.Set(body, "name", role)
		}
		s.add(googlecloud.OpGetRole, googlecloud.RoleURL(role), body)
	}
}
