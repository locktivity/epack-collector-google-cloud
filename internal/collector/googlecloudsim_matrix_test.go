package collector

import (
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest/roster"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"
)

// The simulated matrix varies one of main's buckets, firewall rules, its
// network firewall policy, a Cloud SQL instance, threat detection, a member,
// the group, a service account, its key, and an API key along the axes
// below. Each one-at-a-time row changes one setting, so a difference it
// shows belongs to that setting and is listed in simMatrixAlone.

// withExtra sets a vendor field on a copy of e, since a cloned roster
// shares its entries' vendor fields with the base.
func withExtra(e roster.Extra, name string, value any) roster.Extra {
	out := maps.Clone(e)
	simulate.SetExtra(&out, name, value)
	return out
}

func onStorage(key string, change func(*roster.Storage)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		change(&r.Storage[slices.IndexFunc(r.Storage, func(s roster.Storage) bool { return s.Key == key })])
	}
}

func onRule(group, rule string, change func(*roster.NetworkRule)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		i := slices.IndexFunc(r.SecurityGroups, func(g roster.SecurityGroup) bool { return g.Key == group })
		r.SecurityGroups[i].Rules = slices.Clone(r.SecurityGroups[i].Rules)
		j := slices.IndexFunc(r.SecurityGroups[i].Rules, func(n roster.NetworkRule) bool { return n.Key == rule })
		n := &r.SecurityGroups[i].Rules[j]
		n.Ports, n.Sources = slices.Clone(n.Ports), slices.Clone(n.Sources)
		change(n)
	}
}

func onDatabase(key string, change func(*roster.Database)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.Cloud.Databases = slices.Clone(r.Cloud.Databases)
		change(&r.Cloud.Databases[slices.IndexFunc(r.Cloud.Databases, func(d roster.Database) bool { return d.Key == key })])
	}
}

func onCredential(key string, change func(*roster.MachineCredential)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.Cloud.Credentials = slices.Clone(r.Cloud.Credentials)
		change(&r.Cloud.Credentials[slices.IndexFunc(r.Cloud.Credentials, func(c roster.MachineCredential) bool { return c.Key == key })])
	}
}

func onProject(key string, change func(*roster.CloudAccount)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.Cloud.Accounts = slices.Clone(r.Cloud.Accounts)
		change(&r.Cloud.Accounts[slices.IndexFunc(r.Cloud.Accounts, func(a roster.CloudAccount) bool { return a.Key == key })])
	}
}

// roleOn gives an account or group only role on project.
func roleOn(project, role string) roster.CloudGrant { return roster.CloudGrant{Roles: []string{role}} }

func simMatrixAxes() []roster.Axis {
	return []roster.Axis{
		{Name: "bucket_access", Values: []roster.Value{
			{Name: "inherited_open"},
			{Name: "enforced", Change: onStorage("main/inherited-private", func(s *roster.Storage) {
				s.AnonymousAccess = false
				s.Extra = withExtra(s.Extra, "public_access_prevention", "enforced")
			})},
		}},
		{Name: "bucket_network", Values: []roster.Value{
			{Name: "public_endpoint"},
			{Name: "ip_filter_listed", Change: onStorage("main/inherited-private", func(s *roster.Storage) {
				s.NetworkAccess, s.AllowedSources = "ip_filter", []string{"203.0.113.0/24"}
			})},
			{Name: "ip_filter_world", Change: onStorage("main/inherited-private", func(s *roster.Storage) {
				s.NetworkAccess, s.AllowedSources = "ip_filter", []string{"0.0.0.0/0"}
			})},
		}},
		{Name: "rule_sources", Values: []roster.Value{
			{Name: "listed_range"},
			{Name: "anywhere_v4", Change: onRule("main/allow-ssh-listed", "rule", func(n *roster.NetworkRule) { n.Sources = []string{"0.0.0.0/0"} })},
			{Name: "anywhere_v6", Change: onRule("main/allow-ssh-listed", "rule", func(n *roster.NetworkRule) { n.Sources = []string{"::/0"} })},
			{Name: "tag", Change: onRule("main/allow-ssh-listed", "rule", func(n *roster.NetworkRule) { n.Sources = []string{"tag:bastion"} })},
		}},
		{Name: "rule_ports", Values: []roster.Value{
			{Name: "ssh"},
			{Name: "rdp", Change: onRule("main/allow-ssh-listed", "rule", func(n *roster.NetworkRule) { n.Ports = []string{"3389"} })},
			{Name: "range_with_ssh", Change: onRule("main/allow-ssh-listed", "rule", func(n *roster.NetworkRule) { n.Ports = []string{"20-25"} })},
			{Name: "every_protocol", Change: onRule("main/allow-ssh-listed", "rule", func(n *roster.NetworkRule) { n.Protocol, n.Ports = "all", []string{"*"} })},
		}},
		{Name: "rule_access", Values: []roster.Value{
			{Name: "allow"},
			{Name: "deny", Change: onRule("main/allow-ssh-listed", "rule", func(n *roster.NetworkRule) { n.Access = "deny" })},
		}},
		{Name: "policy_rdp_deny", Values: []roster.Value{
			{Name: "before_allow"},
			{Name: "after_allow", Change: onRule("main/sandbox-policy", "deny-rdp", func(n *roster.NetworkRule) { n.Priority = 1500 })},
		}},
		{Name: "database_ip", Values: []roster.Value{
			{Name: "private"},
			{Name: "public", Change: onDatabase("main/sql-private", func(d *roster.Database) { d.NetworkAccess = "public_ip" })},
		}},
		{Name: "database_zones", Values: []roster.Value{
			{Name: "one"},
			{Name: "two", Change: onDatabase("main/sql-private", func(d *roster.Database) { d.Zones = 2 })},
		}},
		{Name: "database_backups", Values: []roster.Value{
			{Name: "seven"},
			{Name: "one", Change: onDatabase("main/sql-private", func(d *roster.Database) { d.BackupRetentionDays = new(1) })},
			{Name: "off", Change: onDatabase("main/sql-private", func(d *roster.Database) { d.BackupRetentionDays = nil })},
		}},
		{Name: "threat_detection", Values: []roster.Value{
			{Name: "on"},
			{Name: "off", Change: onProject("main", func(a *roster.CloudAccount) { a.ThreatDetection = nil })},
		}},
		{Name: "viewer_role", Values: []roster.Value{
			{Name: "viewer"},
			{Name: "editor", Change: simulate.OnAccount("viewer", func(a *roster.Account) { a.CloudAccess["main"] = roleOn("main", "roles/editor") })},
			{Name: "custom_admin", Change: simulate.OnAccount("viewer", func(a *roster.Account) {
				a.CloudAccess["main"] = roleOn("main", "organizations/123456789012/roles/epackSandboxIamAdmin")
			})},
		}},
		{Name: "viewer_kind", Values: []roster.Value{
			{Name: "organization_user"},
			{Name: "outside_account", Change: simulate.OnAccount("viewer", func(a *roster.Account) { a.Kind = "consumer_google_account" })},
		}},
		{Name: "group_role", Values: []roster.Value{
			{Name: "editor"},
			{Name: "viewer", Change: simulate.OnGroup("sandbox-admins", func(g *roster.Group) {
				g.CloudAccess = map[string]roster.CloudGrant{"secured": roleOn("secured", "roles/viewer")}
			})},
		}},
		{Name: "service_account_role", Values: []roster.Value{
			{Name: "owner"},
			{Name: "editor", Change: onCredential("main/sa-keyless-owner", func(c *roster.MachineCredential) { c.Permissions = "roles/editor" })},
			{Name: "viewer", Change: onCredential("main/sa-keyless-owner", func(c *roster.MachineCredential) { c.Permissions = "roles/viewer" })},
		}},
		{Name: "key_age", Values: []roster.Value{
			{Name: "15_days"},
			{Name: "100_days", Change: onCredential("main/sa-rotated", func(c *roster.MachineCredential) { c.CreatedDaysAgo = new(100) })},
		}},
		{Name: "key_expiry", Values: []roster.Value{
			{Name: "never"},
			{Name: "in_30_days", Change: onCredential("main/sa-rotated", func(c *roster.MachineCredential) {
				c.ExpiresInDays = new(30)
				c.Extra = withExtra(c.Extra, "key", "uploaded")
			})},
		}},
		{Name: "api_key_limit", Values: []roster.Value{
			{Name: "none"},
			{Name: "ip_range", Change: onCredential("main/key-open", func(c *roster.MachineCredential) { c.AllowedSources = []string{"203.0.113.0/24"} })},
		}},
	}
}

// simMatrixAlone lists, by axis=value, the differences a setting shows on
// its own.
var simMatrixAlone = map[string]simulate.Differences{}

func TestSimulatedMatrix(t *testing.T) {
	simHarness(t, simStanding).Matrix(t, simBase(t), simMatrixAxes(), simMatrixAlone, nil)
}

// simKey goes before a pointer of access-posture in the values a rule
// compares.
const simKey = "access-posture:"

// simRules are properties that hold on any tenant, whatever its right
// values are.
var simRules = []simulate.Rule{
	{
		Name:   "smaller pages leave every value as it was",
		Change: func(_ *roster.Roster, rng *rand.Rand) int { return 1 + rng.IntN(3) },
		Check:  func(before, after map[string]any) []string { return simulate.Unchanged(before, after, nil) },
	},
	{
		Name: "opening a firewall rule to any address never lowers the share open to SSH or RDP",
		Change: func(r *roster.Roster, rng *rand.Rand) int {
			onRule("main/allow-ssh-listed", "rule", func(n *roster.NetworkRule) { n.Sources, n.Access = []string{"0.0.0.0/0"}, "allow" })(r)
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.NeverLower(before, after,
				"/accounts/0/network/ssh_open_to_world_pct", "/accounts/0/network/rdp_open_to_world_pct",
				"/accounts/0/network/ssh_open_security_group_count", "/accounts/0/network/rdp_open_security_group_count")
		},
	},
	{
		Name: "enforcing public access prevention on a bucket never lowers the share blocked",
		Change: func(r *roster.Roster, rng *rand.Rand) int {
			var main []string
			for _, s := range r.Storage {
				if s.CloudAccount == "main" {
					main = append(main, s.Key)
				}
			}
			onStorage(main[rng.IntN(len(main))], func(s *roster.Storage) {
				s.AnonymousAccess = false
				s.Extra = withExtra(s.Extra, "public_access_prevention", "enforced")
			})(r)
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.NeverLower(before, after, "/accounts/0/storage/public_access_blocked_pct", "/accounts/0/storage/public_access_blocked_storage_resource_count")
		},
	},
	{
		Name: "listing the buckets, rules and credentials in another order changes no value",
		Change: func(r *roster.Roster, rng *rand.Rand) int {
			r.Storage = slices.Clone(r.Storage)
			slices.Reverse(r.Storage)
			r.SecurityGroups = slices.Clone(r.SecurityGroups)
			slices.Reverse(r.SecurityGroups)
			r.Cloud.Credentials = slices.Clone(r.Cloud.Credentials)
			slices.Reverse(r.Cloud.Credentials)
			return 0
		},
		Check: func(before, after map[string]any) []string { return simulate.Unchanged(before, after, nil) },
	},
	{
		Name: "an account holding a role on a single bucket never adds an admin",
		Change: func(r *roster.Roster, rng *rand.Rand) int {
			simulate.OnAccount("unassigned", func(a *roster.Account) {
				a.CloudAccess = map[string]roster.CloudGrant{"main": {PartialRoles: []string{"roles/storage.objectViewer"}}}
			})(r)
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.NeverHigher(before, after, simKey+"/admins/admin_count", simKey+"/scopes/0/admins/admin_count")
		},
	},
}

func TestSimulatedRules(t *testing.T) {
	simHarness(t, simStanding).Rules(t, simBase(t), simMatrixAxes(), simRules, 20, 20261207)
}
