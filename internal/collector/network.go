package collector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// The ports the network values judge: SSH and RDP over TCP.
const (
	sshPort = 22
	rdpPort = 3389
)

// protocolPorts is one protocol and its ports in a firewall rule or a
// network firewall policy rule. No ports means every port.
type protocolPorts struct {
	protocol string
	ports    []string
}

// nonTCP are the protocol names Compute Engine accepts besides tcp and all.
var nonTCP = []string{"udp", "icmp", "esp", "ah", "sctp", "ipip"}

// letsIn reports whether the entries let a TCP connection to port in. An
// entry for every protocol, or for TCP with no ports, lets every port in. A
// protocol name or port form the collector does not know is taken both
// ways.
func letsIn(entries []protocolPorts, port int) (bool, error) {
	for _, e := range entries {
		protocol := strings.ToLower(e.protocol)
		switch {
		case protocol == "all":
			return true, nil
		case protocol == "tcp" || protocol == "6":
			if len(e.ports) == 0 {
				return true, nil
			}
			for _, p := range e.ports {
				lo, hi, ok := portRange(p)
				if !ok {
					return false, googlecloud.Unreadable{Problem: fmt.Sprintf("holds a port %q the collector can't read", p)}
				}
				if lo <= port && port <= hi {
					return true, nil
				}
			}
		case slices.Contains(nonTCP, protocol):
		default:
			if n, err := strconv.Atoi(protocol); err != nil || n < 0 || n > 255 {
				return false, googlecloud.Unreadable{Problem: fmt.Sprintf("holds a protocol %q the collector doesn't know", e.protocol)}
			}
		}
	}
	return false, nil
}

// portRange reads a port, such as 22, or a range, such as 20-25.
func portRange(p string) (int, int, bool) {
	loText, hiText, isRange := strings.Cut(p, "-")
	lo, err := strconv.Atoi(loText)
	if err != nil {
		return 0, 0, false
	}
	hi := lo
	if isRange {
		if hi, err = strconv.Atoi(hiText); err != nil {
			return 0, 0, false
		}
	}
	return lo, hi, lo <= hi
}

// fromAnywhere reports whether the ranges hold one of prefix length 0, such
// as 0.0.0.0/0 or ::/0, which every address matches.
func fromAnywhere(ranges []string) (bool, error) {
	for _, r := range ranges {
		prefix, err := netip.ParsePrefix(r)
		if err != nil {
			return false, googlecloud.Unreadable{Problem: fmt.Sprintf("holds a source range %q that is not a CIDR range", r)}
		}
		if prefix.Bits() == 0 {
			return true, nil
		}
	}
	return false, nil
}

// firewallAnswer is one VPC firewall rule.
type firewallAnswer struct {
	Name                  string   `json:"name"`
	Network               string   `json:"network"`
	Direction             string   `json:"direction"`
	Priority              *int     `json:"priority"`
	Disabled              *bool    `json:"disabled"`
	SourceRanges          []string `json:"sourceRanges"`
	SourceTags            []string `json:"sourceTags"`
	SourceServiceAccounts []string `json:"sourceServiceAccounts"`
	Allowed               []struct {
		IPProtocol string   `json:"IPProtocol"`
		Ports      []string `json:"ports"`
	} `json:"allowed"`
	Denied []struct {
		IPProtocol string   `json:"IPProtocol"`
		Ports      []string `json:"ports"`
	} `json:"denied"`
}

// FirewallRule's open values are set only for a security group: an enabled
// ingress rule. A rule is judged on its own, so a deny rule opens nothing
// and closes nothing.
func firewallRule(a firewallAnswer) (FirewallRule, error) {
	switch {
	case a.Name == "" || a.Direction == "" || a.Priority == nil || a.Disabled == nil:
		return FirewallRule{}, errors.New("holds a firewall rule with no name, direction, priority or disabled value")
	case (len(a.Allowed) == 0) == (len(a.Denied) == 0):
		return FirewallRule{}, errors.New("holds a firewall rule that does not either allow or deny")
	}
	action, entries := "allow", make([]protocolPorts, 0, len(a.Allowed)+len(a.Denied))
	for _, e := range a.Allowed {
		entries = append(entries, protocolPorts{e.IPProtocol, e.Ports})
	}
	if len(a.Denied) > 0 {
		action = "deny"
		for _, e := range a.Denied {
			entries = append(entries, protocolPorts{e.IPProtocol, e.Ports})
		}
	}
	ports := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.protocol == "" {
			return FirewallRule{}, errors.New("holds a firewall rule entry with no protocol")
		}
		if len(e.ports) == 0 {
			ports = append(ports, strings.ToLower(e.protocol))
		}
		for _, p := range e.ports {
			ports = append(ports, strings.ToLower(e.protocol)+":"+p)
		}
	}
	rule := FirewallRule{
		Name:      a.Name,
		Network:   path.Base(a.Network),
		Direction: strings.ToLower(a.Direction),
		Action:    action,
		Priority:  *a.Priority,
		Disabled:  *a.Disabled,
		Ports:     ports,
	}
	if a.Direction != "INGRESS" || *a.Disabled {
		return rule, nil
	}
	if len(a.SourceRanges) == 0 && len(a.SourceTags) == 0 && len(a.SourceServiceAccounts) == 0 {
		return FirewallRule{}, googlecloud.Unreadable{Problem: "holds an ingress rule with no source"}
	}
	world, err := fromAnywhere(a.SourceRanges)
	if err != nil {
		return FirewallRule{}, err
	}
	rule.WorldSource = &world
	ssh, rdp := false, false
	if world && action == "allow" {
		if ssh, err = letsIn(entries, sshPort); err != nil {
			return FirewallRule{}, err
		}
		if rdp, err = letsIn(entries, rdpPort); err != nil {
			return FirewallRule{}, err
		}
	}
	rule.SSHOpen, rule.RDPOpen = &ssh, &rdp
	return rule, nil
}

// policyAnswer is one global or regional network firewall policy.
type policyAnswer struct {
	Name         string `json:"name"`
	Associations []struct {
		AttachmentTarget string `json:"attachmentTarget"`
	} `json:"associations"`
	Rules []policyRuleAnswer `json:"rules"`
}

type policyRuleAnswer struct {
	Priority  *int   `json:"priority"`
	Action    string `json:"action"`
	Direction string `json:"direction"`
	Disabled  bool   `json:"disabled"`
	Match     *struct {
		SrcIPRanges   []string `json:"srcIpRanges"`
		Layer4Configs []struct {
			IPProtocol string   `json:"ipProtocol"`
			Ports      []string `json:"ports"`
		} `json:"layer4Configs"`
		SrcSecureTags          []json.RawMessage `json:"srcSecureTags"`
		SrcAddressGroups       []json.RawMessage `json:"srcAddressGroups"`
		SrcFqdns               []json.RawMessage `json:"srcFqdns"`
		SrcRegionCodes         []json.RawMessage `json:"srcRegionCodes"`
		SrcThreatIntelligences []json.RawMessage `json:"srcThreatIntelligences"`
		SrcNetworks            []json.RawMessage `json:"srcNetworks"`
	} `json:"match"`
	TargetSecureTags      []json.RawMessage `json:"targetSecureTags"`
	TargetServiceAccounts []json.RawMessage `json:"targetServiceAccounts"`
}

// firewallPolicy judges a network firewall policy on its own rules, in
// priority order. A policy attached to no network filters nothing, so it is
// not a security group.
func firewallPolicy(a policyAnswer, scope string) (FirewallPolicy, error) {
	switch {
	case a.Name == "":
		return FirewallPolicy{}, errors.New("holds a firewall policy with no name")
	case len(a.Rules) == 0:
		return FirewallPolicy{}, errors.New("holds a firewall policy with no rules, though Google adds four to every one")
	}
	for _, s := range a.Associations {
		if s.AttachmentTarget == "" {
			return FirewallPolicy{}, errors.New("holds a policy association with no attachmentTarget")
		}
	}
	for _, r := range a.Rules {
		if r.Priority == nil || r.Action == "" || r.Direction == "" || r.Match == nil || len(r.Match.Layer4Configs) == 0 {
			return FirewallPolicy{}, errors.New("holds a policy rule with no priority, action, direction or layer 4 match")
		}
	}
	attached := len(a.Associations) > 0
	p := FirewallPolicy{Name: a.Name, Scope: scope, RuleCount: len(a.Rules), Attached: attached}
	if !attached {
		return p, nil
	}
	ssh, err := policyLetsIn(a.Rules, sshPort)
	if err != nil {
		return FirewallPolicy{}, err
	}
	rdp, err := policyLetsIn(a.Rules, rdpPort)
	if err != nil {
		return FirewallPolicy{}, err
	}
	p.SSHOpen, p.RDPOpen = &ssh, &rdp
	return p, nil
}

// policyLetsIn walks the policy's enabled ingress rules from the lowest
// priority number, and reports whether the first one that decides a TCP
// connection to port from any address allows it. goto_next hands the
// connection on without deciding (spec question 13). A deny that applies
// only to some targets does not close the port for the rest, and an allow
// that applies to some opens it for them. A source of another kind beside
// an any-address range, and an action the collector doesn't know, are
// taken both ways.
func policyLetsIn(rules []policyRuleAnswer, port int) (bool, error) {
	ordered := slices.Clone(rules)
	slices.SortStableFunc(ordered, func(a, b policyRuleAnswer) int { return cmp.Compare(*a.Priority, *b.Priority) })
	for _, r := range ordered {
		if r.Direction != "INGRESS" || r.Disabled {
			continue
		}
		entries := make([]protocolPorts, len(r.Match.Layer4Configs))
		for i, c := range r.Match.Layer4Configs {
			entries[i] = protocolPorts{c.IPProtocol, c.Ports}
		}
		matches, err := letsIn(entries, port)
		if err != nil {
			return false, err
		}
		if !matches {
			continue
		}
		m := r.Match
		others := len(m.SrcSecureTags) + len(m.SrcAddressGroups) + len(m.SrcFqdns) + len(m.SrcRegionCodes) + len(m.SrcThreatIntelligences) + len(m.SrcNetworks)
		if len(m.SrcIPRanges) == 0 && others == 0 {
			return false, googlecloud.Unreadable{Problem: "holds an ingress policy rule with no source"}
		}
		world, err := fromAnywhere(m.SrcIPRanges)
		if err != nil {
			return false, err
		}
		if !world {
			continue
		}
		if others > 0 {
			return false, googlecloud.Unreadable{Problem: "holds a policy rule that matches any address alongside another kind of source"}
		}
		targeted := len(r.TargetSecureTags)+len(r.TargetServiceAccounts) > 0
		switch r.Action {
		case "allow":
			return true, nil
		case "deny":
			if !targeted {
				return false, nil
			}
		case "goto_next":
		default:
			return false, googlecloud.Unreadable{Problem: fmt.Sprintf("holds a policy rule action %q the collector doesn't know", r.Action)}
		}
	}
	return false, nil
}

// networkRead is what reading one project's firewalls found. off is true
// when Compute Engine is turned off for the project, which then has no
// network to filter.
type networkRead struct {
	off      bool
	err      error
	rules    []FirewallRule
	policies []FirewallPolicy
	// compute is whether Compute Engine is on, known once the firewall
	// rule list answers.
	compute judgment
}

// readNetwork reads the project's VPC firewall rules, and its global and
// regional network firewall policies in one aggregated list. Compute Engine answers
// SERVICE_DISABLED where it is turned off, even on a project the collector
// can't read, so the answer counts as no network only for a project whose
// own read succeeded (spec question 3).
func readNetwork(ctx context.Context, client *googlecloud.Client, project string) networkRead {
	var out networkRead
	out.err = client.List(ctx, googlecloud.OpListFirewalls, googlecloud.FirewallsURL(project), "items", func(raw json.RawMessage) error {
		var a firewallAnswer
		if err := json.Unmarshal(raw, &a); err != nil {
			return errors.New("holds a firewall rule that is not an object")
		}
		rule, err := firewallRule(a)
		if err != nil {
			return err
		}
		out.rules = append(out.rules, rule)
		return nil
	})
	if googlecloud.ServiceDisabled(out.err) {
		return networkRead{off: true, compute: known(false)}
	}
	if out.err != nil {
		out.compute = judgment{err: out.err}
		return out
	}
	out.compute = known(true)
	out.err = client.Pages(ctx, googlecloud.OpListAllFirewallPolicies, googlecloud.AllFirewallPoliciesURL(project), func(page map[string]json.RawMessage) error {
		var body struct {
			Items map[string]struct {
				FirewallPolicies []json.RawMessage `json:"firewallPolicies"`
				Warning          *struct {
					Code string `json:"code"`
				} `json:"warning"`
			} `json:"items"`
			Unreachables []string `json:"unreachables"`
		}
		raw, _ := json.Marshal(page)
		if err := json.Unmarshal(raw, &body); err != nil {
			return errors.New("holds items that are not scopes")
		}
		if len(body.Unreachables) > 0 {
			return googlecloud.Unreadable{Problem: fmt.Sprintf("names %d scopes Google could not reach", len(body.Unreachables))}
		}
		for _, scope := range slices.Sorted(maps.Keys(body.Items)) {
			entry := body.Items[scope]
			if entry.Warning != nil && entry.Warning.Code != "NO_RESULTS_ON_PAGE" {
				return googlecloud.Unreadable{Problem: fmt.Sprintf("warns %s for a scope", entry.Warning.Code)}
			}
			name := strings.TrimPrefix(scope, "regions/")
			for _, rawPolicy := range entry.FirewallPolicies {
				var a policyAnswer
				if err := json.Unmarshal(rawPolicy, &a); err != nil {
					return errors.New("holds a firewall policy that is not an object")
				}
				p, err := firewallPolicy(a, name)
				if err != nil {
					return err
				}
				out.policies = append(out.policies, p)
			}
		}
		return nil
	})
	return out
}

// projectNetwork writes the project's network block from what readNetwork
// found. i is the project's place in project_ids.
func projectNetwork(level componentsdk.Level, gaps gapLog, i int, n networkRead) *ProjectNetwork {
	audit := level.AtLeast(componentsdk.LevelAudit)
	at := func(field string) string { return rowPointer("/projects", i, "network/"+field) }
	out := &ProjectNetwork{ComputeEnabled: n.compute.value}
	if n.compute.value == nil {
		gaps.notCollected(n.compute.err, at("compute_enabled"))
	}
	if n.err != nil {
		for _, field := range []string{"security_groups_present", "ssh_open_to_world_pct", "rdp_open_to_world_pct"} {
			gaps.notCollected(n.err, at(field))
		}
		if audit {
			for _, field := range []string{"security_group_count", "ssh_open_security_group_count", "rdp_open_security_group_count", "firewall_rules", "firewall_policies"} {
				gaps.notCollected(n.err, at(field))
			}
		}
		return out
	}
	var groups, ssh, rdp int
	for _, r := range n.rules {
		if r.SSHOpen == nil {
			continue
		}
		groups++
		ssh += btoi(*r.SSHOpen)
		rdp += btoi(*r.RDPOpen)
	}
	for _, p := range n.policies {
		if !p.Attached {
			continue
		}
		groups++
		ssh += btoi(*p.SSHOpen)
		rdp += btoi(*p.RDPOpen)
	}
	out.SecurityGroupsPresent = new(groups > 0)
	out.SSHOpenToWorldPct = percentUp(ssh, groups)
	out.RDPOpenToWorldPct = percentUp(rdp, groups)
	if audit {
		out.SecurityGroupCount, out.SSHOpenSecurityGroupCount, out.RDPOpenSecurityGroupCount = new(groups), new(ssh), new(rdp)
		out.FirewallRules = append([]FirewallRule{}, n.rules...)
		out.FirewallPolicies = append([]FirewallPolicy{}, n.policies...)
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// percentUp is matched as a share of total, rounded up, so any open
// security group shows, and null when total is zero.
func percentUp(matched, total int) pct {
	if total == 0 {
		return pct{Read: true}
	}
	return pct{Read: true, Value: new((100*matched + total - 1) / total)}
}
