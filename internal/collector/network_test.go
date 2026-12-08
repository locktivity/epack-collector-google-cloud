package collector

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

func TestLetsIn(t *testing.T) {
	cases := map[string]struct {
		entries []protocolPorts
		port    int
		want    bool
		unknown bool
	}{
		"tcp port":              {[]protocolPorts{{"tcp", []string{"22"}}}, 22, true, false},
		"tcp other port":        {[]protocolPorts{{"tcp", []string{"80"}}}, 22, false, false},
		"tcp range":             {[]protocolPorts{{"tcp", []string{"20-25"}}}, 22, true, false},
		"tcp every port":        {[]protocolPorts{{"tcp", nil}}, 3389, true, false},
		"tcp by number":         {[]protocolPorts{{"6", []string{"3389"}}}, 3389, true, false},
		"every protocol":        {[]protocolPorts{{"all", nil}}, 22, true, false},
		"udp":                   {[]protocolPorts{{"udp", []string{"22"}}}, 22, false, false},
		"another protocol":      {[]protocolPorts{{"17", nil}}, 22, false, false},
		"unknown protocol":      {[]protocolPorts{{"quic", nil}}, 22, false, true},
		"unreadable port":       {[]protocolPorts{{"tcp", []string{"ssh"}}}, 22, false, true},
		"backwards range":       {[]protocolPorts{{"tcp", []string{"25-20"}}}, 22, false, true},
		"udp then tcp":          {[]protocolPorts{{"udp", nil}, {"TCP", []string{"22"}}}, 22, true, false},
		"protocol out of range": {[]protocolPorts{{"300", nil}}, 22, false, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := letsIn(tc.entries, tc.port)
			if unknown := errors.As(err, new(googlecloud.Unreadable)); unknown != tc.unknown {
				t.Fatalf("error %v, want unknown %v", err, tc.unknown)
			}
			if got != tc.want {
				t.Errorf("letsIn = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPolicyLetsIn(t *testing.T) {
	const anyTCP22 = `"match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}]}`
	cases := map[string]struct {
		rules   string
		want    bool
		unknown bool
	}{
		"allow": {`[{"priority": 10, "action": "allow", "direction": "INGRESS", ` + anyTCP22 + `}]`, true, false},
		"deny first": {`[
			{"priority": 20, "action": "allow", "direction": "INGRESS", ` + anyTCP22 + `},
			{"priority": 10, "action": "deny", "direction": "INGRESS", ` + anyTCP22 + `}]`, false, false},
		"targeted deny first": {`[
			{"priority": 10, "action": "deny", "direction": "INGRESS", "targetServiceAccounts": ["a@example.com"], ` + anyTCP22 + `},
			{"priority": 20, "action": "allow", "direction": "INGRESS", ` + anyTCP22 + `}]`, true, false},
		"disabled deny first": {`[
			{"priority": 10, "action": "deny", "direction": "INGRESS", "disabled": true, ` + anyTCP22 + `},
			{"priority": 20, "action": "allow", "direction": "INGRESS", ` + anyTCP22 + `}]`, true, false},
		"goto_next decides nothing": {`[{"priority": 10, "action": "goto_next", "direction": "INGRESS", ` + anyTCP22 + `}]`, false, false},
		"listed range": {`[{"priority": 10, "action": "allow", "direction": "INGRESS",
			"match": {"srcIpRanges": ["203.0.113.0/24"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}]}}]`, false, false},
		"egress": {`[{"priority": 10, "action": "allow", "direction": "EGRESS", ` + anyTCP22 + `}]`, false, false},
		"another source kind": {`[{"priority": 10, "action": "allow", "direction": "INGRESS",
			"match": {"srcIpRanges": ["0.0.0.0/0"], "srcRegionCodes": ["US"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}]}}]`, false, true},
		"unknown action": {`[{"priority": 10, "action": "apply_security_profile_group", "direction": "INGRESS", ` + anyTCP22 + `}]`, false, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var rules []policyRuleAnswer
			if err := json.Unmarshal([]byte(tc.rules), &rules); err != nil {
				t.Fatal(err)
			}
			got, err := policyLetsIn(rules, sshPort)
			if unknown := errors.As(err, new(googlecloud.Unreadable)); unknown != tc.unknown {
				t.Fatalf("error %v, want unknown %v", err, tc.unknown)
			}
			if got != tc.want {
				t.Errorf("policyLetsIn = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFirewallRule(t *testing.T) {
	cases := map[string]struct {
		rule     string
		ssh, rdp *bool
		unknown  bool
	}{
		"world allow": {`{"name": "r", "direction": "INGRESS", "priority": 1000, "disabled": false, "sourceRanges": ["::/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}]}`, new(false), new(true), false},
		"world deny":  {`{"name": "r", "direction": "INGRESS", "priority": 100, "disabled": false, "sourceRanges": ["0.0.0.0/0"], "denied": [{"IPProtocol": "tcp", "ports": ["22"]}]}`, new(false), new(false), false},
		"tags only":   {`{"name": "r", "direction": "INGRESS", "priority": 1000, "disabled": false, "sourceTags": ["bastion"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}`, new(false), new(false), false},
		"disabled":    {`{"name": "r", "direction": "INGRESS", "priority": 1000, "disabled": true, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]}`, nil, nil, false},
		"egress":      {`{"name": "r", "direction": "EGRESS", "priority": 1000, "disabled": false, "destinationRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]}`, nil, nil, false},
		"no source":   {`{"name": "r", "direction": "INGRESS", "priority": 1000, "disabled": false, "allowed": [{"IPProtocol": "all"}]}`, nil, nil, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var a firewallAnswer
			if err := json.Unmarshal([]byte(tc.rule), &a); err != nil {
				t.Fatal(err)
			}
			got, err := firewallRule(a)
			if unknown := errors.As(err, new(googlecloud.Unreadable)); unknown != tc.unknown {
				t.Fatalf("error %v, want unknown %v", err, tc.unknown)
			}
			if err != nil {
				return
			}
			if !samePtr(got.SSHOpen, tc.ssh) || !samePtr(got.RDPOpen, tc.rdp) {
				t.Errorf("ssh %v rdp %v, want %v %v", show(got.SSHOpen), show(got.RDPOpen), show(tc.ssh), show(tc.rdp))
			}
		})
	}
}

func samePtr(a, b *bool) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func show(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}
