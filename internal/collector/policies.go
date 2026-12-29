package collector

import (
	"context"
	"errors"
	"strings"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// iamPolicy is a project's, folder's or organization's IAM policy, at
// version 3 so conditional bindings come back as written.
type iamPolicy struct {
	Etag         string        `json:"etag"`
	Bindings     []iamBinding  `json:"bindings"`
	AuditConfigs []auditConfig `json:"auditConfigs"`
}

// iamBinding grants role to members. A binding with a condition grants it
// only while the condition holds, which the collector does not evaluate.
type iamBinding struct {
	Role      string        `json:"role"`
	Members   []string      `json:"members"`
	Condition *iamCondition `json:"condition"`
}

// iamCondition limits a binding, such as to a date or a resource name.
type iamCondition struct {
	Expression string `json:"expression"`
}

func (b iamBinding) validate() error {
	if b.Role == "" || len(b.Members) == 0 {
		return errors.New("holds a binding with no role or no members")
	}
	if b.Condition != nil && b.Condition.Expression == "" {
		return errors.New("holds a binding whose condition has no expression")
	}
	return nil
}

// auditConfig turns on Data Access audit logs for one service, or for
// every service when Service is allServices.
type auditConfig struct {
	Service         string `json:"service"`
	AuditLogConfigs []struct {
		LogType         string   `json:"logType"`
		ExemptedMembers []string `json:"exemptedMembers"`
	} `json:"auditLogConfigs"`
}

// Validate checks the policy is one: every IAM policy carries an etag,
// which a change to it must send back.
func (p *iamPolicy) Validate() error {
	if p.Etag == "" {
		return errors.New("has no etag")
	}
	for _, b := range p.Bindings {
		if err := b.validate(); err != nil {
			return err
		}
	}
	for _, c := range p.AuditConfigs {
		if c.Service == "" {
			return errors.New("holds an audit config with no service")
		}
		// An audit config exists to turn on log types for its service, so
		// one with none is not one Google wrote.
		if len(c.AuditLogConfigs) == 0 {
			return errors.New("holds an audit config with no audit log configs")
		}
		for _, l := range c.AuditLogConfigs {
			if l.LogType == "" {
				return errors.New("holds an audit log config with no logType")
			}
		}
	}
	return nil
}

// policies reads IAM policies, each resource's once however many projects
// sit under it.
type policies struct {
	client *googlecloud.Client
	read   onceCache[*iamPolicy]
}

func newPolicies(client *googlecloud.Client) *policies {
	return &policies{client: client}
}

// get returns the IAM policy of name, such as projects/p, folders/123 or
// organizations/456.
func (p *policies) get(ctx context.Context, name string) (*iamPolicy, error) {
	return p.read.get(name, func() (*iamPolicy, error) { return p.load(ctx, name) })
}

func (p *policies) load(ctx context.Context, name string) (*iamPolicy, error) {
	op := googlecloud.OpGetProjectIAMPolicy
	switch {
	case strings.HasPrefix(name, "folders/"):
		op = googlecloud.OpGetFolderIAMPolicy
	case strings.HasPrefix(name, "organizations/"):
		op = googlecloud.OpGetOrganizationIAMPolicy
	}
	policy := &iamPolicy{}
	if err := p.client.Post(ctx, op, googlecloud.IAMPolicyURL(name), googlecloud.IAMPolicyRequest, policy); err != nil {
		return nil, err
	}
	return policy, nil
}

// hierarchy returns the IAM policies of the project and each resource above
// it, nearest first, or the first error reading one.
func (p *policies) hierarchy(ctx context.Context, project projectRead) ([]*iamPolicy, error) {
	if project.ancestryErr != nil {
		return nil, project.ancestryErr
	}
	names := project.policyNames()
	out := make([]*iamPolicy, 0, len(names))
	for _, name := range names {
		policy, err := p.get(ctx, name)
		if err != nil {
			return nil, err
		}
		out = append(out, policy)
	}
	return out, nil
}
