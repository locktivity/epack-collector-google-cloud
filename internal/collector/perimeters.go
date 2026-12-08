package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// perimeterAnswer is one VPC Service Controls perimeter. status is its
// enforced configuration, and spec its dry-run one, which Google returns
// when useExplicitDryRunSpec is true.
type perimeterAnswer struct {
	Name                  string           `json:"name"`
	PerimeterType         string           `json:"perimeterType"`
	Status                *perimeterConfig `json:"status"`
	Spec                  *perimeterConfig `json:"spec"`
	UseExplicitDryRunSpec bool             `json:"useExplicitDryRunSpec"`
}

type perimeterConfig struct {
	Resources          []string `json:"resources"`
	RestrictedServices []string `json:"restrictedServices"`
}

// perimeters reads the perimeters of each organization once, from every
// access policy the organization holds.
type perimeters struct {
	client *googlecloud.Client
	read   onceCache[[]perimeterAnswer]
}

func newPerimeters(client *googlecloud.Client) *perimeters {
	return &perimeters{client: client}
}

func (p *perimeters) of(ctx context.Context, org string) ([]perimeterAnswer, error) {
	return p.read.get(org, func() ([]perimeterAnswer, error) { return p.list(ctx, strings.TrimPrefix(org, "organizations/")) })
}

func (p *perimeters) list(ctx context.Context, orgID string) ([]perimeterAnswer, error) {
	var policies []string
	err := p.client.List(ctx, googlecloud.OpListAccessPolicies, googlecloud.AccessPoliciesURL(orgID), "accessPolicies", func(raw json.RawMessage) error {
		var policy struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &policy) != nil || policy.Name == "" {
			return errors.New("holds an access policy with no name")
		}
		policies = append(policies, policy.Name)
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out []perimeterAnswer
	for _, policy := range policies {
		err := p.client.List(ctx, googlecloud.OpListServicePerimeters, googlecloud.ServicePerimetersURL(policy), "servicePerimeters", func(raw json.RawMessage) error {
			var perimeter perimeterAnswer
			if json.Unmarshal(raw, &perimeter) != nil || perimeter.Name == "" {
				return errors.New("holds a perimeter with no name")
			}
			if perimeter.UseExplicitDryRunSpec && perimeter.Spec == nil {
				return errors.New("holds a perimeter with useExplicitDryRunSpec and no spec")
			}
			out = append(out, perimeter)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// projectPerimeters returns a row for each perimeter configuration that
// lists the project, and whether an enforced one restricts Cloud Storage.
// A bridge perimeter only lets its projects reach each other, so it
// restricts nothing.
func projectPerimeters(all []perimeterAnswer, number string) ([]Perimeter, *bool, error) {
	rows := []Perimeter{}
	restricts, unknown := false, error(nil)
	resource := "projects/" + number
	for _, p := range all {
		if p.PerimeterType == "PERIMETER_TYPE_BRIDGE" {
			continue
		}
		for _, c := range []struct {
			mode   string
			config *perimeterConfig
		}{{"enforced", p.Status}, {"dry_run", p.Spec}} {
			if c.config == nil || !slices.Contains(c.config.Resources, resource) {
				continue
			}
			value, err := restrictsStorage(c.config.RestrictedServices)
			rows = append(rows, Perimeter{Name: p.Name, Mode: c.mode, RestrictsStorage: value})
			if c.mode != "enforced" {
				continue
			}
			switch {
			case value == nil && unknown == nil:
				unknown = err
			case value != nil && *value:
				restricts = true
			}
		}
	}
	if !restricts && unknown != nil {
		return rows, nil, unknown
	}
	return rows, &restricts, nil
}

// restrictsStorage reports whether a perimeter that restricts services
// restricts Cloud Storage. An entry that names no API, such as an alias,
// may cover it, so a list without storage.googleapis.com that holds one is
// taken both ways.
func restrictsStorage(services []string) (*bool, error) {
	if slices.Contains(services, "storage.googleapis.com") {
		return new(true), nil
	}
	for _, s := range services {
		if !strings.HasSuffix(s, ".googleapis.com") {
			return nil, componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("a perimeter restricts %q, which may or may not cover Cloud Storage", s))
		}
	}
	return new(false), nil
}

// organizationOf returns the organization the project sits in, or "" for
// none.
func organizationOf(project projectRead) string {
	if n := len(project.ancestors); n > 0 && strings.HasPrefix(project.ancestors[n-1], "organizations/") {
		return project.ancestors[n-1]
	}
	return ""
}
