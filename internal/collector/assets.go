package collector

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// assetBinding is one binding of an IAM policy Cloud Asset Inventory holds.
type assetBinding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

// assets reads each project's asset search once, for the storage and the
// member values alike.
type assets struct {
	client *googlecloud.Client
	read   onceCache[map[string][]assetBinding]
}

func newAssets(client *googlecloud.Client) *assets {
	return &assets{client: client}
}

func (a *assets) of(ctx context.Context, project string) (map[string][]assetBinding, error) {
	return a.read.get(project, func() (map[string][]assetBinding, error) { return searchPolicies(ctx, a.client, project) })
}

// searchPolicies reads the IAM policies Cloud Asset Inventory holds for the
// project and the resources in it, keyed by full resource name, such as
// //storage.googleapis.com/<bucket>. Every project has an IAM policy of its
// own, so a search that leaves it out is not the project's.
func searchPolicies(ctx context.Context, client *googlecloud.Client, project string) (map[string][]assetBinding, error) {
	out := map[string][]assetBinding{}
	each := func(raw json.RawMessage) error {
		var result struct {
			Resource string `json:"resource"`
			Policy   *struct {
				Bindings []assetBinding `json:"bindings"`
			} `json:"policy"`
		}
		if json.Unmarshal(raw, &result) != nil || result.Resource == "" || result.Policy == nil {
			return errors.New("holds a result with no resource or no policy")
		}
		for _, b := range result.Policy.Bindings {
			if b.Role == "" || len(b.Members) == 0 {
				return errors.New("holds a binding with no role or no members")
			}
		}
		out[result.Resource] = append(out[result.Resource], result.Policy.Bindings...)
		return nil
	}
	self := "//cloudresourcemanager.googleapis.com/projects/" + project
	hasSelf := func() error {
		if _, ok := out[self]; !ok {
			return errors.New("does not hold the project's own policy")
		}
		return nil
	}
	if err := client.ListChecked(ctx, googlecloud.OpSearchIAMPolicies, googlecloud.SearchIAMPoliciesURL(project), "results", each, hasSelf); err != nil {
		return nil, err
	}
	return out, nil
}
