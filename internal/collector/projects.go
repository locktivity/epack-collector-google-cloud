package collector

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// projectRead is what reading one configured project found. A project the
// service account may not read has readable false and err set. A project
// whose read failed for another reason has neither readable nor its
// values, and err set.
type projectRead struct {
	id       string
	number   string
	readable *bool
	err      error
	// ancestors are the folders and organization above the project,
	// nearest first. They are nil when ancestryErr is set.
	ancestors   []string
	ancestryErr error
}

// ok reports whether the project could be read.
func (r projectRead) ok() bool { return r.readable != nil && *r.readable }

// policyNames are the project and each resource above it, nearest first, as
// their IAM policies are read.
func (r projectRead) policyNames() []string {
	return append([]string{"projects/" + r.id}, r.ancestors...)
}

// readProjects reads each configured project and the folders and
// organization above it, in the order project_ids lists them.
func readProjects(ctx context.Context, client *googlecloud.Client, ids []string, limit int) []projectRead {
	reads := make([]projectRead, len(ids))
	inParallel(len(ids), limit, func(i int) { reads[i] = readProject(ctx, client, ids[i]) })
	return reads
}

func readProject(ctx context.Context, client *googlecloud.Client, id string) projectRead {
	read := projectRead{id: id}
	var project projectAnswer
	if err := client.Get(ctx, googlecloud.OpGetProject, googlecloud.ProjectURL(id), &project); err != nil {
		read.err = err
		if refused(err) {
			read.readable = new(false)
		}
		return read
	}
	read.readable = new(true)
	if project.ProjectID != "" {
		read.id = project.ProjectID
	}
	read.number = strings.TrimPrefix(project.Name, "projects/")
	read.ancestors, read.ancestryErr = readAncestry(ctx, client, read.id)
	return read
}

type projectAnswer struct {
	Name      string `json:"name"`
	ProjectID string `json:"projectId"`
}

func (a *projectAnswer) Validate() error {
	if number, ok := strings.CutPrefix(a.Name, "projects/"); !ok || number == "" {
		return errors.New("has no name of the form projects/<number>")
	}
	return nil
}

// refused reports whether Google refused the project read because the
// service account may not read it, which it says with the reason
// IAM_PERMISSION_DENIED. It gives the same answer for a project that does
// not exist, so as not to say which IDs are taken. A 403 for another
// reason, such as a token without the cloud-platform scope, says nothing
// about the project.
func refused(err error) bool {
	var apiErr *googlecloud.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden && apiErr.Reason == "IAM_PERMISSION_DENIED"
}

// readAncestry reads the project's ancestry and returns the resource names
// above the project, nearest first, such as folders/123 and
// organizations/456.
func readAncestry(ctx context.Context, client *googlecloud.Client, project string) ([]string, error) {
	var ancestry ancestryAnswer
	if err := client.Post(ctx, googlecloud.OpGetAncestry, googlecloud.AncestryURL(project), map[string]any{}, &ancestry); err != nil {
		return nil, err
	}
	above := make([]string, 0, len(ancestry.Ancestor)-1)
	for _, a := range ancestry.Ancestor[1:] {
		above = append(above, ancestorPlural[a.ResourceID.Type]+"/"+a.ResourceID.ID)
	}
	return above, nil
}

// ancestryAnswer lists the project itself first, and then each folder and
// the organization above it.
type ancestryAnswer struct {
	Ancestor []struct {
		ResourceID struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"resourceId"`
	} `json:"ancestor"`
}

var ancestorPlural = map[string]string{"folder": "folders", "organization": "organizations"}

func (a *ancestryAnswer) Validate() error {
	if len(a.Ancestor) == 0 || a.Ancestor[0].ResourceID.Type != "project" {
		return errors.New("does not list the project first")
	}
	for _, ancestor := range a.Ancestor[1:] {
		if ancestor.ResourceID.ID == "" {
			return errors.New("lists an ancestor with no ID")
		}
		if _, ok := ancestorPlural[ancestor.ResourceID.Type]; !ok {
			return fmt.Errorf("lists an ancestor of type %q", ancestor.ResourceID.Type)
		}
	}
	return nil
}

// readOrganization reads the organization the readable projects sit in.
// It is null when none of them sits in one, and left out with a gap when
// their ancestry could not be read or they sit in more than one.
func readOrganization(ctx context.Context, level componentsdk.Level, client *googlecloud.Client, gaps gapLog, reads []projectRead) (organization, error) {
	var orgs []string
	var ancestryErr error
	for _, r := range reads {
		if !r.ok() {
			continue
		}
		if r.ancestryErr != nil {
			if ancestryErr == nil {
				ancestryErr = r.ancestryErr
			}
			continue
		}
		if len(r.ancestors) > 0 {
			if top := r.ancestors[len(r.ancestors)-1]; strings.HasPrefix(top, "organizations/") && !slices.Contains(orgs, top) {
				orgs = append(orgs, top)
			}
		}
	}
	switch {
	case len(orgs) == 0 && ancestryErr != nil:
		gaps.notCollected(ancestryErr, "/organization")
		return organization{}, ancestryErr
	case len(orgs) == 0:
		return organization{set: true}, componentsdk.CodeError(componentsdk.CodeNotRead, errors.New("the projects sit in no organization, so no domain is the organization's"))
	case len(orgs) > 1:
		detail := fmt.Sprintf("the projects sit in %d organizations", len(orgs))
		gaps.notCollectedCode(componentsdk.CodeNotRead, detail, "/organization")
		return organization{}, componentsdk.CodeError(componentsdk.CodeNotRead, errors.New(detail))
	}

	org := &Organization{}
	if level.AtLeast(componentsdk.LevelAudit) {
		org.ID = strings.TrimPrefix(orgs[0], "organizations/")
	}
	var answer organizationAnswer
	if err := client.Get(ctx, googlecloud.OpGetOrganization, googlecloud.ResourceURL(orgs[0]), &answer); err != nil {
		gaps.notCollected(err, "/organization/domain")
		return organization{set: true, org: org}, err
	}
	org.Domain = answer.DisplayName
	return organization{set: true, org: org}, nil
}

// organizationAnswer's displayName is the organization's primary domain.
type organizationAnswer struct {
	DisplayName string `json:"displayName"`
}

func (a *organizationAnswer) Validate() error {
	if a.DisplayName == "" {
		return errors.New("has no displayName")
	}
	return nil
}
