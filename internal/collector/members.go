package collector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// A principal in a binding is one of these kinds.
const (
	principalPerson  = "person"
	principalGroup   = "group"
	principalSkip    = "skip"
	principalUnknown = "unknown"
)

// classify reads a binding member. A user: principal is a person. A group:
// principal's members are read from Cloud Identity. A service account or a
// workload identity is a credential, and the project convenience values,
// allUsers and allAuthenticatedUsers, and deleted principals are not
// people, so none of those is a member. A domain: principal, a workforce
// identity pool principal (spec question 1), and a kind the collector does
// not know name people it cannot list, so they are taken both ways.
func classify(member string) (string, string) {
	kind, rest, _ := strings.Cut(member, ":")
	switch kind {
	case "user":
		return principalPerson, strings.ToLower(rest)
	case "group":
		return principalGroup, strings.ToLower(rest)
	case "serviceAccount", "projectOwner", "projectEditor", "projectViewer", "deleted":
		return principalSkip, ""
	case "allUsers", "allAuthenticatedUsers":
		return principalSkip, ""
	case "principal", "principalSet":
		if strings.Contains(rest, "/workloadIdentityPools/") {
			return principalSkip, ""
		}
	}
	return principalUnknown, member
}

// unknownPrincipal is the error for a principal whose people the collector
// cannot list.
func unknownPrincipal(member string) error {
	kind, _, _ := strings.Cut(member, ":")
	if strings.Contains(member, "/workforcePools/") {
		kind = "a workforce identity pool principal"
	} else {
		kind = fmt.Sprintf("a %s principal", kind)
	}
	return componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("a policy grants a role to %s, whose people the collector can't list", kind))
}

// groups reads each group's people once, through Cloud Identity, which the
// collector's service account reads with the Groups Reader admin role.
type groups struct {
	client *googlecloud.Client
	read   onceCache[groupRead]
}

type groupRead struct {
	people   []string
	accounts []string
	err      error
}

func newGroups(client *googlecloud.Client) *groups {
	return &groups{client: client}
}

// groupsReaderFix is the advice on a group read Google refused.
const groupsReaderFix = "Assign the Groups Reader admin role to the collector's service account in the Google Admin console, so it can list the people who hold a role through a group."

// people returns the people in the group with the email, nested groups'
// included. Service accounts in it are credentials, not people.
func (g *groups) people(ctx context.Context, email string) ([]string, error) {
	r := g.get(ctx, email)
	return r.people, r.err
}

// serviceAccounts returns the service accounts in the group with the email,
// nested groups' included.
func (g *groups) serviceAccounts(ctx context.Context, email string) ([]string, error) {
	r := g.get(ctx, email)
	return r.accounts, r.err
}

func (g *groups) get(ctx context.Context, email string) groupRead {
	r, _ := g.read.get(email, func() (groupRead, error) {
		r := g.list(ctx, email)
		if r.err != nil {
			r.err = groupError{r.err}
		}
		return r, nil
	})
	return r
}

// groupError marks an error from reading a group's people, whose advice
// names Groups Reader.
type groupError struct{ err error }

func (e groupError) Error() string { return e.err.Error() }
func (e groupError) Unwrap() error { return e.err }

func (g *groups) list(ctx context.Context, email string) groupRead {
	var group groupAnswer
	if err := g.client.Get(ctx, googlecloud.OpLookupGroup, googlecloud.LookupGroupURL(email), &group); err != nil {
		return groupRead{err: err}
	}
	var people, accounts []string
	err := g.client.List(ctx, googlecloud.OpSearchMemberships, googlecloud.MembershipsURL(group.Name), "memberships", func(raw json.RawMessage) error {
		var m struct {
			Member             string `json:"member"`
			PreferredMemberKey []struct {
				ID string `json:"id"`
			} `json:"preferredMemberKey"`
		}
		if json.Unmarshal(raw, &m) != nil || m.Member == "" || len(m.PreferredMemberKey) == 0 || m.PreferredMemberKey[0].ID == "" {
			return errors.New("holds a membership with no member or no preferredMemberKey")
		}
		id := strings.ToLower(m.PreferredMemberKey[0].ID)
		switch {
		case strings.HasSuffix(id, ".gserviceaccount.com"):
			accounts = append(accounts, id)
		case strings.HasPrefix(m.Member, "users/"):
			people = append(people, id)
		}
		return nil
	})
	return groupRead{people: people, accounts: accounts, err: err}
}

type groupAnswer struct {
	Name string `json:"name"`
}

func (a *groupAnswer) Validate() error {
	if a.Name == "" {
		return errors.New("has no group name")
	}
	return nil
}

// adminPermissions are the permissions that let a role holder change who
// holds roles on a project, a folder or the organization.
var adminPermissions = []string{
	"resourcemanager.projects.setIamPolicy",
	"resourcemanager.folders.setIamPolicy",
	"resourcemanager.organizations.setIamPolicy",
}

// roles reads each role's permissions once, to tell whether it makes its
// holder an admin. Owner and Editor make an admin by the terms, so they are
// not read.
type roles struct {
	client *googlecloud.Client
	read   onceCache[bool]
}

func newRoles(client *googlecloud.Client) *roles {
	return &roles{client: client}
}

func (r *roles) admin(ctx context.Context, role string) (bool, error) {
	if role == "roles/owner" || role == "roles/editor" {
		return true, nil
	}
	return r.read.get(role, func() (bool, error) {
		var a roleAnswer
		if err := r.client.Get(ctx, googlecloud.OpGetRole, googlecloud.RoleURL(role), &a); err != nil {
			return false, err
		}
		return !a.Deleted && a.Stage != "DISABLED" && slices.ContainsFunc(a.IncludedPermissions, func(p string) bool {
			return slices.Contains(adminPermissions, p)
		}), nil
	})
}

// roleAnswer is a predefined or custom role. A deleted or disabled custom
// role grants nothing.
type roleAnswer struct {
	Name                string   `json:"name"`
	IncludedPermissions []string `json:"includedPermissions"`
	Stage               string   `json:"stage"`
	Deleted             bool     `json:"deleted"`
}

func (a *roleAnswer) Validate() error {
	if a.Name == "" || len(a.IncludedPermissions) == 0 {
		return errors.New("has no name or no includedPermissions")
	}
	return nil
}

// Grant is one role a member holds: where it is granted, and the group it
// comes through when no policy names the member.
type Grant struct {
	Role        string `json:"role"`
	GrantedOn   string `json:"granted_on"`
	Group       string `json:"group,omitempty"`
	Conditional bool   `json:"conditional"`
}

// grants is a member's roles, each once however many projects sit under the
// resource it is granted on.
type grants map[Grant]bool

func (g grants) sorted() []Grant {
	return slices.SortedFunc(maps.Keys(g), func(a, b Grant) int {
		return cmp.Or(
			strings.Compare(a.Role, b.Role),
			strings.Compare(a.GrantedOn, b.GrantedOn),
			strings.Compare(a.Group, b.Group),
			strings.Compare(strconv.FormatBool(a.Conditional), strconv.FormatBool(b.Conditional)),
		)
	})
}

// access is who holds a role in one project, or across the projects.
// membersErr is set when a member could not be read, and adminsErr when an
// admin could not be judged.
type access struct {
	members    map[string]grants
	admins     map[string]bool
	membersErr error
	adminsErr  error
}

func newAccess() *access { return &access{members: map[string]grants{}, admins: map[string]bool{}} }

// hold records that person holds each of the roles.
func (a *access) hold(person string, roles ...Grant) {
	if a.members[person] == nil {
		a.members[person] = grants{}
	}
	for _, g := range roles {
		a.members[person][g] = true
	}
}

func (a *access) membersUnknown(err error) {
	if a.membersErr == nil {
		a.membersErr = err
	}
}

func (a *access) adminsUnknown(err error) {
	if a.adminsErr == nil {
		a.adminsErr = err
	}
}

// add merges b into a, for the totals across the projects.
func (a *access) add(b *access) {
	for m, held := range b.members {
		a.hold(m)
		maps.Copy(a.members[m], held)
	}
	for m := range b.admins {
		a.admins[m] = true
	}
	if b.membersErr != nil {
		a.membersUnknown(b.membersErr)
	}
	if b.adminsErr != nil {
		a.adminsUnknown(b.adminsErr)
	}
}

// orgPolicyResource starts the name of an organization policy. It has no IAM
// policy of its own, and Cloud Asset Inventory gives the project's in its
// place, which would list each of the project's grants again.
const orgPolicyResource = "//orgpolicy.googleapis.com/"

// readAccess works out who holds a role in the project: a person, or a
// group's person, named in the IAM policy of the project, of a folder or
// the organization above it, or of a resource in the project. A member is
// an admin when a role on the project or above it is Owner, Editor, or one
// whose permissions change IAM policies on a project, folder or the
// organization. A role on a single resource never makes an admin. A binding
// with a condition counts as held.
func readAccess(ctx context.Context, iam *policies, search *assets, people *groups, perms *roles, project projectRead) *access {
	out := newAccess()
	hierarchy, err := iam.hierarchy(ctx, project)
	if err != nil {
		out.membersUnknown(err)
		out.adminsUnknown(err)
	}
	names := project.policyNames()
	for i, policy := range hierarchy {
		for _, b := range policy.Bindings {
			holders, err := bindingPeople(ctx, people, b)
			if err != nil {
				out.membersUnknown(err)
				out.adminsUnknown(err)
			}
			if len(holders) == 0 {
				continue
			}
			admin, roleErr := perms.admin(ctx, b.Role)
			if roleErr != nil {
				out.adminsUnknown(roleErr)
			}
			for _, h := range holders {
				out.hold(h.person, h.grant(b, names[i]))
				if admin {
					out.admins[h.person] = true
				}
			}
		}
	}

	resources, err := search.of(ctx, project.id)
	if err != nil {
		out.membersUnknown(err)
		return out
	}
	self := "//cloudresourcemanager.googleapis.com/projects/" + project.id
	for _, resource := range slices.Sorted(maps.Keys(resources)) {
		if resource == self || strings.HasPrefix(resource, orgPolicyResource) {
			continue
		}
		for _, b := range resources[resource] {
			holders, err := bindingPeople(ctx, people, b)
			if err != nil {
				out.membersUnknown(err)
			}
			for _, h := range holders {
				out.hold(h.person, h.grant(b, resource))
			}
		}
	}
	return out
}

// holder is a person a binding grants its role to, and the group it names
// when it does not name the person.
type holder struct{ person, group string }

func (h holder) grant(b iamBinding, on string) Grant {
	return Grant{Role: b.Role, GrantedOn: on, Group: h.group, Conditional: b.Condition != nil}
}

// bindingPeople returns the people a binding grants its role to, and the
// first error reading them.
func bindingPeople(ctx context.Context, people *groups, b iamBinding) ([]holder, error) {
	var out []holder
	var first error
	for _, member := range b.Members {
		kind, id := classify(member)
		switch kind {
		case principalPerson:
			out = append(out, holder{person: id})
		case principalGroup:
			inGroup, err := people.people(ctx, id)
			if err != nil && first == nil {
				first = err
			}
			for _, person := range inGroup {
				out = append(out, holder{person: person, group: id})
			}
		case principalUnknown:
			if first == nil {
				first = unknownPrincipal(member)
			}
		}
	}
	return out, first
}

// groupAdvice is the advice for a gap a group read left: Groups Reader when
// Google refused the read.
func groupAdvice(err error) []componentsdk.AdviceOption {
	var apiErr *googlecloud.APIError
	if errors.As(err, new(groupError)) && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
		return []componentsdk.AdviceOption{componentsdk.Fix(groupsReaderFix)}
	}
	return nil
}
