package collector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// RoleChanges is who was granted or removed from a role in the window, on
// a project and its buckets, or on the folders and organization above the
// projects, from the Admin Activity audit logs.
type RoleChanges struct {
	WindowDays            int          `json:"window_days"`
	ChangesPresent        *bool        `json:"changes_present,omitempty"`
	GrantCount            *int         `json:"grant_count,omitempty"`
	RemovalCount          *int         `json:"removal_count,omitempty"`
	AdminGrantCount       *int         `json:"admin_grant_count,omitempty"`
	CustomRoleChangeCount *int         `json:"custom_role_change_count,omitempty"`
	Changes               []RoleChange `json:"changes,omitzero"`
}

// RoleChange is one binding delta: one member granted or removed from one
// role on one resource.
type RoleChange struct {
	Time       string `json:"time"`
	TargetKind string `json:"target_kind"`
	Target     string `json:"target"`
	Action     string `json:"action"`
	Role       string `json:"role"`
	MemberType string `json:"member_type"`
	Admin      *bool  `json:"admin,omitempty"`
	Member     string `json:"member,omitempty"`
	MadeBy     string `json:"made_by,omitempty"`
}

// roleChangeEntryCap bounds the entries one resource's read takes, so a
// window with more changes than a run can hold becomes a too_large gap
// rather than a run that never finishes.
const roleChangeEntryCap = 10000

// eventsFix is the advice on a role change read cut short at the cap.
const eventsFix = "Set events_days to a shorter window"

// roleChangeScope is what one read covers: a project and its buckets and
// custom roles, a folder, or the organization and its custom roles.
type roleChangeScope struct {
	parent string
	types  []string
}

func projectScope(id string) roleChangeScope {
	return roleChangeScope{parent: "projects/" + id, types: []string{"project", "gcs_bucket", "iam_role"}}
}

func ancestorScope(name string) roleChangeScope {
	if strings.HasPrefix(name, "organizations/") {
		return roleChangeScope{parent: name, types: []string{"organization", "iam_role"}}
	}
	return roleChangeScope{parent: name, types: []string{"folder"}}
}

// roleChangeRead is what the Admin Activity entries of one or more scopes
// hold, before the grants' roles are judged.
type roleChangeRead struct {
	changes     []RoleChange
	customRoles int
}

// readRoleChanges reads the Admin Activity entries that change a role
// binding or a custom role on scope since the time given, newest first.
// Google returns empty pages until its scan of the window ends, so a read
// takes several calls even with no change.
func readRoleChanges(ctx context.Context, client *googlecloud.Client, scope roleChangeScope, since string) (roleChangeRead, error) {
	var read roleChangeRead
	entries := 0
	err := client.PostList(ctx, googlecloud.OpListAuditLogEntries, googlecloud.AuditLogEntriesURL, "entries",
		func(token string) any {
			return googlecloud.AuditLogEntriesRequest(scope.parent, since, scope.types, token)
		},
		func(raw json.RawMessage) error {
			if entries++; entries > roleChangeEntryCap {
				return googlecloud.TooLarge{Problem: fmt.Sprintf("more than %d role change entries in the window", roleChangeEntryCap)}
			}
			var e auditEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			changes, customRole, err := e.changes()
			if err != nil {
				return err
			}
			read.changes = append(read.changes, changes...)
			if customRole {
				read.customRoles++
			}
			return nil
		})
	return read, err
}

// auditEntry is an Admin Activity log entry, with the fields of its audit
// payload the collector reads. The payload's caller IP and request are
// never decoded.
type auditEntry struct {
	Timestamp string `json:"timestamp"`
	Resource  *struct {
		Type string `json:"type"`
	} `json:"resource"`
	Payload *struct {
		MethodName   string `json:"methodName"`
		ResourceName string `json:"resourceName"`
		Status       *struct {
			Code int `json:"code"`
		} `json:"status"`
		AuthenticationInfo *struct {
			PrincipalEmail string `json:"principalEmail"`
		} `json:"authenticationInfo"`
		ServiceData *struct {
			PolicyDelta *struct {
				BindingDeltas []struct {
					Action string `json:"action"`
					Role   string `json:"role"`
					Member string `json:"member"`
				} `json:"bindingDeltas"`
			} `json:"policyDelta"`
		} `json:"serviceData"`
	} `json:"protoPayload"`
}

// customRoleMethods are IAM's custom role changes, which Google logs with a
// permission delta rather than binding deltas.
var customRoleMethods = []string{
	"google.iam.admin.v1.CreateRole",
	"google.iam.admin.v1.UpdateRole",
	"google.iam.admin.v1.DeleteRole",
	"google.iam.admin.v1.UndeleteRole",
}

// changes returns the binding deltas the entry made, and whether it changed
// a custom role. A call that failed changed nothing: Google logs it with a
// status code and no delta, and a success with an empty status. Google
// leaves bindingDeltas out of a policy write that changed no binding, such
// as an audit config change.
func (e auditEntry) changes() ([]RoleChange, bool, error) {
	if e.Timestamp == "" || e.Resource == nil || e.Resource.Type == "" || e.Payload == nil || e.Payload.MethodName == "" || e.Payload.Status == nil {
		return nil, false, errors.New("holds an entry with no timestamp, resource type, method or status")
	}
	p := e.Payload
	if p.Status.Code != 0 {
		return nil, false, nil
	}
	if slices.Contains(customRoleMethods, p.MethodName) {
		return nil, true, nil
	}
	if p.ServiceData == nil || p.ServiceData.PolicyDelta == nil {
		return nil, false, errors.New("holds a policy change with no policyDelta")
	}
	kind, target, err := roleChangeTarget(e.Resource.Type, p.ResourceName)
	if err != nil {
		return nil, false, err
	}
	madeBy := ""
	if p.AuthenticationInfo != nil {
		madeBy = p.AuthenticationInfo.PrincipalEmail
	}
	var out []RoleChange
	for _, d := range p.ServiceData.PolicyDelta.BindingDeltas {
		if d.Role == "" || d.Member == "" {
			return nil, false, errors.New("holds a binding delta with no role or member")
		}
		if d.Action != "ADD" && d.Action != "REMOVE" {
			return nil, false, googlecloud.Unreadable{Problem: fmt.Sprintf("holds a binding delta with action %q", d.Action)}
		}
		out = append(out, RoleChange{
			Time:       e.Timestamp,
			TargetKind: kind,
			Target:     target,
			Action:     d.Action,
			Role:       d.Role,
			MemberType: memberType(d.Member),
			Member:     d.Member,
			MadeBy:     madeBy,
		})
	}
	return out, false, nil
}

// roleChangeTarget names what a policy change was made on, from the
// entry's resource type and resource name: projects/ID,
// projects/_/buckets/NAME, folders/ID or organizations/ID.
func roleChangeTarget(resourceType, name string) (string, string, error) {
	prefixes := map[string][2]string{
		"project":      {"project", "projects/"},
		"gcs_bucket":   {"bucket", "projects/_/buckets/"},
		"folder":       {"folder", "folders/"},
		"organization": {"organization", "organizations/"},
	}
	p, ok := prefixes[resourceType]
	if !ok {
		return "", "", googlecloud.Unreadable{Problem: fmt.Sprintf("holds a policy change on a resource of type %q", resourceType)}
	}
	target, ok := strings.CutPrefix(name, p[1])
	if !ok || target == "" || strings.Contains(target, "/") {
		return "", "", errors.New("holds a policy change with an unexpected resourceName")
	}
	return p[0], target, nil
}

// memberType is the kind of principal a binding names, as Google writes it
// before the colon: user, group, serviceAccount, domain, principalSet, and
// so on, or allUsers and allAuthenticatedUsers whole.
func memberType(member string) string {
	kind, _, found := strings.Cut(member, ":")
	if !found {
		return member
	}
	return kind
}

// roleChangeSummary judges each grant's role and writes the block for the
// run's level. A grant made on a bucket never makes an admin, since a
// bucket's roles reach only the bucket. When a role could not be judged,
// the admin count is left out with the role read's gap. at is the block's
// pointer.
func roleChangeSummary(ctx context.Context, level componentsdk.Level, perms *roles, gaps gapLog, at string, days int, read roleChangeRead) *RoleChanges {
	out := &RoleChanges{WindowDays: days}
	rows := slices.Clone(read.changes)
	if rows == nil {
		rows = []RoleChange{}
	}
	if !level.AtLeast(componentsdk.LevelInternal) {
		for i := range rows {
			rows[i].Member, rows[i].MadeBy = "", ""
		}
	}
	slices.SortStableFunc(rows, func(a, b RoleChange) int {
		return cmp.Or(
			strings.Compare(b.Time, a.Time),
			strings.Compare(a.TargetKind, b.TargetKind),
			strings.Compare(a.Target, b.Target),
			strings.Compare(a.Role, b.Role),
			strings.Compare(a.Action, b.Action),
			strings.Compare(a.Member, b.Member),
			strings.Compare(a.MadeBy, b.MadeBy),
		)
	})
	audit := level.AtLeast(componentsdk.LevelAudit)
	var grants, removals, admins int
	var adminErr error
	for i := range rows {
		c := &rows[i]
		if c.Action == "REMOVE" {
			removals++
			continue
		}
		grants++
		if c.TargetKind == "bucket" {
			c.Admin = new(false)
			continue
		}
		admin, err := perms.admin(ctx, c.Role)
		if err != nil {
			adminErr = cmp.Or(adminErr, err)
			if audit {
				gaps.notCollected(err, rowPointer(at+"/changes", i, "admin"))
			}
			continue
		}
		c.Admin = &admin
		if admin {
			admins++
		}
	}
	out.ChangesPresent = new(grants+removals > 0)
	if !audit {
		return out
	}
	out.GrantCount, out.RemovalCount, out.CustomRoleChangeCount = &grants, &removals, &read.customRoles
	if adminErr != nil {
		gaps.notCollected(adminErr, at+"/admin_grant_count")
	} else {
		out.AdminGrantCount = &admins
	}
	out.Changes = rows
	return out
}

// windowStart is the earliest time the role changes are read from.
func windowStart(now time.Time, days int) string {
	return now.AddDate(0, 0, -days).UTC().Format(time.RFC3339)
}

// readAncestorRoleChanges reads each folder and organization above the
// readable projects once, and adds their changes up. It returns no block
// when the projects have no ancestor, and an error when an ancestry or an
// ancestor's log could not be read.
func readAncestorRoleChanges(ctx context.Context, client *googlecloud.Client, reads []projectRead, limit int, since string) (*roleChangeRead, error) {
	var ancestors []string
	for _, r := range reads {
		if !r.ok() {
			continue
		}
		if r.ancestryErr != nil {
			return nil, r.ancestryErr
		}
		for _, a := range r.ancestors {
			if !slices.Contains(ancestors, a) {
				ancestors = append(ancestors, a)
			}
		}
	}
	if len(ancestors) == 0 {
		return nil, nil
	}
	results := make([]roleChangeRead, len(ancestors))
	errs := make([]error, len(ancestors))
	inParallel(len(ancestors), limit, func(i int) {
		results[i], errs[i] = readRoleChanges(ctx, client, ancestorScope(ancestors[i]), since)
	})
	total := &roleChangeRead{}
	for i := range ancestors {
		if errs[i] != nil {
			return nil, errs[i]
		}
		total.changes = append(total.changes, results[i].changes...)
		total.customRoles += results[i].customRoles
	}
	return total, nil
}

// roleChangeGap is the advice for a role change read's gap: a shorter
// window when the read was cut short.
func roleChangeGap(err error) []componentsdk.AdviceOption {
	if componentsdk.Classify(err) == componentsdk.CodeTooLarge {
		return []componentsdk.AdviceOption{componentsdk.Fix(eventsFix)}
	}
	return nil
}
