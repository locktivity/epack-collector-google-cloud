package googlecloud

import (
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// namedBy are the collections whose next path segment names a customer's
// resource, such as projects/acme-prod or b/acme-logs.
var namedBy = map[string]bool{
	"projects":        true,
	"folders":         true,
	"organizations":   true,
	"b":               true,
	"serviceAccounts": true,
	"groups":          true,
	"accessPolicies":  true,
}

// TemplateRoute is the route template for the SDK's per-request rows, which
// the collector result holds at every level. It replaces each segment that
// names a customer's resource with {id}, keeping a custom method such as
// :getIamPolicy, and then applies the SDK's default. The default only
// recognizes segments with digits or long ones, so without this a project
// ID such as acme-prod, a bucket name or a custom role's ID would reach the
// trust level. A predefined role, such as roles/viewer, is Google's name and
// stays.
func TemplateRoute(path string) string {
	segments := strings.Split(path, "/")
	for i := 1; i < len(segments); i++ {
		if !namedBy[segments[i-1]] && !customRole(segments, i) {
			continue
		}
		name, method, hasMethod := strings.Cut(segments[i], ":")
		if name == "" || name == "-" {
			continue
		}
		segments[i] = "{id}"
		if hasMethod {
			segments[i] += ":" + method
		}
	}
	return componentsdk.TemplateRoute(strings.Join(segments, "/"))
}

// customRole reports whether segments[i] is the ID of a role defined in a
// project or organization: projects/p/roles/r or organizations/o/roles/r.
func customRole(segments []string, i int) bool {
	return i >= 3 && segments[i-1] == "roles" && (segments[i-3] == "projects" || segments[i-3] == "organizations")
}
