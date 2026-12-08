package collector

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// builtInSinks are the sinks Google creates in every project: _Required,
// which routes Admin Activity, System Event and Access Transparency logs to
// the _Required bucket, and _Default, which routes the rest.
var builtInSinks = []string{"_Required", "_Default"}

// readLogging reads the project's Data Access audit configuration, from its
// own IAM policy and each ancestor's, and at the audit level its sinks. i is
// the project's place in project_ids.
func readLogging(ctx context.Context, level componentsdk.Level, client *googlecloud.Client, iam *policies, gaps gapLog, i int, project projectRead) *ProjectLogging {
	out := &ProjectLogging{}
	at := func(field string) string { return rowPointer("/projects", i, "logging/"+field) }

	if hierarchy, err := iam.hierarchy(ctx, project); err != nil {
		gaps.notCollected(err, at("data_access_all_services"))
	} else {
		out.DataAccessAllServices = new(dataAccessOn(hierarchy))
	}

	if level.AtLeast(componentsdk.LevelAudit) {
		sinks, err := readSinks(ctx, client, project.id)
		if err != nil {
			gaps.notCollected(err, at("sink_count"))
			gaps.notCollected(err, at("sinks"))
		} else {
			out.Sinks = sinks
			count := 0
			for _, s := range sinks {
				if !s.BuiltIn {
					count++
				}
			}
			out.SinkCount = &count
		}
	}
	return out
}

// dataAccessOn reports whether the policies, a project's and its
// ancestors', turn on the DATA_READ and DATA_WRITE audit logs for
// allServices with no member exempted from either for any service. Google
// combines the configurations of a resource, its ancestors, and
// allServices with each service's own as a union of log types and of
// exempted members, so a child can add a log type or an exemption but not
// remove one, and an exemption made for one service leaves that service's
// logs short (configure-data-access, "Configuration overview").
func dataAccessOn(hierarchy []*iamPolicy) bool {
	var read, write, exempt bool
	for _, p := range hierarchy {
		for _, c := range p.AuditConfigs {
			for _, l := range c.AuditLogConfigs {
				if l.LogType != "DATA_READ" && l.LogType != "DATA_WRITE" {
					continue
				}
				if len(l.ExemptedMembers) > 0 {
					exempt = true
				}
				if c.Service != "allServices" {
					continue
				}
				read = read || l.LogType == "DATA_READ"
				write = write || l.LogType == "DATA_WRITE"
			}
		}
	}
	return read && write && !exempt
}

// readSinks reads the project's log sinks, the two Google creates
// included. Every project has the _Required sink, which cannot be deleted,
// so a list without it is not the project's.
func readSinks(ctx context.Context, client *googlecloud.Client, project string) ([]Sink, error) {
	sinks := []Sink{}
	each := func(raw json.RawMessage) error {
		var s struct {
			Name        string `json:"name"`
			Destination string `json:"destination"`
			Filter      string `json:"filter"`
			Disabled    bool   `json:"disabled"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return errors.New("holds a sink that is not an object")
		}
		if s.Name == "" || s.Destination == "" {
			return errors.New("holds a sink with no name or destination")
		}
		sinks = append(sinks, Sink{
			Name:            s.Name,
			BuiltIn:         slices.Contains(builtInSinks, s.Name),
			DestinationKind: destinationKind(s.Destination),
			Disabled:        s.Disabled,
			Filtered:        strings.TrimSpace(s.Filter) != "",
			dest:            s.Destination,
		})
		return nil
	}
	hasRequired := func() error {
		if !slices.ContainsFunc(sinks, func(s Sink) bool { return s.Name == "_Required" }) {
			return errors.New("does not list the _Required sink")
		}
		return nil
	}
	if err := client.ListChecked(ctx, googlecloud.OpListSinks, googlecloud.SinksURL(project), "sinks", each, hasRequired); err != nil {
		return nil, err
	}
	return sinks, nil
}

// destinationKind names the kind of place a sink routes logs to, from its
// destination's service.
func destinationKind(destination string) string {
	service, path, _ := strings.Cut(destination, "/")
	switch service {
	case "storage.googleapis.com":
		return "cloud_storage"
	case "bigquery.googleapis.com":
		return "bigquery"
	case "pubsub.googleapis.com":
		return "pubsub"
	case "logging.googleapis.com":
		if strings.Contains(path, "/buckets/") {
			return "logging_bucket"
		}
		return "project"
	}
	return "other"
}
