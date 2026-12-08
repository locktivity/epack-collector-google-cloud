package collector

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// LogBucket is one of the project's log buckets.
type LogBucket struct {
	Name          string `json:"name"`
	Location      string `json:"location"`
	BuiltIn       bool   `json:"built_in"`
	RetentionDays int    `json:"retention_days"`
	Locked        bool   `json:"locked"`
}

// logBuckets is the project's log buckets, with the two Google creates in
// every project, which can't be deleted. requiredUnlocked says, tied to the
// call, that Google lists _Required as not locked.
type logBuckets struct {
	rows             []LogBucket
	required         *LogBucket
	defaultBucket    *LogBucket
	requiredUnlocked error
}

// readLogBuckets reads the project's log buckets in every location. Google
// leaves locked out of a bucket that isn't locked.
func readLogBuckets(ctx context.Context, client *googlecloud.Client, project string) (logBuckets, error) {
	var out logBuckets
	each := func(raw json.RawMessage, tie func(error) error) error {
		var a struct {
			Name          string `json:"name"`
			RetentionDays *int   `json:"retentionDays"`
			Locked        bool   `json:"locked"`
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		// projects/PROJECT/locations/LOCATION/buckets/BUCKET
		parts := strings.Split(a.Name, "/")
		if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "buckets" || a.RetentionDays == nil {
			return errors.New("holds a log bucket with no name or no retentionDays")
		}
		row := LogBucket{
			Name:          parts[5],
			Location:      parts[3],
			BuiltIn:       parts[3] == "global" && (parts[5] == "_Required" || parts[5] == "_Default"),
			RetentionDays: *a.RetentionDays,
			Locked:        a.Locked,
		}
		if row.BuiltIn && row.Name == "_Required" && !row.Locked {
			out.requiredUnlocked = tie(googlecloud.Unreadable{Problem: "lists the _Required bucket as not locked, and the collector doesn't read the sink filters that could keep audit logs elsewhere"})
		}
		out.rows = append(out.rows, row)
		return nil
	}
	check := func(func(error) error) error {
		for i := range out.rows {
			switch r := &out.rows[i]; {
			case r.BuiltIn && r.Name == "_Required":
				out.required = r
			case r.BuiltIn && r.Name == "_Default":
				out.defaultBucket = r
			}
		}
		if out.required == nil || out.defaultBucket == nil {
			return errors.New("does not list the _Required and _Default buckets")
		}
		return nil
	}
	if err := client.ListTying(ctx, googlecloud.OpListLogBuckets, googlecloud.LogBucketsURL(project), "buckets", each, check); err != nil {
		return logBuckets{}, err
	}
	return out, nil
}

// destination is the retention and lock of a sink's destination: known for
// a log bucket or Cloud Storage bucket in the project, not known for one
// elsewhere or of another kind, or left out over err.
type destination struct {
	known  bool
	days   int
	locked bool
	err    error
}

// sinkDestination reads the retention and lock of a sink's destination in
// the project: a log bucket from the log bucket list, and a Cloud Storage
// bucket from the bucket list storage read. A Cloud Storage bucket with no
// retention policy keeps objects 0 days and isn't locked.
func sinkDestination(dest string, project projectRead, logs logBuckets, logsErr error, storage storageRead) destination {
	service, path, _ := strings.Cut(dest, "/")
	switch service {
	case "logging.googleapis.com":
		// projects/PROJECT/locations/LOCATION/buckets/BUCKET
		parts := strings.Split(path, "/")
		if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "buckets" {
			return destination{}
		}
		if parts[1] != project.id && parts[1] != project.number {
			return destination{}
		}
		if logsErr != nil {
			return destination{err: logsErr}
		}
		for _, b := range logs.rows {
			if b.Location == parts[3] && b.Name == parts[5] {
				return destination{known: true, days: b.RetentionDays, locked: b.Locked}
			}
		}
	case "storage.googleapis.com":
		if storage.listErr != nil {
			return destination{err: storage.listErr}
		}
		for _, b := range storage.buckets {
			if b.answer.Name != path {
				continue
			}
			if b.answer.retentionErr != nil {
				return destination{err: b.answer.retentionErr}
			}
			return destination{known: true, days: b.answer.retentionDays, locked: b.answer.retentionLocked}
		}
	}
	return destination{}
}

// projectLogRetention fills the project's log bucket values and its sinks'
// destinations. Audit logs are locked when the _Required bucket, which
// holds the Admin Activity logs, is locked, as Google reports it. When
// Google lists it as not locked, the value is left out: a sink could keep
// the audit logs in a locked destination, and the collector reads no sink
// filter. i is the project's place in project_ids.
func projectLogRetention(level componentsdk.Level, gaps gapLog, i int, project projectRead, out *ProjectLogging, logs logBuckets, logsErr error, storage storageRead) {
	at := func(field string) string { return rowPointer("/projects", i, "logging/"+field) }
	audit := level.AtLeast(componentsdk.LevelAudit)
	switch {
	case logsErr != nil:
		gaps.notCollected(logsErr, at("audit_logs_locked"))
		if audit {
			gaps.notCollected(logsErr, at("required_retention_days"))
			gaps.notCollected(logsErr, at("default_retention_days"))
			gaps.notCollected(logsErr, at("log_buckets"))
		}
	case logs.requiredUnlocked != nil:
		gaps.notCollected(logs.requiredUnlocked, at("audit_logs_locked"))
	default:
		out.AuditLogsLocked = new(true)
	}
	if logsErr == nil && audit {
		out.RequiredRetentionDays = &logs.required.RetentionDays
		out.DefaultRetentionDays = &logs.defaultBucket.RetentionDays
		out.LogBuckets = logs.rows
	}
	for j := range out.Sinks {
		row := &out.Sinks[j]
		d := sinkDestination(row.dest, project, logs, logsErr, storage)
		switch {
		case d.err != nil:
			gaps.notCollected(d.err, rowPointer(at("sinks"), j, "destination_retention_days"))
			gaps.notCollected(d.err, rowPointer(at("sinks"), j, "destination_locked"))
		case d.known:
			row.DestinationRetentionDays = nullInt{read: true, value: &d.days}
			row.DestinationLocked = nullBool{read: true, value: &d.locked}
		default:
			row.DestinationRetentionDays = nullInt{read: true}
			row.DestinationLocked = nullBool{read: true}
		}
	}
}
