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

// ProjectFindings is the project's open Security Command Center findings:
// active and not muted, by Google's severity and class, and how long the
// oldest has been open.
type ProjectFindings struct {
	OpenPresent          *bool     `json:"open_present,omitempty"`
	OpenCriticalPresent  *bool     `json:"open_critical_present,omitempty"`
	OpenHighPresent      *bool     `json:"open_high_present,omitempty"`
	OverduePresent       *bool     `json:"overdue_present,omitempty"`
	OpenCount            *int      `json:"open_count,omitempty"`
	OpenCriticalCount    *int      `json:"open_critical_count,omitempty"`
	OpenHighCount        *int      `json:"open_high_count,omitempty"`
	OpenMediumCount      *int      `json:"open_medium_count,omitempty"`
	OpenLowCount         *int      `json:"open_low_count,omitempty"`
	OpenUnspecifiedCount *int      `json:"open_unspecified_count,omitempty"`
	ThreatCount          *int      `json:"threat_count,omitempty"`
	PostureCount         *int      `json:"posture_count,omitempty"`
	OtherCount           *int      `json:"other_count,omitempty"`
	OverdueCriticalCount *int      `json:"overdue_critical_count,omitempty"`
	OverdueHighCount     *int      `json:"overdue_high_count,omitempty"`
	OldestOpenDays       nullInt   `json:"oldest_open_days,omitzero"`
	Findings             []Finding `json:"findings,omitzero"`
}

// Finding is one open finding.
type Finding struct {
	Category     string `json:"category"`
	Class        string `json:"class,omitempty"`
	ClassGroup   string `json:"class_group"`
	Severity     string `json:"severity,omitempty"`
	CreatedTime  string `json:"created_time,omitempty"`
	ResourceType string `json:"resource_type,omitempty"`
	ResourceName string `json:"resource_name,omitempty"`
}

// The days after which an open finding is overdue, the thresholds the
// vuln-scanning schema uses: 30 for a critical one and 90 for a high one.
const (
	overdueCriticalDays = 30
	overdueHighDays     = 90
)

// Google's finding severities, which the counts keep apart.
var severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "SEVERITY_UNSPECIFIED"}

// findingClasses maps Google's finding classes to the three the counts use.
// A class Google documents that is neither a threat nor a posture problem
// is other.
var findingClasses = map[string]string{
	"THREAT":                    "threat",
	"VULNERABILITY":             "posture",
	"MISCONFIGURATION":          "posture",
	"POSTURE_VIOLATION":         "posture",
	"OBSERVATION":               "other",
	"SCC_ERROR":                 "other",
	"TOXIC_COMBINATION":         "other",
	"SENSITIVE_DATA_RISK":       "other",
	"CHOKEPOINT":                "other",
	"FINDING_CLASS_UNSPECIFIED": "other",
}

// findingResult is one entry of the findings list. severityErr, classErr
// and ageErr say, tied to the call, that Google gave no severity, class or
// creation time the collector knows.
type findingResult struct {
	severityErr, classErr, ageErr error

	Finding *struct {
		Category     string `json:"category"`
		Severity     string `json:"severity"`
		FindingClass string `json:"findingClass"`
		CreateTime   string `json:"createTime"`
		ResourceName string `json:"resourceName"`
	} `json:"finding"`
	Resource *struct {
		Type string `json:"type"`
	} `json:"resource"`
}

// readFindings reads the project's open findings from every source.
func readFindings(ctx context.Context, client *googlecloud.Client, project string) ([]findingResult, error) {
	var out []findingResult
	err := client.ListTying(ctx, googlecloud.OpListFindings, googlecloud.FindingsURL(project), "listFindingsResults", func(raw json.RawMessage, tie func(error) error) error {
		var r findingResult
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		if r.Finding == nil || r.Finding.Category == "" {
			return errors.New("holds a finding with no category")
		}
		f := r.Finding
		if !slices.Contains(severities, f.Severity) {
			r.severityErr = tie(googlecloud.Unreadable{Problem: fmt.Sprintf("holds a finding with severity %q", f.Severity)})
		}
		if _, ok := findingClasses[f.FindingClass]; !ok {
			r.classErr = tie(googlecloud.Unreadable{Problem: fmt.Sprintf("holds a finding with findingClass %q", f.FindingClass)})
		}
		if _, err := time.Parse(time.RFC3339Nano, f.CreateTime); err != nil {
			r.ageErr = tie(googlecloud.Unreadable{Problem: "holds a finding with no createTime"})
		}
		out = append(out, r)
		return nil
	}, nil)
	if googlecloud.SecurityCenterOff(err) {
		return nil, componentsdk.CodeError(componentsdk.CodeNotLicensed, fmt.Errorf("no Security Command Center tier is on for the project: %w", err))
	}
	return out, err
}

// projectFindings counts the open findings for the run's level. A finding
// with no severity, class or creation time leaves out the values that
// depend on it with not_read: Google leaves an enum out when it is
// unspecified, so the finding could be any of them. i is the project's
// place in project_ids.
func projectFindings(ctx context.Context, level componentsdk.Level, client *googlecloud.Client, gaps gapLog, i int, project string, now time.Time) *ProjectFindings {
	at := func(field string) string { return rowPointer("/projects", i, "findings/"+field) }
	results, err := readFindings(ctx, client, project)
	if err != nil {
		var advice []componentsdk.AdviceOption
		if componentsdk.Classify(err) == componentsdk.CodeNotLicensed {
			advice = append(advice, componentsdk.Fix("Turn on Security Command Center's Standard or Premium tier for the project or its organization"))
		}
		gaps.notCollected(err, rowPointer("/projects", i, "findings"), advice...)
		return nil
	}
	bySeverity := map[string]int{}
	byClass := map[string]int{}
	var severityErr, classErr, ageErr, criticalErr, highErr error
	var overdueCritical, overdueHigh int
	oldest := -1
	rows := []Finding{}
	for _, r := range results {
		f := r.Finding
		row := Finding{Category: f.Category, Class: f.FindingClass, Severity: f.Severity, CreatedTime: f.CreateTime, ResourceName: f.ResourceName}
		if r.Resource != nil {
			row.ResourceType = r.Resource.Type
		}
		severityKnown := r.severityErr == nil
		if severityKnown {
			bySeverity[f.Severity]++
		} else {
			severityErr = cmp.Or(severityErr, r.severityErr)
		}
		row.ClassGroup = "unknown"
		if r.classErr == nil {
			class := findingClasses[f.FindingClass]
			byClass[class]++
			row.ClassGroup = class
		} else {
			classErr = cmp.Or(classErr, r.classErr)
		}
		rows = append(rows, row)
		days := -1
		if created, err := time.Parse(time.RFC3339Nano, f.CreateTime); err == nil {
			days = max(int(now.Sub(created).Hours()/24), 0)
			oldest = max(oldest, days)
		} else {
			ageErr = cmp.Or(ageErr, r.ageErr)
		}
		unknownWhy := cmp.Or(r.severityErr, r.ageErr)
		// A finding whose severity or age is unknown is overdue one way and
		// not the other only when what is known leaves it room to be.
		critical, high := f.Severity == "CRITICAL", f.Severity == "HIGH"
		switch {
		case critical && days > overdueCriticalDays:
			overdueCritical++
		case high && days > overdueHighDays:
			overdueHigh++
		}
		if (critical || !severityKnown) && (days < 0 || (!severityKnown && days > overdueCriticalDays)) {
			criticalErr = cmp.Or(criticalErr, unknownWhy)
		}
		if (high || !severityKnown) && (days < 0 || (!severityKnown && days > overdueHighDays)) {
			highErr = cmp.Or(highErr, unknownWhy)
		}
	}
	out := &ProjectFindings{}
	open := len(results)
	out.OpenPresent = new(open > 0)

	present := func(field string, known int, err error) *bool {
		if known > 0 {
			return new(true)
		}
		if err != nil {
			gaps.notCollected(err, at(field))
			return nil
		}
		return new(false)
	}
	out.OpenCriticalPresent = present("open_critical_present", bySeverity["CRITICAL"], severityErr)
	out.OpenHighPresent = present("open_high_present", bySeverity["HIGH"], severityErr)
	out.OverduePresent = present("overdue_present", overdueCritical+overdueHigh, cmp.Or(criticalErr, highErr))

	if !level.AtLeast(componentsdk.LevelAudit) {
		return out
	}
	out.OpenCount = &open
	count := func(field string, n int, err error) *int {
		if err != nil {
			gaps.notCollected(err, at(field))
			return nil
		}
		return &n
	}
	out.OpenCriticalCount = count("open_critical_count", bySeverity["CRITICAL"], severityErr)
	out.OpenHighCount = count("open_high_count", bySeverity["HIGH"], severityErr)
	out.OpenMediumCount = count("open_medium_count", bySeverity["MEDIUM"], severityErr)
	out.OpenLowCount = count("open_low_count", bySeverity["LOW"], severityErr)
	out.OpenUnspecifiedCount = count("open_unspecified_count", bySeverity["SEVERITY_UNSPECIFIED"], severityErr)
	out.ThreatCount = count("threat_count", byClass["threat"], classErr)
	out.PostureCount = count("posture_count", byClass["posture"], classErr)
	out.OtherCount = count("other_count", byClass["other"], classErr)
	out.OverdueCriticalCount = count("overdue_critical_count", overdueCritical, criticalErr)
	out.OverdueHighCount = count("overdue_high_count", overdueHigh, highErr)
	switch {
	case ageErr != nil:
		gaps.notCollected(ageErr, at("oldest_open_days"))
	case oldest < 0:
		out.OldestOpenDays = nullInt{read: true}
	default:
		out.OldestOpenDays = nullInt{read: true, value: &oldest}
	}
	slices.SortStableFunc(rows, func(a, b Finding) int {
		return cmp.Or(strings.Compare(b.CreatedTime, a.CreatedTime), strings.Compare(a.Category, b.Category),
			strings.Compare(a.ResourceName, b.ResourceName), strings.Compare(a.Severity, b.Severity), strings.Compare(a.Class, b.Class))
	})
	out.Findings = rows
	return out
}
