package collector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// ProjectAlerting is whether the project's alerts reach a person, whether
// one of them watches IAM changes, and whether a security contact is set.
type ProjectAlerting struct {
	AlertReachesPersonPresent *bool          `json:"alert_reaches_person_present,omitempty"`
	IAMChangeAlertPresent     *bool          `json:"iam_change_alert_present,omitempty"`
	SecurityContactPresent    *bool          `json:"security_contact_present,omitempty"`
	PolicyCount               *int           `json:"policy_count,omitempty"`
	EnabledPolicyCount        *int           `json:"enabled_policy_count,omitempty"`
	ReachingPersonCount       *int           `json:"reaching_person_count,omitempty"`
	LogAlertCount             *int           `json:"log_alert_count,omitempty"`
	IAMChangeAlertCount       *int           `json:"iam_change_alert_count,omitempty"`
	ChannelsByType            map[string]int `json:"channels_by_type,omitempty"`
	UnverifiedChannelCount    *int           `json:"unverified_channel_count,omitempty"`
	Policies                  []AlertPolicy  `json:"policies,omitzero"`
}

// AlertPolicy is one alert policy as the counts judge it. A judgment the
// collector could not make is left out, with a gap.
type AlertPolicy struct {
	ID             string `json:"id"`
	Enabled        bool   `json:"enabled"`
	ReachesPerson  *bool  `json:"reaches_person,omitempty"`
	WatchesLogs    *bool  `json:"watches_logs,omitempty"`
	IAMChangeAlert *bool  `json:"iam_change_alert,omitempty"`
}

// channelTypes maps Monitoring's notification channel types to the kinds
// the counts use. Pub/Sub routes an alert to a program, never to a person.
var channelTypes = map[string]string{
	"email":             "email",
	"sms":               "sms",
	"pagerduty":         "pagerduty",
	"slack":             "slack",
	"google_chat":       "google_chat",
	"webhook_tokenauth": "webhook",
	"webhook_basicauth": "webhook",
	"pubsub":            "pubsub",
}

// channelKinds are every kind channels_by_type counts, so each is written,
// as 0 when no channel is of that kind.
var channelKinds = []string{"email", "sms", "pagerduty", "slack", "google_chat", "webhook", "pubsub", "other"}

// tri is a judgment that may be unknown, with why.
type tri struct {
	known, value bool
	err          error
}

func yes() tri                     { return tri{known: true, value: true} }
func no() tri                      { return tri{known: true} }
func unknownBecause(err error) tri { return tri{err: err} }

// anyOf is true when one judgment is, false when every one is, and unknown
// otherwise.
func anyOf(ts []tri) tri {
	var err error
	for _, t := range ts {
		if t.known && t.value {
			return yes()
		}
		if !t.known {
			err = cmp.Or(err, t.err)
		}
	}
	if err != nil {
		return unknownBecause(err)
	}
	return no()
}

type channelAnswer struct {
	Name               string `json:"name"`
	Type               string `json:"type"`
	Enabled            *bool  `json:"enabled"`
	VerificationStatus string `json:"verificationStatus"`
}

type alertPolicyAnswer struct {
	Name                 string   `json:"name"`
	Enabled              *bool    `json:"enabled"`
	NotificationChannels []string `json:"notificationChannels"`
	Conditions           []struct {
		MatchedLog *struct {
			Filter string `json:"filter"`
		} `json:"conditionMatchedLog"`
		Threshold *struct {
			Filter string `json:"filter"`
		} `json:"conditionThreshold"`
		Absent *struct {
			Filter string `json:"filter"`
		} `json:"conditionAbsent"`
		MQL *struct {
			Query string `json:"query"`
		} `json:"conditionMonitoringQueryLanguage"`
		PromQL *struct {
			Query string `json:"query"`
		} `json:"conditionPrometheusQueryLanguage"`
		SQL *struct {
			Query string `json:"query"`
		} `json:"conditionSql"`
	} `json:"conditions"`
}

type logMetricAnswer struct {
	Name     string `json:"name"`
	Filter   string `json:"filter"`
	Disabled bool   `json:"disabled"`
}

type contactAnswer struct {
	Categories      []string `json:"notificationCategorySubscriptions"`
	ValidationState string   `json:"validationState"`
}

// alertingRead is what the project's alerting reads returned.
type alertingRead struct {
	policies    []alertPolicyAnswer
	policiesErr error
	// tie ties an error about a policy to the call that returned it.
	tie         map[string]func(error) error
	channels    []channelAnswer
	channelsErr error
	metrics     map[string]logMetricAnswer
	metricsErr  error
	// metricsTie ties an error about the metric list, such as a metric a
	// policy reads that it doesn't hold, to the call that returned it.
	metricsTie func(error) error
	contact    tri
}

func readAlerting(ctx context.Context, client *googlecloud.Client, contacts *contactLevels, project projectRead) alertingRead {
	var r alertingRead
	r.tie = map[string]func(error) error{}
	r.policiesErr = client.ListTying(ctx, googlecloud.OpListAlertPolicies, googlecloud.AlertPoliciesURL(project.id), "alertPolicies", func(raw json.RawMessage, tie func(error) error) error {
		var p alertPolicyAnswer
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		if p.Name == "" || p.Enabled == nil || len(p.Conditions) == 0 {
			return errors.New("holds an alert policy with no name, enabled or conditions")
		}
		for _, c := range p.Conditions {
			if (c.MatchedLog != nil && c.MatchedLog.Filter == "") || (c.Threshold != nil && c.Threshold.Filter == "") || (c.Absent != nil && c.Absent.Filter == "") {
				return errors.New("holds an alert condition with no filter")
			}
		}
		r.policies = append(r.policies, p)
		r.tie[p.Name] = tie
		return nil
	}, nil)
	r.channelsErr = client.List(ctx, googlecloud.OpListNotificationChannels, googlecloud.NotificationChannelsURL(project.id), "notificationChannels", func(raw json.RawMessage) error {
		var c channelAnswer
		if err := json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if c.Name == "" || c.Type == "" || c.Enabled == nil {
			return errors.New("holds a notification channel with no name, type or enabled")
		}
		r.channels = append(r.channels, c)
		return nil
	})
	r.metrics = map[string]logMetricAnswer{}
	r.metricsErr = client.ListTying(ctx, googlecloud.OpListLogMetrics, googlecloud.LogMetricsURL(project.id), "metrics", func(raw json.RawMessage, _ func(error) error) error {
		var m logMetricAnswer
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		if m.Name == "" || m.Filter == "" {
			return errors.New("holds a log-based metric with no name or filter")
		}
		r.metrics[m.Name] = m
		return nil
	}, func(tie func(error) error) error {
		r.metricsTie = tie
		return nil
	})
	levels := append([]string{"projects/" + project.id}, project.ancestors...)
	if project.ancestryErr != nil {
		levels = levels[:1]
	}
	found := make([]tri, len(levels))
	for i, level := range levels {
		found[i] = contacts.security(ctx, level)
	}
	r.contact = anyOf(found)
	if project.ancestryErr != nil && (!r.contact.known || !r.contact.value) {
		r.contact = unknownBecause(project.ancestryErr)
	}
	return r
}

// contactLevels reads each project's, folder's and organization's Essential
// Contacts once, and says whether one is a valid security contact: one
// subscribed to SECURITY or ALL whose address Google has validated.
type contactLevels struct {
	client *googlecloud.Client
	read   onceCache[tri]
}

func (c *contactLevels) security(ctx context.Context, parent string) tri {
	t, _ := c.read.get(parent, func() (tri, error) {
		found := no()
		err := c.client.ListTying(ctx, googlecloud.OpListContacts, googlecloud.ContactsURL(parent), "contacts", func(raw json.RawMessage, tie func(error) error) error {
			var a contactAnswer
			if err := json.Unmarshal(raw, &a); err != nil {
				return err
			}
			if len(a.Categories) == 0 {
				return errors.New("holds a contact with no notificationCategorySubscriptions")
			}
			if !slices.Contains(a.Categories, "SECURITY") && !slices.Contains(a.Categories, "ALL") {
				return nil
			}
			switch a.ValidationState {
			case "VALID":
				found = yes()
			case "INVALID":
			default:
				if !found.known || !found.value {
					found = unknownBecause(tie(googlecloud.Unreadable{Problem: fmt.Sprintf("holds a security contact with validationState %q", a.ValidationState)}))
				}
			}
			return nil
		}, nil)
		if err != nil {
			return unknownBecause(err), nil
		}
		return found, nil
	})
	return t
}

// channelReaches says whether a channel delivers to a person: enabled, not
// waiting for verification, and not Pub/Sub, which delivers to a program.
func channelReaches(c channelAnswer) bool {
	return *c.Enabled && c.VerificationStatus != "UNVERIFIED" && c.Type != "pubsub"
}

// userMetric is the log-based metric a condition's filter or query reads,
// from metric.type="logging.googleapis.com/user/NAME".
var userMetric = regexp.MustCompile(`metric\.type\s*=\s*"logging\.googleapis\.com/user/([^"]+)"`)

// methodTerm is a comparison of protoPayload.methodName in a Logging query,
// with NOT or - before it when it is negated.
var methodTerm = regexp.MustCompile(`(?i)(\bNOT\s+|-)?protoPayload\.methodName\s*(=~|=|:)\s*("(?:[^"\\]|\\.)*"|[^\s()]+)`)

// grouped finds what makes a Logging filter more than a list of terms joined
// by AND: an OR, or a negated group.
var grouped = regexp.MustCompile(`(?i)\bOR\b|\bNOT\s*\(|-\(`)

// watchesSetIamPolicy says whether a Logging filter matches SetIamPolicy
// entries. It is true when the filter is terms joined by AND and one of them
// compares protoPayload.methodName to a value naming SetIamPolicy without
// negating it, and false when the filter never names SetIamPolicy. Any other
// filter that names it, such as one with an OR, is taken both ways.
func watchesSetIamPolicy(filter string) tri {
	if !strings.Contains(strings.ToLower(filter), "setiampolicy") {
		return no()
	}
	if !grouped.MatchString(filter) {
		for _, m := range methodTerm.FindAllStringSubmatch(filter, -1) {
			if m[1] == "" && strings.Contains(strings.ToLower(m[3]), "setiampolicy") {
				return yes()
			}
		}
	}
	return unknownBecause(googlecloud.Unreadable{Problem: "holds a filter that names SetIamPolicy in a way the collector doesn't read"})
}

// policyJudgment is one alert policy as the counts read it.
type policyJudgment struct {
	enabled   bool
	reaches   tri
	watchLogs tri
	watchIAM  tri
}

// judgePolicy says whether an alert policy reaches a person, watches logs,
// and watches IAM changes. A condition the collector doesn't read, such as
// an MQL, PromQL or SQL query, is taken both ways, and so is a log-based
// metric the project's list doesn't hold.
func judgePolicy(p alertPolicyAnswer, channels map[string]channelAnswer, channelsErr error, metrics map[string]logMetricAnswer, metricsErr error, tie, metricsTie func(error) error) policyJudgment {
	j := policyJudgment{enabled: *p.Enabled}
	var reach []tri
	for _, name := range p.NotificationChannels {
		switch c, ok := channels[name]; {
		case channelsErr != nil:
			reach = append(reach, unknownBecause(channelsErr))
		case ok:
			reach = append(reach, tri{known: true, value: channelReaches(c)})
		default:
			reach = append(reach, unknownBecause(tie(googlecloud.Unreadable{Problem: "holds an alert policy whose notification channel isn't in the project's channel list"})))
		}
	}
	j.reaches = anyOf(reach)
	if !j.enabled {
		j.reaches = no()
	}
	watch := func(filter string) tri {
		t := watchesSetIamPolicy(filter)
		if !t.known {
			t.err = tie(t.err)
		}
		return t
	}
	var logs, iam []tri
	for _, c := range p.Conditions {
		switch {
		case c.MatchedLog != nil:
			logs = append(logs, yes())
			iam = append(iam, watch(c.MatchedLog.Filter))
		case c.Threshold != nil || c.Absent != nil:
			filter := ""
			if c.Threshold != nil {
				filter = c.Threshold.Filter
			} else {
				filter = c.Absent.Filter
			}
			m := userMetric.FindStringSubmatch(filter)
			if m == nil {
				logs, iam = append(logs, no()), append(iam, no())
				continue
			}
			logs = append(logs, yes())
			metric, ok := metrics[m[1]]
			switch {
			case metricsErr != nil:
				iam = append(iam, unknownBecause(metricsErr))
			case !ok:
				iam = append(iam, unknownBecause(metricsTie(googlecloud.Unreadable{Problem: "doesn't hold a log-based metric an alert policy reads"})))
			case metric.Disabled || c.Absent != nil:
				iam = append(iam, no())
			default:
				iam = append(iam, watch(metric.Filter))
			}
		default:
			why := tie(googlecloud.Unreadable{Problem: "holds an alert condition that is a query or a kind the collector doesn't read"})
			logs, iam = append(logs, unknownBecause(why)), append(iam, unknownBecause(why))
		}
	}
	j.watchLogs, j.watchIAM = anyOf(logs), anyOf(iam)
	return j
}

// projectAlerting reads the project's alerting and writes it for the run's
// level. An alert reaches a person when its policy is enabled and one of
// its channels does. It watches IAM changes when it also has a condition on
// SetIamPolicy entries, directly or through a log-based metric. i is the
// project's place in project_ids.
func projectAlerting(ctx context.Context, level componentsdk.Level, client *googlecloud.Client, contacts *contactLevels, gaps gapLog, i int, project projectRead) *ProjectAlerting {
	at := func(field string) string { return rowPointer("/projects", i, "alerting/"+field) }
	out := &ProjectAlerting{}
	r := readAlerting(ctx, client, contacts, project)
	audit := level.AtLeast(componentsdk.LevelAudit)

	switch {
	case r.contact.known:
		out.SecurityContactPresent = new(r.contact.value)
	default:
		gaps.notCollected(r.contact.err, at("security_contact_present"))
	}

	channels := map[string]channelAnswer{}
	for _, c := range r.channels {
		channels[c.Name] = c
	}
	if r.policiesErr != nil {
		for _, f := range []string{"alert_reaches_person_present", "iam_change_alert_present"} {
			gaps.notCollected(r.policiesErr, at(f))
		}
		if audit {
			for _, f := range []string{"policy_count", "enabled_policy_count", "reaching_person_count", "log_alert_count", "iam_change_alert_count", "policies"} {
				gaps.notCollected(r.policiesErr, at(f))
			}
		}
	} else {
		var reaches, watchesIAM, logAlerts []tri
		enabled := 0
		rows := []AlertPolicy{}
		for _, p := range r.policies {
			j := judgePolicy(p, channels, r.channelsErr, r.metrics, r.metricsErr, r.tie[p.Name], r.metricsTie)
			if j.enabled {
				enabled++
			}
			iam := j.watchIAM
			switch {
			case j.reaches.known && !j.reaches.value:
				iam = no()
			case !j.reaches.known && iam.known && iam.value:
				iam = j.reaches
			}
			reaches, watchesIAM, logAlerts = append(reaches, j.reaches), append(watchesIAM, iam), append(logAlerts, j.watchLogs)
			rows = append(rows, AlertPolicy{ID: p.Name[strings.LastIndex(p.Name, "/")+1:], Enabled: j.enabled})
		}
		set := func(field string, t tri) *bool {
			if !t.known {
				gaps.notCollected(t.err, at(field))
				return nil
			}
			return new(t.value)
		}
		out.AlertReachesPersonPresent = set("alert_reaches_person_present", anyOf(reaches))
		iamPresent := anyOf(watchesIAM)
		if r.metricsErr != nil {
			// The value rests on the log-based metrics too, even when another
			// policy decides it.
			iamPresent = unknownBecause(r.metricsErr)
		}
		out.IAMChangeAlertPresent = set("iam_change_alert_present", iamPresent)
		if audit {
			count := func(field string, ts []tri) *int {
				n := 0
				for _, t := range ts {
					if !t.known {
						gaps.notCollected(t.err, at(field))
						return nil
					}
					if t.value {
						n++
					}
				}
				return &n
			}
			out.PolicyCount = new(len(r.policies))
			out.EnabledPolicyCount = &enabled
			out.ReachingPersonCount = count("reaching_person_count", reaches)
			out.LogAlertCount = count("log_alert_count", logAlerts)
			out.IAMChangeAlertCount = count("iam_change_alert_count", watchesIAM)
			order := make([]int, len(rows))
			for k := range order {
				order[k] = k
			}
			slices.SortStableFunc(order, func(a, b int) int { return strings.Compare(rows[a].ID, rows[b].ID) })
			sorted := make([]AlertPolicy, len(rows))
			for k, from := range order {
				row := rows[from]
				cell := func(field string, t tri) *bool {
					if !t.known {
						gaps.notCollected(t.err, rowPointer(at("policies"), k, field))
						return nil
					}
					return new(t.value)
				}
				row.ReachesPerson = cell("reaches_person", reaches[from])
				row.WatchesLogs = cell("watches_logs", logAlerts[from])
				row.IAMChangeAlert = cell("iam_change_alert", watchesIAM[from])
				sorted[k] = row
			}
			out.Policies = sorted
		}
	}

	if !audit {
		return out
	}
	if r.channelsErr != nil {
		gaps.notCollected(r.channelsErr, at("channels_by_type"))
		gaps.notCollected(r.channelsErr, at("unverified_channel_count"))
		return out
	}
	out.ChannelsByType = map[string]int{}
	for _, k := range channelKinds {
		out.ChannelsByType[k] = 0
	}
	unverified := 0
	for _, c := range r.channels {
		if c.VerificationStatus == "UNVERIFIED" {
			unverified++
		}
		if !*c.Enabled {
			continue
		}
		kind, ok := channelTypes[c.Type]
		if !ok {
			kind = "other"
		}
		out.ChannelsByType[kind]++
	}
	out.UnverifiedChannelCount = &unverified
	return out
}
