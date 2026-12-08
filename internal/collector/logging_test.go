package collector

import (
	"encoding/json"
	"testing"
)

func TestDataAccessOn(t *testing.T) {
	cases := map[string]struct {
		policies []string
		want     bool
	}{
		"no audit configs": {[]string{`{}`, `{}`}, false},
		"both types on the project": {
			[]string{`{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"},{"logType":"DATA_WRITE"}]}]}`},
			true,
		},
		"one type on the project and one above it": {
			[]string{
				`{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"}]}]}`,
				`{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_WRITE"}]}]}`,
			},
			true,
		},
		"only DATA_READ": {
			[]string{`{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"},{"logType":"ADMIN_READ"}]}]}`},
			false,
		},
		"both types for one service only": {
			[]string{`{"auditConfigs":[{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"DATA_READ"},{"logType":"DATA_WRITE"}]}]}`},
			false,
		},
		"an exemption on the project": {
			[]string{
				`{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["user:a@example.com"]}]}]}`,
				`{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"},{"logType":"DATA_WRITE"}]}]}`,
			},
			false,
		},
		"an exemption for one service": {
			[]string{`{"auditConfigs":[
				{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"},{"logType":"DATA_WRITE"}]},
				{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"DATA_WRITE","exemptedMembers":["user:a@example.com"]}]}]}`},
			false,
		},
		"an exemption from ADMIN_READ only": {
			[]string{`{"auditConfigs":[{"service":"allServices","auditLogConfigs":[
				{"logType":"DATA_READ"},{"logType":"DATA_WRITE"},{"logType":"ADMIN_READ","exemptedMembers":["user:a@example.com"]}]}]}`},
			true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var hierarchy []*iamPolicy
			for _, raw := range tc.policies {
				p := &iamPolicy{}
				if err := json.Unmarshal([]byte(raw), p); err != nil {
					t.Fatal(err)
				}
				hierarchy = append(hierarchy, p)
			}
			if got := dataAccessOn(hierarchy); got != tc.want {
				t.Errorf("dataAccessOn = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDestinationKind(t *testing.T) {
	for destination, want := range map[string]string{
		"storage.googleapis.com/my-bucket":                                        "cloud_storage",
		"bigquery.googleapis.com/projects/p/datasets/d":                           "bigquery",
		"pubsub.googleapis.com/projects/p/topics/t":                               "pubsub",
		"logging.googleapis.com/projects/p/locations/global/buckets/_Default":     "logging_bucket",
		"logging.googleapis.com/projects/other-project":                           "project",
		"logging.googleapis.com/organizations/1/locations/global/buckets/central": "logging_bucket",
		"example.com/somewhere":                                                   "other",
	} {
		if got := destinationKind(destination); got != want {
			t.Errorf("destinationKind(%q) = %q, want %q", destination, got, want)
		}
	}
}
