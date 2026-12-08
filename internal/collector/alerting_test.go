package collector

import "testing"

func TestWatchesSetIamPolicy(t *testing.T) {
	cases := []struct {
		filter      string
		known, want bool
	}{
		{`protoPayload.methodName="SetIamPolicy"`, true, true},
		{`protoPayload.methodName="SetIamPolicy" AND NOT protoPayload.authenticationInfo.principalEmail="seed@example.com"`, true, true},
		{`resource.type="project" protoPayload.methodName:SetIamPolicy`, true, true},
		{`protoPayload.methodName=~"(?i)setiampolicy"`, true, true},
		{`protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"`, true, false},
		{``, true, false},
		{`NOT protoPayload.methodName="SetIamPolicy"`, false, false},
		{`protoPayload.methodName="SetIamPolicy" OR protoPayload.methodName="storage.setIamPermissions"`, false, false},
		{`NOT (protoPayload.methodName="SetIamPolicy" AND resource.type="gcs_bucket")`, false, false},
		{`protoPayload.request.note="SetIamPolicy"`, false, false},
	}
	for _, c := range cases {
		got := watchesSetIamPolicy(c.filter)
		if got.known != c.known || (got.known && got.value != c.want) {
			t.Errorf("watchesSetIamPolicy(%q) = known %v, value %v; want known %v, value %v", c.filter, got.known, got.value, c.known, c.want)
		}
	}
}

func TestChannelReaches(t *testing.T) {
	on, off := true, false
	cases := []struct {
		c    channelAnswer
		want bool
	}{
		{channelAnswer{Type: "email", Enabled: &on}, true},
		{channelAnswer{Type: "sms", Enabled: &on, VerificationStatus: "VERIFIED"}, true},
		{channelAnswer{Type: "sms", Enabled: &on, VerificationStatus: "UNVERIFIED"}, false},
		{channelAnswer{Type: "email", Enabled: &off}, false},
		{channelAnswer{Type: "pubsub", Enabled: &on}, false},
	}
	for _, c := range cases {
		if got := channelReaches(c.c); got != c.want {
			t.Errorf("channelReaches(%+v) = %v, want %v", c.c, got, c.want)
		}
	}
}
