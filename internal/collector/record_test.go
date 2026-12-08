//go:build record

package collector

import (
	"os"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"
)

// TestRecord records the google-cloud sandbox to
// testdata/recordings/google-cloud.json for the collectortest suite. It
// signs in with an access token from GOOGLE_OAUTH_ACCESS_TOKEN, such as
// gcloud auth print-access-token --impersonate-service-account for the
// collector's service account with its scopes, and reads the three
// configured projects from SANDBOX_GOOGLE_CLOUD_* variables. It skips when
// any is not set. Every SANDBOX_ variable's value becomes a fake in the
// recording, the ones the sandbox's roster names as the roster's
// placeholders, and Record writes nothing if one remains. Export the
// sandbox's project numbers, folder, access policy and service account key
// IDs as SANDBOX_ variables too, so they are replaced:
//
//	GOOGLE_OAUTH_ACCESS_TOKEN=... SANDBOX_GOOGLE_CLOUD_MAIN_PROJECT=... make record
func TestRecord(t *testing.T) {
	t.Run("google-cloud", func(t *testing.T) {
		main, secured, denied := os.Getenv("SANDBOX_GOOGLE_CLOUD_MAIN_PROJECT"), os.Getenv("SANDBOX_GOOGLE_CLOUD_SECURED_PROJECT"), os.Getenv("SANDBOX_GOOGLE_CLOUD_DENIED_PROJECT")
		token := os.Getenv(accessTokenEnv)
		if main == "" || secured == "" || denied == "" || token == "" {
			t.Skip("set SANDBOX_GOOGLE_CLOUD_MAIN_PROJECT, _SECURED_PROJECT, _DENIED_PROJECT and " + accessTokenEnv + " to record")
		}
		report, err := collectortest.Record(collectortest.RecordOptions{
			Spec: Spec("record", "collectortest"),
			Run:  Run,
			Config: map[string]any{
				"auth_mode":   AuthAccessToken,
				"project_ids": []any{main, secured, denied},
				"level":       "audit",
				// One read at a time, so the recording's calls, and the
				// collector result the kit compares across runs, come in
				// the same order every run.
				"parallel_reads": 1,
			},
			Secrets: map[string]string{accessTokenEnv: token},
			Out:     "testdata/recordings/google-cloud.json",
			Scrub: collectortest.ScrubRules{
				Identifiers: collectortest.EnvIdentifiers("SANDBOX_", kitIdentifiers),
				Patterns:    recordScrubPatterns,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.ExitCode != 0 {
			t.Errorf("the recorded run exited %d: %+v", report.ExitCode, report.Failure)
		}
		t.Logf("recorded %d responses, replaced %v", report.Responses, report.Replaced)
	})
}

// kitIdentifiers are the fakes the recording names the sandbox's
// identifiers by: the same stand-ins the sandbox's roster.json uses as
// placeholders, so the simulator, the roster and the recording agree. Every
// other SANDBOX_ variable becomes a stable fake of its own.
var kitIdentifiers = map[string]string{
	"SANDBOX_GOOGLE_CLOUD_ORG_ID":          "123456789012",
	"SANDBOX_GOOGLE_CLOUD_DOMAIN":          "example.com",
	"SANDBOX_GOOGLE_CLOUD_MAIN_PROJECT":    "epack-sbx-main",
	"SANDBOX_GOOGLE_CLOUD_SECURED_PROJECT": "epack-sbx-secured",
	"SANDBOX_GOOGLE_CLOUD_DENIED_PROJECT":  "epack-sbx-denied",
	"SANDBOX_GOOGLE_CLOUD_HOME_PROJECT":    "epack-sbx-home",
	// The external account keeps a domain of its own, so the replay still
	// tells it from the organization's members.
	"SANDBOX_GOOGLE_CLOUD_EXTERNAL_MEMBER": "external-viewer@example.net",
}
