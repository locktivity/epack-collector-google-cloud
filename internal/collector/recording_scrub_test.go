package collector

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"
)

// recordScrubPatterns remove from a recording what a public repository must
// not hold and Record's own rules don't know: Google's opaque access
// tokens, which carry no bearer prefix in a token response. Display names
// stay: the organization's is its domain, which the identifier rules
// replace, and the sandbox's others are the roster's own labels.
var recordScrubPatterns = []collectortest.ScrubPattern{
	{Pattern: googleAccessToken, Replace: "ya29.REDACTED"},
	{Pattern: regexp.MustCompile(`"(access_token|accessToken|id_token|refresh_token)"\s*:\s*"[^"]*"`), Replace: `"$1": "REDACTED"`},
	{Pattern: googleAccountID, Replace: "users/100000000000000000001"},
	{Pattern: serviceAccountID, Replace: `"$1": "100000000000000000002"`},
	{Pattern: serviceAccountKeyID, Replace: "/keys/" + fakeKeyID},
	{Pattern: callerUserAgent, Replace: `"callerSuppliedUserAgent": "scrubbed"`},
}

// fakeKeyID stands in for a service account key's ID.
const fakeKeyID = "0000000000000000000000000000000000000000"

var (
	googleAccessToken = regexp.MustCompile(`\bya29\.[A-Za-z0-9._-]{20,}`)
	// googleAccountID is a Google account's numeric ID, which Cloud
	// Identity names a group member by.
	googleAccountID = regexp.MustCompile(`users/[0-9]{15,}`)
	// serviceAccountID is a service account's numeric unique ID and OAuth
	// client ID, and serviceAccountKeyID a key's ID, none of which the
	// collector reads.
	serviceAccountID    = regexp.MustCompile(`"(uniqueId|oauth2ClientId)"\s*:\s*"[0-9]{15,}"`)
	serviceAccountKeyID = regexp.MustCompile(`/keys/[0-9a-f]{40}`)
	// callerUserAgent is the client an audit log entry's caller used, which
	// names the browser and operating system of a console session.
	callerUserAgent = regexp.MustCompile(`"callerSuppliedUserAgent"\s*:\s*"(?:[^"\\]|\\.)*"`)
	recordedEmail   = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	fakeEmail       = regexp.MustCompile(`@(example\.(com|net)|(epack-sbx-[a-z]+\.)?iam\.gserviceaccount\.com|[a-z-]+\.iam\.gserviceaccount\.com|developer\.gserviceaccount\.com|gcp-sa-[a-z-]+\.iam\.gserviceaccount\.com)$`)
)

func TestRecordScrubPatterns(t *testing.T) {
	got := `{"access_token": "ya29.a0AfB_byC1234567890abcdefghij", "accessToken":"ya29.c.b0Aaek1234567890abcdefghijk", "note": "ya29.c.b0Aaek1234567890abcdefghijk"}`
	for _, p := range recordScrubPatterns {
		got = p.Pattern.ReplaceAllString(got, p.Replace)
	}
	if want := `{"access_token": "REDACTED", "accessToken": "REDACTED", "note": "ya29.REDACTED"}`; got != want {
		t.Errorf("scrubbed to %s, want %s", got, want)
	}
}

// TestRecordingsScrubbed fails while a committed recording still holds a
// Google access token or an email address outside example.com and Google's
// service account domains. testdata/probe holds the probe's recording of
// every read the collector will make, which the slices after A build on
// until their own recordings replace it.
func TestRecordingsScrubbed(t *testing.T) {
	var paths []string
	for _, dir := range []string{"recordings", "probe"} {
		found, err := filepath.Glob(filepath.Join("testdata", dir, "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, found...)
	}
	if len(paths) == 0 {
		t.Fatal("no recordings in testdata")
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if googleAccessToken.Match(raw) {
			t.Errorf("%s: holds a Google access token", path)
		}
		for _, m := range serviceAccountID.FindAll(raw, -1) {
			if !regexp.MustCompile(`"100000000000000000002"$`).Match(m) {
				t.Errorf("%s: holds a service account ID: %s", path, m)
			}
		}
		for _, m := range serviceAccountKeyID.FindAll(raw, -1) {
			if string(m) != "/keys/"+fakeKeyID {
				t.Errorf("%s: holds a service account key ID: %s", path, m)
			}
		}
		for _, id := range googleAccountID.FindAll(raw, -1) {
			if string(id) != "users/100000000000000000001" {
				t.Errorf("%s: holds a Google account ID: %s", path, id)
			}
		}
		for _, email := range recordedEmail.FindAll(raw, -1) {
			if !fakeEmail.Match(email) {
				t.Errorf("%s: holds an email address outside example.com: %s", path, email)
			}
		}
	}
}
