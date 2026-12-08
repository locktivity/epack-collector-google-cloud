package collector

import (
	"errors"
	"strings"
	"testing"

	"github.com/locktivity/epack/componentsdk"
)

func TestTallyGapsNameTheirArea(t *testing.T) {
	unjudged := judgment{err: componentsdk.CodeError(componentsdk.CodeNotRead, errors.New("unjudged"))}
	cases := map[string]struct {
		file   string
		record func(gapLog)
	}{
		"database": {"internal/collector/database.go", func(gaps gapLog) {
			projectDatabase(componentsdk.LevelAudit, gaps, 0, []instanceRead{{multiZone: unjudged}}, nil)
		}},
		"credentials": {"internal/collector/credentials.go", func(gaps gapLog) {
			var tally credentialTally
			tally.addAccount(serviceAccountRead{neverExpiring: unjudged, overdue: known(false), unrestricted: known(false), write: known(false)})
			credentialSummary(componentsdk.LevelAudit, gaps, "/access", tally, nil)
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &componentsdk.Recorder{}
			c.record(gapLog{rec: rec})
			gaps := rec.Gaps()
			if len(gaps) == 0 {
				t.Fatal("recorded no gap")
			}
			for _, g := range gaps {
				if !strings.HasPrefix(g.Source, c.file+":") {
					t.Errorf("gap at %s names %q, want a line in %s", g.Pointer, g.Source, c.file)
				}
			}
		})
	}
}
