package collector

import (
	"context"
	"errors"
	"fmt"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// threatAnswer is Event Threat Detection's state for a project, which
// Security Command Center answers even where it is not turned on (spec
// question 4).
type threatAnswer struct {
	EffectiveEnablementState string `json:"effectiveEnablementState"`
}

func (a *threatAnswer) Validate() error {
	if a.EffectiveEnablementState == "" {
		return errors.New("has no effectiveEnablementState")
	}
	return nil
}

// projectThreatDetection reads Event Threat Detection's effective state for
// the project. It is on only when the state is ENABLED. A state other than
// ENABLED and DISABLED, such as INGEST_ONLY, is taken both ways. i is the
// project's place in project_ids.
func projectThreatDetection(ctx context.Context, client *googlecloud.Client, gaps gapLog, i int, project string) *ProjectThreatDetection {
	var a threatAnswer
	if err := client.Get(ctx, googlecloud.OpGetThreatDetection, googlecloud.ThreatDetectionURL(project), &a); err != nil {
		gaps.notCollected(err, rowPointer("/projects", i, "threat_detection"))
		return nil
	}
	out := &ProjectThreatDetection{State: a.EffectiveEnablementState}
	switch a.EffectiveEnablementState {
	case "ENABLED":
		out.Enabled = new(true)
	case "DISABLED":
		out.Enabled = new(false)
	default:
		gaps.notCollected(componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("the threat detection state is %q", a.EffectiveEnablementState)),
			rowPointer("/projects", i, "threat_detection/enabled"))
	}
	return out
}
