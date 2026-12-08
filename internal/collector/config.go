package collector

import (
	"errors"
	"fmt"
)

// Auth modes.
const (
	// AuthOIDC signs in from a GitHub Actions job: the job's OIDC token is
	// exchanged through a workload identity provider for a service
	// account's access token.
	AuthOIDC = "oidc"
	// AuthAccessToken signs in with an access token the caller already
	// holds, such as one from gcloud auth print-access-token
	// --impersonate-service-account.
	AuthAccessToken = "access_token"
)

// Config is the collector's configuration from epack.yaml. The SDK reads
// the level key itself, through componentsdk.CollectorContext.Level.
type Config struct {
	// ProjectIDs are the projects to collect from, in the order the
	// artifacts list them.
	ProjectIDs []string
	AuthMode   string
	// WorkloadIdentityProvider and ServiceAccount are what AuthOIDC signs
	// in through.
	WorkloadIdentityProvider string
	ServiceAccount           string
	// ParallelReads is how many reads run at once, across the projects and
	// their service accounts. At 1 they run one after another, in order.
	ParallelReads int
	// EventsDays is how many days back the role changes are read from the
	// Admin Activity audit logs.
	EventsDays int
}

// defaultParallelReads keeps a 500-project organization inside the run's
// 15-minute budget and inside Google's per-minute quotas, which all of the
// collector's calls count against.
const defaultParallelReads = 8

// defaultEventsDays is the role changes' window. Google keeps Admin Activity
// logs for 400 days, the longest window.
const (
	defaultEventsDays = 90
	maxEventsDays     = 400
)

// ParseConfig reads Config from the collector's config. The SDK has already
// checked the config against docs/schema/config.json, so a config that
// reaches it matches. A missing or malformed field is still an error, which
// Run reports as a config error (exit 2).
func ParseConfig(raw map[string]any) (Config, error) {
	var cfg Config
	list, ok := raw["project_ids"].([]any)
	if !ok || len(list) == 0 {
		return Config{}, errors.New("project_ids must list at least one project")
	}
	seen := map[string]bool{}
	for i, v := range list {
		id, ok := v.(string)
		if !ok || id == "" {
			return Config{}, fmt.Errorf("project_ids[%d] must be a non-empty string", i)
		}
		if seen[id] {
			return Config{}, fmt.Errorf("project_ids lists project %d twice", i+1)
		}
		seen[id] = true
		cfg.ProjectIDs = append(cfg.ProjectIDs, id)
	}
	cfg.AuthMode, _ = raw["auth_mode"].(string)
	switch cfg.AuthMode {
	case AuthOIDC:
		cfg.WorkloadIdentityProvider, _ = raw["workload_identity_provider"].(string)
		cfg.ServiceAccount, _ = raw["service_account"].(string)
		if cfg.WorkloadIdentityProvider == "" || cfg.ServiceAccount == "" {
			return Config{}, errors.New("auth_mode oidc needs workload_identity_provider and service_account")
		}
	case AuthAccessToken:
	default:
		return Config{}, errors.New("auth_mode must be oidc or access_token")
	}
	var err error
	if cfg.ParallelReads, err = wholeNumber(raw, "parallel_reads", defaultParallelReads, 1, 32); err != nil {
		return Config{}, err
	}
	if cfg.EventsDays, err = wholeNumber(raw, "events_days", defaultEventsDays, 1, maxEventsDays); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// wholeNumber reads the config key as a whole number from lowest to
// highest, or def when it is not set. JSON gives numbers as float64, and a
// config built in Go as int.
func wholeNumber(raw map[string]any, key string, def, lowest, highest int) (int, error) {
	v, ok := raw[key]
	if !ok {
		return def, nil
	}
	var n float64
	switch v := v.(type) {
	case float64:
		n = v
	case int:
		n = float64(v)
	default:
		n = -1
	}
	if n != float64(int(n)) || n < float64(lowest) || n > float64(highest) {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d", key, lowest, highest)
	}
	return int(n), nil
}
