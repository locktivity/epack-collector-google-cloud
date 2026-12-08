package collector

import (
	"fmt"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/docs/schema"
	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

const (
	// artifactPath is where the collector's detailed artifact sits in the
	// pack, the path componentsdk.ArtifactPath gives a file with no schema ID.
	artifactPath = "artifacts/google-cloud.details.json"

	// accessTokenEnv is the variable an access token arrives in with
	// auth_mode access_token.
	accessTokenEnv = "GOOGLE_OAUTH_ACCESS_TOKEN"

	// githubTokenURLEnv and githubTokenEnv are the variables a GitHub
	// Actions job with id-token: write sets, which auth_mode oidc reads.
	githubTokenURLEnv = "ACTIONS_ID_TOKEN_REQUEST_URL"
	githubTokenEnv    = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
)

// Spec describes the collector to componentsdk.RunCollector.
func Spec(version, commit string) componentsdk.CollectorSpec {
	return componentsdk.CollectorSpec{
		Name:         "google-cloud",
		Version:      version,
		Commit:       commit,
		Description:  "Collects how a list of Google Cloud projects expose storage, databases and networks, who holds and changed roles on them, which service accounts and API keys can reach them, their open Security Command Center findings, and how their audit logs are kept and alerted on",
		Timeout:      15 * time.Minute,
		Schemas:      map[string][]byte{artifactPath: schema.Artifact},
		Methods:      schema.Methods(),
		Writes:       []string{cloudSchema, accessSchema},
		TraceMap:     schema.TraceMap,
		ConfigSchema: schema.Config,
		Levels:       schema.Levels,
	}
}

// Run is the collector's handler. It fails only for invalid configuration or
// a failed sign-in, and otherwise emits what it collected.
func Run(ctx componentsdk.CollectorContext) error {
	cfg, err := ParseConfig(ctx.Config())
	if err != nil {
		return componentsdk.NewConfigError("%w", err)
	}

	hosts := append([]string{}, googlecloud.APIHosts...)
	var gh googlecloud.GitHubOIDC
	token := ""
	switch cfg.AuthMode {
	case AuthOIDC:
		gh = googlecloud.GitHubOIDC{RequestURL: ctx.Secret(githubTokenURLEnv), RequestToken: ctx.Secret(githubTokenEnv)}
		if gh.RequestURL == "" || gh.RequestToken == "" {
			return componentsdk.NewConfigError("auth_mode oidc needs %s and %s, which a GitHub Actions job with id-token: write sets", githubTokenURLEnv, githubTokenEnv)
		}
		if gh.Host() == "" {
			return componentsdk.NewConfigError("%s is not a URL", githubTokenURLEnv)
		}
		hosts = append(hosts, gh.Host())
	case AuthAccessToken:
		token = ctx.Secret(accessTokenEnv)
		if token == "" {
			return componentsdk.NewConfigError("auth_mode access_token needs %s", accessTokenEnv)
		}
	}

	httpClient := componentsdk.NewHTTPClient(ctx, componentsdk.HTTPOptions{
		CredentialHosts: hosts,
		VendorCode:      googlecloud.VendorCode,
		TemplateRoute:   googlecloud.TemplateRoute,
	})

	if cfg.AuthMode == AuthOIDC {
		signIn, step := componentsdk.StartCollectorStep(ctx, "sign_in", "Signing in through Workload Identity Federation")
		token, err = googlecloud.SignInWithGitHub(signIn.Context(), httpClient, gh, cfg.WorkloadIdentityProvider, cfg.ServiceAccount)
		step.End()
		if err != nil {
			return fmt.Errorf("signing in: %w", err)
		}
		componentsdk.Records(ctx).SignedInAs(componentsdk.Principal{
			Provider:        "google-cloud",
			Kind:            "service_account",
			ID:              cfg.ServiceAccount,
			AuthMethod:      componentsdk.AuthWorkloadIdentity,
			RequestedScopes: googlecloud.Scopes,
		})
	}

	output, posture, accessFile, err := collect(ctx, googlecloud.NewClient(httpClient, token), cfg)
	if err != nil {
		return err
	}
	artifacts := []componentsdk.CollectedArtifact{
		componentsdk.JSONArtifact(artifactPath, output, componentsdk.ArtifactMeta{
			DisplayName: "Google Cloud projects",
			Description: "The organization above the configured Google Cloud projects, and each project's settings and resources.",
		}),
	}
	if posture != nil {
		artifacts = append(artifacts, componentsdk.JSONArtifact(cloudPath, posture, componentsdk.ArtifactMeta{
			Schema:      cloudSchema,
			DisplayName: "Google Cloud posture",
			Description: "Audit logging, storage, databases, networks, backups and threat detection in each configured project.",
		}))
	}
	if accessFile != nil {
		artifacts = append(artifacts, componentsdk.JSONArtifact(accessPath, accessFile, componentsdk.ArtifactMeta{
			Schema:      accessSchema,
			DisplayName: "Google Cloud access posture",
			Description: "Who holds roles on the configured projects, and how they sign in, in total and per project.",
		}))
	}
	return ctx.Emit(artifacts)
}
