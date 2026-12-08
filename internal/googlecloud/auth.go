package googlecloud

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// Scopes are the OAuth scopes the collector's access token asks for: Google
// Cloud, and Cloud Identity groups read-only, whose members it reads when a
// role is held through a group. The token asks for cloud-platform rather
// than cloud-platform.read-only because Compute Engine, Cloud SQL, IAM,
// Cloud Asset, Organization Policy, Recommender, Security Command Center and
// Access Context Manager refuse the read-only scope with
// ACCESS_TOKEN_SCOPE_INSUFFICIENT, as the sandbox's recording shows. What
// the token can do is limited by the service account's read-only role.
var Scopes = []string{
	"https://www.googleapis.com/auth/cloud-platform",
	"https://www.googleapis.com/auth/cloud-identity.groups.readonly",
}

// GitHubOIDC holds what a GitHub Actions job gives the collector to sign in
// with: the URL and bearer token it requests the job's OIDC token with.
type GitHubOIDC struct {
	RequestURL   string
	RequestToken string
}

// Host is the host the job's OIDC token is requested from, which receives
// the request token.
func (g GitHubOIDC) Host() string {
	u, err := url.Parse(g.RequestURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// SignInWithGitHub exchanges the job's OIDC token for an access token of
// serviceAccount: GitHub's token for the provider's audience, Google's
// Security Token Service's federated token for that, and the service
// account's access token for the federated one. provider is the workload
// identity provider's full name, projects/N/locations/global/
// workloadIdentityPools/P/providers/R.
func SignInWithGitHub(ctx context.Context, httpClient *http.Client, gh GitHubOIDC, provider, serviceAccount string) (string, error) {
	audience := "https://iam.googleapis.com/" + provider
	tokenURL, err := withQuery(gh.RequestURL, "audience", audience)
	if err != nil {
		return "", componentsdk.CodeError(componentsdk.CodeConfigInvalid, fmt.Errorf("the GitHub token URL: %w", err))
	}
	var idToken struct {
		Value string `json:"value"`
	}
	ghClient := NewClient(httpClient, gh.RequestToken)
	if err := ghClient.Get(ctx, OpGitHubToken, tokenURL, &idToken); err != nil {
		return "", err
	}
	if idToken.Value == "" {
		return "", componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: the response has no value", OpGitHubToken))
	}

	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"audience":             {"//iam.googleapis.com/" + provider},
		"scope":                {"https://www.googleapis.com/auth/cloud-platform"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token":        {idToken.Value},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:jwt"},
	}
	stsCtx := componentsdk.WithOperation(ctx, componentsdk.Operation{Name: OpExchangeToken, Safe: true})
	req, err := http.NewRequestWithContext(stsCtx, http.MethodPost, "https://sts.googleapis.com/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var federated struct {
		AccessToken string `json:"access_token"`
	}
	if _, err := send(httpClient, req, OpExchangeToken, &federated); err != nil {
		return "", refusedExchange(err)
	}
	if federated.AccessToken == "" {
		return "", componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: the response has no access_token", OpExchangeToken))
	}

	var access struct {
		AccessToken string `json:"accessToken"`
	}
	generate := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + url.PathEscape(serviceAccount) + ":generateAccessToken"
	if err := NewClient(httpClient, federated.AccessToken).Post(ctx, OpGenerateAccessToken, generate, map[string]any{"scope": Scopes}, &access); err != nil {
		return "", err
	}
	if access.AccessToken == "" {
		return "", componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: the response has no accessToken", OpGenerateAccessToken))
	}
	return access.AccessToken, nil
}

// refusedExchange marks the Security Token Service's refusal of the job's
// token as a failed sign-in. It answers 400 with invalid_grant when the
// token is expired or fails the provider's attribute condition, and with
// unauthorized_client when the provider or its pool is disabled.
func refusedExchange(err error) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest &&
		(apiErr.Reason == "invalid_grant" || apiErr.Reason == "unauthorized_client") {
		return componentsdk.CodeError(componentsdk.CodeAuthFailed, err)
	}
	return err
}
