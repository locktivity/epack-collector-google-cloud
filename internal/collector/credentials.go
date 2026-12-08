package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// rotationAge is how old a key or an API key may be before it is overdue
// for rotation.
const rotationAge = 90 * 24 * time.Hour

// neverExpires is the validBeforeTime Google gives a key it makes, which
// does not expire.
const neverExpires = "9999-12-31T23:59:59Z"

// serviceAccountRead is one enabled service account and what the collector
// judged of it. A disabled service account can't sign in, so it is not a
// credential.
type serviceAccountRead struct {
	email         string
	activeKeys    int
	keysErr       error
	neverExpiring judgment
	overdue       judgment
	// compliant is whether every active key is within the rotation age,
	// for the deprecated cloud-posture iam values.
	compliant    judgment
	unrestricted judgment
	write        judgment
}

// apiKeyRead is one API key and what the collector judged of it.
type apiKeyRead struct {
	name          string
	neverExpiring bool
	overdue       bool
	unrestricted  bool
	write         judgment
}

// credentialsRead is a project's service accounts and API keys.
type credentialsRead struct {
	accountsErr error
	accounts    []serviceAccountRead
	keysErr     error
	apiKeys     []apiKeyRead
}

// readCredentials reads the project's enabled service accounts and the
// roles they hold, and its API keys, and judges each. readKeys reads each
// service account's keys after.
func readCredentials(ctx context.Context, client *googlecloud.Client, iam *policies, people *groups, project projectRead, now time.Time) credentialsRead {
	var out credentialsRead
	var emails []string
	out.accountsErr = client.List(ctx, googlecloud.OpListServiceAccounts, googlecloud.ServiceAccountsURL(project.id), "accounts", func(raw json.RawMessage) error {
		var a struct {
			Email    string `json:"email"`
			Disabled bool   `json:"disabled"`
		}
		if json.Unmarshal(raw, &a) != nil || a.Email == "" {
			return errors.New("holds a service account with no email")
		}
		if !a.Disabled {
			emails = append(emails, strings.ToLower(a.Email))
		}
		return nil
	})
	if out.accountsErr == nil {
		roles, rolesErr := serviceAccountRoles(ctx, iam, people, project)
		for _, email := range emails {
			out.accounts = append(out.accounts, judgeRoles(email, roles[email], rolesErr))
		}
	}

	out.keysErr = client.List(ctx, googlecloud.OpListAPIKeys, googlecloud.APIKeysURL(project.id), "keys", func(raw json.RawMessage) error {
		var k apiKeyAnswer
		if err := json.Unmarshal(raw, &k); err != nil {
			return errors.New("holds an API key that is not an object")
		}
		read, err := judgeAPIKey(k, now)
		if err != nil {
			return err
		}
		out.apiKeys = append(out.apiKeys, read)
		return nil
	})
	return out
}

// serviceAccountRoles returns the roles each service account holds on the
// project or above it, directly or through a group.
func serviceAccountRoles(ctx context.Context, iam *policies, people *groups, project projectRead) (map[string][]string, error) {
	hierarchy, err := iam.hierarchy(ctx, project)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	var first error
	for _, policy := range hierarchy {
		for _, b := range policy.Bindings {
			for _, member := range b.Members {
				kind, rest, _ := strings.Cut(member, ":")
				switch kind {
				case "serviceAccount":
					email := strings.ToLower(rest)
					out[email] = append(out[email], b.Role)
				case "group":
					accounts, err := people.serviceAccounts(ctx, strings.ToLower(rest))
					if err != nil && first == nil {
						first = err
					}
					for _, email := range accounts {
						out[email] = append(out[email], b.Role)
					}
				}
			}
		}
	}
	return out, first
}

// judgeRoles judges a service account by the roles it holds on the project
// or above: it is unrestricted when one is Owner (spec question 9), and has
// write access when one is any but Google's read-only ones (question 10).
func judgeRoles(email string, roles []string, rolesErr error) serviceAccountRead {
	out := serviceAccountRead{email: email}
	switch {
	case slices.Contains(roles, "roles/owner"):
		out.unrestricted = known(true)
	case rolesErr != nil:
		out.unrestricted = judgment{err: rolesErr}
	default:
		out.unrestricted = known(false)
	}
	out.write = writeAccess(roles, rolesErr)
	return out
}

// readKeys reads the service account's user-managed keys and judges them.
// A key is active while it is not disabled and its validBeforeTime is
// ahead. The account never expires when an active key is one Google made,
// which reads 9999-12-31, and is overdue when an active key is older than
// 90 days.
func readKeys(ctx context.Context, client *googlecloud.Client, project string, out *serviceAccountRead, now time.Time) {
	email := out.email
	var never, overdue, stale bool
	err := client.List(ctx, googlecloud.OpListServiceAccountKeys, googlecloud.ServiceAccountKeysURL(project, email), "keys", func(raw json.RawMessage) error {
		var k struct {
			ValidAfterTime  string `json:"validAfterTime"`
			ValidBeforeTime string `json:"validBeforeTime"`
			Disabled        bool   `json:"disabled"`
		}
		if json.Unmarshal(raw, &k) != nil {
			return errors.New("holds a key that is not an object")
		}
		after, err1 := time.Parse(time.RFC3339, k.ValidAfterTime)
		before, err2 := time.Parse(time.RFC3339, k.ValidBeforeTime)
		if err1 != nil || err2 != nil {
			return errors.New("holds a key with no validAfterTime or validBeforeTime")
		}
		if k.Disabled || !before.After(now) {
			return nil
		}
		out.activeKeys++
		never = never || k.ValidBeforeTime == neverExpires
		if now.Sub(after) > rotationAge {
			overdue, stale = true, true
		}
		return nil
	})
	if err != nil {
		out.keysErr = err
		out.neverExpiring, out.overdue, out.compliant = judgment{err: err}, judgment{err: err}, judgment{err: err}
		return
	}
	out.neverExpiring, out.overdue, out.compliant = known(never), known(overdue), known(!stale)
}

// readOnlyRole reports whether a predefined role only reads: Viewer,
// Browser, and those Google names as viewers or readers, such as
// roles/storage.objectViewer. A custom role's name says nothing, so it is
// taken both ways.
func readOnlyRole(role string) (bool, bool) {
	name, predefined := strings.CutPrefix(role, "roles/")
	if !predefined {
		return false, false
	}
	switch name {
	case "viewer", "browser", "iam.securityReviewer":
		return true, true
	}
	lower := strings.ToLower(name[strings.LastIndex(name, ".")+1:])
	return strings.HasSuffix(lower, "viewer") || strings.HasSuffix(lower, "reader"), true
}

// writeAccess judges whether the roles let a service account write or
// administer: any role but Google's read-only ones.
func writeAccess(roles []string, rolesErr error) judgment {
	var unknown error
	for _, role := range roles {
		readOnly, judged := readOnlyRole(role)
		switch {
		case !judged:
			if unknown == nil {
				unknown = componentsdk.CodeError(componentsdk.CodeNotRead, errors.New("a service account holds a custom role, whose permissions the collector does not judge for write access"))
			}
		case !readOnly:
			return known(true)
		}
	}
	if rolesErr != nil {
		return judgment{err: rolesErr}
	}
	if unknown != nil {
		return judgment{err: unknown}
	}
	return known(false)
}

// apiKeyAnswer is one API key.
type apiKeyAnswer struct {
	DisplayName  string `json:"displayName"`
	CreateTime   string `json:"createTime"`
	ExpireTime   string `json:"expireTime"`
	Restrictions *struct {
		APITargets             []json.RawMessage `json:"apiTargets"`
		ServerKeyRestrictions  json.RawMessage   `json:"serverKeyRestrictions"`
		BrowserKeyRestrictions json.RawMessage   `json:"browserKeyRestrictions"`
		AndroidKeyRestrictions json.RawMessage   `json:"androidKeyRestrictions"`
		IOSKeyRestrictions     json.RawMessage   `json:"iosKeyRestrictions"`
	} `json:"restrictions"`
}

// judgeAPIKey judges an API key. It never expires with no expireTime, is
// overdue when made more than 90 days ago, and is unrestricted with neither
// an API target nor an application restriction (question 9). A key with no
// API target can call any API it is enabled for, so it has write access;
// one limited to chosen APIs may or may not, so it is taken both ways
// (question 10).
func judgeAPIKey(k apiKeyAnswer, now time.Time) (apiKeyRead, error) {
	created, err := time.Parse(time.RFC3339, k.CreateTime)
	if err != nil {
		return apiKeyRead{}, errors.New("holds an API key with no createTime")
	}
	out := apiKeyRead{
		name:          k.DisplayName,
		neverExpiring: k.ExpireTime == "",
		overdue:       now.Sub(created) > rotationAge,
	}
	r := k.Restrictions
	targets := r != nil && len(r.APITargets) > 0
	applications := r != nil && (len(r.ServerKeyRestrictions) > 0 || len(r.BrowserKeyRestrictions) > 0 || len(r.AndroidKeyRestrictions) > 0 || len(r.IOSKeyRestrictions) > 0)
	out.unrestricted = !targets && !applications
	if targets {
		out.write = judgment{err: componentsdk.CodeError(componentsdk.CodeNotRead, errors.New("an API key is limited to chosen APIs, and whether they let it write depends on each API"))}
	} else {
		out.write = known(true)
	}
	return out, nil
}

// credentialTally counts the credential values over a set of credentials.
type credentialTally struct {
	total                               int
	never, overdue, unrestricted, write tally
	err                                 error
}

func (t *credentialTally) addAccount(a serviceAccountRead) {
	t.total++
	t.never.add(a.neverExpiring)
	t.overdue.add(a.overdue)
	t.unrestricted.add(a.unrestricted)
	t.write.add(a.write)
}

func (t *credentialTally) addKey(k apiKeyRead) {
	t.total++
	t.never.add(known(k.neverExpiring))
	t.overdue.add(known(k.overdue))
	t.unrestricted.add(known(k.unrestricted))
	t.write.add(k.write)
}

// add counts a project's credentials, or notes why they are not known.
func (t *credentialTally) add(c credentialsRead) {
	switch {
	case c.accountsErr != nil:
		t.fail(c.accountsErr)
	case c.keysErr != nil:
		t.fail(c.keysErr)
	}
	for _, a := range c.accounts {
		t.addAccount(a)
	}
	for _, k := range c.apiKeys {
		t.addKey(k)
	}
}

func (t *credentialTally) fail(err error) {
	if t.err == nil {
		t.err = err
	}
}

// credentialSummary writes the credential values at base from t, with a
// row per credential from the audit level when rows is set.
func credentialSummary(level componentsdk.Level, gaps gapLog, base string, t credentialTally, c *credentialsRead) *CredentialSummary {
	audit := level.AtLeast(componentsdk.LevelAudit)
	at := func(field string) string { return base + "/" + field }
	out := &CredentialSummary{}
	if t.err != nil {
		for _, f := range []string{"credentials_present", "never_expiring_pct", "rotation_overdue_pct", "unrestricted_pct", "write_access_pct"} {
			gaps.notCollected(t.err, at(f))
		}
		if audit {
			for _, f := range []string{"credential_count", "never_expiring_credential_count", "rotation_overdue_credential_count", "unrestricted_credential_count", "write_access_credential_count", "service_accounts", "api_keys"} {
				gaps.notCollected(t.err, at(f))
			}
		}
		return out
	}
	out.CredentialsPresent = new(t.total > 0)
	if audit {
		out.CredentialCount = new(t.total)
	}
	out.NeverExpiringCredentialCount, out.NeverExpiringPct = t.never.writeUp(gaps, audit, t.total, at("never_expiring_credential_count"), at("never_expiring_pct"))
	out.RotationOverdueCredentialCount, out.RotationOverduePct = t.overdue.writeUp(gaps, audit, t.total, at("rotation_overdue_credential_count"), at("rotation_overdue_pct"))
	out.UnrestrictedCredentialCount, out.UnrestrictedPct = t.unrestricted.writeUp(gaps, audit, t.total, at("unrestricted_credential_count"), at("unrestricted_pct"))
	out.WriteAccessCredentialCount, out.WriteAccessPct = t.write.writeUp(gaps, audit, t.total, at("write_access_credential_count"), at("write_access_pct"))
	if !audit || c == nil {
		return out
	}
	out.ServiceAccounts = []ServiceAccount{}
	for j, a := range c.accounts {
		row := ServiceAccount{Email: a.email, NeverExpiring: a.neverExpiring.value, RotationOverdue: a.overdue.value, Unrestricted: a.unrestricted.value, WriteAccess: a.write.value}
		for _, f := range []struct {
			field string
			j     judgment
		}{{"never_expiring", a.neverExpiring}, {"rotation_overdue", a.overdue}, {"unrestricted", a.unrestricted}, {"write_access", a.write}} {
			if f.j.value == nil {
				gaps.notCollected(f.j.err, at(fmt.Sprintf("service_accounts/%d/%s", j, f.field)))
			}
		}
		if a.keysErr != nil {
			gaps.notCollected(a.keysErr, at(fmt.Sprintf("service_accounts/%d/active_keys", j)))
		} else {
			row.ActiveKeys = new(a.activeKeys)
		}
		out.ServiceAccounts = append(out.ServiceAccounts, row)
	}
	out.APIKeys = []APIKey{}
	for j, k := range c.apiKeys {
		out.APIKeys = append(out.APIKeys, APIKey{Name: k.name, NeverExpiring: k.neverExpiring, RotationOverdue: k.overdue, Unrestricted: k.unrestricted, WriteAccess: k.write.value})
		if k.write.value == nil {
			gaps.notCollected(k.write.err, at(fmt.Sprintf("api_keys/%d/write_access", j)))
		}
	}
	return out
}

// writeUp is write with the percentage rounded up, as the access-posture
// credential percentages are.
func (t tally) writeUp(gaps gapLog, audit bool, total int, countAt, pctAt string) (*int, pct) {
	gaps.rec.Helper()
	count, share := t.write(gaps, audit, total, countAt, pctAt)
	if share.Read {
		share = percentUp(t.matched, total)
	}
	return count, share
}
