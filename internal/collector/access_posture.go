package collector

import (
	"fmt"

	"github.com/locktivity/epack/componentsdk"
)

// The access-posture file's schema ID and path, the one
// componentsdk.ArtifactPath gives.
const (
	accessSchema = "evidencepack/access-posture@v1"
	accessPath   = "artifacts/google-cloud.access-posture.json"
)

// AccessPosture is the evidencepack/access-posture@v1 file: who can sign in
// to the configured projects and how, in total and, from the audit level,
// per project. The member and admin values are copied from the detailed
// artifact. Everyone signs in with a Google identity, so the sign-in, local
// and root values are the same for every project and need no read.
type AccessPosture struct {
	SchemaVersion string             `json:"schema_version"`
	CollectedAt   string             `json:"collected_at"`
	Provider      string             `json:"provider"`
	SystemType    string             `json:"system_type"`
	SignIn        *AccessSignIn      `json:"sign_in"`
	Members       *AccessMembers     `json:"members,omitempty"`
	Admins        *AccessAdmins      `json:"admins,omitempty"`
	Root          *AccessRoot        `json:"root"`
	Credentials   *AccessCredentials `json:"credentials,omitempty"`
	Scopes        []AccessScope      `json:"scopes,omitzero"`
}

// AccessScope is one configured project.
type AccessScope struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Kind        string             `json:"kind"`
	SignIn      *AccessSignIn      `json:"sign_in"`
	Members     *AccessMembers     `json:"members,omitempty"`
	Admins      *AccessAdmins      `json:"admins,omitempty"`
	Root        *AccessRoot        `json:"root"`
	Credentials *AccessCredentials `json:"credentials,omitempty"`
}

// AccessCredentials is the enabled service accounts and API keys, each
// value copied from the detailed artifact. The unused values are left out:
// Google Cloud reports no last use the collector can read.
type AccessCredentials struct {
	CredentialsPresent             *bool `json:"credentials_present,omitempty"`
	CredentialCount                *int  `json:"credential_count,omitempty"`
	NeverExpiringCredentialCount   *int  `json:"never_expiring_credential_count,omitempty"`
	NeverExpiringPct               pct   `json:"never_expiring_pct,omitzero"`
	UnrestrictedCredentialCount    *int  `json:"unrestricted_credential_count,omitempty"`
	UnrestrictedPct                pct   `json:"unrestricted_pct,omitzero"`
	WriteAccessCredentialCount     *int  `json:"write_access_credential_count,omitempty"`
	WriteAccessPct                 pct   `json:"write_access_pct,omitzero"`
	RotationOverdueCredentialCount *int  `json:"rotation_overdue_credential_count,omitempty"`
	RotationOverduePct             pct   `json:"rotation_overdue_pct,omitzero"`
}

type AccessSignIn struct {
	SSOConfigured bool `json:"sso_configured"`
	SSORequired   bool `json:"sso_required"`
}

type AccessMembers struct {
	MembersPresent         *bool `json:"members_present,omitempty"`
	MemberCount            *int  `json:"member_count,omitempty"`
	ExternalMembersPresent *bool `json:"external_members_present,omitempty"`
	ExternalMemberCount    *int  `json:"external_member_count,omitempty"`
	SSOMemberCount         *int  `json:"sso_member_count,omitempty"`
	SSOCoveragePct         pct   `json:"sso_coverage_pct,omitzero"`
	LocalMembersPresent    bool  `json:"local_members_present"`
	LocalMemberCount       *int  `json:"local_member_count,omitempty"`
	LocalMFAMemberCount    *int  `json:"local_mfa_member_count,omitempty"`
	LocalMFACoveragePct    pct   `json:"local_mfa_coverage_pct"`
}

type AccessAdmins struct {
	AdminsPresent            *bool `json:"admins_present,omitempty"`
	AdminCount               *int  `json:"admin_count,omitempty"`
	AdminSharePct            pct   `json:"admin_share_pct,omitzero"`
	LocalAdminsPresent       bool  `json:"local_admins_present"`
	LocalAdminCount          *int  `json:"local_admin_count,omitempty"`
	LocalMFAAdminCount       *int  `json:"local_mfa_admin_count,omitempty"`
	LocalAdminMFACoveragePct pct   `json:"local_admin_mfa_coverage_pct"`
}

// AccessRoot says Google Cloud has no built-in root account.
type AccessRoot struct {
	RootAccountsPresent   bool `json:"root_accounts_present"`
	RootAccountCount      *int `json:"root_account_count,omitempty"`
	RootMFAAccountCount   *int `json:"root_mfa_account_count,omitempty"`
	RootMFACoveragePct    pct  `json:"root_mfa_coverage_pct"`
	RootAccessKeysPresent bool `json:"root_access_keys_present"`
}

// The reasons the access-posture file leaves a value out.
const (
	noMFASetting   = "Everyone signs in to Google Cloud with a Google identity, and whether it must use MFA is set in Cloud Identity or Google Workspace, which no Cloud API reports."
	noSCIMSetting  = "Accounts are provisioned in Cloud Identity or Google Workspace, not in Google Cloud."
	noSignIns      = "IAM policies name principals with no sign-in dates, and sign-ins are in Google Workspace's reports, which no Cloud API reports."
	noConnectedApp = "The apps people have granted access to Google Cloud are OAuth tokens in Google Workspace, not in any Cloud API."
	noLastUse      = "Recommender raises its unused service account insight only after watching an account for 90 days, and Google Cloud reports no last use for an API key, so the collector does not count unused credentials."
)

// accessPosture builds the access-posture file from the detailed artifact.
func accessPosture(gaps gapLog, level componentsdk.Level, out *Output, reads []projectRead, totals *access, perProject []*access) *AccessPosture {
	audit := level.AtLeast(componentsdk.LevelAudit)
	p := &AccessPosture{
		SchemaVersion: "1.0.0",
		CollectedAt:   out.CollectedAt,
		Provider:      provider,
		SystemType:    "cloud",
		SignIn:        &AccessSignIn{SSOConfigured: true, SSORequired: true},
		Root:          noRoot(audit),
	}
	p.Members, p.Admins = accessSections(gaps, audit, "/access", "", out.Access, totals.membersErr, nil)
	p.Credentials = accessCredentials(gaps, audit, "/credentials", "", out.Credentials)
	leaveOut(gaps, audit, "", true)
	gaps.rec.NotCollectedCode(accessLocation("/connected_apps"), componentsdk.CodeUnsupported, noConnectedApp)
	if !audit {
		return p
	}
	p.Scopes = make([]AccessScope, len(reads))
	for i, r := range reads {
		scope := &p.Scopes[i]
		*scope = AccessScope{ID: r.id, Name: r.id, Kind: "account", SignIn: &AccessSignIn{SSOConfigured: true, SSORequired: true}, Root: noRoot(audit)}
		base := fmt.Sprintf("/scopes/%d", i)
		if !r.ok() {
			gaps.notCollectedAt(accessLocation(base+"/credentials"), r.err)
			scope.Members, scope.Admins = accessSections(gaps, audit, "", base, nil, nil, r.err)
			leaveOut(gaps, audit, base, false)
			continue
		}
		scope.Members, scope.Admins = accessSections(gaps, audit, rowPointer("/projects", i, "access"), base, out.Projects[i].Access, perProject[i].membersErr, nil)
		scope.Credentials = accessCredentials(gaps, audit, rowPointer("/projects", i, "credentials"), base, out.Projects[i].Credentials)
		leaveOut(gaps, audit, base, true)
	}
	return p
}

// accessSections copies the members and admins at from, a summary in the
// detailed artifact, to the sections under to. membersErr is why the
// members could not be read, if they could not. unread is the project
// read's error for a project the collector could not read, whose sections
// are left out.
func accessSections(gaps gapLog, audit bool, from, to string, s *AccessSummary, membersErr, unread error) (*AccessMembers, *AccessAdmins) {
	if unread != nil {
		gaps.notCollectedAt(accessLocation(to+"/members"), unread)
		gaps.notCollectedAt(accessLocation(to+"/admins"), unread)
		return nil, nil
	}
	mirror := func(field, section string) {
		gaps.rec.Mirror(location(from+"/"+field), accessLocation(to+"/"+section+"/"+field))
	}
	m := &AccessMembers{
		MembersPresent:         s.MembersPresent,
		ExternalMembersPresent: s.ExternalMembersPresent,
		LocalMembersPresent:    false,
		LocalMFACoveragePct:    pct{Read: true},
	}
	a := &AccessAdmins{
		AdminsPresent:            s.AdminsPresent,
		AdminSharePct:            s.AdminSharePct,
		LocalAdminsPresent:       false,
		LocalAdminMFACoveragePct: pct{Read: true},
	}
	mirror("members_present", "members")
	mirror("external_members_present", "members")
	mirror("admins_present", "admins")
	mirror("admin_share_pct", "admins")
	if audit {
		m.MemberCount, m.ExternalMemberCount = s.MemberCount, s.ExternalMemberCount
		m.LocalMemberCount, m.LocalMFAMemberCount = new(0), new(0)
		a.AdminCount = s.AdminCount
		a.LocalAdminCount, a.LocalMFAAdminCount = new(0), new(0)
		mirror("member_count", "members")
		mirror("external_member_count", "members")
		mirror("admin_count", "admins")
	}
	// Everyone signs in with a Google identity, so every member is an SSO
	// member, and the SSO values follow the member count.
	if s.MembersPresent != nil {
		m.SSOCoveragePct = pct{Read: true}
		if *s.MembersPresent {
			m.SSOCoveragePct.Value = new(100)
		}
		if audit {
			m.SSOMemberCount = s.MemberCount
		}
	} else {
		gaps.notCollectedAt(accessLocation(to+"/members/sso_coverage_pct"), membersErr)
		if audit {
			gaps.notCollectedAt(accessLocation(to+"/members/sso_member_count"), membersErr)
		}
	}
	return m, a
}

// noRoot is the root section of a system with no built-in root account.
func noRoot(audit bool) *AccessRoot {
	r := &AccessRoot{RootMFACoveragePct: pct{Read: true}}
	if audit {
		r.RootAccountCount, r.RootMFAAccountCount = new(0), new(0)
	}
	return r
}

// leaveOut records the values Google Cloud does not report, and the
// credentials not worked out yet, under base: "" for the totals, or a
// scope. withMembers is false where the members section is left out whole.
func leaveOut(gaps gapLog, audit bool, base string, withMembers bool) {
	rec := gaps.rec
	rec.NotCollectedCode(accessLocation(base+"/sign_in/mfa_required"), componentsdk.CodeUnsupported, noMFASetting)
	rec.NotCollectedCode(accessLocation(base+"/sign_in/scim_enabled"), componentsdk.CodeUnsupported, noSCIMSetting)
	if withMembers {
		rec.NotCollectedCode(accessLocation(base+"/members/inactive_pct"), componentsdk.CodeUnsupported, noSignIns)
		if audit {
			rec.NotCollectedCode(accessLocation(base+"/members/inactive_member_count"), componentsdk.CodeUnsupported, noSignIns)
		}
	}
	if withMembers {
		rec.NotCollectedCode(accessLocation(base+"/credentials/unused_pct"), componentsdk.CodeUnsupported, noLastUse)
		if audit {
			rec.NotCollectedCode(accessLocation(base+"/credentials/unused_credential_count"), componentsdk.CodeUnsupported, noLastUse)
		}
	}
}

// accessCredentials copies the credential values at from, in the detailed
// artifact, to the credentials section under to.
func accessCredentials(gaps gapLog, audit bool, from, to string, s *CredentialSummary) *AccessCredentials {
	c := &AccessCredentials{
		CredentialsPresent: s.CredentialsPresent,
		NeverExpiringPct:   s.NeverExpiringPct,
		UnrestrictedPct:    s.UnrestrictedPct,
		WriteAccessPct:     s.WriteAccessPct,
		RotationOverduePct: s.RotationOverduePct,
	}
	fields := []string{"credentials_present", "never_expiring_pct", "unrestricted_pct", "write_access_pct", "rotation_overdue_pct"}
	if audit {
		c.CredentialCount = s.CredentialCount
		c.NeverExpiringCredentialCount = s.NeverExpiringCredentialCount
		c.UnrestrictedCredentialCount = s.UnrestrictedCredentialCount
		c.WriteAccessCredentialCount = s.WriteAccessCredentialCount
		c.RotationOverdueCredentialCount = s.RotationOverdueCredentialCount
		fields = append(fields, "credential_count", "never_expiring_credential_count", "unrestricted_credential_count", "write_access_credential_count", "rotation_overdue_credential_count")
	}
	for _, f := range fields {
		gaps.rec.Mirror(location(from+"/"+f), accessLocation(to+"/credentials/"+f))
	}
	return c
}

func accessLocation(pointer string) componentsdk.Location {
	return componentsdk.Location{Schema: accessSchema, Path: accessPath, Pointer: pointer}
}
