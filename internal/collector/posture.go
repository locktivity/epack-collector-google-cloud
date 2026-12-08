package collector

import "github.com/locktivity/epack/componentsdk"

// The cloud-posture file's schema ID and path, the one
// componentsdk.ArtifactPath gives. The path is a constant, since epack sdk
// map finds the code behind an artifact only from a constant path.
const (
	cloudSchema = "evidencepack/cloud-posture@v1"
	cloudPath   = "artifacts/google-cloud.cloud-posture.json"
)

// cloudSchemaVersion is the version of the cloud-posture schema the file
// follows, and provider is its name for Google Cloud.
const (
	cloudSchemaVersion = "1.0.0"
	provider           = "gcp"
)

// CloudPosture is the evidencepack/cloud-posture@v1 file: one account per
// configured project, in the order project_ids lists them. A value copied
// from the detailed artifact takes that value's gap when it has one. A
// project the collector could not read has only its account_id.
type CloudPosture struct {
	SchemaVersion        string         `json:"schema_version"`
	CollectedAt          string         `json:"collected_at"`
	Provider             string         `json:"provider"`
	AccountsExpected     *int           `json:"accounts_expected,omitempty"`
	AllAccountsCollected bool           `json:"all_accounts_collected"`
	Accounts             []CloudAccount `json:"accounts"`
}

type CloudAccount struct {
	AccountID string         `json:"account_id,omitempty"`
	Storage   *CloudStorage  `json:"storage,omitempty"`
	Logging   *CloudLogging  `json:"logging,omitempty"`
	Network   *CloudNetwork  `json:"network,omitempty"`
	Database  *CloudDatabase `json:"database,omitempty"`
	Backup    *CloudBackup   `json:"backup,omitempty"`
	// ThreatDetection is copied from the detailed artifact.
	ThreatDetection *CloudThreatDetection `json:"threat_detection,omitempty"`
	IAM             *CloudIAM             `json:"iam,omitempty"`
}

// CloudIAM is the schema's deprecated iam block, kept for profiles written
// before access-posture. Google Cloud has no users or SAML providers of its
// own, so those values are constants, and the access key values count the
// service accounts with an active user-managed key.
type CloudIAM struct {
	UserCount                     *int `json:"user_count,omitempty"`
	MFACoveragePct                pct  `json:"mfa_coverage_pct"`
	AccessKeyUserCount            *int `json:"access_key_user_count,omitempty"`
	AccessKeyRotationCompliantPct pct  `json:"access_key_rotation_compliant_pct,omitzero"`
	SAMLProviderCount             *int `json:"saml_provider_count,omitempty"`
}

// noRootMFA is why the deprecated root values are left out.
const noRootMFA = "The deprecated root values name a Google Cloud organization administrator, whose MFA is set in Cloud Identity or Google Workspace, which no Cloud API reports."

type CloudThreatDetection struct {
	Enabled *bool `json:"enabled,omitempty"`
}

// CloudDatabase is the project's Cloud SQL instances. Every value but the
// encryption ones is copied from the detailed artifact's database block.
// Cloud SQL encrypts every instance at rest, so every instance counts as
// encrypted.
type CloudDatabase struct {
	DatabasesPresent                 *bool `json:"databases_present,omitempty"`
	DatabaseCount                    *int  `json:"database_count,omitempty"`
	EncryptedDatabaseCount           *int  `json:"encrypted_database_count,omitempty"`
	EncryptionPct                    pct   `json:"encryption_pct,omitzero"`
	PublicAccessBlockedDatabaseCount *int  `json:"public_access_blocked_database_count,omitempty"`
	PublicAccessBlockedPct           pct   `json:"public_access_blocked_pct,omitzero"`
	MultiAZDatabaseCount             *int  `json:"multi_az_database_count,omitempty"`
	MultiAZPct                       pct   `json:"multi_az_pct,omitzero"`
}

// CloudBackup is the fewest days of automated backups an instance with
// backups on keeps, copied from the detailed artifact.
type CloudBackup struct {
	RetentionDaysMin minimumDays `json:"retention_days_min,omitzero"`
}

// CloudNetwork is the project's security groups, each value copied from the
// detailed artifact's network block.
type CloudNetwork struct {
	SecurityGroupsPresent     *bool `json:"security_groups_present,omitempty"`
	SecurityGroupCount        *int  `json:"security_group_count,omitempty"`
	SSHOpenSecurityGroupCount *int  `json:"ssh_open_security_group_count,omitempty"`
	RDPOpenSecurityGroupCount *int  `json:"rdp_open_security_group_count,omitempty"`
	SSHOpenToWorldPct         pct   `json:"ssh_open_to_world_pct,omitzero"`
	RDPOpenToWorldPct         pct   `json:"rdp_open_to_world_pct,omitzero"`
}

// CloudStorage is the project's buckets. Every value but the encryption
// ones is copied from the detailed artifact's storage block. Google Cloud
// encrypts every bucket at rest, so every bucket counts as encrypted.
type CloudStorage struct {
	StorageResourcesPresent                 *bool `json:"storage_resources_present,omitempty"`
	StorageResourceCount                    *int  `json:"storage_resource_count,omitempty"`
	EncryptedStorageResourceCount           *int  `json:"encrypted_storage_resource_count,omitempty"`
	PublicAccessBlockedStorageResourceCount *int  `json:"public_access_blocked_storage_resource_count,omitempty"`
	NetworkRestrictedStorageResourceCount   *int  `json:"network_restricted_storage_resource_count,omitempty"`
	EncryptionPct                           pct   `json:"encryption_pct,omitzero"`
	PublicAccessBlockedPct                  pct   `json:"public_access_blocked_pct,omitzero"`
	NetworkRestrictedPct                    pct   `json:"network_restricted_pct,omitzero"`
}

// CloudLogging says Cloud Audit Logs' Admin Activity log is on for the
// project in every region. Google writes it for every project, and it
// cannot be turned off or excluded, so the collector reads nothing to
// write it. The cloudtrail names are the schema's deprecated aliases.
type CloudLogging struct {
	AuditLogEnabled       bool `json:"audit_log_enabled"`
	AuditLogAllRegions    bool `json:"audit_log_all_regions"`
	CloudtrailEnabled     bool `json:"cloudtrail_enabled"`
	CloudtrailMultiregion bool `json:"cloudtrail_multiregion"`
}

// cloudPosture builds the cloud-posture file from the detailed artifact and
// the project reads.
func cloudPosture(gaps gapLog, level componentsdk.Level, out *Output, reads []projectRead, storage []storageRead, databases []databaseRead, credentials []credentialsRead) *CloudPosture {
	posture := &CloudPosture{
		SchemaVersion:        cloudSchemaVersion,
		CollectedAt:          out.CollectedAt,
		Provider:             provider,
		AllAccountsCollected: true,
		Accounts:             make([]CloudAccount, len(reads)),
	}
	audit := level.AtLeast(componentsdk.LevelAudit)
	if audit {
		posture.AccountsExpected = new(len(reads))
	}
	for i, r := range reads {
		account := &posture.Accounts[i]
		if audit {
			account.AccountID = r.id
			gaps.rec.Mirror(location(rowPointer("/projects", i, "project_id")), cloudLocation(rowPointer("/accounts", i, "account_id")))
		}
		if !r.ok() {
			posture.AllAccountsCollected = false
			gaps.notCollectedAt(cloudLocation(rowPointer("/accounts", i, "storage")), r.err)
			gaps.notCollectedAt(cloudLocation(rowPointer("/accounts", i, "logging")), r.err)
			for _, block := range []string{"network", "database", "backup", "threat_detection", "iam"} {
				gaps.notCollectedAt(cloudLocation(rowPointer("/accounts", i, block)), r.err)
			}
			continue
		}
		account.Database, account.Backup = cloudDatabase(gaps, audit, i, out.Projects[i].Database, databases[i])
		account.ThreatDetection = &CloudThreatDetection{}
		if t := out.Projects[i].ThreatDetection; t != nil {
			account.ThreatDetection.Enabled = t.Enabled
		}
		gaps.rec.Mirror(location(rowPointer("/projects", i, "threat_detection/enabled")), cloudLocation(rowPointer("/accounts", i, "threat_detection/enabled")))
		account.IAM = cloudIAM(gaps, i, credentials[i])
		account.Network = cloudNetwork(gaps, audit, i, out.Projects[i].Network)
		account.Storage = cloudStorage(gaps, audit, i, out.Projects[i].Storage, storage[i])
		account.Logging = &CloudLogging{AuditLogEnabled: true, AuditLogAllRegions: true, CloudtrailEnabled: true, CloudtrailMultiregion: true}
	}
	return posture
}

// cloudStorage copies the project's storage values into its account, and
// records each copy with Mirror, so a gap on the detailed value covers the
// copy too.
func cloudStorage(gaps gapLog, audit bool, i int, from *ProjectStorage, read storageRead) *CloudStorage {
	to := &CloudStorage{
		StorageResourcesPresent: from.BucketsPresent,
		PublicAccessBlockedPct:  from.PublicAccessBlockedPct,
		NetworkRestrictedPct:    from.NetworkRestrictedPct,
	}
	copies := [][2]string{
		{"buckets_present", "storage_resources_present"},
		{"public_access_blocked_pct", "public_access_blocked_pct"},
		{"network_restricted_pct", "network_restricted_pct"},
	}
	if audit {
		to.StorageResourceCount = from.BucketCount
		to.PublicAccessBlockedStorageResourceCount = from.PublicAccessBlockedBucketCount
		to.NetworkRestrictedStorageResourceCount = from.NetworkRestrictedBucketCount
		copies = append(copies,
			[2]string{"bucket_count", "storage_resource_count"},
			[2]string{"public_access_blocked_bucket_count", "public_access_blocked_storage_resource_count"},
			[2]string{"network_restricted_bucket_count", "network_restricted_storage_resource_count"},
		)
	}
	for _, c := range copies {
		gaps.rec.Mirror(location(rowPointer("/projects", i, "storage/"+c[0])), cloudLocation(rowPointer("/accounts", i, "storage/"+c[1])))
	}

	at := func(field string) componentsdk.Location {
		return cloudLocation(rowPointer("/accounts", i, "storage/"+field))
	}
	if read.listErr != nil {
		gaps.notCollectedAt(at("encryption_pct"), read.listErr)
		if audit {
			gaps.notCollectedAt(at("encrypted_storage_resource_count"), read.listErr)
		}
		return to
	}
	total := len(read.buckets)
	to.EncryptionPct = percent(total, total)
	if audit {
		to.EncryptedStorageResourceCount = new(total)
	}
	return to
}

// cloudNetwork copies the project's network values into its account, and
// records each copy with Mirror.
func cloudNetwork(gaps gapLog, audit bool, i int, from *ProjectNetwork) *CloudNetwork {
	to := &CloudNetwork{
		SecurityGroupsPresent: from.SecurityGroupsPresent,
		SSHOpenToWorldPct:     from.SSHOpenToWorldPct,
		RDPOpenToWorldPct:     from.RDPOpenToWorldPct,
	}
	fields := []string{"security_groups_present", "ssh_open_to_world_pct", "rdp_open_to_world_pct"}
	if audit {
		to.SecurityGroupCount = from.SecurityGroupCount
		to.SSHOpenSecurityGroupCount = from.SSHOpenSecurityGroupCount
		to.RDPOpenSecurityGroupCount = from.RDPOpenSecurityGroupCount
		fields = append(fields, "security_group_count", "ssh_open_security_group_count", "rdp_open_security_group_count")
	}
	for _, f := range fields {
		gaps.rec.Mirror(location(rowPointer("/projects", i, "network/"+f)), cloudLocation(rowPointer("/accounts", i, "network/"+f)))
	}
	return to
}

// cloudDatabase copies the project's database values into its account, and
// records each copy with Mirror. multi_az_pct is an audit value in the
// cloud-posture schema.
func cloudDatabase(gaps gapLog, audit bool, i int, from *ProjectDatabase, read databaseRead) (*CloudDatabase, *CloudBackup) {
	to := &CloudDatabase{
		DatabasesPresent:       from.DatabasesPresent,
		PublicAccessBlockedPct: from.PublicAccessBlockedPct,
	}
	backup := &CloudBackup{RetentionDaysMin: from.BackupRetentionDaysMin}
	copies := [][2]string{
		{"database/databases_present", "database/databases_present"},
		{"database/public_access_blocked_pct", "database/public_access_blocked_pct"},
		{"database/backup_retention_days_min", "backup/retention_days_min"},
	}
	if audit {
		to.DatabaseCount = from.DatabaseCount
		to.PublicAccessBlockedDatabaseCount = from.PublicAccessBlockedDatabaseCount
		to.MultiAZDatabaseCount = from.MultiAZDatabaseCount
		to.MultiAZPct = from.MultiAZPct
		copies = append(copies,
			[2]string{"database/database_count", "database/database_count"},
			[2]string{"database/public_access_blocked_database_count", "database/public_access_blocked_database_count"},
			[2]string{"database/multi_az_database_count", "database/multi_az_database_count"},
			[2]string{"database/multi_az_pct", "database/multi_az_pct"},
		)
	}
	for _, c := range copies {
		gaps.rec.Mirror(location(rowPointer("/projects", i, c[0])), cloudLocation(rowPointer("/accounts", i, c[1])))
	}
	at := func(field string) componentsdk.Location {
		return cloudLocation(rowPointer("/accounts", i, "database/"+field))
	}
	if read.err != nil {
		gaps.notCollectedAt(at("encryption_pct"), read.err)
		if audit {
			gaps.notCollectedAt(at("encrypted_database_count"), read.err)
		}
		return to, backup
	}
	total := len(read.instances)
	to.EncryptionPct = percent(total, total)
	if audit {
		to.EncryptedDatabaseCount = new(total)
	}
	return to, backup
}

// cloudIAM writes the deprecated iam block from the project's service
// accounts.
func cloudIAM(gaps gapLog, i int, c credentialsRead) *CloudIAM {
	at := func(field string) componentsdk.Location {
		return cloudLocation(rowPointer("/accounts", i, "iam/"+field))
	}
	out := &CloudIAM{UserCount: new(0), MFACoveragePct: pct{Read: true}, SAMLProviderCount: new(0)}
	gaps.rec.NotCollectedCode(at("root_mfa_enabled"), componentsdk.CodeUnsupported, noRootMFA)
	gaps.rec.NotCollectedCode(at("root_access_protected"), componentsdk.CodeUnsupported, noRootMFA)
	err := c.accountsErr
	var withKeys, compliant int
	for _, a := range c.accounts {
		if a.keysErr != nil && err == nil {
			err = a.keysErr
		}
		if a.activeKeys > 0 {
			withKeys++
			if a.compliant.value != nil && *a.compliant.value {
				compliant++
			}
		}
	}
	if err != nil {
		gaps.notCollectedAt(at("access_key_user_count"), err)
		gaps.notCollectedAt(at("access_key_rotation_compliant_pct"), err)
		return out
	}
	out.AccessKeyUserCount = new(withKeys)
	out.AccessKeyRotationCompliantPct = percent(compliant, withKeys)
	return out
}

func cloudLocation(pointer string) componentsdk.Location {
	return componentsdk.Location{Schema: cloudSchema, Path: cloudPath, Pointer: pointer}
}
