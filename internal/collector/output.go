package collector

import "encoding/json"

// SchemaVersion is the version of the detailed artifact's schema,
// docs/schema/v1.0.0.json.
const SchemaVersion = "1.0.0"

// Output is the detailed artifact, artifacts/google-cloud.details.json: the
// organization above the configured projects, and each project's settings
// and rows. A value the collector could not read is left out, and the
// collector result records a gap for it. Values the schema places above the
// run's level are never written.
type Output struct {
	SchemaVersion string             `json:"schema_version"`
	CollectedAt   string             `json:"collected_at"`
	Organization  organization       `json:"organization,omitzero"`
	Access        *AccessSummary     `json:"access,omitempty"`
	Credentials   *CredentialSummary `json:"credentials,omitempty"`
	Projects      []Project          `json:"projects"`
}

// Organization is the organization the configured projects sit in.
type Organization struct {
	ID          string       `json:"id,omitempty"`
	Domain      string       `json:"domain,omitempty"`
	RoleChanges *RoleChanges `json:"role_changes,omitempty"`
}

// organization is the organization value: left out when unset, null when
// the projects have no organization, and the organization otherwise.
type organization struct {
	set bool
	org *Organization
}

func (o organization) IsZero() bool { return !o.set }

func (o organization) MarshalJSON() ([]byte, error) { return json.Marshal(o.org) }

// Project is one configured project, in the order project_ids lists them.
type Project struct {
	ProjectID       string                  `json:"project_id,omitempty"`
	ProjectNumber   string                  `json:"project_number,omitempty"`
	Readable        *bool                   `json:"readable,omitempty"`
	Ancestors       []string                `json:"ancestors,omitzero"`
	Logging         *ProjectLogging         `json:"logging,omitempty"`
	Storage         *ProjectStorage         `json:"storage,omitempty"`
	Network         *ProjectNetwork         `json:"network,omitempty"`
	Database        *ProjectDatabase        `json:"database,omitempty"`
	ThreatDetection *ProjectThreatDetection `json:"threat_detection,omitempty"`
	RoleChanges     *RoleChanges            `json:"role_changes,omitempty"`
	Findings        *ProjectFindings        `json:"findings,omitempty"`
	Alerting        *ProjectAlerting        `json:"alerting,omitempty"`
	Access          *AccessSummary          `json:"access,omitempty"`
	Credentials     *CredentialSummary      `json:"credentials,omitempty"`
	Buckets         []Bucket                `json:"buckets,omitzero"`
	Perimeters      []Perimeter             `json:"perimeters,omitzero"`
}

// ProjectLogging is what the project's audit configuration turns on, and
// where its logs are routed.
type ProjectLogging struct {
	DataAccessAllServices *bool       `json:"data_access_all_services,omitempty"`
	AuditLogsLocked       *bool       `json:"audit_logs_locked,omitempty"`
	RequiredRetentionDays *int        `json:"required_retention_days,omitempty"`
	DefaultRetentionDays  *int        `json:"default_retention_days,omitempty"`
	SinkCount             *int        `json:"sink_count,omitempty"`
	Sinks                 []Sink      `json:"sinks,omitzero"`
	LogBuckets            []LogBucket `json:"log_buckets,omitzero"`
}

// Sink is one of the project's log sinks.
type Sink struct {
	Name                     string   `json:"name"`
	BuiltIn                  bool     `json:"built_in"`
	DestinationKind          string   `json:"destination_kind"`
	Disabled                 bool     `json:"disabled"`
	Filtered                 bool     `json:"filtered"`
	DestinationRetentionDays nullInt  `json:"destination_retention_days,omitzero"`
	DestinationLocked        nullBool `json:"destination_locked,omitzero"`

	// dest is the sink's destination, which only the retention and lock
	// are written from.
	dest string
}

// ProjectStorage is how the project's Cloud Storage buckets are exposed.
// Each percentage is null when the project has no buckets, and left out with
// a gap when a bucket it covers could not be judged.
type ProjectStorage struct {
	BucketsPresent                       *bool `json:"buckets_present,omitempty"`
	BucketCount                          *int  `json:"bucket_count,omitempty"`
	PublicAccessBlockedBucketCount       *int  `json:"public_access_blocked_bucket_count,omitempty"`
	PublicAccessBlockedPct               pct   `json:"public_access_blocked_pct,omitzero"`
	NetworkRestrictedBucketCount         *int  `json:"network_restricted_bucket_count,omitempty"`
	NetworkRestrictedPct                 pct   `json:"network_restricted_pct,omitzero"`
	UniformAccessBucketCount             *int  `json:"uniform_access_bucket_count,omitempty"`
	UniformAccessPct                     pct   `json:"uniform_access_pct,omitzero"`
	CustomerManagedKeyBucketCount        *int  `json:"customer_managed_key_bucket_count,omitempty"`
	CustomerManagedKeyPct                pct   `json:"customer_managed_key_pct,omitzero"`
	PublicGrantPresent                   *bool `json:"public_grant_present,omitempty"`
	PolicyEnforcesPublicAccessPrevention *bool `json:"policy_enforces_public_access_prevention,omitempty"`
	PerimeterRestrictsStorage            *bool `json:"perimeter_restricts_storage,omitempty"`
}

// Bucket is one of the project's buckets.
type Bucket struct {
	Name                   string `json:"name"`
	Location               string `json:"location,omitempty"`
	PublicAccessPrevention string `json:"public_access_prevention"`
	PublicAccessBlocked    *bool  `json:"public_access_blocked,omitempty"`
	IPFilter               string `json:"ip_filter"`
	NetworkRestricted      *bool  `json:"network_restricted,omitempty"`
	UniformAccess          bool   `json:"uniform_access"`
	CustomerManagedKey     bool   `json:"customer_managed_key"`
	PublicGrant            *bool  `json:"public_grant,omitempty"`
}

// Perimeter is one VPC Service Controls perimeter configuration that lists
// the project: the enforced one, or the dry-run one.
type Perimeter struct {
	Name             string `json:"name"`
	Mode             string `json:"mode"`
	RestrictsStorage *bool  `json:"restricts_storage,omitempty"`
}

// ProjectNetwork is how the project's VPC firewall rules and network
// firewall policies expose SSH and RDP to the internet. A security group is
// an enabled ingress firewall rule, or a network firewall policy attached to
// one of the project's networks.
type ProjectNetwork struct {
	ComputeEnabled            *bool            `json:"compute_enabled,omitempty"`
	SecurityGroupsPresent     *bool            `json:"security_groups_present,omitempty"`
	SecurityGroupCount        *int             `json:"security_group_count,omitempty"`
	SSHOpenSecurityGroupCount *int             `json:"ssh_open_security_group_count,omitempty"`
	RDPOpenSecurityGroupCount *int             `json:"rdp_open_security_group_count,omitempty"`
	SSHOpenToWorldPct         pct              `json:"ssh_open_to_world_pct,omitzero"`
	RDPOpenToWorldPct         pct              `json:"rdp_open_to_world_pct,omitzero"`
	FirewallRules             []FirewallRule   `json:"firewall_rules,omitzero"`
	FirewallPolicies          []FirewallPolicy `json:"firewall_policies,omitzero"`
}

// FirewallRule is one VPC firewall rule. Its source and open values are set
// only for a security group.
type FirewallRule struct {
	Name        string   `json:"name"`
	Network     string   `json:"network"`
	Direction   string   `json:"direction"`
	Action      string   `json:"action"`
	Priority    int      `json:"priority"`
	Disabled    bool     `json:"disabled"`
	Ports       []string `json:"ports"`
	WorldSource *bool    `json:"world_source,omitempty"`
	SSHOpen     *bool    `json:"ssh_open,omitempty"`
	RDPOpen     *bool    `json:"rdp_open,omitempty"`
}

// FirewallPolicy is one global or regional network firewall policy. Its
// open values are set only when it is attached to a network.
type FirewallPolicy struct {
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	RuleCount int    `json:"rule_count"`
	Attached  bool   `json:"attached"`
	SSHOpen   *bool  `json:"ssh_open,omitempty"`
	RDPOpen   *bool  `json:"rdp_open,omitempty"`
}

// ProjectDatabase is how the project's Cloud SQL instances are exposed and
// backed up. Each percentage is null when the project has no instances.
type ProjectDatabase struct {
	DatabasesPresent                 *bool       `json:"databases_present,omitempty"`
	DatabaseCount                    *int        `json:"database_count,omitempty"`
	PublicAccessBlockedDatabaseCount *int        `json:"public_access_blocked_database_count,omitempty"`
	PublicAccessBlockedPct           pct         `json:"public_access_blocked_pct,omitzero"`
	MultiAZDatabaseCount             *int        `json:"multi_az_database_count,omitempty"`
	MultiAZPct                       pct         `json:"multi_az_pct,omitzero"`
	BackupRetentionDaysMin           minimumDays `json:"backup_retention_days_min,omitzero"`
	Instances                        []Database  `json:"instances,omitzero"`
}

// Database is one Cloud SQL instance.
type Database struct {
	Name                string `json:"name"`
	DatabaseVersion     string `json:"database_version,omitempty"`
	Region              string `json:"region,omitempty"`
	PublicIP            bool   `json:"public_ip"`
	AuthorizedWorld     bool   `json:"authorized_world"`
	SSLMode             string `json:"ssl_mode,omitempty"`
	Availability        string `json:"availability"`
	BackupsEnabled      bool   `json:"backups_enabled"`
	RetainedBackups     *int   `json:"retained_backups,omitempty"`
	PointInTimeRecovery bool   `json:"point_in_time_recovery"`
	CustomerManagedKey  bool   `json:"customer_managed_key"`
	ActivationPolicy    string `json:"activation_policy,omitempty"`
}

// ProjectThreatDetection is Event Threat Detection's effective state for
// the project.
type ProjectThreatDetection struct {
	State   string `json:"state"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// CredentialSummary is the machine credentials of one project, or of the
// readable projects together: enabled service accounts and API keys. Each
// percentage is null when there are none.
type CredentialSummary struct {
	CredentialsPresent             *bool            `json:"credentials_present,omitempty"`
	CredentialCount                *int             `json:"credential_count,omitempty"`
	NeverExpiringCredentialCount   *int             `json:"never_expiring_credential_count,omitempty"`
	NeverExpiringPct               pct              `json:"never_expiring_pct,omitzero"`
	RotationOverdueCredentialCount *int             `json:"rotation_overdue_credential_count,omitempty"`
	RotationOverduePct             pct              `json:"rotation_overdue_pct,omitzero"`
	UnrestrictedCredentialCount    *int             `json:"unrestricted_credential_count,omitempty"`
	UnrestrictedPct                pct              `json:"unrestricted_pct,omitzero"`
	WriteAccessCredentialCount     *int             `json:"write_access_credential_count,omitempty"`
	WriteAccessPct                 pct              `json:"write_access_pct,omitzero"`
	ServiceAccounts                []ServiceAccount `json:"service_accounts,omitzero"`
	APIKeys                        []APIKey         `json:"api_keys,omitzero"`
}

// ServiceAccount is one enabled service account in the project.
type ServiceAccount struct {
	Email           string `json:"email"`
	ActiveKeys      *int   `json:"active_keys,omitempty"`
	NeverExpiring   *bool  `json:"never_expiring,omitempty"`
	RotationOverdue *bool  `json:"rotation_overdue,omitempty"`
	Unrestricted    *bool  `json:"unrestricted,omitempty"`
	WriteAccess     *bool  `json:"write_access,omitempty"`
}

// APIKey is one API key in the project, named by its display name.
type APIKey struct {
	Name            string `json:"name"`
	NeverExpiring   bool   `json:"never_expiring"`
	RotationOverdue bool   `json:"rotation_overdue"`
	Unrestricted    bool   `json:"unrestricted"`
	WriteAccess     *bool  `json:"write_access,omitempty"`
}

// pct is a percentage: left out when Read is false, and otherwise written
// as Value, which is nil over an empty population.
type pct struct {
	Value *int
	Read  bool
}

func (p pct) IsZero() bool { return !p.Read }

func (p pct) MarshalJSON() ([]byte, error) { return json.Marshal(p.Value) }

// nullInt is a number that is null when there is nothing to count from, and
// left out when it was not read.
type nullInt struct {
	read  bool
	value *int
}

func (n nullInt) IsZero() bool { return !n.read }

func (n nullInt) MarshalJSON() ([]byte, error) { return json.Marshal(n.value) }

// nullBool is a true-or-false value that is null when it doesn't apply, and
// left out when it was not read.
type nullBool struct {
	read  bool
	value *bool
}

func (n nullBool) IsZero() bool { return !n.read }

func (n nullBool) MarshalJSON() ([]byte, error) { return json.Marshal(n.value) }
