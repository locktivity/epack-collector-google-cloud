package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// instanceAnswer is one Cloud SQL instance as the instance list returns it,
// which holds every field the instance's own read does. Cloud SQL writes
// false values and empty lists out rather than leaving them out, so a
// missing one is not a Cloud SQL answer.
type instanceAnswer struct {
	Name            string `json:"name"`
	DatabaseVersion string `json:"databaseVersion"`
	Region          string `json:"region"`
	Settings        *struct {
		ActivationPolicy string `json:"activationPolicy"`
		AvailabilityType string `json:"availabilityType"`
		IPConfiguration  *struct {
			IPv4Enabled        *bool  `json:"ipv4Enabled"`
			SSLMode            string `json:"sslMode"`
			AuthorizedNetworks *[]struct {
				Value string `json:"value"`
			} `json:"authorizedNetworks"`
		} `json:"ipConfiguration"`
		BackupConfiguration *struct {
			Enabled                    *bool `json:"enabled"`
			PointInTimeRecoveryEnabled bool  `json:"pointInTimeRecoveryEnabled"`
			BackupRetentionSettings    *struct {
				RetentionUnit   string `json:"retentionUnit"`
				RetainedBackups *int   `json:"retainedBackups"`
			} `json:"backupRetentionSettings"`
		} `json:"backupConfiguration"`
	} `json:"settings"`
	DiskEncryptionConfiguration *struct {
		KMSKeyName string `json:"kmsKeyName"`
	} `json:"diskEncryptionConfiguration"`
}

func (a *instanceAnswer) check() error {
	s := a.Settings
	switch {
	case a.Name == "" || s == nil:
		return errors.New("holds an instance with no name or settings")
	case s.AvailabilityType == "":
		return errors.New("holds an instance with no availabilityType")
	case s.IPConfiguration == nil || s.IPConfiguration.IPv4Enabled == nil || s.IPConfiguration.AuthorizedNetworks == nil:
		return errors.New("holds an instance with no ipv4Enabled or authorizedNetworks")
	case s.BackupConfiguration == nil || s.BackupConfiguration.Enabled == nil:
		return errors.New("holds an instance with no backupConfiguration or no enabled value in it")
	case a.DiskEncryptionConfiguration != nil && a.DiskEncryptionConfiguration.KMSKeyName == "":
		return errors.New("holds an instance whose diskEncryptionConfiguration names no key")
	}
	return nil
}

// instanceRead is one instance and what the collector judged of it.
type instanceRead struct {
	row       Database
	multiZone judgment
	// retention is the days of automated backups the instance keeps, or
	// nil with backups off.
	retention *int
	retainErr error
}

// readDatabases reads the project's Cloud SQL instances. Cloud SQL Admin
// answers 200 with no items where it is turned off (spec question 3).
func readDatabases(ctx context.Context, client *googlecloud.Client, project string) ([]instanceRead, error) {
	var out []instanceRead
	err := client.List(ctx, googlecloud.OpListSQLInstances, googlecloud.SQLInstancesURL(project), "items", func(raw json.RawMessage) error {
		var a instanceAnswer
		if err := json.Unmarshal(raw, &a); err != nil {
			return errors.New("holds an instance that is not an object")
		}
		if err := a.check(); err != nil {
			return err
		}
		read, err := judgeInstance(a)
		if err != nil {
			return err
		}
		out = append(out, read)
		return nil
	})
	return out, err
}

// judgeInstance reads what the database values need from one instance. An
// instance with a public IPv4 address can be reached from the internet,
// even with no authorized network, through Cloud SQL's connectors. One
// automated backup is taken a day, so N retained backups is N days.
func judgeInstance(a instanceAnswer) (instanceRead, error) {
	s := a.Settings
	ip := s.IPConfiguration
	world := false
	for _, n := range *ip.AuthorizedNetworks {
		anywhere, err := fromAnywhere([]string{n.Value})
		if err != nil {
			return instanceRead{}, googlecloud.Unreadable{Problem: fmt.Sprintf("holds an authorized network %q that is not a CIDR range", n.Value)}
		}
		world = world || anywhere
	}
	read := instanceRead{row: Database{
		Name:               a.Name,
		DatabaseVersion:    a.DatabaseVersion,
		Region:             a.Region,
		PublicIP:           *ip.IPv4Enabled,
		AuthorizedWorld:    world,
		SSLMode:            ip.SSLMode,
		Availability:       s.AvailabilityType,
		ActivationPolicy:   s.ActivationPolicy,
		CustomerManagedKey: a.DiskEncryptionConfiguration != nil,
	}}
	switch s.AvailabilityType {
	case "REGIONAL":
		read.multiZone = known(true)
	case "ZONAL":
		read.multiZone = known(false)
	default:
		read.multiZone = judgment{err: componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("an instance's availabilityType is %q", s.AvailabilityType))}
	}
	b := s.BackupConfiguration
	if !*b.Enabled {
		return read, nil
	}
	read.row.BackupsEnabled = true
	read.row.PointInTimeRecovery = b.PointInTimeRecoveryEnabled
	r := b.BackupRetentionSettings
	switch {
	case r == nil || r.RetainedBackups == nil || r.RetentionUnit == "":
		return instanceRead{}, errors.New("holds an instance with backups on and no retainedBackups or retentionUnit")
	case r.RetentionUnit != "COUNT":
		read.retainErr = componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("an instance keeps backups by %q, not by count", r.RetentionUnit))
	default:
		read.retention = r.RetainedBackups
		read.row.RetainedBackups = r.RetainedBackups
	}
	return read, nil
}

// projectDatabase writes the project's database block and instance rows.
// i is the project's place in project_ids.
func projectDatabase(level componentsdk.Level, gaps gapLog, i int, instances []instanceRead, err error) *ProjectDatabase {
	audit := level.AtLeast(componentsdk.LevelAudit)
	at := func(field string) string { return rowPointer("/projects", i, "database/"+field) }
	out := &ProjectDatabase{}
	if err != nil {
		for _, field := range []string{"databases_present", "public_access_blocked_pct", "multi_az_pct", "backup_retention_days_min"} {
			gaps.notCollected(err, at(field))
		}
		if audit {
			for _, field := range []string{"database_count", "public_access_blocked_database_count", "multi_az_database_count", "instances"} {
				gaps.notCollected(err, at(field))
			}
		}
		return out
	}
	total := len(instances)
	out.DatabasesPresent = new(total > 0)
	if audit {
		out.DatabaseCount = new(total)
		out.Instances = []Database{}
	}
	var blockedT, zonesT tally
	var minimum *int
	var retainErrs []error
	for _, in := range instances {
		blockedT.add(known(!in.row.PublicIP))
		zonesT.add(in.multiZone)
		switch {
		case in.retainErr != nil:
			retainErrs = append(retainErrs, in.retainErr)
		case in.retention != nil && (minimum == nil || *in.retention < *minimum):
			minimum = in.retention
		}
		if audit {
			out.Instances = append(out.Instances, in.row)
		}
	}
	out.PublicAccessBlockedDatabaseCount, out.PublicAccessBlockedPct = blockedT.write(gaps, audit, total, at("public_access_blocked_database_count"), at("public_access_blocked_pct"))
	out.MultiAZDatabaseCount, out.MultiAZPct = zonesT.write(gaps, audit, total, at("multi_az_database_count"), at("multi_az_pct"))
	if len(retainErrs) > 0 {
		gaps.partial(len(retainErrs), tally{errs: retainErrs}.err(), at("backup_retention_days_min"))
	} else {
		out.BackupRetentionDaysMin = minimumDays{read: true, value: minimum}
	}
	return out
}

// minimumDays is the fewest days of backups: left out when not read, and
// null when no instance has backups on.
type minimumDays struct {
	read  bool
	value *int
}

func (m minimumDays) IsZero() bool { return !m.read }

func (m minimumDays) MarshalJSON() ([]byte, error) { return json.Marshal(m.value) }
