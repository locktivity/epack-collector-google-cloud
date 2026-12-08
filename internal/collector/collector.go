package collector

import (
	"fmt"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// collect reads each part of the configured projects in a step of its own,
// which the collector result lists with its calls. Within a step it reads
// the projects in parallel, parallel_reads at a time. It fails only when no
// project could be read. A value it cannot read after that is left out of
// the output with a gap, never written as zero or false.
func collect(ctx componentsdk.CollectorContext, client *googlecloud.Client, cfg Config) (*Output, *CloudPosture, *AccessPosture, error) {
	rec := componentsdk.Records(ctx)
	gaps := gapLog{rec: rec}
	level := ctx.Level()
	now := componentsdk.Now(ctx).UTC()
	out := &Output{SchemaVersion: SchemaVersion, CollectedAt: now.Format(time.RFC3339)}

	projects, step := componentsdk.StartCollectorStep(ctx, "projects", "Reading the projects and the folders and organization above them")
	reads := readProjects(projects.Context(), client, cfg.ProjectIDs, cfg.ParallelReads)
	if err := noProjectRead(reads); err != nil {
		step.End()
		return nil, nil, nil, err
	}
	out.Projects = projectRows(level, gaps, reads)
	var domainErr error
	out.Organization, domainErr = readOrganization(projects.Context(), level, client, gaps, reads)
	step.End()
	rec.Targets(componentsdk.TargetProject, location("/projects"), "/project_id").
		Reached("/readable").
		ChosenBy(componentsdk.ChosenByConfig, "project_ids")

	logs, step := componentsdk.StartCollectorStep(ctx, "logging", "Reading audit log configuration and log sinks")
	iam := newPolicies(client)
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		out.Projects[i].Logging = readLogging(logs.Context(), level, client, iam, gaps, i, r)
	})
	step.End()

	buckets, step := componentsdk.StartCollectorStep(ctx, "storage", "Reading buckets, their policies, and VPC Service Controls perimeters")
	perims := newPerimeters(client)
	search := newAssets(client)
	storage := make([]storageRead, len(reads))
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		storage[i] = readStorage(buckets.Context(), client, perims, search, r)
		p := &out.Projects[i]
		p.Storage, p.Buckets, p.Perimeters = projectStorage(level, gaps, i, storage[i])
	})
	step.End()

	retention, step := componentsdk.StartCollectorStep(ctx, "log_retention", "Reading log buckets and where the sinks keep logs")
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		logs, err := readLogBuckets(retention.Context(), client, r.id)
		projectLogRetention(level, gaps, i, r, out.Projects[i].Logging, logs, err, storage[i])
	})
	step.End()

	firewalls, step := componentsdk.StartCollectorStep(ctx, "network", "Reading firewall rules and network firewall policies")
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		out.Projects[i].Network = projectNetwork(level, gaps, i, readNetwork(firewalls.Context(), client, r.id))
	})
	step.End()

	sql, step := componentsdk.StartCollectorStep(ctx, "database", "Reading Cloud SQL instances")
	databases := make([]databaseRead, len(reads))
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		databases[i].instances, databases[i].err = readDatabases(sql.Context(), client, r.id)
		out.Projects[i].Database = projectDatabase(level, gaps, i, databases[i].instances, databases[i].err)
	})
	step.End()

	threats, step := componentsdk.StartCollectorStep(ctx, "threat_detection", "Reading Event Threat Detection's state")
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		out.Projects[i].ThreatDetection = projectThreatDetection(threats.Context(), client, gaps, i, r.id)
	})
	step.End()

	alerts, step := componentsdk.StartCollectorStep(ctx, "alerting", "Reading alert policies, notification channels, log-based metrics and security contacts")
	contacts := &contactLevels{client: client}
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		out.Projects[i].Alerting = projectAlerting(alerts.Context(), level, client, contacts, gaps, i, r)
	})
	step.End()

	findings, step := componentsdk.StartCollectorStep(ctx, "findings", "Reading open Security Command Center findings")
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		out.Projects[i].Findings = projectFindings(findings.Context(), level, client, gaps, i, r.id, now)
	})
	step.End()

	roleHolders, step := componentsdk.StartCollectorStep(ctx, "access", "Reading who holds roles, their role permissions and their groups")
	people, perms := newGroups(client), newRoles(client)
	perProject := make([]*access, len(reads))
	totals := newAccess()
	domain := ""
	if out.Organization.org != nil {
		domain = out.Organization.org.Domain
	}
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		perProject[i] = readAccess(roleHolders.Context(), iam, search, people, perms, r)
		out.Projects[i].Access = accessSummary(level, gaps, rowPointer("/projects", i, "access"), perProject[i], domain, domainErr)
	})
	for i, r := range reads {
		if r.readable == nil {
			// A project whose read failed may hold anyone, so the totals
			// are not known. One Google refused is left out of them, as
			// readable false and all_accounts_collected say.
			totals.membersUnknown(r.err)
			totals.adminsUnknown(r.err)
		}
		if r.ok() {
			totals.add(perProject[i])
		}
	}
	out.Access = accessSummary(level, gaps, "/access", totals, domain, domainErr)
	step.End()

	changes, step := componentsdk.StartCollectorStep(ctx, "role_changes", "Reading role changes from the Admin Activity audit logs")
	since := windowStart(now, cfg.EventsDays)
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		at := rowPointer("/projects", i, "role_changes")
		read, err := readRoleChanges(changes.Context(), client, projectScope(r.id), since)
		if err != nil {
			gaps.notCollected(err, at, roleChangeGap(err)...)
			return
		}
		out.Projects[i].RoleChanges = roleChangeSummary(changes.Context(), level, perms, gaps, at, cfg.EventsDays, read)
	})
	if org := out.Organization.org; org != nil {
		read, err := readAncestorRoleChanges(changes.Context(), client, reads, cfg.ParallelReads, since)
		switch {
		case err != nil:
			gaps.notCollected(err, "/organization/role_changes", roleChangeGap(err)...)
		case read != nil:
			org.RoleChanges = roleChangeSummary(changes.Context(), level, perms, gaps, "/organization/role_changes", cfg.EventsDays, *read)
		}
	}
	step.End()

	machines, step := componentsdk.StartCollectorStep(ctx, "credentials", "Reading service accounts, their keys, and API keys")
	credentials := make([]credentialsRead, len(reads))
	var allCredentials credentialTally
	eachProject(reads, cfg.ParallelReads, func(i int, r projectRead) {
		credentials[i] = readCredentials(machines.Context(), client, iam, people, r, now)
	})
	// Each service account's keys are a read of their own, so a project
	// with thousands of them shares the parallel reads like the others.
	type account struct{ project, index int }
	var accounts []account
	for i := range reads {
		for j := range credentials[i].accounts {
			accounts = append(accounts, account{i, j})
		}
	}
	inParallel(len(accounts), cfg.ParallelReads, func(k int) {
		a := accounts[k]
		readKeys(machines.Context(), client, reads[a.project].id, &credentials[a.project].accounts[a.index], now)
	})
	for i, r := range reads {
		if r.readable == nil {
			allCredentials.fail(r.err)
		}
		if !r.ok() {
			continue
		}
		var project credentialTally
		project.add(credentials[i])
		allCredentials.add(credentials[i])
		out.Projects[i].Credentials = credentialSummary(level, gaps, rowPointer("/projects", i, "credentials"), project, &credentials[i])
	}
	out.Credentials = credentialSummary(level, gaps, "/credentials", allCredentials, nil)
	step.End()

	var posture *CloudPosture
	if componentsdk.Selected(ctx, componentsdk.Location{Schema: cloudSchema, Path: cloudPath}) {
		posture = cloudPosture(gaps, level, out, reads, storage, databases, credentials)
	}
	var accessFile *AccessPosture
	if componentsdk.Selected(ctx, componentsdk.Location{Schema: accessSchema, Path: accessPath}) {
		accessFile = accessPosture(gaps, level, out, reads, totals, perProject)
	}
	return out, posture, accessFile, nil
}

// noProjectRead returns the first project's error when no project could be
// read, which means the credential reaches none of them.
func noProjectRead(reads []projectRead) error {
	for _, r := range reads {
		if r.ok() {
			return nil
		}
	}
	return fmt.Errorf("reading the projects: none of the %d could be read: %w", len(reads), reads[0].err)
}

// projectRows writes each project's row: its ID and number, whether the
// service account could read it, and the resources above it. A project it
// could not read has its values left out with the read's gap.
func projectRows(level componentsdk.Level, gaps gapLog, reads []projectRead) []Project {
	audit := level.AtLeast(componentsdk.LevelAudit)
	rows := make([]Project, len(reads))
	for i, r := range reads {
		row := &rows[i]
		at := func(field string) string { return rowPointer("/projects", i, field) }
		if audit {
			row.ProjectID = r.id
		}
		row.Readable = r.readable
		if r.readable == nil {
			gaps.notCollected(r.err, at("readable"))
		}
		if !r.ok() {
			if audit {
				gaps.notCollected(r.err, at("project_number"))
				gaps.notCollected(r.err, at("ancestors"))
			}
			gaps.notCollected(r.err, at("logging"))
			gaps.notCollected(r.err, at("storage"))
			gaps.notCollected(r.err, at("network"))
			gaps.notCollected(r.err, at("database"))
			gaps.notCollected(r.err, at("threat_detection"))
			gaps.notCollected(r.err, at("role_changes"))
			gaps.notCollected(r.err, at("findings"))
			gaps.notCollected(r.err, at("alerting"))
			gaps.notCollected(r.err, at("access"))
			gaps.notCollected(r.err, at("credentials"))
			if audit {
				gaps.notCollected(r.err, at("buckets"))
				gaps.notCollected(r.err, at("perimeters"))
			}
			continue
		}
		if !audit {
			continue
		}
		row.ProjectNumber = r.number
		if r.ancestryErr != nil {
			gaps.notCollected(r.ancestryErr, at("ancestors"))
		} else {
			row.Ancestors = r.ancestors
		}
	}
	return rows
}

// databaseRead is a project's Cloud SQL instances, or the error reading
// them.
type databaseRead struct {
	instances []instanceRead
	err       error
}
