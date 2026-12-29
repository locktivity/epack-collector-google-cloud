# Changelog

## v0.2.3

- Each member row, in total and for each project, now has `roles` at the `audit` level: every role the member holds, the project, folder, organization or resource it is granted on, the group it comes through, and whether it has a condition. The service account needs no new permissions.
- An IAM binding whose condition has no expression is now an `invalid_response` gap.

## v0.2.2

- The member rows, in total and for each project, are now written at the `audit` level, so that an access review can check who holds a role. They have each person's email address, and whether they are external or an admin. They were written only at `internal` before. The service account needs no new permissions.
- The collector is built on epack v0.14.3.

## v0.2.1

- The collector is built on Go 1.27.5.
- The collector is built with Go 1.27.5, which fixes GO-2026-7038 in encoding/json and GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http.

## v0.2.0

The service account needs new permissions, so this starts a new minor line. A run without them leaves the new values out with `permission_denied` gaps and changes nothing else.

- Role changes. Each project gets `role_changes`, and the organization gets `organization.role_changes` for changes made on the folders and organization above the projects: `window_days`, `changes_present`, and from the `audit` level `grant_count`, `removal_count`, `admin_grant_count`, `custom_role_change_count` and a `changes` row for each grant or removal. At the `internal` level each row adds `member` and `made_by`. The new config key `events_days`, 1 to 400 and 90 by default, sets the window.
- Open Security Command Center findings. Each project gets `findings`: `open_present`, `open_critical_present`, `open_high_present`, `overdue_present`, and from the `audit` level the open count by severity and by class, `overdue_critical_count`, `overdue_high_count`, `oldest_open_days` and a `findings` row for each. A project without Security Command Center has them left out with `not_licensed`.
- Log retention and locks. Each project's `logging` gets `audit_logs_locked`, and from the `audit` level `required_retention_days`, `default_retention_days`, a `log_buckets` row for each log bucket, and `destination_retention_days` and `destination_locked` on each sink row.
- Alerting. Each project gets `alerting`: `alert_reaches_person_present`, `iam_change_alert_present`, `security_contact_present`, and from the `audit` level `policy_count`, `enabled_policy_count`, `reaching_person_count`, `log_alert_count`, `iam_change_alert_count`, `channels_by_type`, `unverified_channel_count` and a `policies` row for each alert policy.
- New permissions. The reader role gains `essentialcontacts.contacts.list`, `logging.buckets.list`, `logging.logMetrics.list`, `monitoring.alertPolicies.list`, `monitoring.notificationChannels.list` and `securitycenter.findings.list`. The ancestors role gains `essentialcontacts.contacts.list`. Logs View Accessor, limited to the `_Required` bucket's `_AllLogs` view, is granted on each project and on the organization. The service account's project needs the Essential Contacts, Monitoring and Security Command Center APIs on. See [docs/configuration.md](docs/configuration.md).
- The collector now sends credentials to `essentialcontacts.googleapis.com`, `monitoring.googleapis.com` and `securitycenter.googleapis.com` as well.

## v0.1.0

- The first release. See [docs/overview.md](docs/overview.md) for what the collector reads and [docs/configuration.md](docs/configuration.md) for the service account and roles it needs.
