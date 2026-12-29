## Basic usage

From a GitHub Actions job, the default `trust` level collects flags and percentages for each project:

```yaml
collectors:
  google-cloud:
    source: locktivity/epack-collector-google-cloud@^0.2
    config:
      auth_mode: oidc
      workload_identity_provider: projects/123456789012/locations/global/workloadIdentityPools/github/providers/github
      service_account: epack-collector@your-home-project.iam.gserviceaccount.com
      project_ids:
        - your-project
        - your-other-project
    secrets:
      - ACTIONS_ID_TOKEN_REQUEST_URL
      - ACTIONS_ID_TOKEN_REQUEST_TOKEN
```

The job needs the `id-token: write` permission (see [configuration.md](configuration.md#from-github-actions-with-oidc)).

## With inventories

The `audit` level adds project IDs, the count behind each percentage and flag, and a row for each member, bucket, firewall rule, Cloud SQL instance, service account, open finding, alert policy, role change and other resource:

```yaml
collectors:
  google-cloud:
    source: locktivity/epack-collector-google-cloud@^0.2
    config:
      auth_mode: oidc
      workload_identity_provider: projects/123456789012/locations/global/workloadIdentityPools/github/providers/github
      service_account: epack-collector@your-home-project.iam.gserviceaccount.com
      project_ids:
        - your-project
        - your-other-project
      level: audit
    secrets:
      - ACTIONS_ID_TOKEN_REQUEST_URL
      - ACTIONS_ID_TOKEN_REQUEST_TOKEN
```

## From a laptop

With `access_token`, the collector uses a token you hold for the service account, set in `GOOGLE_OAUTH_ACCESS_TOKEN` (see [configuration.md](configuration.md#with-an-access-token)):

```yaml
collectors:
  google-cloud:
    source: locktivity/epack-collector-google-cloud@^0.2
    config:
      auth_mode: access_token
      project_ids:
        - your-project
    secrets:
      - GOOGLE_OAUTH_ACCESS_TOKEN
```

## A large organization

Reads run eight at a time by default. If gaps say `rate_limited`, run fewer at once:

```yaml
collectors:
  google-cloud:
    source: locktivity/epack-collector-google-cloud@^0.2
    config:
      auth_mode: oidc
      workload_identity_provider: projects/123456789012/locations/global/workloadIdentityPools/github/providers/github
      service_account: epack-collector@your-home-project.iam.gserviceaccount.com
      project_ids:
        - your-project
        - your-other-project
      parallel_reads: 4
    secrets:
      - ACTIONS_ID_TOKEN_REQUEST_URL
      - ACTIONS_ID_TOKEN_REQUEST_TOKEN
```

## Example output

For three projects, the third of which the service account holds no role on, `artifacts/google-cloud.details.json` at the `trust` level looks like this:

```json
{
  "schema_version": "1.0.0",
  "collected_at": "2026-12-07T22:56:03Z",
  "organization": {
    "domain": "example.com",
    "role_changes": {"window_days": 90, "changes_present": true}
  },
  "access": {
    "members_present": true,
    "external_members_present": true,
    "admins_present": true,
    "admin_share_pct": 67
  },
  "credentials": {
    "credentials_present": true,
    "never_expiring_pct": 34,
    "rotation_overdue_pct": 12,
    "unrestricted_pct": 23
  },
  "projects": [
    {
      "readable": true,
      "logging": {"data_access_all_services": false, "audit_logs_locked": true},
      "storage": {
        "buckets_present": true,
        "public_access_blocked_pct": 60,
        "network_restricted_pct": 20,
        "uniform_access_pct": 100,
        "customer_managed_key_pct": 20,
        "public_grant_present": true,
        "policy_enforces_public_access_prevention": false,
        "perimeter_restricts_storage": false
      },
      "network": {
        "compute_enabled": true,
        "security_groups_present": true,
        "ssh_open_to_world_pct": 50,
        "rdp_open_to_world_pct": 25
      },
      "database": {
        "databases_present": true,
        "public_access_blocked_pct": 50,
        "multi_az_pct": 50,
        "backup_retention_days_min": 3
      },
      "threat_detection": {"state": "ENABLED", "enabled": true},
      "role_changes": {"window_days": 90, "changes_present": true},
      "findings": {
        "open_present": true,
        "open_critical_present": false,
        "open_high_present": true,
        "overdue_present": false
      },
      "alerting": {
        "alert_reaches_person_present": true,
        "iam_change_alert_present": true,
        "security_contact_present": true
      },
      "access": {
        "members_present": true,
        "external_members_present": true,
        "admins_present": true,
        "admin_share_pct": 58
      },
      "credentials": {
        "credentials_present": true,
        "never_expiring_pct": 43,
        "rotation_overdue_pct": 15,
        "unrestricted_pct": 29
      }
    },
    {
      "readable": true,
      "logging": {"data_access_all_services": true, "audit_logs_locked": true},
      "storage": {
        "buckets_present": true,
        "public_access_blocked_pct": 100,
        "network_restricted_pct": 0,
        "uniform_access_pct": 100,
        "customer_managed_key_pct": 0,
        "public_grant_present": false,
        "policy_enforces_public_access_prevention": true,
        "perimeter_restricts_storage": false
      },
      "network": {
        "compute_enabled": false,
        "security_groups_present": false,
        "ssh_open_to_world_pct": null,
        "rdp_open_to_world_pct": null
      },
      "database": {
        "databases_present": false,
        "public_access_blocked_pct": null,
        "multi_az_pct": null,
        "backup_retention_days_min": null
      },
      "threat_detection": {"state": "DISABLED", "enabled": false},
      "role_changes": {"window_days": 90, "changes_present": true},
      "alerting": {
        "alert_reaches_person_present": false,
        "iam_change_alert_present": false,
        "security_contact_present": false
      },
      "access": {
        "members_present": true,
        "external_members_present": false,
        "admins_present": true,
        "admin_share_pct": 100
      },
      "credentials": {
        "credentials_present": true,
        "never_expiring_pct": 0,
        "rotation_overdue_pct": 0,
        "unrestricted_pct": 0,
        "write_access_pct": 0
      }
    },
    {"readable": false}
  ]
}
```

The second project has Compute Engine turned off and no Cloud SQL instances, so its percentages over firewalls and instances are null. It has no Security Command Center, so its findings are left out. The third project is left out of the totals.

At the `audit` level, `access` also has a row for each member with the roles they hold:

```json
"members": [
  {
    "principal": "ana@example.com",
    "external": false,
    "admin": true,
    "roles": [
      {"role": "roles/editor", "granted_on": "projects/example-prod", "group": "platform@example.com", "conditional": false},
      {"role": "roles/storage.objectViewer", "granted_on": "//storage.googleapis.com/example-exports", "conditional": false}
    ]
  }
]
```

`artifacts/google-cloud.access-posture.json` has the members, admins and credentials in the normalized form:

```json
{
  "schema_version": "1.0.0",
  "collected_at": "2026-12-07T22:56:03Z",
  "provider": "gcp",
  "system_type": "cloud",
  "sign_in": {"sso_configured": true, "sso_required": true},
  "members": {
    "members_present": true,
    "external_members_present": true,
    "sso_coverage_pct": 100,
    "local_members_present": false,
    "local_mfa_coverage_pct": null
  },
  "admins": {
    "admins_present": true,
    "admin_share_pct": 67,
    "local_admins_present": false,
    "local_admin_mfa_coverage_pct": null
  },
  "root": {"root_accounts_present": false, "root_mfa_coverage_pct": null, "root_access_keys_present": false},
  "credentials": {
    "credentials_present": true,
    "never_expiring_pct": 34,
    "unrestricted_pct": 23,
    "rotation_overdue_pct": 12
  }
}
```

`write_access_pct` is missing from the totals and the first project because one of its API keys is restricted to chosen APIs. `artifacts/google-cloud.collector-result.json` records why:

```json
{
  "path": "artifacts/google-cloud.details.json",
  "pointer": "/credentials/write_access_pct",
  "status": "partial",
  "code": "not_read",
  "owner": "publisher",
  "unmeasured": 1,
  "detail": "an API key is limited to chosen APIs, and whether they let it write depends on each API"
}
```

The second project's findings are left out because Security Command Center isn't on there:

```json
{
  "path": "artifacts/google-cloud.details.json",
  "pointer": "/projects/1/findings",
  "status": "not_collected",
  "code": "not_licensed",
  "owner": "nobody",
  "vendor_code": "INVALID_ARGUMENT",
  "operation": "google-cloud.findings.list",
  "fix": "Turn on Security Command Center's Standard or Premium tier for the project or its organization"
}
```

And this is one of the gaps for the project the service account can't read:

```json
{
  "path": "artifacts/google-cloud.details.json",
  "pointer": "/projects/2/storage",
  "status": "not_collected",
  "code": "permission_denied",
  "owner": "customer",
  "vendor_code": "IAM_PERMISSION_DENIED",
  "operation": "google-cloud.projects.get",
  "missing_permission": "resourcemanager.projects.get",
  "detail": "Google returned status 403 (IAM_PERMISSION_DENIED)"
}
```
