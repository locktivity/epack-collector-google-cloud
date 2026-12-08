# Collection levels

The `level` config key sets how much detail the collector writes. Each level includes everything from the level below it.

| Level | What `artifacts/google-cloud.details.json` contains |
|-------|-----------------------------------------------------|
| `trust` (the default) | The organization's primary domain, and one entry per project in the order of `project_ids`, without its ID. Each entry has flags and percentages: whether the project could be read, whether Data Access audit logs are on for every service, how its buckets are exposed, whether its firewalls let SSH or RDP in from anywhere, how its Cloud SQL instances are reached and backed up, Event Threat Detection's state, the share of members who are admins, and how long-lived, unrestricted and powerful its credentials are. The same member and credential values are also given in total across the projects. It has no IDs, counts, rows or email addresses. |
| `audit` | Adds the organization's ID, each project's ID and number and the folders above it, and the count behind each percentage. It also adds the rows behind each count: every log sink, bucket, VPC Service Controls perimeter, firewall rule, network firewall policy, Cloud SQL instance, service account and API key, by name. Service account rows give the account's email address, which names its project. |
| `internal` | Adds a row for each member, in total and per project, with their email address and whether they are external or an admin. |

The level the collector ran at is `run.level` in `artifacts/google-cloud.collector-result.json`.

`artifacts/google-cloud.cloud-posture.json` and `artifacts/google-cloud.access-posture.json` have their flags and percentages at every level. From the `audit` level they add their counts, the cloud-posture file adds each account's project ID and its share of Cloud SQL instances with a standby in another zone, and the access-posture file adds an entry per project.

The collector makes the same API calls at every level, with one exception. Below `audit` it does not list log sinks, because nothing from them is written at `trust`.
