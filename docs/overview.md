epack-collector-google-cloud collects evidence of how a set of Google Cloud projects is secured. For each project you list, it covers audit logging and how long the logs are kept, Cloud Storage buckets, firewalls, Cloud SQL instances, threat detection and open Security Command Center findings, alerting, who holds a role and who granted or removed one, and the service accounts and API keys in the project.

## What it collects

The collector signs in as a read-only service account and reads Google Cloud's APIs. None of its calls change anything. It reads only the projects listed in `project_ids`.

### Projects and the organization

- Whether the service account could read each project. A project Google refuses is listed as not readable, its other values are left out, and it is not counted in the totals.
- Each project's ID and number, and the folders and organization above it.
- The primary domain of the organization the projects belong to, and its numeric ID. List projects from one organization: when `project_ids` spans more than one, the organization is left out with a gap.

### Logging

- Whether Data Access audit logs, which record reads and writes of data, are on for every service with nobody exempted. Google combines the setting from the project's IAM policy with the settings of every folder above it and the organization, so the collector reads all of them.
- The project's log sinks: how many there are besides the `_Required` and `_Default` sinks Google creates, and for each one the kind of place it sends logs to, whether it is turned off, and whether a filter limits it to some log entries. The collector reads sinks only at the `audit` level and above.

Google writes Admin Activity audit logs for every project in every region, and they cannot be turned off. The cloud-posture file reports them as on without a read.

The collector also reads the project's log buckets:

- Whether audit logs are locked. Google keeps the Admin Activity logs in the `_Required` bucket for 400 days and reports that bucket as locked, so no one can shorten their retention or delete them. If Google ever listed `_Required` as not locked, the value would be left out, since a sink could keep the logs in a locked destination and the collector reads no sink filter.
- How many days `_Required` and `_Default` keep logs. `_Default` holds the Data Access audit logs and every log not in `_Required`.
- At the `audit` level, each log bucket with its retention and whether it is locked, and for each sink how long its destination keeps logs and whether that is locked: a log bucket in the project, or a Cloud Storage bucket in the project with a retention policy. A destination in another project is not read.

### Cloud Storage

For each bucket, the collector reports:

- whether it refuses anonymous access. A bucket does when its public access prevention is enforced, or when it inherits the setting and the organization policy in effect on the project enforces it.
- whether it refuses traffic from the public internet. A bucket does when an enforced VPC Service Controls perimeter around the project restricts Cloud Storage, or when its IP filter is on and lets in only listed ranges and networks.
- whether its IAM policy grants a role to everyone on the internet (`allUsers`) or to everyone with a Google account (`allAuthenticatedUsers`)
- whether it uses uniform bucket-level access, so IAM alone grants access
- whether it encrypts new objects with a key you manage in Cloud KMS. Google encrypts every bucket at rest, so the cloud-posture file counts every bucket as encrypted.

The collector also reports whether the organization policy `storage.publicAccessPrevention` is enforced on the project, and lists the perimeters that include the project, enforced or dry run.

### Network

The collector reads the project's VPC firewall rules and its global and regional network firewall policies. A security group is an enabled ingress firewall rule, or a network firewall policy that is attached to a network. A security group is open to the world on a port when it lets a TCP connection to that port in from `0.0.0.0/0` or `::/0`. The collector reports the share of security groups open on port 22 (SSH) and on port 3389 (RDP).

A firewall rule is judged on its own. A network firewall policy is judged by its own rules in priority order, so a deny rule placed before an allow rule closes the port.

When Compute Engine is turned off for a project, the project has no networks, and the collector reports that it has no security groups.

### Cloud SQL

For each Cloud SQL instance, the collector reports whether it has a public IPv4 address, whether it accepts direct connections from any address, which connections it requires to be encrypted, and whether it runs with a standby in another zone. It also reports whether automated backups are on and how many it keeps, whether point-in-time recovery is on, whether its disk is encrypted with a key you manage, and whether it is set to run.

An instance with a public IPv4 address counts as reachable from the internet even when no network is authorized, because Cloud SQL's connectors can reach it. Cloud SQL encrypts every instance at rest, so the cloud-posture file counts every instance as encrypted.

### Threat detection

Event Threat Detection's effective state for each project, from Security Command Center. A project without Security Command Center reports it as disabled.

### Open findings

The open findings Security Command Center reports for each project, from every source: active and not muted. The collector counts them by Google's severity and by class, threats, posture findings (vulnerabilities, misconfigurations and posture violations), or other, and reports whether any critical finding has been open more than 30 days or any high one more than 90, the thresholds epack's vuln-scanning schema uses. At the `audit` level it adds a row for each finding with its category, severity, class, the time it was created and the resource it is about. It never reads a finding's access details, which can name people and addresses.

A project where neither Security Command Center's Standard nor Premium tier is on has its findings left out with `not_licensed`, since an empty list there would prove nothing.

### Alerting

- Whether an alert reaches a person: an enabled alert policy that sends to an enabled notification channel that is verified or needs no verification. Pub/Sub delivers to a program, so it never counts.
- Whether one of those alerts watches IAM changes: its log-match condition, or the log-based metric its threshold reads, filters on `SetIamPolicy` entries.
- Whether a security contact is set: an Essential Contacts entry for the Security or All category, valid, on the project, a folder above it, or the organization.

At the `audit` level the collector adds the counts behind each, enabled notification channels by type, channels waiting for verification, and a row for each alert policy by its ID. It never reads a channel's labels, which hold email addresses, phone numbers, webhook URLs and tokens, or a policy's display name, documentation or filters. An alert policy kept in a separate monitoring project is seen only when that project is in `project_ids`.

### Role changes

The roles granted and removed in the last `events_days` days, 90 by default, from the Admin Activity audit logs. Each binding a successful call added or removed is one change, so a call that grants a role to three people makes three. A call that failed changed nothing and isn't counted. Changes count where they were made: on the project and its buckets for each project, and on the folders and organization above the projects once, under `organization`. A grant is an admin grant when the role makes an admin, as the role reads today; a grant on a bucket never does. Changes to custom roles are counted apart.

The collector reports whether any role changed in the window. At the `audit` level it adds the counts of grants, removals, admin grants and custom role changes, and a row for each change with its time, what it was made on, the action, the role, and the kind of member. At the `internal` level each row adds the member and the account that made the change.

Google doesn't record which audit log types an audit config change turned on or off in the change's log entry, so those changes aren't counted. A project with more than 10,000 role change entries in the window has its role changes left out with `too_large`.

### Who holds a role

For each project, and in total across the readable projects, the collector counts the people who hold a role and the admins among them.

- A member is a person who holds a role in the project. The role can be granted on the project, on a folder or the organization above it, or on a resource inside the project, such as a bucket. People who hold a role through a Google group are counted, which needs the Groups Reader admin role (see [configuration.md](configuration.md#groups-reader)). Service accounts are credentials, not members.
- A member is external when their email address is not on the organization's primary domain.
- A member is an admin when they hold, on the project or above it, Owner, Editor, or a role with a permission that changes IAM policies on a project, folder or the organization. A role granted on a single resource never makes an admin.
- A role granted with a condition counts as held.

At the `audit` level the collector adds the counts, and a row for each member with their email address, whether they are external or an admin, and the roles they hold. Google Cloud IAM identifies people by email address, so the rows have no names.

Each role in a member's `roles` has:

- `role`: the role's full name, such as `roles/editor`.
- `granted_on`: the project, folder, organization or resource whose IAM policy grants it. A role on a folder or the organization reaches every project under it, so it is listed in each of those projects' rows.
- `group`: the Google group the policy names, when the member holds the role through one. With nested groups this is the outer group, the one in the policy.
- `conditional`: whether the grant has a condition, such as an end date. The collector doesn't evaluate conditions, so check a conditional role in the Google Cloud console.

### Credentials

The collector reads each project's enabled service accounts with their user-managed keys, and its API keys.

- A service account never expires when it has an active key that Google made, since those keys are valid until the year 9999. An API key never expires when it has no expiry time.
- A credential is overdue for rotation when its active key, or the API key itself, is older than 90 days.
- A service account is unrestricted when it holds Owner on the project or above it. An API key is unrestricted when it has neither an API restriction nor an application restriction.
- A service account has write access when it holds, on the project or above it, any role other than Google's read-only ones: Viewer, Browser, and the predefined roles named for viewers or readers, such as `roles/storage.objectViewer`. An API key with no API restriction has write access.

## What it never collects

- Key material, API key strings, and access or OIDC tokens.
- Object names or contents, and log entries other than the Admin Activity entries that change a role. From those it keeps only the time, the resource, the method, whether the call failed, the bindings changed, and the caller's email address. It never keeps caller IP addresses or the request and response bodies.
- Log sink filters, which can name people, and alert policy filters, display names and documentation.
- Notification channel labels, which hold email addresses, phone numbers, webhook URLs and tokens, and Essential Contacts email addresses.
- A finding's access details.
- IAM condition expressions.
- Cloud SQL users and passwords.

Members' email addresses are collected from the `audit` level, so that a reviewer can check who has access. The member a role change names, and the account that made the change, are collected only at the `internal` level. Project IDs and numbers, the organization ID, folder IDs, and the names of buckets, firewall rules, policies, instances, service accounts and API keys are collected from the `audit` level.

## Access posture

`artifacts/google-cloud.access-posture.json` has the members, admins and credentials in the `evidencepack/access-posture@v1` format, in total and, from the `audit` level, for each project.

- Everyone signs in to Google Cloud with a Google identity, so SSO is reported as configured and required, every member is counted as signing in through SSO, and there are no local members or admins.
- Google Cloud has no root account, so the root values are reported as none.
- The credentials are the enabled service accounts and the API keys, judged as described under [Credentials](#credentials).

## Values Google Cloud does not report

These values are left out with an `unsupported` gap:

- Whether MFA is required. It is set in Cloud Identity or Google Workspace, which no Cloud API reports.
- Whether SCIM provisions the members. Accounts are provisioned in Cloud Identity or Google Workspace.
- Inactive members. IAM policies have no sign-in dates.
- Unused credentials. Google Cloud reports no last use for an API key, and raises its unused service account insight only after watching an account for 90 days.
- Connected apps. The apps people have granted access to are OAuth grants in Google Workspace.
- The cloud-posture file's deprecated root MFA values.

## Values the collector can't work out

Some things can't be judged, such as a firewall rule for a protocol the collector does not know. The collector works out each value with that thing counted both ways. When the two answers differ, it leaves the value out with a `not_read` gap that names what it could not judge. The cases you are most likely to meet:

- Write access, for a service account that holds a custom role. The role's name says nothing about what it allows.
- Write access, for an API key restricted to chosen APIs. Whether it can write depends on each API.
- The member values, when a role is granted to a whole domain (`domain:`) or to a workforce identity pool. The collector can't list the people in them.
- Whether a member is external, when the organization's primary domain is not known, as when the projects sit in no organization or in more than one.
- Whether an alert watches IAM changes, when its filter names `SetIamPolicy` other than in a `protoPayload.methodName` comparison among terms joined by AND, such as inside an OR. An alert condition written as an MQL, PromQL or SQL query is judged both ways too.
- Finding counts by severity or class, and the overdue values, when Google gives a finding no severity, class or creation time it documents.

The collector also has these limits:

- Bucket IAM policies come from Cloud Asset Inventory, which can lag a change by a few minutes. A bucket created minutes before the run may have no policy there yet, and is then judged both ways.
- An uploaded service account key reports its certificate's start date as its creation date, so it can look newer or older than it is.

## Artifacts

- `artifacts/google-cloud.details.json`, described by [docs/schema/v1.0.0.json](schema/v1.0.0.json).
- `artifacts/google-cloud.cloud-posture.json`, described by epack's `evidencepack/cloud-posture@v1` schema, with one account per project.
- `artifacts/google-cloud.access-posture.json`, described by epack's `evidencepack/access-posture@v1` schema.
- `artifacts/google-cloud.collector-result.json`, which records each value that was left out and why, the run's steps, and its API calls.

[docs/schema/methods.json](schema/methods.json) says how the collector works out each value in the two posture files.

See [configuration.md](configuration.md) to set it up, [levels.md](levels.md) for what each collection level adds, and [examples.md](examples.md) for sample output.
