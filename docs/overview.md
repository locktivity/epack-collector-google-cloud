epack-collector-google-cloud collects evidence of how a set of Google Cloud projects is secured. For each project you list, it covers audit logging, Cloud Storage buckets, firewalls, Cloud SQL instances, threat detection, who holds a role, and the service accounts and API keys in the project.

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

### Who holds a role

For each project, and in total across the readable projects, the collector counts the people who hold a role and the admins among them.

- A member is a person who holds a role in the project. The role can be granted on the project, on a folder or the organization above it, or on a resource inside the project, such as a bucket. People who hold a role through a Google group are counted, which needs the Groups Reader admin role (see [configuration.md](configuration.md#groups-reader)). Service accounts are credentials, not members.
- A member is external when their email address is not on the organization's primary domain.
- A member is an admin when they hold, on the project or above it, Owner, Editor, or a role with a permission that changes IAM policies on a project, folder or the organization. A role granted on a single resource never makes an admin.
- A role granted with a condition counts as held.

### Credentials

The collector reads each project's enabled service accounts with their user-managed keys, and its API keys.

- A service account never expires when it has an active key that Google made, since those keys are valid until the year 9999. An API key never expires when it has no expiry time.
- A credential is overdue for rotation when its active key, or the API key itself, is older than 90 days.
- A service account is unrestricted when it holds Owner on the project or above it. An API key is unrestricted when it has neither an API restriction nor an application restriction.
- A service account has write access when it holds, on the project or above it, any role other than Google's read-only ones: Viewer, Browser, and the predefined roles named for viewers or readers, such as `roles/storage.objectViewer`. An API key with no API restriction has write access.

## What it never collects

- Key material, API key strings, and access or OIDC tokens.
- Object names or contents, and log entries.
- Log sink filters, which can name people.
- IAM condition expressions.
- Cloud SQL users and passwords.

People's email addresses are collected only at the `internal` level, in member rows. Project IDs and numbers, the organization ID, folder IDs, and the names of buckets, firewall rules, policies, instances, service accounts and API keys are collected from the `audit` level.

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
