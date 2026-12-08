## Configuration

Add to your `epack.yaml`:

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

## Options

| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `project_ids` | list of strings | Yes | The projects to collect from, by project ID, all in one organization. The collector reads only these projects, and lists them in this order. |
| `auth_mode` | string | Yes | `oidc` to sign in from a GitHub Actions job through Workload Identity Federation, or `access_token` to use a token you already hold. See [Choose how the collector signs in](#choose-how-the-collector-signs-in). |
| `workload_identity_provider` | string | For `oidc` | The provider's full name: `projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/POOL_ID/providers/PROVIDER_ID`. |
| `service_account` | string | For `oidc` | The email address of the service account the collector acts as. |
| `parallel_reads` | integer | No | How many reads run at once, across the projects and their service accounts, from 1 to 32. The default is 8, which keeps an organization of 500 projects inside the run's time limit and Google's per-minute quotas. At 1 the reads run one after another. |
| `events_days` | integer | No | How many days back to read role changes from the Admin Activity audit logs, from 1 to 400. The default is 90. Google keeps those logs for 400 days. A project with more than 10,000 role change entries in the window has its role changes left out, with advice to set a shorter window. |
| `level` | string | No | `trust` (the default), `audit`, or `internal`. See [levels.md](levels.md). |

## Environment variables

| Variable | Description |
|----------|-------------|
| `ACTIONS_ID_TOKEN_REQUEST_URL`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN` | For `oidc`. GitHub sets both in a job that has the `id-token: write` permission. List them under `secrets` so epack passes them to the collector. |
| `GOOGLE_OAUTH_ACCESS_TOKEN` | For `access_token`. An OAuth access token for the collector's service account. |

With `oidc`, the collector asks GitHub for the job's OIDC token at `ACTIONS_ID_TOKEN_REQUEST_URL`. It sends Google credentials only to these hosts:

- `sts.googleapis.com` and `iamcredentials.googleapis.com`, to sign in
- `accesscontextmanager.googleapis.com`, `apikeys.googleapis.com`, `cloudasset.googleapis.com`, `cloudidentity.googleapis.com`, `cloudresourcemanager.googleapis.com`, `compute.googleapis.com`, `essentialcontacts.googleapis.com`, `iam.googleapis.com`, `logging.googleapis.com`, `monitoring.googleapis.com`, `orgpolicy.googleapis.com`, `securitycenter.googleapis.com`, `securitycentermanagement.googleapis.com`, `sqladmin.googleapis.com` and `storage.googleapis.com`, to read

## Set up access

The collector reads as a service account that holds two custom roles: a reader role on the projects it collects from, and a role on the organization for what it reads above them.

### 1. Create the service account

Choose a project to hold the service account, such as a project you keep for security tooling. Google bills the collector's calls to this project, so turn on every API the collector calls there:

```bash
gcloud services enable accesscontextmanager.googleapis.com apikeys.googleapis.com \
  cloudasset.googleapis.com cloudidentity.googleapis.com cloudresourcemanager.googleapis.com \
  compute.googleapis.com essentialcontacts.googleapis.com iam.googleapis.com \
  iamcredentials.googleapis.com logging.googleapis.com monitoring.googleapis.com \
  orgpolicy.googleapis.com securitycenter.googleapis.com securitycentermanagement.googleapis.com \
  sqladmin.googleapis.com storage.googleapis.com sts.googleapis.com --project=HOME_PROJECT_ID
```

Then create the service account:

```bash
gcloud iam service-accounts create epack-collector --project=HOME_PROJECT_ID \
  --display-name="epack Google Cloud collector"
```

The projects you collect from don't need these APIs turned on. A project with Compute Engine or Cloud SQL turned off is reported as having no firewalls or instances, and one with Monitoring or Essential Contacts off as having no alerts or contacts.

### 2. Create the two roles

Create both roles in the organization, so you can grant them anywhere in it:

```bash
gcloud iam roles create epackCollectorReader --organization=ORGANIZATION_ID \
  --title="epack collector reader" \
  --permissions=apikeys.keys.list,cloudasset.assets.searchAllIamPolicies,cloudsql.instances.list,compute.firewallPolicies.list,compute.firewalls.list,compute.regionFirewallPolicies.list,essentialcontacts.contacts.list,iam.roles.get,iam.serviceAccountKeys.list,iam.serviceAccounts.list,logging.buckets.list,logging.logMetrics.list,logging.sinks.list,monitoring.alertPolicies.list,monitoring.notificationChannels.list,orgpolicy.policy.get,resourcemanager.projects.get,resourcemanager.projects.getIamPolicy,securitycenter.findings.list,securitycentermanagement.securityCenterServices.get,storage.buckets.exemptFromIpFilter,storage.buckets.get,storage.buckets.getIpFilter,storage.buckets.list

gcloud iam roles create epackCollectorAncestors --organization=ORGANIZATION_ID \
  --title="epack collector ancestors" \
  --permissions=accesscontextmanager.policies.list,accesscontextmanager.servicePerimeters.list,essentialcontacts.contacts.list,iam.roles.get,resourcemanager.folders.getIamPolicy,resourcemanager.organizations.get,resourcemanager.organizations.getIamPolicy
```

`storage.buckets.exemptFromIpFilter` is in beta, so `gcloud` may warn that the role holds a permission in testing.

### 3. Grant the roles

Grant the reader role on each project you collect from. To cover every project in a folder, or in the organization, grant it there instead. Grant the ancestors role on the organization:

```bash
gcloud projects add-iam-policy-binding PROJECT_ID \
  --member=serviceAccount:epack-collector@HOME_PROJECT_ID.iam.gserviceaccount.com \
  --role=organizations/ORGANIZATION_ID/roles/epackCollectorReader

gcloud organizations add-iam-policy-binding ORGANIZATION_ID \
  --member=serviceAccount:epack-collector@HOME_PROJECT_ID.iam.gserviceaccount.com \
  --role=organizations/ORGANIZATION_ID/roles/epackCollectorAncestors
```

A project in no organization has nowhere to create organization roles. Create the reader role in that project with `--project=PROJECT_ID` in place of `--organization`, and skip the ancestors role.

### 4. Grant the Admin Activity log view

The collector reads role changes from the Admin Activity audit logs, through the `_Required` log bucket's `_AllLogs` view, which holds only the logs Google always writes. Grant Logs View Accessor limited to that view, so the service account can't read the application logs in `_Default`. Grant it on each project you collect from, and on the organization for changes made on folders and the organization. The organization's condition leaves out every project's view, so it reaches only the folders and the organization:

```bash
gcloud projects add-iam-policy-binding PROJECT_ID \
  --member=serviceAccount:epack-collector@HOME_PROJECT_ID.iam.gserviceaccount.com \
  --role=roles/logging.viewAccessor \
  --condition='title=Admin Activity logs only,expression=resource.name == "projects/PROJECT_ID/locations/global/buckets/_Required/views/_AllLogs"'

gcloud organizations add-iam-policy-binding ORGANIZATION_ID \
  --member=serviceAccount:epack-collector@HOME_PROJECT_ID.iam.gserviceaccount.com \
  --role=roles/logging.viewAccessor \
  --condition='title=Admin Activity logs of the folders and organization,expression=resource.name.endsWith("/locations/global/buckets/_Required/views/_AllLogs") && !resource.name.startsWith("projects/")'
```

To cover every project with one grant, leave `&& !resource.name.startsWith("projects/")` out of the organization's condition. The service account can then read the Admin Activity logs of every project in the organization, including ones not in `project_ids`.

### 5. Assign Groups Reader

When people hold roles through Google groups, the collector needs to list each group's members. That takes the Groups Reader admin role in Cloud Identity or Google Workspace, which is not an IAM role.

1. In the Google Admin console, go to **Account** and then **Admin roles**.
2. Open **Groups Reader**, then **Admins**, and select **Assign service accounts**.
3. Enter the service account's email address and select **Assign role**.

Without it, the collector leaves out the values a group's members would change (see [When a permission is missing](#when-a-permission-is-missing)).

### 6. Choose how the collector signs in

#### From GitHub Actions with `oidc`

The job's GitHub OIDC token is exchanged through a workload identity provider for the service account's access, so you store no secret. Create a pool and a provider in the service account's project. The attribute condition lets in only jobs from your repository, named by its numeric ID, which `gh api repos/OWNER/REPO --jq .id` prints:

```bash
gcloud iam workload-identity-pools create github --project=HOME_PROJECT_ID \
  --location=global --display-name="GitHub Actions"

gcloud iam workload-identity-pools providers create-oidc github --project=HOME_PROJECT_ID \
  --location=global --workload-identity-pool=github \
  --issuer-uri=https://token.actions.githubusercontent.com \
  --attribute-mapping=google.subject=assertion.sub,attribute.repository_id=assertion.repository_id \
  --attribute-condition="assertion.repository_id == 'REPOSITORY_ID'"

gcloud iam service-accounts add-iam-policy-binding \
  epack-collector@HOME_PROJECT_ID.iam.gserviceaccount.com --project=HOME_PROJECT_ID \
  --role=roles/iam.workloadIdentityUser \
  --member="principalSet://iam.googleapis.com/projects/HOME_PROJECT_NUMBER/locations/global/workloadIdentityPools/github/attribute.repository_id/REPOSITORY_ID"
```

To let in only one GitHub environment, map `attribute.environment=assertion.environment` as well and add it to the condition.

Set `workload_identity_provider` to `projects/HOME_PROJECT_NUMBER/locations/global/workloadIdentityPools/github/providers/github`, and `service_account` to the service account's email address. Give the job that runs epack the `id-token: write` permission:

```yaml
permissions:
  contents: read
  id-token: write
```

The collector asks GitHub for a token for the provider's default audience, so the provider needs no allowed audiences.

#### With an access token

`access_token` uses a token you already hold, such as one for a run on your laptop. Impersonate the service account, so the run has exactly its access. You need the Service Account Token Creator role on the service account. Ask for both scopes the collector needs:

```bash
export GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token \
  --impersonate-service-account=epack-collector@HOME_PROJECT_ID.iam.gserviceaccount.com \
  --scopes=https://www.googleapis.com/auth/cloud-platform,https://www.googleapis.com/auth/cloud-identity.groups.readonly)"
```

The token lasts an hour, and the collector does not refresh it. The `cloud-platform` scope gives the token no more access than the service account's roles. Google's read-only scope won't work, because Compute Engine, Cloud SQL, IAM and several other APIs the collector calls refuse it.

### The same setup in Terraform

```hcl
locals {
  epack_collector_apis = [
    "accesscontextmanager.googleapis.com", "apikeys.googleapis.com", "cloudasset.googleapis.com",
    "cloudidentity.googleapis.com", "cloudresourcemanager.googleapis.com", "compute.googleapis.com",
    "essentialcontacts.googleapis.com", "iam.googleapis.com", "iamcredentials.googleapis.com",
    "logging.googleapis.com", "monitoring.googleapis.com", "orgpolicy.googleapis.com",
    "securitycenter.googleapis.com", "securitycentermanagement.googleapis.com", "sqladmin.googleapis.com",
    "storage.googleapis.com", "sts.googleapis.com",
  ]
}

resource "google_project_service" "epack_collector" {
  for_each           = toset(local.epack_collector_apis)
  project            = var.home_project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "epack_collector" {
  project      = var.home_project_id
  account_id   = "epack-collector"
  display_name = "epack Google Cloud collector"
}

resource "google_organization_iam_custom_role" "epack_collector_reader" {
  org_id  = var.organization_id
  role_id = "epackCollectorReader"
  title   = "epack collector reader"
  permissions = [
    "apikeys.keys.list",
    "cloudasset.assets.searchAllIamPolicies",
    "cloudsql.instances.list",
    "compute.firewallPolicies.list",
    "compute.firewalls.list",
    "compute.regionFirewallPolicies.list",
    "essentialcontacts.contacts.list",
    "iam.roles.get",
    "iam.serviceAccountKeys.list",
    "iam.serviceAccounts.list",
    "logging.buckets.list",
    "logging.logMetrics.list",
    "logging.sinks.list",
    "monitoring.alertPolicies.list",
    "monitoring.notificationChannels.list",
    "orgpolicy.policy.get",
    "resourcemanager.projects.get",
    "resourcemanager.projects.getIamPolicy",
    "securitycenter.findings.list",
    "securitycentermanagement.securityCenterServices.get",
    "storage.buckets.exemptFromIpFilter",
    "storage.buckets.get",
    "storage.buckets.getIpFilter",
    "storage.buckets.list",
  ]
}

resource "google_organization_iam_custom_role" "epack_collector_ancestors" {
  org_id  = var.organization_id
  role_id = "epackCollectorAncestors"
  title   = "epack collector ancestors"
  permissions = [
    "accesscontextmanager.policies.list",
    "accesscontextmanager.servicePerimeters.list",
    "essentialcontacts.contacts.list",
    "iam.roles.get",
    "resourcemanager.folders.getIamPolicy",
    "resourcemanager.organizations.get",
    "resourcemanager.organizations.getIamPolicy",
  ]
}

resource "google_project_iam_member" "epack_collector_reader" {
  for_each = toset(var.project_ids)
  project  = each.value
  role     = google_organization_iam_custom_role.epack_collector_reader.name
  member   = google_service_account.epack_collector.member
}

resource "google_organization_iam_member" "epack_collector_ancestors" {
  org_id = var.organization_id
  role   = google_organization_iam_custom_role.epack_collector_ancestors.name
  member = google_service_account.epack_collector.member
}

locals {
  admin_activity_view = "locations/global/buckets/_Required/views/_AllLogs"
}

resource "google_project_iam_member" "epack_collector_admin_activity" {
  for_each = toset(var.project_ids)
  project  = each.value
  role     = "roles/logging.viewAccessor"
  member   = google_service_account.epack_collector.member
  condition {
    title      = "Admin Activity logs only"
    expression = "resource.name == \"projects/${each.value}/${local.admin_activity_view}\""
  }
}

resource "google_organization_iam_member" "epack_collector_admin_activity" {
  org_id = var.organization_id
  role   = "roles/logging.viewAccessor"
  member = google_service_account.epack_collector.member
  condition {
    title      = "Admin Activity logs of the folders and organization"
    expression = "resource.name.endsWith(\"/${local.admin_activity_view}\") && !resource.name.startsWith(\"projects/\")"
  }
}

resource "google_iam_workload_identity_pool" "github" {
  project                   = var.home_project_id
  workload_identity_pool_id = "github"
  display_name              = "GitHub Actions"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  project                            = var.home_project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping = {
    "google.subject"          = "assertion.sub"
    "attribute.repository_id" = "assertion.repository_id"
  }
  attribute_condition = "assertion.repository_id == '${var.github_repository_id}'"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "epack_collector_github" {
  service_account_id = google_service_account.epack_collector.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository_id/${var.github_repository_id}"
}
```

`workload_identity_provider` is then `google_iam_workload_identity_pool_provider.github.name`. Groups Reader is assigned in the Admin console, as in step 5.

## Permissions

The reader role, on each project or above them:

| Permission | Reads |
|------------|-------|
| `resourcemanager.projects.get` | The project, and the folders and organization above it |
| `resourcemanager.projects.getIamPolicy` | The project's IAM policy: who holds a role, and its Data Access audit log settings |
| `cloudasset.assets.searchAllIamPolicies` | The IAM policies of resources inside the project, such as buckets |
| `iam.roles.get` | The permissions of each custom role defined in the project. Predefined roles need no permission. |
| `iam.serviceAccounts.list`, `iam.serviceAccountKeys.list` | Service accounts and their user-managed keys |
| `apikeys.keys.list` | API keys and their restrictions |
| `storage.buckets.list`, `storage.buckets.getIpFilter` | Buckets, with their IP filter settings |
| `storage.buckets.get` | A bucket with its IP filter on, read on its own, since the list leaves out the filter's ranges |
| `storage.buckets.exemptFromIpFilter` | A bucket whose IP filter would refuse the collector. The filter refuses every caller outside its ranges, owners included, unless the caller holds this permission. No predefined role holds it. |
| `orgpolicy.policy.get` | The organization policy in effect on the project for public access prevention |
| `compute.firewalls.list` | VPC firewall rules |
| `compute.firewallPolicies.list`, `compute.regionFirewallPolicies.list` | Global and regional network firewall policies |
| `cloudsql.instances.list` | Cloud SQL instances |
| `securitycentermanagement.securityCenterServices.get` | Event Threat Detection's state |
| `securitycenter.findings.list` | Open Security Command Center findings |
| `logging.sinks.list` | Log sinks, read only at the `audit` level and above |
| `logging.buckets.list` | Log buckets, their retention and whether they are locked |
| `logging.logMetrics.list` | Log-based metrics, for alerts that watch them |
| `monitoring.alertPolicies.list`, `monitoring.notificationChannels.list` | Alert policies and the channels they send to. The collector never reads a channel's labels, which hold addresses and tokens. |
| `essentialcontacts.contacts.list` | The project's Essential Contacts, without their email addresses |

The ancestors role, on the organization:

| Permission | Reads |
|------------|-------|
| `resourcemanager.organizations.get` | The organization's primary domain and ID |
| `resourcemanager.organizations.getIamPolicy`, `resourcemanager.folders.getIamPolicy` | The IAM policies of the organization and of each folder above a project, for roles and audit log settings a project inherits |
| `iam.roles.get` | The permissions of each custom role defined in the organization |
| `accesscontextmanager.policies.list`, `accesscontextmanager.servicePerimeters.list` | VPC Service Controls perimeters |
| `essentialcontacts.contacts.list` | The Essential Contacts set on each folder above a project and on the organization |

Logs View Accessor (`roles/logging.viewAccessor`, permission `logging.views.access`), limited to the `_Required` bucket's `_AllLogs` view on each project and on the organization, reads the Admin Activity entries that change a role. Granting `logging.logEntries.list` instead would also let the service account read every application log in `_Default`, which the collector never asks for.

`roles/iam.securityReviewer` holds many of the reader role's permissions, but it lacks `orgpolicy.policy.get`, `securitycentermanagement.securityCenterServices.get`, `storage.buckets.getIpFilter`, `storage.buckets.exemptFromIpFilter` and `cloudasset.assets.searchAllIamPolicies`. The custom roles hold exactly what the collector reads.

## When a permission is missing

The run still completes. Google refuses the calls the permission covers, and the collector leaves out the values those calls feed with a `permission_denied` gap in `artifacts/google-cloud.collector-result.json`. The gap names the permission. The cases you are most likely to meet:

- **The reader role is not granted on a project.** Google refuses the project, and the collector lists it as not readable and leaves it out of the totals.
- **The ancestors role is not granted.** The collector can't see the roles a project inherits from its folders and organization, so it leaves out the member and admin values, the Data Access audit log value, and the credential values that depend on a service account's roles. It also leaves out the organization's domain, and each bucket's internet value when the bucket has no IP filter, since a perimeter could restrict it.
- **Groups Reader is not assigned.** When a role is held through a group, the collector leaves out the values that group's members would change, with advice that names Groups Reader.
- **The Admin Activity log view is not granted.** The collector leaves out the role changes, with a gap that names `logging.views.access`.
- **Security Command Center is not on for a project.** Google answers the findings read with an error that says its Legacy tier was disabled, and the collector leaves the findings out with `not_licensed`, since an empty list there would prove nothing.
- **`storage.buckets.exemptFromIpFilter` is missing.** Google refuses the read of a bucket whose IP filter shuts out the collector's address, and the collector leaves that bucket's internet value out.

When Google refuses the sign-in, or refuses every project in `project_ids`, the run fails with exit code 3 and no evidence is written.
