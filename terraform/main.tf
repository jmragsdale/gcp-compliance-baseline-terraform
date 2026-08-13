# ===========================================================================
# Root composition
#
# Every module is gated twice: once on an `enable_*` flag so nothing metered is
# created by accident, and once on `deployment_scope` so that a reader without
# an organization can still plan the whole thing. The gating is verbose on
# purpose -- a compliance baseline whose blast radius is not obvious from the
# root module is one nobody will run.
# ===========================================================================

# CM-7 least functionality. Every API enabled is attack surface and an audit
# log stream. These are the ones the baseline itself needs; nothing else is
# turned on for convenience.
resource "google_project_service" "required" {
  for_each = toset([
    "orgpolicy.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "cloudkms.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "storage.googleapis.com",
    "securitycenter.googleapis.com",
    "securityposture.googleapis.com",
    "accesscontextmanager.googleapis.com",
    "cloudasset.googleapis.com",
    "pubsub.googleapis.com",
    "bigquery.googleapis.com",
    "dns.googleapis.com",
    "essentialcontacts.googleapis.com",
    "assuredworkloads.googleapis.com",
  ])

  project = var.ops_project_id
  service = each.key

  # Disabling an API on destroy can break resources in other projects that
  # depend on it, and in a shared security project that is everyone's problem.
  disable_on_destroy         = false
  disable_dependent_services = false
}

# ---------------------------------------------------------------------------
# Preventive guardrails
# ---------------------------------------------------------------------------

module "org_policy" {
  source = "./modules/org-policy"
  count  = var.enable_org_policies ? 1 : 0

  # Org policy is one of the few GCP APIs that binds to either an organization
  # or a project, which is what makes the single-project posture a real
  # demonstration rather than an empty plan.
  parent     = local.is_org_scope ? local.org_parent : "projects/${var.ops_project_id}"
  org_scoped = local.is_org_scope

  create_folders       = local.is_org_scope
  allowed_customer_ids = var.allowed_customer_ids
  allowed_locations    = local.b.allowed_locations

  essential_contact_domains = ["@${var.org_domain}"]

  depends_on = [google_project_service.required]
}

# ---------------------------------------------------------------------------
# Cryptographic key management
#
# Ordered before logging and SCC because both consume the audit-domain key.
# ---------------------------------------------------------------------------

module "encryption" {
  source = "./modules/encryption"
  count  = var.enable_cmek ? 1 : 0

  project_id   = var.ops_project_id
  region       = var.region
  data_domains = var.kms_data_domains

  rotation_period            = local.b.kms_rotation_period
  protection_level           = local.b.kms_protection_level
  algorithm                  = local.b.kms_algorithm
  destroy_scheduled_duration = local.b.kms_destroy_scheduled_duration

  # AC-5. The security group administers keys; it is never granted
  # encrypt/decrypt, so it can rotate and disable keys but not read data.
  key_admin_members = ["group:${var.security_group_email}"]

  labels = local.labels

  depends_on = [google_project_service.required]
}

# ---------------------------------------------------------------------------
# Audit logging and evidence
# ---------------------------------------------------------------------------

module "logging" {
  source = "./modules/logging"
  count  = var.enable_audit_logging ? 1 : 0

  project_id = var.ops_project_id
  org_id     = var.org_id
  org_scoped = local.is_org_scope
  region     = var.region

  retention_days   = local.b.log_retention_days
  retention_locked = local.b.log_bucket_locked

  # Null when CMEK is off; the module falls back to Google-managed keys rather
  # than failing, so the logging posture is still demonstrable on its own.
  kms_key_id = var.enable_cmek ? module.encryption[0].audit_key_id : null

  enable_bigquery_export = var.enable_bigquery_log_export
  enable_log_alerts      = var.enable_log_alerts
  allow_log_exclusions   = local.b.allow_log_exclusions

  alert_notification_email = var.alert_notification_email
  labels                   = local.labels

  depends_on = [google_project_service.required]
}

# ---------------------------------------------------------------------------
# Detective controls
# ---------------------------------------------------------------------------

module "scc" {
  source = "./modules/scc"
  count  = var.enable_scc ? 1 : 0

  providers = {
    google      = google
    google-beta = google-beta
  }

  project_id = var.ops_project_id
  org_id     = var.org_id
  org_scoped = local.is_org_scope
  region     = var.region

  kms_key_id = var.enable_cmek ? module.encryption[0].audit_key_id : null

  enable_bigquery_export  = var.enable_scc_bigquery_export
  enable_asset_feed       = var.enable_asset_feed
  findings_retention_days = local.b.log_retention_days

  labels = local.labels

  depends_on = [google_project_service.required]
}

# ---------------------------------------------------------------------------
# Network posture
# ---------------------------------------------------------------------------

module "network" {
  source = "./modules/network"
  count  = var.enable_network_baseline ? 1 : 0

  project_id = var.ops_project_id
  org_id     = var.org_id
  org_scoped = local.is_org_scope
  region     = var.region

  subnet_cidr      = var.vpc_cidr
  enable_cloud_nat = var.enable_cloud_nat

  enable_vpc_service_controls  = var.enable_vpc_service_controls
  vpcsc_dry_run                = local.b.vpcsc_dry_run
  access_level_session_seconds = local.b.access_level_session_seconds

  # No labels argument: nothing this module creates supports GCP labels.

  depends_on = [google_project_service.required]
}

# ---------------------------------------------------------------------------
# FedRAMP boundary
# ---------------------------------------------------------------------------

module "assured_workloads" {
  source = "./modules/assured-workloads"
  count  = var.enable_assured_workloads && local.is_org_scope ? 1 : 0

  org_id             = var.org_id
  billing_account_id = var.billing_account_id
  compliance_regime  = local.b.compliance_regime
  location           = var.region

  # Nest the workload under the production folder so it inherits the org policy
  # constraints rather than sitting beside them.
  provisioned_resources_parent = var.enable_org_policies ? module.org_policy[0].prod_folder_id : null

  labels = local.labels

  depends_on = [google_project_service.required]
}

# ---------------------------------------------------------------------------
# Organization-level access for the security function
#
# AC-6(1) and CA-7. The people assessing the environment need read across all
# of it and write to none of it. Granting these at the org rather than
# per-project is what makes "we reviewed everything" a defensible claim.
# ---------------------------------------------------------------------------

resource "google_organization_iam_member" "security_readonly" {
  for_each = local.is_org_scope ? toset([
    "roles/iam.securityReviewer",
    "roles/logging.viewer",
    "roles/securitycenter.adminViewer",
    "roles/cloudasset.viewer",
    "roles/orgpolicy.policyViewer",
  ]) : toset([])

  org_id = var.org_id
  role   = each.key
  member = "group:${var.security_group_email}"
}

# IR-6 incident reporting. Google notifies these addresses about security
# incidents, platform vulnerabilities and suspensions affecting the org. Left
# unset, those notifications go to whoever happens to be a project owner.
resource "google_essential_contacts_contact" "security" {
  count = local.is_org_scope ? 1 : 0

  parent       = local.org_parent
  email        = var.security_group_email
  language_tag = "en-US"

  notification_category_subscriptions = ["SECURITY", "TECHNICAL", "LEGAL"]

  depends_on = [google_project_service.required]
}
