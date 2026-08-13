locals {
  scc_service_agent = "serviceAccount:service-org-${var.org_id}@security-center-api.iam.gserviceaccount.com"
}

# ===========================================================================
# Findings transport
#
# SI-4 (system monitoring) and IR-4 (incident handling). SCC findings that stay
# in the SCC console are a dashboard. Findings on a Pub/Sub topic are an input
# to a ticketing system, a SOAR playbook, and an evidence archive -- which is
# what AU-6(1) and IR-4(1) actually ask for.
# ===========================================================================

resource "google_pubsub_topic" "findings" {
  name    = "scc-findings"
  project = var.project_id
  labels  = merge(var.labels, { purpose = "scc-findings" })

  # SA-9(5). Findings contain resource names, principal identities and often
  # the substance of the misconfiguration. Pinning message storage keeps that
  # inside the authorization boundary.
  message_storage_policy {
    allowed_persistence_regions = var.allowed_message_regions
  }

  # SC-28(1).
  kms_key_name = var.kms_key_id

  message_retention_duration = "604800s"
}

# AC-6(1). The SCC service agent may publish and nothing else. It is not an
# owner of the topic and cannot read the subscription.
resource "google_pubsub_topic_iam_member" "scc_publisher" {
  count = var.org_scoped ? 1 : 0

  project = var.project_id
  topic   = google_pubsub_topic.findings.name
  role    = "roles/pubsub.publisher"
  member  = local.scc_service_agent
}

# IR-4. A dead-letter-free subscription silently drops findings when the
# consumer is down. Seven days of retention plus an explicit ack deadline means
# an outage in the SOAR pipeline does not become a gap in the evidence.
resource "google_pubsub_subscription" "findings" {
  name    = "scc-findings-sub"
  project = var.project_id
  topic   = google_pubsub_topic.findings.id
  labels  = merge(var.labels, { purpose = "scc-findings" })

  ack_deadline_seconds       = 60
  message_retention_duration = "604800s"
  retain_acked_messages      = false

  expiration_policy {
    # Empty ttl means never expire. A subscription that garbage-collects itself
    # after 31 idle days is a monitoring gap waiting to happen.
    ttl = ""
  }

  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "600s"
  }
}

# ===========================================================================
# Security Command Center wiring
# ===========================================================================

# SI-4(5) automated alerts. The filter deliberately keeps LOW severity out of
# the real-time path: an alert stream nobody triages is worse than no alert
# stream, because it manufactures the appearance of monitoring. Low findings
# still land in the BigQuery export below.
resource "google_scc_notification_config" "org_findings" {
  count = var.org_scoped ? 1 : 0

  config_id    = "compliance-baseline-findings"
  organization = var.org_id
  description  = "Streams active HIGH and CRITICAL SCC findings to Pub/Sub for incident response (NIST 800-53 SI-4(5), IR-4(1))."
  pubsub_topic = google_pubsub_topic.findings.id

  streaming_config {
    filter = "state=\"ACTIVE\" AND NOT mute=\"MUTED\" AND (severity=\"HIGH\" OR severity=\"CRITICAL\")"
  }
}

# CA-7 continuous monitoring. A first-party source lets findings produced by
# this repo's own tooling -- conftest, the evidence exporter, external scanners
# -- land in the same queue and the same evidence archive as Google's.
resource "google_scc_source" "compliance_baseline" {
  count = var.org_scoped ? 1 : 0

  display_name = "Compliance Baseline"
  organization = var.org_id
  description  = "Findings raised by the gcp-compliance-baseline-terraform pipeline and external assessors."
}

# CA-5 plan of action and milestones. Risk acceptance has to be recorded
# somewhere an assessor can read it. A mute config with a filter and a written
# reason is a POA&M entry that lives next to the finding instead of in a
# spreadsheet -- but note it suppresses, it does not remediate.
resource "google_scc_mute_config" "accepted_risk" {
  count = var.org_scoped ? 1 : 0

  mute_config_id = "accepted-risk-sandbox"
  parent         = "organizations/${var.org_id}"
  description    = "Accepted risk: MEDIUM and below findings inside the sandbox folder, which holds no regulated data. Reviewed at each control assessment (NIST 800-53 CA-5, RA-5(g))."
  filter         = "resource.folders.resource_folder_display_name=\"baseline-sandbox\" AND (severity=\"MEDIUM\" OR severity=\"LOW\")"
}

# ===========================================================================
# Findings evidence archive
#
# AU-11 / CA-7(3). SCC retains findings for 13 months and then they are gone.
# An ATO package assembled a year later needs the findings history, so it is
# exported to storage the organization controls.
# ===========================================================================

resource "google_bigquery_dataset" "findings" {
  count = var.enable_bigquery_export ? 1 : 0

  dataset_id    = "scc_findings"
  project       = var.project_id
  location      = var.region
  friendly_name = "Security Command Center findings"
  description   = "Continuous export of SCC findings for evidence retention beyond the SCC console window (NIST 800-53 AU-11, CA-7)."
  labels        = merge(var.labels, { purpose = "scc-findings" })

  default_table_expiration_ms = var.findings_retention_days * 24 * 60 * 60 * 1000
  delete_contents_on_destroy  = false

  dynamic "default_encryption_configuration" {
    for_each = var.kms_key_id == null ? [] : [var.kms_key_id]
    content {
      kms_key_name = default_encryption_configuration.value
    }
  }
}

# VERIFY BEFORE USE: `google_scc_v2_organization_scc_big_query_export` is the
# v2 API surface for continuous export. The v1 equivalent for organizations was
# never exposed as a Terraform resource -- only the project-scoped
# `google_scc_project_scc_big_query_export` exists. If `terraform init` rejects
# this resource on your provider version, the fallback is the documented gcloud
# command in docs/CROSSWALK.md rather than a different resource name. This is
# stated rather than papered over because a resource that does not exist is the
# fastest way to turn a compliance repo into fiction.
resource "google_scc_v2_organization_scc_big_query_export" "findings" {
  count = var.org_scoped && var.enable_bigquery_export ? 1 : 0

  big_query_export_id = "compliance-baseline-export"
  organization        = var.org_id
  dataset             = google_bigquery_dataset.findings[0].id
  location            = "global"
  description         = "Continuous export of all active SCC findings into the evidence dataset (NIST 800-53 AU-11, CA-7(3))."
  filter              = "state=\"ACTIVE\""
}

resource "google_bigquery_dataset_iam_member" "scc_export_writer" {
  count = var.org_scoped && var.enable_bigquery_export ? 1 : 0

  project    = var.project_id
  dataset_id = google_bigquery_dataset.findings[0].dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = local.scc_service_agent
}
