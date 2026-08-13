locals {
  retention_seconds = var.retention_days * 24 * 60 * 60

  bucket_suffix       = substr(sha256("${var.project_id}-audit-evidence"), 0, 8)
  evidence_bucket     = "audit-evidence-${local.bucket_suffix}"
  access_log_bucket   = "audit-access-logs-${local.bucket_suffix}"
  sink_filter_exclude = "severity < WARNING AND protoPayload.@type != \"type.googleapis.com/google.cloud.audit.AuditLog\""
}

# ===========================================================================
# Evidence storage
#
# AU-4 (audit storage capacity), AU-9 (protection of audit information),
# AU-11 (retention). The whole point of routing organization logs into a bucket
# the producing projects cannot touch is that a compromised project cannot
# erase the record of its own compromise.
# ===========================================================================

# Access logs for the evidence bucket. AU-9 again, one level up: reads of the
# evidence itself are an auditable event. This bucket logs to itself, which is
# the accepted terminal case -- otherwise the chain never ends.
resource "google_storage_bucket" "access_logs" {
  #checkov:skip=CKV_GCP_63:Self-logging is the deliberate terminal case. Access logs for the evidence bucket must land somewhere; a third bucket only moves the question, since it then needs its own access logs. Terminating the chain here keeps every read of audit evidence recorded, which is what AU-9 asks for.
  name     = local.access_log_bucket
  project  = var.project_id
  location = var.region
  labels   = merge(var.labels, { purpose = "audit-access-logs" })

  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }

  logging {
    log_bucket        = local.access_log_bucket
    log_object_prefix = "self/"
  }

  lifecycle_rule {
    condition {
      age = var.retention_days
    }
    action {
      type = "Delete"
    }
  }

  dynamic "encryption" {
    for_each = var.kms_key_id == null ? [] : [var.kms_key_id]
    content {
      default_kms_key_name = encryption.value
    }
  }
}

resource "google_storage_bucket" "evidence" {
  name     = local.evidence_bucket
  project  = var.project_id
  location = var.region
  labels   = merge(var.labels, { purpose = "audit-evidence" })

  # CIS GCP v3.0 5.2 / AC-3. Legacy ACLs are the reason "the bucket IAM policy
  # looked fine" is a sentence that appears in breach reports.
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  # AU-9. force_destroy would let `terraform destroy` remove audit evidence,
  # which defeats the retention policy it sits next to.
  force_destroy = false

  versioning {
    enabled = true
  }

  # AU-9(2). WORM. is_locked is irreversible on purpose: an attacker with
  # project-owner cannot shorten the window.
  retention_policy {
    retention_period = local.retention_seconds
    is_locked        = var.retention_locked
  }

  logging {
    log_bucket        = google_storage_bucket.access_logs.name
    log_object_prefix = "evidence/"
  }

  # Cost control that does not weaken retention: age out to colder storage
  # classes rather than deleting. A delete rule shorter than the retention
  # period is rejected by the API anyway.
  lifecycle_rule {
    condition {
      age = 90
    }
    action {
      type          = "SetStorageClass"
      storage_class = "NEARLINE"
    }
  }

  lifecycle_rule {
    condition {
      age = 365
    }
    action {
      type          = "SetStorageClass"
      storage_class = "ARCHIVE"
    }
  }

  # SC-28(1). CMEK on the evidence store means key revocation is an available
  # response to a confirmed compromise of the logging pipeline.
  dynamic "encryption" {
    for_each = var.kms_key_id == null ? [] : [var.kms_key_id]
    content {
      default_kms_key_name = encryption.value
    }
  }
}

# ===========================================================================
# BigQuery evidence dataset
#
# AU-6 (audit review, analysis and reporting). A bucket satisfies retention;
# it does not let an assessor answer "show me every SetIamPolicy on a
# production project in Q3". The dataset is the queryable half of the same
# evidence.
# ===========================================================================

resource "google_bigquery_dataset" "evidence" {
  count = var.enable_bigquery_export ? 1 : 0

  dataset_id    = "audit_evidence"
  project       = var.project_id
  location      = var.region
  friendly_name = "Organization audit evidence"
  description   = "Aggregated organization audit logs. Retention and access are compliance-controlled (NIST 800-53 AU-6, AU-9, AU-11)."
  labels        = merge(var.labels, { purpose = "audit-evidence" })

  # AU-11. Table-level expiry mirrors the bucket retention window. BigQuery has
  # no WORM equivalent, which is precisely why the bucket copy exists too.
  default_table_expiration_ms     = local.retention_seconds * 1000
  default_partition_expiration_ms = local.retention_seconds * 1000

  # Deleting a dataset that still holds audit evidence should require a
  # deliberate act, not a stray `terraform destroy`.
  delete_contents_on_destroy = false

  dynamic "default_encryption_configuration" {
    for_each = var.kms_key_id == null ? [] : [var.kms_key_id]
    content {
      kms_key_name = default_encryption_configuration.value
    }
  }
}

# ===========================================================================
# Aggregated organization sinks
#
# AU-3(2) centralized management of audit records. An org-level aggregated
# sink captures every current and future project without anyone remembering to
# onboard it -- which is the only way this survives contact with an org that
# creates projects weekly.
# ===========================================================================

resource "google_logging_organization_sink" "evidence_gcs" {
  count = var.org_scoped ? 1 : 0

  name             = "org-audit-evidence-gcs"
  org_id           = var.org_id
  destination      = "storage.googleapis.com/${google_storage_bucket.evidence.name}"
  include_children = true
  description      = "Aggregated organization audit log sink to the WORM evidence bucket (NIST 800-53 AU-3(2), AU-9, AU-11)."

  # AU-2. At High the exclusion is switched off by the baseline map so that no
  # record inside the boundary is dropped on the way to storage.
  dynamic "exclusions" {
    for_each = var.allow_log_exclusions ? [1] : []
    content {
      name        = "debug-severity-noise"
      description = "Drops sub-WARNING non-audit application logs. Never drops Cloud Audit Logs. Disabled at the High baseline."
      filter      = local.sink_filter_exclude
    }
  }
}

resource "google_logging_organization_sink" "evidence_bq" {
  count = var.org_scoped && var.enable_bigquery_export ? 1 : 0

  name             = "org-audit-evidence-bq"
  org_id           = var.org_id
  destination      = "bigquery.googleapis.com/projects/${var.project_id}/datasets/${google_bigquery_dataset.evidence[0].dataset_id}"
  include_children = true
  description      = "Aggregated organization audit log sink to BigQuery for assessor queries (NIST 800-53 AU-6)."

  # Admin Activity, Data Access, System Event and Policy Denied logs only. The
  # bucket sink keeps everything; the dataset keeps what gets queried, because
  # BigQuery streaming cost scales with volume and an unaffordable control gets
  # switched off within a quarter.
  filter = "logName:\"logs/cloudaudit.googleapis.com\""

  bigquery_options {
    use_partitioned_tables = true
  }
}

# Single-project fallback so `deployment_scope = "single_project"` is a real
# posture rather than an empty plan.
resource "google_logging_project_sink" "evidence_gcs" {
  count = var.org_scoped ? 0 : 1

  name                   = "project-audit-evidence-gcs"
  project                = var.project_id
  destination            = "storage.googleapis.com/${google_storage_bucket.evidence.name}"
  unique_writer_identity = true
  description            = "Project-scoped audit log sink used when no organization is available."
}

# ===========================================================================
# Sink writer identities
#
# AC-6(1). Each sink gets its own service identity with exactly one role on
# exactly one destination. The org sink identity cannot read the evidence it
# writes.
# ===========================================================================

resource "google_storage_bucket_iam_member" "org_sink_writer" {
  count = var.org_scoped ? 1 : 0

  bucket = google_storage_bucket.evidence.name
  role   = "roles/storage.objectCreator"
  member = google_logging_organization_sink.evidence_gcs[0].writer_identity
}

resource "google_storage_bucket_iam_member" "project_sink_writer" {
  count = var.org_scoped ? 0 : 1

  bucket = google_storage_bucket.evidence.name
  role   = "roles/storage.objectCreator"
  member = google_logging_project_sink.evidence_gcs[0].writer_identity
}

resource "google_bigquery_dataset_iam_member" "sink_writer" {
  count = var.org_scoped && var.enable_bigquery_export ? 1 : 0

  project    = var.project_id
  dataset_id = google_bigquery_dataset.evidence[0].dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = google_logging_organization_sink.evidence_bq[0].writer_identity
}

# ===========================================================================
# Default log bucket retention
#
# AU-11. The _Default and _Required Cloud Logging buckets hold 30 and 400 days
# respectively out of the box. The aggregated sinks above solve long-term
# retention, but analysts work in Logs Explorer, so the interactive window has
# to be long enough to investigate an incident that started last quarter.
# ===========================================================================

resource "google_logging_organization_bucket_config" "default_retention" {
  count = var.org_scoped ? 1 : 0

  organization = var.org_id
  location     = "global"
  bucket_id    = "_Default"

  # Cloud Logging caps bucket retention at 3650 days; the FedRAMP High window
  # of 2555 days sits comfortably inside that.
  retention_days = var.retention_days
}
