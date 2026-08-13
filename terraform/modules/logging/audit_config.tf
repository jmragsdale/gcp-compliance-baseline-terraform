# ===========================================================================
# IAM audit configuration
#
# AU-2 (event logging) and CIS GCP v3.0 2.1. This is the single highest-impact
# and highest-cost control in the repo, and the one most often quietly skipped.
#
# GCP writes Admin Activity logs for free and always. It writes Data Access
# logs -- who read which object, which row, which secret -- only if you turn
# them on, and only if you accept the ingestion bill. Without DATA_READ there is
# no evidence for AU-2(d), AC-3 enforcement, or any exfiltration investigation.
#
# COST WARNING, stated plainly because pretending otherwise is how this control
# gets reverted: DATA_READ on allServices in a busy organization can dominate
# the Cloud Logging bill. The honest mitigations are (a) exclusions on the sink
# rather than on the audit config, and (b) narrowing `service` from allServices
# to the services that actually hold regulated data. Both are decisions an
# assessor will ask you to justify, so make them deliberately.
#
# No `exempted_members` anywhere. An exemption is a principal whose reads are
# invisible, which is the exact shape of the insider threat this control exists
# to catch.
# ===========================================================================

resource "google_organization_iam_audit_config" "all_services" {
  count = var.org_scoped ? 1 : 0

  org_id  = var.org_id
  service = "allServices"

  audit_log_config {
    log_type = "ADMIN_READ"
  }

  audit_log_config {
    log_type = "DATA_READ"
  }

  audit_log_config {
    log_type = "DATA_WRITE"
  }
}

resource "google_project_iam_audit_config" "all_services" {
  count = var.org_scoped ? 0 : 1

  project = var.project_id
  service = "allServices"

  audit_log_config {
    log_type = "ADMIN_READ"
  }

  audit_log_config {
    log_type = "DATA_READ"
  }

  audit_log_config {
    log_type = "DATA_WRITE"
  }
}
