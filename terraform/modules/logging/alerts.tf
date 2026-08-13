# ===========================================================================
# CIS GCP Foundations v3.0 section 2 - log metric filters and alerts
#
# NIST 800-53 AU-6(1) (automated process integration) and SI-4(4). CIS spells
# out a specific set of configuration changes that must generate an alert, not
# merely a log entry. The distinction matters: AU-6 asks whether anyone would
# actually notice. A log nobody reads satisfies AU-2 and fails AU-6.
#
# These are project-scoped by design. Log-based metrics cannot be created on an
# organization directly; the aggregated sink concentrates org-wide audit logs
# into this project's _Default bucket, and the metrics run there.
# ===========================================================================

# CM-3 (configuration change control). Not a numbered CIS control, but an org
# policy change is the single most consequential configuration event on GCP:
# it can disable every preventive control in this repo in one API call.
resource "google_logging_metric" "org_policy_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/org-policy-changes"
  project     = var.project_id
  description = "Organization policy constraint created, updated or deleted (NIST 800-53 CM-3, CM-6)."
  filter      = <<-EOT
    protoPayload.serviceName="orgpolicy.googleapis.com"
    AND (protoPayload.methodName:"SetPolicy" OR protoPayload.methodName:"DeletePolicy" OR protoPayload.methodName:"CreateCustomConstraint" OR protoPayload.methodName:"DeleteCustomConstraint")
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# CIS GCP v3.0 2.4 / AC-2(4), AC-6(9). Owner grants are the escalation that
# makes every other control optional for the grantee.
resource "google_logging_metric" "project_ownership_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/project-ownership-changes"
  project     = var.project_id
  description = "roles/owner added to or removed from a project IAM policy (CIS GCP v3.0 2.4, NIST 800-53 AC-2(4))."
  filter      = <<-EOT
    (protoPayload.serviceName="cloudresourcemanager.googleapis.com")
    AND (ProjectOwnership OR projectOwnerInvitee)
    OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
    OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# CIS GCP v3.0 2.5 / AU-9(4). Turning off Data Access logging is the first move
# of a competent attacker and produces exactly one audit record. This is the
# alert that catches it.
resource "google_logging_metric" "audit_config_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/audit-config-changes"
  project     = var.project_id
  description = "Cloud Audit Logging configuration changed (CIS GCP v3.0 2.5, NIST 800-53 AU-9(4))."
  filter      = <<-EOT
    protoPayload.methodName="SetIamPolicy"
    AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# CIS GCP v3.0 2.6 / AC-6(1). A custom role's permission set can be widened
# after it has been granted, so the grant looks unchanged while the privilege
# grows.
resource "google_logging_metric" "custom_role_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/custom-role-changes"
  project     = var.project_id
  description = "Custom IAM role created, updated or deleted (CIS GCP v3.0 2.6, NIST 800-53 AC-6(1))."
  filter      = <<-EOT
    resource.type="iam_role"
    AND (protoPayload.methodName="google.iam.admin.v1.CreateRole" OR protoPayload.methodName="google.iam.admin.v1.DeleteRole" OR protoPayload.methodName="google.iam.admin.v1.UpdateRole")
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# CIS GCP v3.0 2.7 / SC-7(5), CM-3. Firewall changes alter the boundary itself.
resource "google_logging_metric" "firewall_rule_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/firewall-rule-changes"
  project     = var.project_id
  description = "VPC firewall rule created, patched or deleted (CIS GCP v3.0 2.7, NIST 800-53 SC-7(5))."
  filter      = <<-EOT
    resource.type="gce_firewall_rule"
    AND (protoPayload.methodName:"compute.firewalls.insert" OR protoPayload.methodName:"compute.firewalls.patch" OR protoPayload.methodName:"compute.firewalls.delete")
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# CIS GCP v3.0 2.8 / AC-4. A new route is the quietest possible exfiltration
# path: no firewall rule changes, no external IP appears.
resource "google_logging_metric" "route_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/vpc-route-changes"
  project     = var.project_id
  description = "VPC network route inserted or deleted (CIS GCP v3.0 2.8, NIST 800-53 AC-4)."
  filter      = <<-EOT
    resource.type="gce_route"
    AND (protoPayload.methodName:"compute.routes.insert" OR protoPayload.methodName:"compute.routes.delete")
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# CIS GCP v3.0 2.9 / SC-7. Peering a VPC extends the boundary to whatever is on
# the other side, with no packet ever crossing a firewall rule you wrote.
resource "google_logging_metric" "network_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/vpc-network-changes"
  project     = var.project_id
  description = "VPC network created, patched, deleted or peered (CIS GCP v3.0 2.9, NIST 800-53 SC-7)."
  filter      = <<-EOT
    resource.type="gce_network"
    AND (protoPayload.methodName:"compute.networks.insert" OR protoPayload.methodName:"compute.networks.patch" OR protoPayload.methodName:"compute.networks.delete" OR protoPayload.methodName:"compute.networks.removePeering" OR protoPayload.methodName:"compute.networks.addPeering")
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# CIS GCP v3.0 2.10 / AC-3, AC-22. Bucket IAM changes are how private evidence
# becomes public evidence.
resource "google_logging_metric" "storage_iam_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/storage-iam-changes"
  project     = var.project_id
  description = "Cloud Storage bucket IAM permissions changed (CIS GCP v3.0 2.10, NIST 800-53 AC-3)."
  filter      = <<-EOT
    resource.type="gcs_bucket"
    AND protoPayload.methodName="storage.setIamPermissions"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# CIS GCP v3.0 2.11 / CM-3, SC-7. Includes the change that adds a public IP or
# widens authorized networks on a database holding regulated data.
resource "google_logging_metric" "sql_instance_changes" {
  count = var.enable_log_alerts ? 1 : 0

  name        = "compliance/sql-instance-changes"
  project     = var.project_id
  description = "Cloud SQL instance configuration changed (CIS GCP v3.0 2.11, NIST 800-53 CM-3)."
  filter      = <<-EOT
    protoPayload.methodName="cloudsql.instances.update"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

# ---------------------------------------------------------------------------
# Notification channel and alert policies
#
# IR-6 (incident reporting) and SI-4(5). A metric with no alert policy is a
# graph nobody opens.
# ---------------------------------------------------------------------------

resource "google_monitoring_notification_channel" "compliance" {
  count = var.enable_log_alerts ? 1 : 0

  project      = var.project_id
  display_name = "Compliance baseline alerts"
  type         = "email"
  description  = "Destination for CIS GCP v3.0 section 2 configuration-change alerts. Point this at a monitored distribution list, never an individual."

  labels = {
    email_address = var.alert_notification_email
  }
}

locals {
  # Built from the metric resources themselves so a renamed or removed metric
  # takes its alert policy with it rather than leaving a dangling filter.
  alert_metrics = var.enable_log_alerts ? {
    "org-policy-changes"        = google_logging_metric.org_policy_changes[0].name
    "project-ownership-changes" = google_logging_metric.project_ownership_changes[0].name
    "audit-config-changes"      = google_logging_metric.audit_config_changes[0].name
    "custom-role-changes"       = google_logging_metric.custom_role_changes[0].name
    "firewall-rule-changes"     = google_logging_metric.firewall_rule_changes[0].name
    "vpc-route-changes"         = google_logging_metric.route_changes[0].name
    "vpc-network-changes"       = google_logging_metric.network_changes[0].name
    "storage-iam-changes"       = google_logging_metric.storage_iam_changes[0].name
    "sql-instance-changes"      = google_logging_metric.sql_instance_changes[0].name
  } : {}
}

resource "google_monitoring_alert_policy" "cis_section_2" {
  for_each = local.alert_metrics

  project      = var.project_id
  display_name = "CIS GCP v3.0 - ${each.key}"
  combiner     = "OR"
  enabled      = true

  documentation {
    content   = "A configuration change required by CIS GCP Foundations v3.0 section 2 to be alerted on was observed. Investigate the originating principal in Cloud Audit Logs before closing (NIST 800-53 AU-6(1), IR-6)."
    mime_type = "text/markdown"
  }

  conditions {
    display_name = each.key

    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${each.value}\" AND resource.type=\"global\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      # Any single occurrence is worth a page. These events are rare by nature;
      # a threshold above zero is a decision to ignore some of them.
      duration = "0s"

      trigger {
        count = 1
      }

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_COUNT"
      }
    }
  }

  notification_channels = [google_monitoring_notification_channel.compliance[0].id]

  alert_strategy {
    auto_close = "3600s"
  }
}
