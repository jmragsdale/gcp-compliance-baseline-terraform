terraform {
  required_version = ">= 1.9"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 6.0"
    }
  }
}

# ===========================================================================
# Single-project FedRAMP Moderate posture
#
# For evaluating this repo without an organization. Every org-scoped resource
# is gated off: no folders, no aggregated org sink, no org IAM audit config, no
# custom constraints, no VPC Service Controls, no Assured Workloads.
#
# What survives is genuinely useful and genuinely limited, and the difference
# is worth understanding before quoting coverage from this posture:
#
#   survives  - org policy constraints bound to the project, project-level
#               audit config, evidence bucket with retention, CMEK, the VPC
#               and firewall baseline, DNS logging, the CIS section 2 log
#               metrics and alerts
#   lost      - anything that depends on inheritance (a project-bound
#               constraint protects one project, not future ones), aggregated
#               evidence collection, SCC organization sources and custom
#               detectors, and the entire FedRAMP boundary construct
#
# Roughly: this posture demonstrates the controls, an organization posture
# enforces them.
# ===========================================================================

module "compliance_baseline" {
  source = "../../terraform"

  # --- scope ---------------------------------------------------------------
  deployment_scope = "single_project"
  ops_project_id   = "example-project"
  region           = "us-central1"
  org_domain       = "example.com"

  # Still supplied because org policy constraint values reference them, but no
  # organization-level API call is made in this scope.
  allowed_customer_ids = ["C0aaaaaaa"]

  # --- baseline ------------------------------------------------------------
  # 365-day retention, 90-day software key rotation, any US region, log
  # exclusions permitted.
  fedramp_baseline = "moderate"

  # --- feature gates -------------------------------------------------------
  # Deliberately narrower than the org example: the cheap, high-signal controls
  # only. Someone evaluating this repo should be able to apply it to a scratch
  # project without an unpleasant bill.
  enable_org_policies     = true
  enable_audit_logging    = true
  enable_cmek             = true
  enable_network_baseline = true
  enable_log_alerts       = true

  # Off: org-scoped, expensive, or both.
  enable_bigquery_log_export  = false
  enable_scc                  = false
  enable_scc_bigquery_export  = false
  enable_asset_feed           = false
  enable_cloud_nat            = false
  enable_vpc_service_controls = false
  enable_assured_workloads    = false

  # --- tuning --------------------------------------------------------------
  # One key ring instead of three: fewer key versions, lower monthly cost, and
  # the domain separation story is not meaningful inside a single project.
  kms_data_domains = ["audit"]
  vpc_cidr         = "10.20.0.0/24"

  security_group_email     = "gcp-security-reviewers@example.com"
  alert_notification_email = "cloud-alerts@example.com"

  labels = {
    environment = "nonprod"
    owner       = "platform-security"
    system      = "compliance-demo"
  }
}

output "baseline" {
  description = "Effective baseline parameters."
  value       = module.compliance_baseline.baseline
}

output "evidence_bucket" {
  description = "Bucket holding project audit evidence."
  value       = module.compliance_baseline.evidence_bucket
}

output "unverified_surfaces" {
  description = "What this configuration asserts but has not proven."
  value       = module.compliance_baseline.unverified_surfaces
}
