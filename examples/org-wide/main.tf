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
# Organization-wide FedRAMP High posture
#
# This is the shape of the thing when it is real: an organization, a folder
# hierarchy, aggregated audit evidence under a locked retention policy, HSM
# keys rotating every 30 days, an enforced VPC Service Controls perimeter and
# an Assured Workloads boundary carrying the FEDRAMP_HIGH regime.
#
# Every value below is a placeholder. Nothing here is a real organization,
# project, billing account or customer ID.
#
# Cost note before you copy this: at High, with Data Access logging on across
# allServices and an asset feed publishing every change, Cloud Logging
# ingestion will be the largest line item by a wide margin. That is the price
# of AU-2 and it should be budgeted, not discovered.
# ===========================================================================

module "compliance_baseline" {
  source = "../../terraform"

  # --- scope ---------------------------------------------------------------
  deployment_scope = "organization"
  org_id           = "123456789012"
  org_domain       = "example.com"

  allowed_customer_ids = ["C0aaaaaaa"]
  ops_project_id       = "example-project"
  region               = "us-central1"
  billing_account_id   = "AAAAAA-BBBBBB-CCCCCC"

  # --- baseline ------------------------------------------------------------
  # Selects FEDRAMP_HIGH, 2555-day locked retention, 30-day HSM key rotation,
  # residency pinned to us-central1 and us-east4, an enforced perimeter, and
  # no log exclusions.
  fedramp_baseline = "high"

  # --- feature gates -------------------------------------------------------
  # Everything on. This is the only example that enables the expensive
  # surfaces, and it enables all of them so the posture is coherent rather
  # than half-instrumented.
  enable_org_policies         = true
  enable_audit_logging        = true
  enable_bigquery_log_export  = true
  enable_log_alerts           = true
  enable_cmek                 = true
  enable_scc                  = true
  enable_scc_bigquery_export  = true
  enable_asset_feed           = true
  enable_network_baseline     = true
  enable_cloud_nat            = true
  enable_vpc_service_controls = true
  enable_assured_workloads    = true

  # --- tuning --------------------------------------------------------------
  kms_data_domains         = ["audit", "application", "analytics"]
  vpc_cidr                 = "10.10.0.0/20"
  security_group_email     = "gcp-security-reviewers@example.com"
  alert_notification_email = "cloud-alerts@example.com"

  labels = {
    environment = "prod"
    owner       = "platform-security"
    system      = "fedramp-boundary"
  }
}

output "baseline" {
  description = "Effective baseline parameters, for the evidence bundle."
  value       = module.compliance_baseline.baseline
}

output "enforced_org_policy_constraints" {
  description = "Constraints enforced org-wide."
  value       = module.compliance_baseline.enforced_org_policy_constraints
}

output "vpcsc_perimeter_mode" {
  description = "Expected to be \"enforced\" at the High baseline."
  value       = module.compliance_baseline.vpcsc_perimeter_mode
}

output "unverified_surfaces" {
  description = "What this configuration asserts but has not proven."
  value       = module.compliance_baseline.unverified_surfaces
}
