output "baseline" {
  description = "Effective FedRAMP baseline and the parameters it selected. Quoted directly in the evidence bundle so a reviewer can see what was actually in force rather than what the variable said."
  value = {
    fedramp_baseline     = var.fedramp_baseline
    deployment_scope     = var.deployment_scope
    compliance_regime    = local.b.compliance_regime
    log_retention_days   = local.b.log_retention_days
    log_bucket_locked    = local.b.log_bucket_locked
    kms_rotation_period  = local.b.kms_rotation_period
    kms_protection_level = local.b.kms_protection_level
    allowed_locations    = local.b.allowed_locations
    vpcsc_mode           = local.b.vpcsc_dry_run ? "dry-run" : "enforced"
    log_exclusions       = local.b.allow_log_exclusions ? "permitted" : "disallowed"
  }
}

output "enforced_org_policy_constraints" {
  description = "Constraints this deployment enforces. scripts/export-evidence.sh diffs this against the live organization."
  value       = var.enable_org_policies ? module.org_policy[0].enforced_constraints : []
}

output "folder_ids" {
  description = "Folder hierarchy created by the baseline."
  value       = var.enable_org_policies ? module.org_policy[0].folder_ids : {}
}

output "evidence_bucket" {
  description = "WORM bucket holding aggregated organization audit logs."
  value       = var.enable_audit_logging ? module.logging[0].evidence_bucket : null
}

output "evidence_dataset_id" {
  description = "BigQuery dataset holding queryable audit evidence."
  value       = var.enable_audit_logging ? module.logging[0].evidence_dataset_id : null
}

output "kms_key_ids" {
  description = "Customer-managed keys by data domain."
  value       = var.enable_cmek ? module.encryption[0].key_ids : {}
}

output "scc_findings_topic" {
  description = "Pub/Sub topic carrying Security Command Center findings."
  value       = var.enable_scc ? module.scc[0].findings_topic : null
}

output "compliance_frameworks" {
  description = "Frameworks targeted, flagged native vs authored-crosswalk. See docs/CROSSWALK.md."
  value       = var.enable_scc ? module.scc[0].compliance_frameworks : {}
}

output "vpcsc_perimeter_mode" {
  description = "enforced, dry-run, or disabled."
  value       = var.enable_network_baseline ? module.network[0].perimeter_mode : "disabled"
}

output "assured_workloads_regime" {
  description = "Assured Workloads compliance regime in force, or null when the workload is not created."
  value       = var.enable_assured_workloads && local.is_org_scope ? module.assured_workloads[0].compliance_regime : null
}

output "unverified_surfaces" {
  description = <<-EOT
    Deliberately machine-readable list of things this configuration asserts but
    has never proven against a live organization. Read this before quoting any
    coverage number from CONTROLS.md.
  EOT
  value = [
    "No resource in this repo has been applied against a real Google Cloud organization.",
    "SCC Premium or Enterprise tier activation is a billing action and cannot be performed by Terraform.",
    "Compliance Manager framework deployments (CIS GCP v3.0, CIS CSC v8, CIS GKE 1.7) are applied via gcloud; see docs/CROSSWALK.md.",
    "Custom org policy constraint CEL field paths are written from documentation, not validated against the live API.",
    "FedRAMP and NIST 800-53 Rev 5 mappings are authored, not vendor-certified.",
  ]
}
