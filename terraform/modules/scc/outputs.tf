output "findings_topic" {
  description = "Pub/Sub topic carrying SCC findings."
  value       = google_pubsub_topic.findings.id
}

output "findings_dataset_id" {
  description = "BigQuery dataset holding exported findings, or null when the export is disabled."
  value       = var.enable_bigquery_export ? google_bigquery_dataset.findings[0].dataset_id : null
}

output "custom_module_names" {
  description = "Security Health Analytics custom modules created by this baseline."
  value = var.org_scoped ? [
    google_scc_management_organization_security_health_analytics_custom_module.kms_key_without_rotation[0].display_name,
    google_scc_management_organization_security_health_analytics_custom_module.instance_full_api_scope[0].display_name,
    google_scc_management_organization_security_health_analytics_custom_module.bucket_without_retention[0].display_name,
  ] : []
}

output "compliance_frameworks" {
  description = <<-EOT
    Framework set this baseline targets, with an explicit `native` flag.
    native=true means Compliance Manager assesses it directly; native=false means
    coverage is asserted through the authored crosswalk in docs/CROSSWALK.md and
    carries no vendor attestation. scripts/export-evidence.sh diffs the native
    entries against what is actually deployed in the organization.
  EOT
  value       = local.compliance_frameworks
}

output "posture_revision_id" {
  description = "Revision ID of the deployed baseline posture, quoted in assessment evidence."
  value       = var.org_scoped ? google_securityposture_posture.baseline[0].revision_id : null
}
