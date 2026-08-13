output "evidence_bucket" {
  description = "Name of the WORM audit evidence bucket."
  value       = google_storage_bucket.evidence.name
}

output "evidence_bucket_url" {
  description = "gs:// URL of the evidence bucket, used by scripts/export-evidence.sh."
  value       = google_storage_bucket.evidence.url
}

output "evidence_dataset_id" {
  description = "BigQuery dataset holding queryable audit evidence, or null when the export is disabled."
  value       = var.enable_bigquery_export ? google_bigquery_dataset.evidence[0].dataset_id : null
}

output "org_sink_writer_identity" {
  description = "Service identity the aggregated org sink writes as."
  value       = var.org_scoped ? google_logging_organization_sink.evidence_gcs[0].writer_identity : null
}

output "retention_days" {
  description = "Effective evidence retention, echoed for the evidence bundle."
  value       = var.retention_days
}

output "alert_policy_names" {
  description = "Display names of the CIS section 2 alert policies that were created."
  value       = [for policy in google_monitoring_alert_policy.cis_section_2 : policy.display_name]
}
