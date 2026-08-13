variable "project_id" {
  description = "Project owning the evidence bucket, BigQuery dataset, log metrics and alert policies."
  type        = string
}

variable "org_id" {
  description = "Numeric organization ID. Ignored when org_scoped is false."
  type        = string
}

variable "org_scoped" {
  description = "Create organization-level aggregated sinks and the org IAM audit config. When false the module falls back to project-level equivalents so the posture is still demonstrable."
  type        = bool
  default     = true
}

variable "region" {
  description = "Location for the evidence bucket and BigQuery dataset."
  type        = string
}

variable "retention_days" {
  description = "Audit evidence retention in days, from the FedRAMP baseline map (AU-11)."
  type        = number

  validation {
    condition     = var.retention_days >= 365
    error_message = "FedRAMP requires at least one year of audit record retention; retention_days must be >= 365."
  }
}

variable "retention_locked" {
  description = <<-EOT
    Apply a locked retention policy to the evidence bucket (AU-9: protection of audit
    information). IRREVERSIBLE. Once locked, the bucket cannot be deleted and the
    retention period cannot be shortened by anyone, including the org owner and
    Google support. That is exactly the property an assessor is looking for, and
    exactly why you should not lock a bucket you are still iterating on.
  EOT
  type        = bool
  default     = true
}

variable "kms_key_id" {
  description = "Customer-managed key protecting the evidence bucket and dataset (SC-28(1)). Null falls back to Google-managed encryption."
  type        = string
  default     = null
}

variable "enable_bigquery_export" {
  description = "Create the second aggregated sink into BigQuery for queryable evidence."
  type        = bool
  default     = false
}

variable "enable_log_alerts" {
  description = "Create the CIS v3.0 section 2 log metric filters and alert policies."
  type        = bool
  default     = false
}

variable "allow_log_exclusions" {
  description = "Permit the debug-severity exclusion. True at Moderate, false at High -- at High every audit record inside the boundary is retained (AU-2)."
  type        = bool
  default     = true
}

variable "alert_notification_email" {
  description = "Destination for the Cloud Monitoring notification channel."
  type        = string
  default     = "cloud-alerts@example.com"
}

variable "labels" {
  description = "Labels applied to every labelable resource."
  type        = map(string)
  default     = {}
}
