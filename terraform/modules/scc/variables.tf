variable "project_id" {
  description = "Project owning the Pub/Sub topics, subscriptions and findings dataset."
  type        = string
}

variable "org_id" {
  description = "Numeric organization ID. Security Command Center is organization-scoped for every surface this module uses."
  type        = string
}

variable "org_scoped" {
  description = "SCC organization sources, notification configs and custom modules require an organization. When false this module creates only the Pub/Sub and BigQuery evidence plumbing."
  type        = bool
  default     = true
}

variable "region" {
  description = "Location for the findings dataset."
  type        = string
}

variable "kms_key_id" {
  description = "CMEK protecting the findings topic and dataset (SC-28(1))."
  type        = string
  default     = null
}

variable "enable_bigquery_export" {
  description = "Create the continuous SCC findings export into BigQuery."
  type        = bool
  default     = false
}

variable "enable_asset_feed" {
  description = "Create the Cloud Asset Inventory organization feed."
  type        = bool
  default     = false
}

variable "allowed_message_regions" {
  description = "Regions Pub/Sub may persist findings messages in (SA-9(5) data residency)."
  type        = list(string)
  default     = ["us-central1", "us-east4"]
}

variable "findings_retention_days" {
  description = "How long exported findings are retained in BigQuery (AU-11)."
  type        = number
  default     = 365
}

variable "labels" {
  description = "Labels applied to every labelable resource."
  type        = map(string)
  default     = {}
}
