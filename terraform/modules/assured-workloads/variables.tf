variable "org_id" {
  description = "Numeric organization ID. Assured Workloads has no project-scoped form."
  type        = string
}

variable "billing_account_id" {
  description = "Billing account the workload is created under. Assured Workloads folders cannot be moved between billing accounts after creation."
  type        = string
}

variable "compliance_regime" {
  description = "FEDRAMP_MODERATE or FEDRAMP_HIGH, supplied from the FedRAMP baseline map. This is the one place in this repo where FedRAMP is a first-party GCP construct rather than an authored mapping."
  type        = string

  validation {
    condition     = contains(["FEDRAMP_MODERATE", "FEDRAMP_HIGH"], var.compliance_regime)
    error_message = "compliance_regime must be FEDRAMP_MODERATE or FEDRAMP_HIGH. Other regimes (IL4, ITAR, CJIS, regional sovereignty) are real but out of scope for this repo."
  }
}

variable "location" {
  description = "Assured Workloads location. Must be inside the allowed resource locations for the baseline."
  type        = string
  default     = "us-central1"
}

variable "display_name" {
  description = "Workload display name shown in the Assured Workloads console."
  type        = string
  default     = "fedramp-boundary"
}

variable "provisioned_resources_parent" {
  description = "Folder the workload's resources are created under, normally the production folder from the org-policy module. Null lets Assured Workloads create its own folder at the org root."
  type        = string
  default     = null
}

variable "labels" {
  description = "Labels applied to the workload."
  type        = map(string)
  default     = {}
}
