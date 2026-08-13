variable "parent" {
  description = "Resource the policies attach to: \"organizations/<id>\" or \"projects/<id>\". Org policy is one of the few GCP APIs that accepts either, which is what makes single-project evaluation of this repo possible."
  type        = string
}

variable "org_scoped" {
  description = "True when parent is an organization. Custom constraints and folders are organization-only surfaces and are skipped when false."
  type        = bool
  default     = true
}

variable "create_folders" {
  description = "Create the prod / nonprod / sandbox folder hierarchy."
  type        = bool
  default     = true
}

variable "folder_prefix" {
  description = "Prefix for folder display names, so multiple baselines can coexist in one org during migration."
  type        = string
  default     = "baseline"
}

variable "allowed_customer_ids" {
  description = "Cloud Identity customer IDs allowed by constraints/iam.allowedPolicyMemberDomains."
  type        = list(string)
  default     = []
}

variable "allowed_locations" {
  description = "Value groups or region names permitted by constraints/gcp.resourceLocations. Supplied by the caller from the FedRAMP baseline map."
  type        = list(string)
}

variable "allowed_run_ingress" {
  description = "Permitted values for constraints/run.allowedIngress."
  type        = list(string)
  default     = ["is:internal-and-cloud-load-balancing"]
}

variable "cmek_required_services" {
  description = "Services that may not create resources without a customer-managed key (constraints/gcp.restrictNonCmekServices)."
  type        = list(string)
  default = [
    "bigquery.googleapis.com",
    "compute.googleapis.com",
    "storage.googleapis.com",
    "sqladmin.googleapis.com",
    "pubsub.googleapis.com",
  ]
}

variable "prod_cmek_required_services" {
  description = "Additional services requiring CMEK inside the production folder only. Demonstrates a folder override that is stricter than the org default."
  type        = list(string)
  default = [
    "bigquery.googleapis.com",
    "compute.googleapis.com",
    "storage.googleapis.com",
    "sqladmin.googleapis.com",
    "pubsub.googleapis.com",
    "artifactregistry.googleapis.com",
    "container.googleapis.com",
    "dataflow.googleapis.com",
    "secretmanager.googleapis.com",
  ]
}

variable "essential_contact_domains" {
  description = "Domains permitted to receive Essential Contacts notifications (IR-6: incident notification must not leave the boundary)."
  type        = list(string)
  default     = ["@example.com"]
}
