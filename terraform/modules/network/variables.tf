variable "project_id" {
  description = "Project hosting the baseline VPC."
  type        = string
}

variable "org_id" {
  description = "Numeric organization ID, required for the VPC Service Controls access policy."
  type        = string
}

variable "org_scoped" {
  description = "VPC Service Controls is an organization-level API. When false the perimeter is skipped and the VPC/firewall baseline is still created."
  type        = bool
  default     = true
}

variable "region" {
  description = "Region for the subnet, router and NAT gateway."
  type        = string
}

variable "network_name" {
  description = "Name of the baseline VPC."
  type        = string
  default     = "compliance-baseline"
}

variable "subnet_cidr" {
  description = "Primary IPv4 range for the baseline subnet."
  type        = string
}

variable "enable_cloud_nat" {
  description = "Create Cloud NAT so private instances can reach package repositories without external IPs."
  type        = bool
  default     = false
}

variable "enable_vpc_service_controls" {
  description = "Create the access policy, access level and service perimeter."
  type        = bool
  default     = false
}

variable "vpcsc_dry_run" {
  description = "True (Moderate) puts the perimeter in dry-run so violations are logged but allowed. False (High) enforces. Supplied from the FedRAMP baseline map."
  type        = bool
  default     = true
}

variable "vpcsc_restricted_services" {
  description = "Services whose API access is confined to the perimeter (SC-7(11) restrict incoming/outgoing communications)."
  type        = list(string)
  default = [
    "storage.googleapis.com",
    "bigquery.googleapis.com",
    "cloudkms.googleapis.com",
    "logging.googleapis.com",
    "pubsub.googleapis.com",
    "secretmanager.googleapis.com",
    "sqladmin.googleapis.com",
    "container.googleapis.com",
  ]
}

variable "access_level_cidrs" {
  description = "Corporate egress ranges permitted to reach perimeter-protected APIs. Documentation ranges by default -- replace before use."
  type        = list(string)
  default     = ["198.51.100.0/24", "203.0.113.0/24"]
}

variable "access_level_session_seconds" {
  description = "Maximum re-authentication interval for principals matching the access level (AC-12 session termination)."
  type        = number
  default     = 43200
}

# Deliberately no `labels` variable. Compute networks, subnetworks, firewall
# rules, routers, NAT gateways, DNS policies and Access Context Manager
# resources all take no labels on GCP -- there is nothing to apply them to.
# Every resource in this module carries the compliance context in its
# `description` field instead, which is what `gcloud compute firewall-rules
# list` actually shows an operator.
