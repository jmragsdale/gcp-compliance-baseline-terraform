# ---------------------------------------------------------------------------
# Scope and identity
#
# Nothing in this repo hardcodes a real organization, project or billing
# account. Every identifier is a variable with an obviously fake default so an
# accidental `apply` against someone's live org is impossible.
# ---------------------------------------------------------------------------

variable "org_id" {
  description = "Numeric Google Cloud organization ID. Only used when deployment_scope is \"organization\"."
  type        = string
  default     = "123456789012"

  validation {
    condition     = can(regex("^[0-9]{6,20}$", var.org_id))
    error_message = "org_id must be the numeric organization ID (digits only), not the domain name."
  }
}

variable "org_domain" {
  description = "Primary Cloud Identity domain. Drives the domain-restricted-sharing org policy (IAM-001)."
  type        = string
  default     = "example.com"
}

variable "allowed_customer_ids" {
  description = <<-EOT
    Cloud Identity customer IDs permitted by constraints/iam.allowedPolicyMemberDomains.
    Find yours with: gcloud organizations list --format='value(owner.directoryCustomerId)'.
    Leaving this empty falls back to enforcing the constraint with no allowed values,
    which blocks all external principals -- deliberately the safer failure mode.
  EOT
  type        = list(string)
  default     = ["C0aaaaaaa"]
}

variable "ops_project_id" {
  description = "Project that owns the shared security estate: log sinks, KMS, SCC exports, evidence datasets."
  type        = string
  default     = "example-project"
}

variable "region" {
  description = "Default region for regional resources (KMS key rings, subnets, Cloud NAT)."
  type        = string
  default     = "us-central1"
}

variable "billing_account_id" {
  description = "Billing account used by the Assured Workloads workload. Placeholder by default."
  type        = string
  default     = "AAAAAA-BBBBBB-CCCCCC"
}

# ---------------------------------------------------------------------------
# Baseline selection
#
# FedRAMP Moderate and High are not different control sets so much as different
# *parameter values* over the same control set: how long evidence is retained,
# how often keys rotate, how tightly data residency is pinned, and whether a
# boundary is observed or enforced. Modelling that as one variable instead of a
# fork keeps the two baselines from drifting apart.
# ---------------------------------------------------------------------------

variable "fedramp_baseline" {
  description = <<-EOT
    FedRAMP Rev 5 baseline to target: "moderate" or "high".

    Changes behaviour, not just labels:
      - Assured Workloads compliance regime  FEDRAMP_MODERATE vs FEDRAMP_HIGH
      - Audit log bucket retention + lock    1 year vs 7 years (AU-11)
      - KMS rotation period                  90 days vs 30 days (SC-12)
      - KMS protection level                 SOFTWARE vs HSM    (SC-13)
      - Allowed resource locations           any US region vs two named US regions (SA-9)
      - VPC Service Controls                 dry-run vs enforced (SC-7)
      - Log sink exclusion of debug logs     permitted vs disallowed (AU-2)
  EOT
  type        = string
  default     = "moderate"

  validation {
    condition     = contains(["moderate", "high"], var.fedramp_baseline)
    error_message = "fedramp_baseline must be exactly \"moderate\" or \"high\"."
  }
}

variable "deployment_scope" {
  description = <<-EOT
    "organization" wires org policies, aggregated org sinks, org IAM audit config,
    SCC org sources and Assured Workloads. "single_project" drops every org-scoped
    resource so the configuration plans cleanly with nothing but project-level
    permissions -- which is how anyone without an org can evaluate this repo.
  EOT
  type        = string
  default     = "organization"

  validation {
    condition     = contains(["organization", "single_project"], var.deployment_scope)
    error_message = "deployment_scope must be exactly \"organization\" or \"single_project\"."
  }
}

# ---------------------------------------------------------------------------
# Feature gates
#
# Everything that costs money is off by default. A reader can clone this repo,
# plan it, and be certain nothing metered is about to be created. The examples
# turn on the subsets that make each posture coherent.
# ---------------------------------------------------------------------------

variable "enable_org_policies" {
  description = "Organization policy constraints and the folder hierarchy. Free, preventive, and the highest-value control in the repo -- hence the only gate defaulting to true."
  type        = bool
  default     = true
}

variable "enable_audit_logging" {
  description = "Aggregated org log sink, evidence bucket with retention lock, and IAM data-access audit config. METERED: Cloud Storage + log ingestion."
  type        = bool
  default     = false
}

variable "enable_bigquery_log_export" {
  description = "Second aggregated sink into BigQuery for queryable evidence. METERED: BigQuery storage + streaming inserts."
  type        = bool
  default     = false
}

variable "enable_log_alerts" {
  description = "CIS v3.0 section 2 log metric filters and their Cloud Monitoring alert policies. METERED: log-based metrics + alerting."
  type        = bool
  default     = false
}

variable "enable_cmek" {
  description = "Cloud KMS key rings and customer-managed keys per data domain. METERED: per-key-version charge, higher for HSM."
  type        = bool
  default     = false
}

variable "enable_scc" {
  description = "Security Command Center notification config, Pub/Sub fan-out and custom detectors. METERED: requires SCC Premium or Enterprise tier, which is a billing action Terraform cannot perform."
  type        = bool
  default     = false
}

variable "enable_scc_bigquery_export" {
  description = "Continuous export of SCC findings into BigQuery for evidence retention. METERED: BigQuery storage."
  type        = bool
  default     = false
}

variable "enable_asset_feed" {
  description = "Cloud Asset Inventory organization feed publishing resource and IAM policy changes to Pub/Sub. METERED: asset feed + Pub/Sub."
  type        = bool
  default     = false
}

variable "enable_network_baseline" {
  description = "Hardened VPC, default-deny firewall set, flow logs and DNS query logging. METERED: flow log ingestion, DNS logging."
  type        = bool
  default     = false
}

variable "enable_cloud_nat" {
  description = "Cloud NAT so private instances reach the internet without external IPs. METERED: NAT gateway hours + data processing."
  type        = bool
  default     = false
}

variable "enable_vpc_service_controls" {
  description = "VPC Service Controls perimeter around the ops project. Dry-run at Moderate, enforced at High. METERED indirectly: perimeter violations block traffic."
  type        = bool
  default     = false
}

variable "enable_assured_workloads" {
  description = "Assured Workloads folder with the FedRAMP compliance regime. METERED: Assured Workloads carries a per-project premium and cannot be deleted casually."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# Tuning
# ---------------------------------------------------------------------------

variable "vpc_cidr" {
  description = "Primary CIDR for the baseline subnet."
  type        = string
  default     = "10.10.0.0/20"
}

variable "security_group_email" {
  description = "Google group granted read-only security roles at the org. Placeholder by default; never a personal address."
  type        = string
  default     = "gcp-security-reviewers@example.com"
}

variable "alert_notification_email" {
  description = "Address for the Cloud Monitoring notification channel used by the CIS section 2 alert policies."
  type        = string
  default     = "cloud-alerts@example.com"
}

variable "kms_data_domains" {
  description = "Data domains that each get their own key ring and key, so a key compromise is bounded to one domain (SC-12, separation of duties)."
  type        = list(string)
  default     = ["audit", "application", "analytics"]

  validation {
    condition     = length(var.kms_data_domains) > 0
    error_message = "At least one data domain is required when CMEK is enabled."
  }
}

variable "labels" {
  description = "Extra labels merged into every labelable resource. Keys and values must satisfy GCP label syntax (lowercase)."
  type        = map(string)
  default     = {}
}
