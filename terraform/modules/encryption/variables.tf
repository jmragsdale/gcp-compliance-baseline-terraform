variable "project_id" {
  description = "Project that owns the key rings. Keeping keys in a separate project from the data they protect is what makes SC-12 separation of duties enforceable through IAM."
  type        = string
}

variable "region" {
  description = "Location for the key rings. Must be inside the allowed resource locations for the baseline (SA-9(5))."
  type        = string
}

variable "data_domains" {
  description = "One key ring and key per domain. Blast radius of a key compromise is the domain, not the estate."
  type        = list(string)
}

variable "rotation_period" {
  description = "Crypto key rotation period in seconds, supplied by the caller from the FedRAMP baseline map (SC-12(1))."
  type        = string

  validation {
    condition     = can(regex("^[0-9]+s$", var.rotation_period)) && tonumber(trimsuffix(var.rotation_period, "s")) <= 7776000
    error_message = "rotation_period must be a seconds string and no longer than 7776000s (90 days) -- the CIS GCP v3.0 1.10 ceiling."
  }
}

variable "protection_level" {
  description = "SOFTWARE or HSM. High baselines use HSM so key material never exists outside a FIPS 140-2 Level 3 boundary (SC-13)."
  type        = string
  default     = "SOFTWARE"

  validation {
    condition     = contains(["SOFTWARE", "HSM"], var.protection_level)
    error_message = "protection_level must be SOFTWARE or HSM."
  }
}

variable "algorithm" {
  description = "Crypto key version algorithm."
  type        = string
  default     = "GOOGLE_SYMMETRIC_ENCRYPTION"
}

variable "destroy_scheduled_duration" {
  description = "How long a destroyed key version stays recoverable. Ransomware and insider key destruction are the reason this is measured in weeks, not hours (CP-9)."
  type        = string
  default     = "2592000s"
}

variable "key_admin_members" {
  description = "Principals allowed to administer keys. Deliberately disjoint from the encrypter/decrypter set: an admin who can also decrypt is not a separation of duties (AC-5)."
  type        = list(string)
  default     = []
}

variable "extra_encrypters" {
  description = "Additional principals granted encrypt/decrypt on a specific domain key, keyed by domain name."
  type        = map(list(string))
  default     = {}
}

variable "labels" {
  description = "Labels applied to every labelable resource."
  type        = map(string)
  default     = {}
}
