# ===========================================================================
# Security Health Analytics custom modules
#
# CA-7 (continuous monitoring) and RA-5 (vulnerability monitoring). SHA ships
# roughly 100 built-in detectors. They are good, and they have specific gaps
# that matter for a FedRAMP boundary. Custom modules are how you close a gap
# without waiting for Google, and -- unlike a scheduled script -- their output
# lands in SCC alongside everything else, so one export produces the whole
# evidence set.
#
# Each of these detects a condition that no built-in SHA detector covers and
# that no org policy constraint can prevent.
# ===========================================================================

# SC-12(1). restrictNonCmekServices forces CMEK to be *used*; nothing forces
# the key behind it to rotate. A key with no rotation period satisfies every
# preventive control here and still fails CIS GCP v3.0 1.10.
resource "google_scc_management_organization_security_health_analytics_custom_module" "kms_key_without_rotation" {
  count = var.org_scoped ? 1 : 0

  organization     = var.org_id
  location         = "global"
  display_name     = "cmek_key_without_rotation"
  enablement_state = "ENABLED"

  custom_config {
    severity       = "HIGH"
    description    = "A Cloud KMS crypto key has no rotation period configured. CIS GCP Foundations v3.0 control 1.10 and NIST 800-53 SC-12(1) require key rotation at a defined frequency."
    recommendation = "Set a rotation_period of no more than 7776000s (90 days) on the crypto key, or 2592000s (30 days) if this key protects a FedRAMP High boundary."

    predicate {
      expression  = "!has(resource.rotationPeriod) || resource.rotationPeriod == ''"
      title       = "Crypto key missing rotation period"
      description = "Matches ENCRYPT_DECRYPT keys with no rotationPeriod set."
    }

    resource_selector {
      resource_types = ["cloudkms.googleapis.com/CryptoKey"]
    }

    custom_output {
      properties {
        name = "key_name"
        value_expression {
          expression = "resource.name"
        }
      }
    }
  }
}

# AC-6(1) and CIS GCP v3.0 4.1 / 4.2. An instance running as the default
# compute service account with cloud-platform scope holds project Editor on
# every API. Compromise of one web server is then compromise of the project.
resource "google_scc_management_organization_security_health_analytics_custom_module" "instance_full_api_scope" {
  count = var.org_scoped ? 1 : 0

  organization     = var.org_id
  location         = "global"
  display_name     = "instance_with_full_api_access_scope"
  enablement_state = "ENABLED"

  custom_config {
    severity       = "HIGH"
    description    = "A Compute Engine instance is configured with the cloud-platform OAuth scope, granting it every API permission its service account holds (CIS GCP v3.0 4.2, NIST 800-53 AC-6(1))."
    recommendation = "Replace the broad scope with a dedicated service account holding only the roles the workload needs, and set scopes to the minimum required."

    predicate {
      expression  = "resource.serviceAccounts.exists(sa, sa.scopes.exists(s, s == 'https://www.googleapis.com/auth/cloud-platform'))"
      title       = "Instance granted full API access scope"
      description = "Matches instances whose attached service account carries the cloud-platform scope."
    }

    resource_selector {
      resource_types = ["compute.googleapis.com/Instance"]
    }

    custom_output {
      properties {
        name = "instance_name"
        value_expression {
          expression = "resource.name"
        }
      }
    }
  }
}

# AU-9(2) / AU-11. Uniform bucket-level access and public access prevention are
# both enforceable by org policy; a *retention policy* is not. This is the gap
# that lets someone create a bucket, route audit logs to it, and delete the
# evidence a month later without violating any constraint.
resource "google_scc_management_organization_security_health_analytics_custom_module" "bucket_without_retention" {
  count = var.org_scoped ? 1 : 0

  organization     = var.org_id
  location         = "global"
  display_name     = "log_bucket_without_retention_policy"
  enablement_state = "ENABLED"

  custom_config {
    severity       = "MEDIUM"
    description    = "A Cloud Storage bucket labelled as audit evidence has no retention policy, so its contents can be deleted before the FedRAMP retention window elapses (NIST 800-53 AU-9(2), AU-11)."
    recommendation = "Apply a retention_policy matching the baseline retention window and lock it once the window is confirmed."

    predicate {
      expression  = "has(resource.labels.purpose) && resource.labels.purpose.startsWith('audit-') && !has(resource.retentionPolicy)"
      title       = "Audit bucket missing retention policy"
      description = "Matches buckets labelled purpose=audit-* with no retentionPolicy."
    }

    resource_selector {
      resource_types = ["storage.googleapis.com/Bucket"]
    }

    custom_output {
      properties {
        name = "bucket_name"
        value_expression {
          expression = "resource.name"
        }
      }
    }
  }
}

# ===========================================================================
# Event Threat Detection custom module
#
# SI-4(4) inbound/outbound traffic monitoring. SHA is configuration analysis;
# ETD is log analysis. This module watches the audit and VPC flow logs for
# traffic to addresses on an organization-maintained blocklist -- the shape of
# control that RA-5 and SI-4 both expect but that no built-in detector can
# supply, because only the organization knows its own threat intel.
#
# The addresses below are RFC 5737 documentation ranges standing in for a real
# feed. Replace them with your own indicators; do not ship these.
# ===========================================================================

resource "google_scc_management_organization_event_threat_detection_custom_module" "blocklisted_egress" {
  count = var.org_scoped ? 1 : 0

  organization     = var.org_id
  location         = "global"
  display_name     = "org_blocklist_egress"
  enablement_state = "ENABLED"
  type             = "CONFIGURABLE_BAD_IP"

  config = jsonencode({
    metadata = {
      severity    = "HIGH"
      description = "Outbound connection to an address on the organization threat intelligence blocklist (NIST 800-53 SI-4(4), SI-3)."
      recommendation = join(" ", [
        "Isolate the source instance, capture the VPC flow log window around the connection,",
        "and treat as a suspected command-and-control channel until proven otherwise.",
      ])
    }
    ips = [
      "192.0.2.10",
      "198.51.100.42",
    ]
  })
}
