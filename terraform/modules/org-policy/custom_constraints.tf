# ===========================================================================
# Custom organization policy constraints
#
# The ~100 built-in constraints stop well short of the FedRAMP control set.
# Custom constraints are the only preventive mechanism on GCP that can express
# "this specific field on this specific resource type must have this value" --
# everything else is detective and therefore after the fact.
#
# VERIFY BEFORE USE: the `condition` expressions below reference fields on the
# CEL resource object. Field paths are API-version specific and Google has
# renamed them before (sql `requireSsl` -> `sslMode` is the obvious recent
# example). Validate each one against the live API with
#   gcloud org-policies describe-custom-constraint <name> --organization <id>
# and a deliberately non-compliant CREATE, before relying on it for an
# assessment. These are written from the documented schema, not applied.
# ===========================================================================

# SC-7 boundary protection. A GKE cluster with public nodes puts workload
# network interfaces directly on the internet, outside anything a VPC Service
# Controls perimeter or Cloud NAT egress path can observe. No built-in
# constraint covers this; SCC will only tell you about it afterwards.
resource "google_org_policy_custom_constraint" "require_private_gke_nodes" {
  count = var.org_scoped ? 1 : 0

  name         = "custom.requirePrivateGkeNodes"
  parent       = var.parent
  display_name = "Require private GKE nodes"
  description  = "GKE clusters must be created with private nodes so worker nodes have no external IP addresses (NIST 800-53 SC-7, CIS GKE 1.7 section 5.6)."

  action_type    = "ALLOW"
  condition      = "resource.privateClusterConfig.enablePrivateNodes == true"
  method_types   = ["CREATE", "UPDATE"]
  resource_types = ["container.googleapis.com/Cluster"]
}

resource "google_org_policy_policy" "require_private_gke_nodes" {
  count = var.org_scoped ? 1 : 0

  name   = "${var.parent}/policies/${google_org_policy_custom_constraint.require_private_gke_nodes[0].name}"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# SC-8 transmission confidentiality. Cloud SQL will happily accept unencrypted
# client connections on the private path; SC-8(1) requires cryptographic
# protection in transit regardless of whether the network is "internal".
resource "google_org_policy_custom_constraint" "require_sql_tls" {
  count = var.org_scoped ? 1 : 0

  name         = "custom.requireCloudSqlEncryptedOnly"
  parent       = var.parent
  display_name = "Require encrypted-only Cloud SQL connections"
  description  = "Cloud SQL instances must set sslMode to ENCRYPTED_ONLY or TRUSTED_CLIENT_CERTIFICATE_REQUIRED (NIST 800-53 SC-8(1), CIS GCP v3.0 6.4)."

  action_type    = "DENY"
  condition      = "resource.settings.ipConfiguration.sslMode == 'ALLOW_UNENCRYPTED_AND_ENCRYPTED'"
  method_types   = ["CREATE", "UPDATE"]
  resource_types = ["sqladmin.googleapis.com/Instance"]
}

resource "google_org_policy_policy" "require_sql_tls" {
  count = var.org_scoped ? 1 : 0

  name   = "${var.parent}/policies/${google_org_policy_custom_constraint.require_sql_tls[0].name}"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}
