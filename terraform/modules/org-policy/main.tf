# ===========================================================================
# Resource hierarchy
#
# NIST 800-53 Rev 5 AC-4 (information flow enforcement) and SC-7 (boundary
# protection) both assume an authorization boundary that can be drawn around
# something. On GCP the only durable boundary primitive above a project is the
# folder: it is what org policy, VPC-SC bridges, IAM inheritance and Assured
# Workloads all bind to. Creating prod / nonprod / sandbox up front means every
# later control has a place to attach that is not "the whole org".
# ===========================================================================

resource "google_folder" "prod" {
  count = var.org_scoped && var.create_folders ? 1 : 0

  display_name        = "${var.folder_prefix}-prod"
  parent              = var.parent
  deletion_protection = true
}

resource "google_folder" "nonprod" {
  count = var.org_scoped && var.create_folders ? 1 : 0

  display_name        = "${var.folder_prefix}-nonprod"
  parent              = var.parent
  deletion_protection = true
}

# Sandbox exists so that the answer to "where do I experiment" is a place
# inside the boundary with the same guardrails, rather than a personal project
# outside it. CM-2: an unmanaged escape hatch is a configuration baseline with
# a hole in it.
resource "google_folder" "sandbox" {
  count = var.org_scoped && var.create_folders ? 1 : 0

  display_name        = "${var.folder_prefix}-sandbox"
  parent              = var.parent
  deletion_protection = false
}

# ===========================================================================
# Identity and credential constraints
# ===========================================================================

# AC-3 / AC-6 and CIS GCP v3.0 1.1. Without this, any principal with
# resourcemanager.projects.setIamPolicy can grant a gmail.com account access to
# regulated data and no other control in this repo will notice.
resource "google_org_policy_policy" "domain_restricted_sharing" {
  name   = "${var.parent}/policies/iam.allowedPolicyMemberDomains"
  parent = var.parent

  spec {
    rules {
      # An empty allowed list is a legitimate, maximally strict outcome: no
      # external principal may be added at all. Failing closed here is
      # deliberate.
      values {
        allowed_values = var.allowed_customer_ids
      }
    }
  }
}

# IA-5 and CIS GCP v3.0 1.4. Service account keys are non-expiring bearer
# credentials that get committed to repos. FedRAMP Rev 5 IA-5(1) effectively
# rules them out for interactive use; Workload Identity Federation replaces
# them for CI.
resource "google_org_policy_policy" "disable_sa_key_creation" {
  name   = "${var.parent}/policies/iam.disableServiceAccountKeyCreation"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# IA-5. Uploading an externally generated public key is the obvious way around
# the constraint above, so both halves have to be closed together.
resource "google_org_policy_policy" "disable_sa_key_upload" {
  name   = "${var.parent}/policies/iam.disableServiceAccountKeyUpload"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# AC-6(1) least privilege, CIS GCP v3.0 1.3. By default GCP grants the Compute
# and App Engine default service accounts project Editor -- an implicit
# org-wide privilege escalation path that no one ever asked for.
resource "google_org_policy_policy" "disable_default_sa_grants" {
  name   = "${var.parent}/policies/iam.automaticIamGrantsForDefaultServiceAccounts"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# ===========================================================================
# Compute and workload constraints
# ===========================================================================

# AC-2 / AC-6 / AU-2 and CIS GCP v3.0 4.4. OS Login routes SSH through IAM and
# Cloud Audit Logs. Metadata SSH keys do not appear in any audit record, which
# makes AU-2 (auditable events) unachievable on those hosts.
resource "google_org_policy_policy" "require_os_login" {
  name   = "${var.parent}/policies/compute.requireOsLogin"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# AC-17 and CIS GCP v3.0 4.3. Interactive serial console access bypasses OS
# Login, IAM conditions and the network path entirely.
resource "google_org_policy_policy" "disable_serial_port" {
  name   = "${var.parent}/policies/compute.disableSerialPortAccess"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# SC-7 and CIS GCP v3.0 4.9. An external IP is a boundary the perimeter cannot
# see. Denying all values forces traffic through Cloud NAT and IAP, both of
# which are logged.
resource "google_org_policy_policy" "restrict_vm_external_ip" {
  name   = "${var.parent}/policies/compute.vmExternalIpAccess"
  parent = var.parent

  spec {
    rules {
      deny_all = "TRUE"
    }
  }
}

# SI-7 and SC-28. Shielded VM gives measured boot, vTPM and integrity
# monitoring -- the only GCP mechanism that produces evidence for SI-7
# (software, firmware and information integrity) on a running instance.
resource "google_org_policy_policy" "require_shielded_vm" {
  name   = "${var.parent}/policies/compute.requireShieldedVm"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# SC-7. Nested virtualization creates guest networks invisible to VPC flow
# logs and to any perimeter drawn at the VPC layer.
resource "google_org_policy_policy" "disable_nested_virtualization" {
  name   = "${var.parent}/policies/compute.disableNestedVirtualization"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# CM-6 / SC-7 and CIS GCP v3.0 3.1. Every new project ships a default VPC with
# permissive firewall rules (allow 22, 3389, ICMP from anywhere). Suppressing
# it means a project starts with no network rather than a bad one.
resource "google_org_policy_policy" "skip_default_network" {
  name   = "${var.parent}/policies/compute.skipDefaultNetworkCreation"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# SC-7(3) least functionality at the boundary. Cloud Run defaults to public
# ingress; regulated workloads should sit behind a load balancer with Cloud
# Armor or be reachable only from inside the VPC.
resource "google_org_policy_policy" "restrict_run_ingress" {
  name   = "${var.parent}/policies/run.allowedIngress"
  parent = var.parent

  spec {
    rules {
      values {
        allowed_values = var.allowed_run_ingress
      }
    }
  }
}

# ===========================================================================
# Data-plane constraints
# ===========================================================================

# AC-3 and CIS GCP v3.0 5.2. Legacy ACLs coexist with IAM and are evaluated
# independently, so an object can be world-readable while the bucket IAM policy
# looks clean. Uniform bucket-level access removes that entire class of drift.
resource "google_org_policy_policy" "uniform_bucket_level_access" {
  name   = "${var.parent}/policies/storage.uniformBucketLevelAccess"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# AC-3 / AC-22 and CIS GCP v3.0 5.1. Public access prevention is the org-level
# backstop for the single highest-frequency GCP data breach: an anonymous or
# allAuthenticatedUsers binding on a bucket.
resource "google_org_policy_policy" "storage_public_access_prevention" {
  name   = "${var.parent}/policies/storage.publicAccessPrevention"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# SC-7 and CIS GCP v3.0 6.6. A Cloud SQL instance with a public IP is directly
# reachable from the internet; authorized networks are frequently set to
# 0.0.0.0/0 "temporarily".
resource "google_org_policy_policy" "restrict_sql_public_ip" {
  name   = "${var.parent}/policies/sql.restrictPublicIp"
  parent = var.parent

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

# SA-9(5) data residency and AC-4. FedRAMP requires the authorization boundary
# to stay inside US locations; at High this list is narrowed to named regions
# by the caller so that the boundary does not expand when Google launches a new
# region into the "us-locations" value group.
resource "google_org_policy_policy" "resource_locations" {
  name   = "${var.parent}/policies/gcp.resourceLocations"
  parent = var.parent

  spec {
    rules {
      values {
        allowed_values = var.allowed_locations
      }
    }
  }
}

# SC-12 / SC-28(1). Google-managed encryption satisfies "encrypted at rest" but
# not "the agency controls the key". restrictNonCmekServices is what turns CMEK
# from a convention into an invariant.
resource "google_org_policy_policy" "restrict_non_cmek_services" {
  name   = "${var.parent}/policies/gcp.restrictNonCmekServices"
  parent = var.parent

  spec {
    rules {
      values {
        denied_values = var.cmek_required_services
      }
    }
  }
}

# IR-6 incident reporting. Essential Contacts is how Google reaches a customer
# about a security incident; letting arbitrary external domains subscribe leaks
# incident metadata outside the boundary.
resource "google_org_policy_policy" "essential_contacts_domains" {
  name   = "${var.parent}/policies/essentialcontacts.allowedContactDomains"
  parent = var.parent

  spec {
    rules {
      values {
        allowed_values = var.essential_contact_domains
      }
    }
  }
}

# ===========================================================================
# Folder-scoped override
#
# Demonstrates the direction an override should travel. Org policy inheritance
# makes it just as easy to write a folder policy that *weakens* the parent;
# this one only widens the CMEK requirement for production, so the strictest
# rule in the hierarchy is the one closest to the regulated data.
# ===========================================================================

resource "google_org_policy_policy" "prod_folder_cmek" {
  count = var.org_scoped && var.create_folders ? 1 : 0

  name   = "${google_folder.prod[0].name}/policies/gcp.restrictNonCmekServices"
  parent = google_folder.prod[0].name

  spec {
    inherit_from_parent = true

    rules {
      values {
        denied_values = var.prod_cmek_required_services
      }
    }
  }
}
