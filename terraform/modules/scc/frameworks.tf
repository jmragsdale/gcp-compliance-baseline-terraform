# ===========================================================================
# Compliance frameworks
#
# READ THIS BEFORE BELIEVING ANY COVERAGE NUMBER IN THIS REPO.
#
# Security Command Center's Compliance Manager ships built-in framework
# definitions for CIS GCP Foundations, CIS Critical Security Controls, CIS GKE,
# PCI DSS, ISO 27001, HIPAA and others. It does NOT ship a FedRAMP framework,
# and its NIST SP 800-53 coverage is partial and not Rev 5 aligned.
#
# That asymmetry is the central honest problem with GCP compliance work:
#
#   CIS GCP v3.0        -> native, vendor-maintained, continuously assessed
#   NIST 800-53 Rev 5   -> partially native, mapping is ours
#   FedRAMP Rev 5       -> not native at all; Assured Workloads is the only
#                          first-party FedRAMP construct on GCP, and it governs
#                          personnel/data residency, not control assessment
#
# So this repo does two separate things and labels them separately:
#   1. deploys the CIS frameworks natively (below and via gcloud), and
#   2. publishes an AUTHORED crosswalk (docs/CROSSWALK.md) from those CIS
#      controls onto NIST 800-53 Rev 5 families and the FedRAMP Rev 5 baseline.
#
# The crosswalk is written by a practitioner. It is not vendor-certified, not
# 3PAO-reviewed, and carries no authority. Every controls.yaml entry whose
# framework mapping is inferred rather than native says so in its `notes` field.
#
# ---------------------------------------------------------------------------
# Terraform coverage gap, stated plainly
#
# As of google provider v6.x there is no stable resource for a Compliance
# Manager *framework deployment*. The provider exposes the Security Posture API
# (google_securityposture_posture / _posture_deployment), which is the closest
# Terraform-native equivalent and is used below for the org-policy-backed
# portion. The three CIS framework deployments are applied out of band:
#
#   gcloud scc compliance-manager frameworks deployments create \
#     --organization=ORG_ID --location=global \
#     --framework=organizations/ORG_ID/locations/global/frameworks/cis-gcp-foundation-3-0 \
#     --target-resource=folders/FOLDER_ID
#
#   ... repeated with cis-controls-8-0 and cis-gke-1-7
#
# scripts/export-evidence.sh reads the deployed frameworks back from the API,
# so drift between what this repo claims and what the org actually has is
# detectable even though Terraform is not the thing that created it.
# ===========================================================================

locals {
  # Consumed by scripts/export-evidence.sh and by the module output, so the
  # intended framework set is machine-readable even though the deployment
  # itself is out of band.
  compliance_frameworks = {
    cis_gcp_foundations_v3 = {
      framework_id = "cis-gcp-foundation-3-0"
      display_name = "CIS Google Cloud Platform Foundation Benchmark v3.0"
      native       = true
      note         = "Vendor-maintained. Assessed continuously by Compliance Manager."
    }
    cis_controls_v8 = {
      framework_id = "cis-controls-8-0"
      display_name = "CIS Critical Security Controls v8"
      native       = true
      note         = "Vendor-maintained. Broad IT control set; only the subset expressible on GCP is assessed."
    }
    cis_gke_v1_7 = {
      framework_id = "cis-gke-1-7"
      display_name = "CIS Google Kubernetes Engine Benchmark v1.7"
      native       = true
      note         = "Vendor-maintained. Only meaningful once GKE clusters exist inside the boundary."
    }
    fedramp_rev5 = {
      framework_id = null
      display_name = "FedRAMP Rev 5 (Moderate/High)"
      native       = false
      note         = "No Compliance Manager framework exists. Coverage is asserted through the authored crosswalk in docs/CROSSWALK.md plus the Assured Workloads compliance regime."
    }
    nist_800_53_r5 = {
      framework_id = null
      display_name = "NIST SP 800-53 Rev 5"
      native       = false
      note         = "Partial built-in coverage only, not Rev 5 aligned. Mapping in this repo is authored, not vendor-certified."
    }
  }
}

# ---------------------------------------------------------------------------
# Security Posture
#
# CM-2 (baseline configuration) and CA-2 (control assessments). A posture is a
# versioned, deployable bundle of org policy constraints and SHA detector
# settings. Unlike a bare org policy it carries a revision ID, which is what
# turns "we enforce uniform bucket-level access" into "we enforced revision 4
# of baseline posture from 12 March, here is the deployment record".
#
# VERIFY BEFORE USE: the Security Posture API resources landed in the provider
# relatively recently and the nested `constraint` schema has changed shape once
# already. Validate against your provider version before relying on it.
# ---------------------------------------------------------------------------

resource "google_securityposture_posture" "baseline" {
  count = var.org_scoped ? 1 : 0

  posture_id  = "compliance_baseline"
  parent      = "organizations/${var.org_id}"
  location    = "global"
  state       = "ACTIVE"
  description = "Versioned baseline posture carrying the highest-signal preventive constraints, so control assessment can reference a revision rather than a moment in time (NIST 800-53 CM-2, CA-2)."

  policy_sets {
    policy_set_id = "data_protection"
    description   = "Storage and key constraints that CIS GCP v3.0 sections 1 and 5 turn on."

    policies {
      policy_id   = "uniform_bucket_level_access"
      description = "CIS GCP v3.0 5.2 / NIST 800-53 AC-3."

      constraint {
        org_policy_constraint {
          canned_constraint_id = "storage.uniformBucketLevelAccess"

          policy_rules {
            enforce = true
          }
        }
      }
    }

    policies {
      policy_id   = "disable_sa_key_creation"
      description = "CIS GCP v3.0 1.4 / NIST 800-53 IA-5."

      constraint {
        org_policy_constraint {
          canned_constraint_id = "iam.disableServiceAccountKeyCreation"

          policy_rules {
            enforce = true
          }
        }
      }
    }
  }
}

resource "google_securityposture_posture_deployment" "baseline" {
  count = var.org_scoped ? 1 : 0

  posture_deployment_id = "compliance_baseline_org"
  parent                = "organizations/${var.org_id}"
  location              = "global"
  description           = "Deployment record binding the baseline posture revision to the organization (NIST 800-53 CA-2, CM-3)."

  target_resource     = "organizations/${var.org_id}"
  posture_id          = google_securityposture_posture.baseline[0].name
  posture_revision_id = google_securityposture_posture.baseline[0].revision_id
}
