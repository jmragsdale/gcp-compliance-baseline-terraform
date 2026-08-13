# ===========================================================================
# Assured Workloads
#
# This module is the honest answer to "where is FedRAMP on GCP".
#
# Security Command Center has no FedRAMP framework. Org policy has no FedRAMP
# constraint. Everything else in this repo is a control that *supports* a
# FedRAMP authorization, mapped by hand. Assured Workloads is different: the
# compliance regime is a first-party Google construct that changes what the
# platform itself does.
#
# Selecting FEDRAMP_MODERATE or FEDRAMP_HIGH causes Google to:
#   - restrict the folder's resources to FedRAMP-authorized services only
#     (SA-9, CM-7 least functionality at the service-catalogue level)
#   - pin data location to US regions (SA-9(5))
#   - apply personnel controls to Google support staff who can touch the
#     workload: US persons, US soil, background-checked (PS-3, PS-7 -- controls
#     no Terraform in the world can implement, which is precisely why this
#     module exists)
#   - surface violations of those guarantees as monitorable events (CA-7)
#
# What it does NOT do, and what people assume it does:
#   - it does not grant an ATO
#   - it does not assess NIST 800-53 controls
#   - it does not configure IAM, logging, encryption or network posture; every
#     other module in this repo still has to exist
#   - it does not apply retroactively; resources must be created *inside* the
#     workload folder
#
# Operational warnings worth knowing before the first apply:
#   - the workload folder cannot be moved between billing accounts afterwards
#   - deleting a workload requires the folder be empty, so a `terraform destroy`
#     mid-project will fail rather than clean up
#   - changing compliance_regime forces replacement of the whole workload
# ===========================================================================

resource "google_assured_workloads_workload" "boundary" {
  display_name    = var.display_name
  organization    = var.org_id
  location        = var.location
  billing_account = "billingAccounts/${var.billing_account_id}"

  # Driven by var.fedramp_baseline through local.baseline in the root module.
  compliance_regime = var.compliance_regime

  labels = var.labels

  # CA-7 continuous monitoring. Google raises a violation when a resource
  # inside the workload drifts out of the regime's guarantees -- for example a
  # service that is not FedRAMP-authorized being enabled. Without this the
  # first time you learn about it is at assessment.
  violation_notifications_enabled = true

  # Where the workload's folder is created. Nesting under the production folder
  # keeps the org policy hierarchy from the org-policy module applying to
  # everything inside the boundary.
  provisioned_resources_parent = var.provisioned_resources_parent

  # CONSUMER_FOLDER is the folder the regulated workload lives in. A KEYRING
  # resource setting is available for regimes that require Google to provision
  # a dedicated key ring; this baseline manages its own CMEK in the encryption
  # module instead, so the key lifecycle stays under Terraform's control rather
  # than Assured Workloads'.
  resource_settings {
    resource_type = "CONSUMER_FOLDER"
    display_name  = "${var.display_name}-folder"
  }

  lifecycle {
    # An accidental destroy here takes the folder and every project in it. The
    # deletion path in Assured Workloads is deliberately awkward; Terraform
    # should not make it easy.
    prevent_destroy = true
  }
}
