locals {
  # -------------------------------------------------------------------------
  # The baseline lookup. This map is the single place where "Moderate" and
  # "High" actually differ. Every downstream module reads local.b and never
  # branches on var.fedramp_baseline directly, so adding a third baseline later
  # is a map entry rather than a hunt through conditionals.
  # -------------------------------------------------------------------------
  baseline = {
    moderate = {
      # Assured Workloads is the only place on GCP where FedRAMP is a
      # first-class, Google-attested construct rather than an authored mapping.
      compliance_regime = "FEDRAMP_MODERATE"

      # AU-11 Audit Record Retention. Moderate is commonly satisfied with one
      # year online; High agencies routinely require the full retention period
      # to be immutable, hence the retention lock in both cases and the longer
      # window here.
      log_retention_days = 365
      log_bucket_locked  = true

      # SC-12(1) / SC-13. 90 days is the CIS GCP v3.0 §1.10 ceiling.
      kms_rotation_period  = "7776000s"
      kms_protection_level = "SOFTWARE"
      kms_algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
      # SC-12(3) key destruction hold. 30 days of recoverability at Moderate.
      kms_destroy_scheduled_duration = "2592000s"

      # SA-9(5) / AC-4. constraints/gcp.resourceLocations value groups.
      allowed_locations = ["in:us-locations"]

      # SC-7(a). A perimeter you have not modelled yet is a perimeter that will
      # break production. Moderate observes; High enforces.
      vpcsc_dry_run = true

      # AU-2. Debug-severity exclusions are an acceptable noise reduction at
      # Moderate; at High every audit record in scope is retained.
      allow_log_exclusions = true

      # AC-17. Session length for the VPC-SC access level.
      access_level_session_seconds = 43200
    }

    high = {
      compliance_regime = "FEDRAMP_HIGH"

      log_retention_days = 2555 # 7 years
      log_bucket_locked  = true

      kms_rotation_period            = "2592000s" # 30 days
      kms_protection_level           = "HSM"
      kms_algorithm                  = "GOOGLE_SYMMETRIC_ENCRYPTION"
      kms_destroy_scheduled_duration = "7776000s" # 90 days of recoverability

      # High pins residency to named regions rather than the whole US value
      # group, because the value group expands as Google adds regions and an
      # authorization boundary should not silently grow.
      allowed_locations = ["in:us-central1-locations", "in:us-east4-locations"]

      vpcsc_dry_run = false

      allow_log_exclusions = false

      access_level_session_seconds = 14400
    }
  }

  b = local.baseline[var.fedramp_baseline]

  # -------------------------------------------------------------------------
  # Scope helpers. Org-scoped resources are gated on this so that
  # deployment_scope = "single_project" plans cleanly with project-level
  # credentials only.
  # -------------------------------------------------------------------------
  is_org_scope = var.deployment_scope == "organization"

  org_parent = "organizations/${var.org_id}"

  # -------------------------------------------------------------------------
  # Labels. GCP label keys/values are lowercase, so the baseline name and scope
  # are safe to interpolate directly.
  # -------------------------------------------------------------------------
  labels = merge(
    {
      managed-by          = "terraform"
      repo                = "gcp-compliance-baseline-terraform"
      compliance-baseline = var.fedramp_baseline
      deployment-scope    = replace(var.deployment_scope, "_", "-")
      data-classification = "controlled-unclassified"
    },
    var.labels,
  )
}
