# ===========================================================================
# VPC Service Controls
#
# SC-7(11) (restrict incoming and outgoing communications) and AC-4. This is
# the only GCP mechanism that puts a boundary around *API access to data*
# rather than around network reachability. Firewall rules do nothing about an
# authenticated principal calling storage.googleapis.com from a laptop; a
# perimeter does.
#
# Dry-run vs enforced is driven by the FedRAMP baseline:
#   moderate -> dry-run. Violations are logged, nothing is blocked.
#   high     -> enforced. Violations are denied.
#
# That ordering is not timidity. A perimeter enforced before its egress and
# ingress rules have been modelled against real traffic will break CI, break
# support tooling, and be disabled within a week -- at which point you have a
# control that exists in Terraform and not in reality. Dry-run first, read the
# violation logs, then flip the baseline.
# ===========================================================================

resource "google_access_context_manager_access_policy" "org" {
  count = var.org_scoped && var.enable_vpc_service_controls ? 1 : 0

  parent = "organizations/${var.org_id}"
  title  = "compliance-baseline-access-policy"
  scopes = []
}

# AC-2(11) / AC-17 / IA-2. Conditions an authenticated principal must also
# satisfy: coming from a known corporate range on a managed, screen-locked
# device. IAM answers "who"; the access level answers "from where, on what".
resource "google_access_context_manager_access_level" "corp" {
  count = var.org_scoped && var.enable_vpc_service_controls ? 1 : 0

  parent      = "accessPolicies/${google_access_context_manager_access_policy.org[0].name}"
  name        = "accessPolicies/${google_access_context_manager_access_policy.org[0].name}/accessLevels/corp_managed_device"
  title       = "corp_managed_device"
  description = "Corporate egress ranges on managed, screen-locked, corp-owned devices. Re-authentication interval of ${var.access_level_session_seconds}s is configured through a Cloud Identity user access binding, not here -- the access level API has no session field."

  basic {
    # AND, not OR. An OR here means "corporate IP *or* managed device", which
    # is satisfied by an unmanaged laptop on the VPN.
    combining_function = "AND"

    conditions {
      ip_subnetworks = var.access_level_cidrs
    }

    conditions {
      device_policy {
        require_screen_lock = true
        require_corp_owned  = true
      }
    }
  }
}

resource "google_access_context_manager_service_perimeter" "ops" {
  count = var.org_scoped && var.enable_vpc_service_controls ? 1 : 0

  parent      = "accessPolicies/${google_access_context_manager_access_policy.org[0].name}"
  name        = "accessPolicies/${google_access_context_manager_access_policy.org[0].name}/servicePerimeters/compliance_ops"
  title       = "compliance_ops"
  description = "Perimeter around the security operations project holding audit evidence and keys (NIST 800-53 SC-7(11), AC-4). Mode: ${var.vpcsc_dry_run ? "dry-run" : "enforced"}."

  perimeter_type = "PERIMETER_TYPE_REGULAR"

  # Terraform requires the dry-run spec to be marked explicitly, otherwise the
  # API treats `spec` as a proposed copy of `status` and the distinction is
  # lost on the next apply.
  use_explicit_dry_run_spec = var.vpcsc_dry_run

  # Moderate: everything lives in `spec`, which is evaluated and logged but
  # never enforced.
  dynamic "spec" {
    for_each = var.vpcsc_dry_run ? [1] : []

    content {
      resources           = ["projects/${data.google_project.host.number}"]
      restricted_services = var.vpcsc_restricted_services
      access_levels       = [google_access_context_manager_access_level.corp[0].name]

      # SC-7(11). Without this, a compromised VM inside the perimeter can still
      # call any API Google offers; restricting the accessible service set
      # closes the "use a service that is not in restricted_services as a
      # relay" path.
      vpc_accessible_services {
        enable_restriction = true
        allowed_services   = var.vpcsc_restricted_services
      }
    }
  }

  # High: the same configuration in `status`, where it is enforced.
  dynamic "status" {
    for_each = var.vpcsc_dry_run ? [] : [1]

    content {
      resources           = ["projects/${data.google_project.host.number}"]
      restricted_services = var.vpcsc_restricted_services
      access_levels       = [google_access_context_manager_access_level.corp[0].name]

      vpc_accessible_services {
        enable_restriction = true
        allowed_services   = var.vpcsc_restricted_services
      }
    }
  }
}
