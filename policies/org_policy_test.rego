package compliance.orgpolicy

import rego.v1

org := "organizations/123456789012"

policy_change(constraint, rule) := {
	"address": sprintf("module.org_policy.google_org_policy_policy.%s", [replace(constraint, ".", "_")]),
	"type": "google_org_policy_policy",
	"change": {
		"actions": ["create"],
		"after": {
			"name": sprintf("%s/policies/%s", [org, constraint]),
			"parent": org,
			"spec": [{"rules": [rule]}],
		},
	},
}

enforced := {"enforce": "TRUE"}

plan_from(constraints) := {"resource_changes": [policy_change(constraint, enforced) |
	some constraint in constraints
]}

full_plan := plan_from(required_constraints)

test_full_required_constraint_set_passes if {
	count(deny) == 0 with input as full_plan
}

test_missing_constraint_is_denied if {
	partial := plan_from(required_constraints - {"compute.requireOsLogin"})

	count(deny) == 1 with input as partial
}

test_every_missing_constraint_is_reported_individually if {
	partial := plan_from(required_constraints - {"compute.requireOsLogin", "sql.restrictPublicIp"})

	count(deny) == 2 with input as partial
}

test_empty_plan_denies_every_required_constraint if {
	count(deny) == count(required_constraints) with input as {"resource_changes": []}
}

test_allow_all_is_denied if {
	weakened := {"resource_changes": array.concat(
		full_plan.resource_changes,
		[policy_change("run.allowedIngress", {"allow_all": "TRUE"})],
	)}

	count(deny) == 1 with input as weakened
}

test_explicit_non_enforcement_is_denied if {
	weakened := {"resource_changes": array.concat(
		plan_from(required_constraints - {"compute.requireOsLogin"}).resource_changes,
		[policy_change("compute.requireOsLogin", {"enforce": "FALSE"})],
	)}

	# The constraint is present, so the coverage rule is satisfied; the
	# direction-of-travel rule catches it instead.
	count(deny) == 1 with input as weakened
}

test_resource_locations_allowing_nothing_is_denied if {
	weakened := {"resource_changes": array.concat(
		plan_from(required_constraints - {"gcp.resourceLocations"}).resource_changes,
		[policy_change("gcp.resourceLocations", {"values": [{"allowed_values": []}]})],
	)}

	count(deny) == 1 with input as weakened
}

test_resource_locations_with_values_passes if {
	fine := {"resource_changes": array.concat(
		plan_from(required_constraints - {"gcp.resourceLocations"}).resource_changes,
		[policy_change("gcp.resourceLocations", {"values": [{"allowed_values": ["in:us-locations"]}]})],
	)}

	count(deny) == 0 with input as fine
}

test_empty_domain_allowlist_warns_without_denying if {
	strict := {"resource_changes": array.concat(
		plan_from(required_constraints - {"iam.allowedPolicyMemberDomains"}).resource_changes,
		[policy_change("iam.allowedPolicyMemberDomains", {"values": [{"allowed_values": []}]})],
	)}

	count(warn) == 1 with input as strict
	count(deny) == 0 with input as strict
}
