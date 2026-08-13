# Organization policy coverage and direction-of-travel policy.
#
# Runs against a Terraform plan in JSON form. See policies/storage.rego for the
# invocation.
#
# Two distinct failure modes are covered here, and they are not the same thing:
#
#   1. a required constraint is simply absent from the plan
#   2. a constraint is present but written so that it permits everything
#
# The second is more dangerous, because it looks like coverage in every
# dashboard and every README table. `allow_all = "TRUE"` or `enforce = "FALSE"`
# on an inherited constraint is how a folder quietly opts out of the baseline.
package compliance.orgpolicy

import rego.v1

# The constraints this baseline treats as non-negotiable. Deliberately shorter
# than the full set the Terraform enforces: this is the floor, not the ceiling,
# so a deployment that drops an optional constraint fails review rather than
# CI, while dropping one of these fails the build.
required_constraints := {
	"iam.allowedPolicyMemberDomains",
	"iam.disableServiceAccountKeyCreation",
	"iam.automaticIamGrantsForDefaultServiceAccounts",
	"compute.requireOsLogin",
	"compute.vmExternalIpAccess",
	"compute.requireShieldedVm",
	"compute.skipDefaultNetworkCreation",
	"storage.uniformBucketLevelAccess",
	"storage.publicAccessPrevention",
	"sql.restrictPublicIp",
	"gcp.resourceLocations",
	"gcp.restrictNonCmekServices",
}

policies contains change if {
	some change in input.resource_changes
	change.type == "google_org_policy_policy"
	change.change.actions != ["delete"]
}

# "organizations/123/policies/compute.requireOsLogin" -> "compute.requireOsLogin"
constraint_of(name) := parts[count(parts) - 1] if {
	parts := split(name, "/policies/")
}

planned_constraints contains constraint if {
	some change in policies
	constraint := constraint_of(change.change.after.name)
}

# CM-2 baseline configuration. A missing constraint is a control claimed in
# CONTROLS.md and absent from the estate.
deny contains msg if {
	some constraint in required_constraints
	not constraint in planned_constraints

	msg := sprintf(
		"required org policy constraint %q is not present in the plan (NIST 800-53 CM-2, CM-6)",
		[constraint],
	)
}

rules(after) := rule_list if {
	some spec in object.get(after, "spec", [])
	rule_list := object.get(spec, "rules", [])
}

# CM-6. allow_all on a list constraint means the constraint exists and permits
# every value, which is indistinguishable from not having it.
deny contains msg if {
	some change in policies
	after := change.change.after
	some rule in rules(after)
	rule.allow_all == "TRUE"

	msg := sprintf(
		"%s: constraint %q is set to allow_all, which permits every value (NIST 800-53 CM-6)",
		[change.address, constraint_of(after.name)],
	)
}

# CM-6 / CM-3. enforce = FALSE on a boolean constraint is an explicit opt-out
# of an inherited guardrail.
deny contains msg if {
	some change in policies
	after := change.change.after
	some rule in rules(after)
	rule.enforce == "FALSE"

	msg := sprintf(
		"%s: constraint %q is explicitly not enforced (NIST 800-53 CM-3, CM-6)",
		[change.address, constraint_of(after.name)],
	)
}

# SA-9(5). A location constraint that permits every location satisfies the
# presence check above while providing no data residency guarantee at all.
deny contains msg if {
	some change in policies
	after := change.change.after
	constraint_of(after.name) == "gcp.resourceLocations"
	some rule in rules(after)
	some values in object.get(rule, "values", [])
	count(object.get(values, "allowed_values", [])) == 0

	msg := sprintf(
		"%s: gcp.resourceLocations allows an empty value set, providing no residency guarantee (NIST 800-53 SA-9(5))",
		[change.address],
	)
}

# AC-3. Domain-restricted sharing with an empty allow list blocks all external
# principals, which is strict rather than broken -- worth surfacing so the
# operator knows it was deliberate.
warn contains msg if {
	some change in policies
	after := change.change.after
	constraint_of(after.name) == "iam.allowedPolicyMemberDomains"
	some rule in rules(after)
	some values in object.get(rule, "values", [])
	count(object.get(values, "allowed_values", [])) == 0

	msg := sprintf(
		"%s: domain restricted sharing permits no customer IDs at all. This is maximally strict and will block every external principal -- confirm it is intended (NIST 800-53 AC-3)",
		[change.address],
	)
}
