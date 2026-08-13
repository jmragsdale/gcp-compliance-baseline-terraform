# Audit evidence storage policy.
#
# Runs against a Terraform plan in JSON form:
#   terraform plan -out plan.out && terraform show -json plan.out > plan.json
#   conftest test --all-namespaces plan.json
#
# These rules encode the properties of an audit evidence store that an assessor
# will actually check, which is a shorter list than the properties a bucket can
# have: can the evidence be deleted early, can it be read by the wrong people,
# and is there a record of who read it.
package compliance.storage

import rego.v1

# NIST 800-53 AU-11. One year is the FedRAMP Moderate floor; the High baseline
# raises it to seven, but a policy that hard-codes seven would fail every
# Moderate deployment, so the floor is what is enforced here.
min_retention_seconds := 31536000

buckets contains change if {
	some change in input.resource_changes
	change.type == "google_storage_bucket"
	not is_destroy(change)
}

is_destroy(change) if {
	change.change.actions == ["delete"]
}

audit_bucket(after) if {
	startswith(after.labels.purpose, "audit-")
}

# AU-9(2) protection of audit information. A bucket holding audit evidence with
# no retention policy can be emptied by anyone with objectAdmin.
deny contains msg if {
	some change in buckets
	after := change.change.after
	audit_bucket(after)
	count(object.get(after, "retention_policy", [])) == 0

	msg := sprintf(
		"%s: audit evidence bucket has no retention_policy (NIST 800-53 AU-9(2), AU-11)",
		[change.address],
	)
}

deny contains msg if {
	some change in buckets
	after := change.change.after
	audit_bucket(after)
	some policy in object.get(after, "retention_policy", [])
	policy.retention_period < min_retention_seconds

	msg := sprintf(
		"%s: retention_period %d is below the FedRAMP Moderate floor of %d seconds (NIST 800-53 AU-11)",
		[change.address, policy.retention_period, min_retention_seconds],
	)
}

# AU-9. force_destroy lets `terraform destroy` remove audit evidence, which
# defeats the retention policy sitting next to it.
deny contains msg if {
	some change in buckets
	after := change.change.after
	audit_bucket(after)
	after.force_destroy == true

	msg := sprintf(
		"%s: force_destroy is true on an audit evidence bucket (NIST 800-53 AU-9)",
		[change.address],
	)
}

# AC-3 and CIS GCP v3.0 5.2. Legacy ACLs are evaluated independently of IAM.
deny contains msg if {
	some change in buckets
	after := change.change.after
	after.uniform_bucket_level_access == false

	msg := sprintf(
		"%s: uniform_bucket_level_access is disabled, leaving legacy ACLs live (CIS GCP v3.0 5.2, NIST 800-53 AC-3)",
		[change.address],
	)
}

# AC-22 and CIS GCP v3.0 5.1.
deny contains msg if {
	some change in buckets
	after := change.change.after
	after.public_access_prevention != "enforced"

	msg := sprintf(
		"%s: public_access_prevention is %q, expected \"enforced\" (CIS GCP v3.0 5.1, NIST 800-53 AC-22)",
		[change.address, after.public_access_prevention],
	)
}

# AU-9. Reads of the evidence are themselves an auditable event.
warn contains msg if {
	some change in buckets
	after := change.change.after
	audit_bucket(after)
	count(object.get(after, "logging", [])) == 0

	msg := sprintf(
		"%s: audit evidence bucket has no access logging configured (NIST 800-53 AU-9)",
		[change.address],
	)
}
