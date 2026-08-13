# Cryptographic key management policy.
#
# Runs against a Terraform plan in JSON form. See policies/storage.rego for the
# invocation.
#
# The rules here exist because CMEK is routinely treated as a checkbox. A key
# that never rotates, or a key that protects regulated data from software
# rather than an HSM, satisfies "customer-managed encryption" and fails SC-12
# and SC-13 respectively.
package compliance.encryption

import rego.v1

# CIS GCP Foundations v3.0 control 1.10 and NIST 800-53 SC-12(1).
max_rotation_seconds := 7776000

# FedRAMP High: 30 days.
high_max_rotation_seconds := 2592000

crypto_keys contains change if {
	some change in input.resource_changes
	change.type == "google_kms_crypto_key"
	change.change.actions != ["delete"]
}

seconds(value) := n if {
	endswith(value, "s")
	n := to_number(trim_suffix(value, "s"))
}

high_baseline(after) if {
	after.labels["compliance-baseline"] == "high"
}

# SC-12(1). No rotation period at all is the most common failure: the key is
# customer-managed, and is also the same key it was three years ago.
deny contains msg if {
	some change in crypto_keys
	after := change.change.after
	not after.rotation_period

	msg := sprintf(
		"%s: crypto key has no rotation_period (CIS GCP v3.0 1.10, NIST 800-53 SC-12(1))",
		[change.address],
	)
}

deny contains msg if {
	some change in crypto_keys
	after := change.change.after
	seconds(after.rotation_period) > max_rotation_seconds

	msg := sprintf(
		"%s: rotation_period %s exceeds the 90 day ceiling (CIS GCP v3.0 1.10)",
		[change.address, after.rotation_period],
	)
}

# The High baseline tightens rotation to 30 days. Enforced separately so a
# Moderate deployment is not failed by a High rule.
deny contains msg if {
	some change in crypto_keys
	after := change.change.after
	high_baseline(after)
	seconds(after.rotation_period) > high_max_rotation_seconds

	msg := sprintf(
		"%s: rotation_period %s exceeds the 30 day ceiling required at the FedRAMP High baseline (NIST 800-53 SC-12(1))",
		[change.address, after.rotation_period],
	)
}

# SC-13. At High, key material must not exist outside a FIPS 140-2 Level 3
# boundary. SOFTWARE protection level means Google's software keystore.
deny contains msg if {
	some change in crypto_keys
	after := change.change.after
	high_baseline(after)
	some template in object.get(after, "version_template", [])
	template.protection_level != "HSM"

	msg := sprintf(
		"%s: protection_level %q at the High baseline, expected \"HSM\" (NIST 800-53 SC-13)",
		[change.address, template.protection_level],
	)
}

# SC-28(1). A BigQuery dataset holding audit evidence or SCC findings inherits
# Google-managed encryption unless told otherwise, which removes the ability to
# revoke access cryptographically.
deny contains msg if {
	some change in input.resource_changes
	change.type == "google_bigquery_dataset"
	change.change.actions != ["delete"]
	after := change.change.after
	startswith(object.get(after, ["labels", "purpose"], ""), "audit-")
	count(object.get(after, "default_encryption_configuration", [])) == 0

	msg := sprintf(
		"%s: audit evidence dataset has no default_encryption_configuration (NIST 800-53 SC-28(1))",
		[change.address],
	)
}

# SA-9(5). Findings and audit records name resources, principals and the
# substance of misconfigurations; they must not be persisted outside the
# authorization boundary.
deny contains msg if {
	some change in input.resource_changes
	change.type == "google_pubsub_topic"
	change.change.actions != ["delete"]
	after := change.change.after
	count(object.get(after, "message_storage_policy", [])) == 0

	msg := sprintf(
		"%s: Pub/Sub topic has no message_storage_policy, so messages may persist outside the boundary (NIST 800-53 SA-9(5))",
		[change.address],
	)
}
