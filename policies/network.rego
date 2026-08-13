# Network boundary policy.
#
# Runs against a Terraform plan in JSON form. See policies/storage.rego for the
# invocation.
#
# GCP's implied firewall rules are deny-ingress and *allow-egress*. Half of the
# rules below exist because that default surprises people, and exfiltration is
# an egress problem.
package compliance.network

import rego.v1

any_ipv4 := "0.0.0.0/0"

firewalls contains change if {
	some change in input.resource_changes
	change.type == "google_compute_firewall"
	change.change.actions != ["delete"]
}

allows(after) if {
	count(object.get(after, "allow", [])) > 0
}

# SC-7(5) deny-all, permit-by-exception. An allow rule sourced from the whole
# internet is the boundary not existing.
deny contains msg if {
	some change in firewalls
	after := change.change.after
	object.get(after, "direction", "INGRESS") == "INGRESS"
	allows(after)
	any_ipv4 in object.get(after, "source_ranges", [])

	msg := sprintf(
		"%s: ingress allow rule sourced from %s (CIS GCP v3.0 3.6/3.7, NIST 800-53 SC-7(5))",
		[change.address, any_ipv4],
	)
}

# AC-4 information flow enforcement. Unrestricted egress is how data leaves.
deny contains msg if {
	some change in firewalls
	after := change.change.after
	object.get(after, "direction", "INGRESS") == "EGRESS"
	allows(after)
	any_ipv4 in object.get(after, "destination_ranges", [])

	msg := sprintf(
		"%s: egress allow rule to %s permits unrestricted outbound traffic (NIST 800-53 AC-4, SC-7(5))",
		[change.address, any_ipv4],
	)
}

# AU-12. A rule with no logging tells you nothing about what it matched, which
# is most of the value of having written it.
deny contains msg if {
	some change in firewalls
	after := change.change.after
	count(object.get(after, "log_config", [])) == 0

	msg := sprintf(
		"%s: firewall rule has no log_config (NIST 800-53 AU-12, SI-4)",
		[change.address],
	)
}

subnetworks contains change if {
	some change in input.resource_changes
	change.type == "google_compute_subnetwork"
	change.change.actions != ["delete"]
}

# CIS GCP v3.0 3.8 and NIST 800-53 AU-2. Flow logs are the only record of
# east-west traffic.
deny contains msg if {
	some change in subnetworks
	after := change.change.after
	count(object.get(after, "log_config", [])) == 0

	msg := sprintf(
		"%s: subnetwork has VPC flow logs disabled (CIS GCP v3.0 3.8, NIST 800-53 AU-2)",
		[change.address],
	)
}

# SC-7(4). Without Private Google Access, denying external IPs strands every
# instance, and the fix someone reaches for is re-enabling external IPs.
deny contains msg if {
	some change in subnetworks
	after := change.change.after
	after.private_ip_google_access == false

	msg := sprintf(
		"%s: private_ip_google_access is disabled, which makes the no-external-IP constraint unworkable (NIST 800-53 SC-7(4))",
		[change.address],
	)
}

# SA-9(5) and SC-7. auto_create_subnetworks produces a subnet in every region,
# including ones outside the authorization boundary.
deny contains msg if {
	some change in input.resource_changes
	change.type == "google_compute_network"
	change.change.actions != ["delete"]
	change.change.after.auto_create_subnetworks == true

	msg := sprintf(
		"%s: auto_create_subnetworks creates subnets in every region, outside the data residency boundary (NIST 800-53 SA-9(5), SC-7)",
		[change.address],
	)
}

# SC-7(11). A perimeter with an empty restricted service list is a perimeter
# that restricts nothing while appearing on every architecture diagram.
deny contains msg if {
	some change in input.resource_changes
	change.type == "google_access_context_manager_service_perimeter"
	change.change.actions != ["delete"]
	after := change.change.after
	count(perimeter_restricted_services(after)) == 0

	msg := sprintf(
		"%s: service perimeter restricts no services (NIST 800-53 SC-7(11))",
		[change.address],
	)
}

# Collected across both blocks because a perimeter is configured in `status`
# when enforced and in `spec` when in dry-run, and exactly one of them is
# populated at a time.
perimeter_restricted_services(after) := services if {
	blocks := array.concat(
		object.get(after, "status", []),
		object.get(after, "spec", []),
	)

	services := [service |
		some block in blocks
		some service in object.get(block, "restricted_services", [])
	]
}

# CIS GCP v3.0 2.12 / SI-4. Advisory rather than blocking: a plan that creates
# a VPC but no DNS policy is incomplete, not wrong.
warn contains msg if {
	some change in input.resource_changes
	change.type == "google_dns_policy"
	change.change.actions != ["delete"]
	change.change.after.enable_logging == false

	msg := sprintf(
		"%s: DNS policy exists but query logging is disabled (CIS GCP v3.0 2.12, NIST 800-53 SI-4)",
		[change.address],
	)
}
