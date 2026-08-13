package compliance.network

import rego.v1

iap_rule := {"resource_changes": [{
	"address": "module.network.google_compute_firewall.allow_iap_admin",
	"type": "google_compute_firewall",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "baseline-allow-iap-admin",
			"direction": "INGRESS",
			"priority": 1000,
			"source_ranges": ["35.235.240.0/20"],
			"allow": [{"protocol": "tcp", "ports": ["22", "3389"]}],
			"log_config": [{"metadata": "INCLUDE_ALL_METADATA"}],
		},
	},
}]}

test_iap_sourced_ssh_is_allowed if {
	count(deny) == 0 with input as iap_rule
}

test_ssh_from_anywhere_is_denied if {
	bad := json.patch(iap_rule, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/source_ranges",
		"value": ["0.0.0.0/0"],
	}])

	count(deny) == 1 with input as bad
}

test_firewall_without_logging_is_denied if {
	bad := json.patch(iap_rule, [{
		"op": "remove",
		"path": "/resource_changes/0/change/after/log_config",
	}])

	count(deny) == 1 with input as bad
}

# The default-deny rule is sourced from 0.0.0.0/0 on purpose. A policy that
# cannot tell deny-all from allow-all is worse than no policy.
deny_all_ingress := {"resource_changes": [{
	"address": "module.network.google_compute_firewall.deny_all_ingress",
	"type": "google_compute_firewall",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "baseline-deny-all-ingress",
			"direction": "INGRESS",
			"priority": 65534,
			"source_ranges": ["0.0.0.0/0"],
			"deny": [{"protocol": "all"}],
			"log_config": [{"metadata": "INCLUDE_ALL_METADATA"}],
		},
	},
}]}

test_default_deny_ingress_from_anywhere_is_not_a_finding if {
	count(deny) == 0 with input as deny_all_ingress
}

open_egress := {"resource_changes": [{
	"address": "module.network.google_compute_firewall.allow_egress_all",
	"type": "google_compute_firewall",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "baseline-allow-egress-all",
			"direction": "EGRESS",
			"priority": 1000,
			"destination_ranges": ["0.0.0.0/0"],
			"allow": [{"protocol": "all"}],
			"log_config": [{"metadata": "INCLUDE_ALL_METADATA"}],
		},
	},
}]}

test_unrestricted_egress_is_denied if {
	count(deny) == 1 with input as open_egress
}

test_restricted_api_egress_is_allowed if {
	scoped := json.patch(open_egress, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/destination_ranges",
		"value": ["199.36.153.4/30"],
	}])

	count(deny) == 0 with input as scoped
}

subnet := {"resource_changes": [{
	"address": "module.network.google_compute_subnetwork.baseline",
	"type": "google_compute_subnetwork",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "compliance-baseline-us-central1",
			"private_ip_google_access": true,
			"log_config": [{"flow_sampling": 0.5, "metadata": "INCLUDE_ALL_METADATA"}],
		},
	},
}]}

test_hardened_subnet_passes if {
	count(deny) == 0 with input as subnet
}

test_subnet_without_flow_logs_is_denied if {
	bad := json.patch(subnet, [{
		"op": "remove",
		"path": "/resource_changes/0/change/after/log_config",
	}])

	count(deny) == 1 with input as bad
}

test_subnet_without_private_google_access_is_denied if {
	bad := json.patch(subnet, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/private_ip_google_access",
		"value": false,
	}])

	count(deny) == 1 with input as bad
}

test_auto_subnet_network_is_denied if {
	network := {"resource_changes": [{
		"address": "module.network.google_compute_network.baseline",
		"type": "google_compute_network",
		"change": {
			"actions": ["create"],
			"after": {"name": "compliance-baseline", "auto_create_subnetworks": true},
		},
	}]}

	count(deny) == 1 with input as network
}

dry_run_perimeter := {"resource_changes": [{
	"address": "module.network.google_access_context_manager_service_perimeter.ops[0]",
	"type": "google_access_context_manager_service_perimeter",
	"change": {
		"actions": ["create"],
		"after": {
			"title": "compliance_ops",
			"use_explicit_dry_run_spec": true,
			"spec": [{"restricted_services": ["storage.googleapis.com", "bigquery.googleapis.com"]}],
			"status": [],
		},
	},
}]}

test_dry_run_perimeter_with_restricted_services_passes if {
	count(deny) == 0 with input as dry_run_perimeter
}

test_perimeter_restricting_nothing_is_denied if {
	bad := json.patch(dry_run_perimeter, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/spec/0/restricted_services",
		"value": [],
	}])

	count(deny) == 1 with input as bad
}

test_dns_policy_without_logging_warns if {
	policy := {"resource_changes": [{
		"address": "module.network.google_dns_policy.logging",
		"type": "google_dns_policy",
		"change": {
			"actions": ["create"],
			"after": {"name": "baseline-dns-logging", "enable_logging": false},
		},
	}]}

	count(warn) == 1 with input as policy
	count(deny) == 0 with input as policy
}
