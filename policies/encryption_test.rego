package compliance.encryption

import rego.v1

moderate_key := {"resource_changes": [{
	"address": "module.encryption.google_kms_crypto_key.domain[\"audit\"]",
	"type": "google_kms_crypto_key",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "cmek-audit",
			"rotation_period": "7776000s",
			"labels": {"compliance-baseline": "moderate", "data-domain": "audit"},
			"version_template": [{
				"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION",
				"protection_level": "SOFTWARE",
			}],
		},
	},
}]}

high_key := {"resource_changes": [{
	"address": "module.encryption.google_kms_crypto_key.domain[\"audit\"]",
	"type": "google_kms_crypto_key",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "cmek-audit",
			"rotation_period": "2592000s",
			"labels": {"compliance-baseline": "high", "data-domain": "audit"},
			"version_template": [{
				"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION",
				"protection_level": "HSM",
			}],
		},
	},
}]}

test_moderate_key_at_90_days_passes if {
	count(deny) == 0 with input as moderate_key
}

test_high_key_at_30_days_with_hsm_passes if {
	count(deny) == 0 with input as high_key
}

test_missing_rotation_period_is_denied if {
	bad := json.patch(moderate_key, [{
		"op": "remove",
		"path": "/resource_changes/0/change/after/rotation_period",
	}])

	count(deny) == 1 with input as bad
}

test_rotation_beyond_90_days_is_denied if {
	bad := json.patch(moderate_key, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/rotation_period",
		"value": "15552000s",
	}])

	count(deny) == 1 with input as bad
}

# A 90 day key is fine at Moderate and a finding at High. Same resource, two
# different answers depending on the baseline label -- which is the whole point
# of driving the baseline from a variable.
test_high_baseline_rejects_90_day_rotation if {
	bad := json.patch(high_key, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/rotation_period",
		"value": "7776000s",
	}])

	count(deny) == 1 with input as bad
}

test_high_baseline_rejects_software_protection if {
	bad := json.patch(high_key, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/version_template/0/protection_level",
		"value": "SOFTWARE",
	}])

	count(deny) == 1 with input as bad
}

test_moderate_baseline_permits_software_protection if {
	count(deny) == 0 with input as moderate_key
}

audit_dataset := {"resource_changes": [{
	"address": "module.logging.google_bigquery_dataset.evidence[0]",
	"type": "google_bigquery_dataset",
	"change": {
		"actions": ["create"],
		"after": {
			"dataset_id": "audit_evidence",
			"labels": {"purpose": "audit-evidence"},
			"default_encryption_configuration": [{"kms_key_name": "projects/p/locations/l/keyRings/r/cryptoKeys/k"}],
		},
	},
}]}

test_audit_dataset_with_cmek_passes if {
	count(deny) == 0 with input as audit_dataset
}

test_audit_dataset_without_cmek_is_denied if {
	bad := json.patch(audit_dataset, [{
		"op": "remove",
		"path": "/resource_changes/0/change/after/default_encryption_configuration",
	}])

	count(deny) == 1 with input as bad
}

findings_topic := {"resource_changes": [{
	"address": "module.scc.google_pubsub_topic.findings",
	"type": "google_pubsub_topic",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "scc-findings",
			"message_storage_policy": [{"allowed_persistence_regions": ["us-central1"]}],
		},
	},
}]}

test_topic_with_residency_policy_passes if {
	count(deny) == 0 with input as findings_topic
}

test_topic_without_residency_policy_is_denied if {
	bad := json.patch(findings_topic, [{
		"op": "remove",
		"path": "/resource_changes/0/change/after/message_storage_policy",
	}])

	count(deny) == 1 with input as bad
}
