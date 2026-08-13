package compliance.storage

import rego.v1

compliant_bucket := {"resource_changes": [{
	"address": "module.logging.google_storage_bucket.evidence",
	"type": "google_storage_bucket",
	"change": {
		"actions": ["create"],
		"after": {
			"name": "audit-evidence-abc123",
			"labels": {"purpose": "audit-evidence"},
			"uniform_bucket_level_access": true,
			"public_access_prevention": "enforced",
			"force_destroy": false,
			"retention_policy": [{"retention_period": 31536000, "is_locked": true}],
			"logging": [{"log_bucket": "audit-access-logs-abc123"}],
		},
	},
}]}

test_compliant_bucket_produces_no_denials if {
	count(deny) == 0 with input as compliant_bucket
}

test_compliant_bucket_produces_no_warnings if {
	count(warn) == 0 with input as compliant_bucket
}

test_missing_retention_policy_is_denied if {
	bad := json.patch(compliant_bucket, [{
		"op": "remove",
		"path": "/resource_changes/0/change/after/retention_policy",
	}])

	count(deny) == 1 with input as bad
}

test_short_retention_is_denied if {
	bad := json.patch(compliant_bucket, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/retention_policy/0/retention_period",
		"value": 2592000,
	}])

	count(deny) == 1 with input as bad
}

test_force_destroy_is_denied if {
	bad := json.patch(compliant_bucket, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/force_destroy",
		"value": true,
	}])

	count(deny) == 1 with input as bad
}

test_legacy_acls_are_denied if {
	bad := json.patch(compliant_bucket, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/uniform_bucket_level_access",
		"value": false,
	}])

	count(deny) == 1 with input as bad
}

test_public_access_not_enforced_is_denied if {
	bad := json.patch(compliant_bucket, [{
		"op": "replace",
		"path": "/resource_changes/0/change/after/public_access_prevention",
		"value": "inherited",
	}])

	count(deny) == 1 with input as bad
}

test_missing_access_logging_warns_but_does_not_deny if {
	bad := json.patch(compliant_bucket, [{
		"op": "remove",
		"path": "/resource_changes/0/change/after/logging",
	}])

	count(warn) == 1 with input as bad
	count(deny) == 0 with input as bad
}

# A non-audit bucket is held to the org-wide rules but not the retention ones.
test_non_audit_bucket_is_not_required_to_have_retention if {
	other := json.patch(compliant_bucket, [
		{
			"op": "replace",
			"path": "/resource_changes/0/change/after/labels/purpose",
			"value": "application-data",
		},
		{"op": "remove", "path": "/resource_changes/0/change/after/retention_policy"},
	])

	count(deny) == 0 with input as other
}

# A plan that deletes a bucket should not be evaluated as if it were creating a
# non-compliant one.
test_destroy_plan_is_ignored if {
	destroy := json.patch(compliant_bucket, [
		{
			"op": "replace",
			"path": "/resource_changes/0/change/actions",
			"value": ["delete"],
		},
		{
			"op": "replace",
			"path": "/resource_changes/0/change/after/public_access_prevention",
			"value": "inherited",
		},
	])

	count(deny) == 0 with input as destroy
}
