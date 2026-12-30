package supplyguard.gate_test

import data.supplyguard.gate

policy := {"mode": "enforced", "rules": {
	"required_scans": ["secrets"], "max_critical": 0, "max_high": 2, "max_secrets": 0,
	"max_iac_failures": 0, "disallowed_container_rules": ["IMG_ROOT_USER"], "require_sbom": true,
	"require_signature": true, "require_provenance": true, "review_accepted_risk": true,
}}

good := {
	"policy": policy,
	"scans": {"secrets": {"status": "succeeded"}},
	"counts": {}, "container_rules": [], "sbom_present": true, "accepted_count": 0,
	"signature": {"status": "verified"}, "provenance": {"status": "verified"},
}

with_input(patch) := r if {
	r := gate.result with input as object.union(good, patch)
}

test_clean_input_passes if {
	r := gate.result with input as good
	r.decision == "PASS"
	r.deployment_eligible
}

test_critical_fails if {
	r := with_input({"counts": {"vulnerability": {"CRITICAL": 1}}})
	r.decision == "FAIL"
}

test_high_within_threshold_passes if {
	r := with_input({"counts": {"vulnerability": {"HIGH": 2}}})
	r.decision == "PASS"
}

test_high_over_threshold_fails if {
	r := with_input({"counts": {"vulnerability": {"HIGH": 3}}})
	r.decision == "FAIL"
}

test_secret_fails if {
	r := with_input({"counts": {"secret": {"HIGH": 1}}})
	r.decision == "FAIL"
}

test_iac_fails if {
	r := with_input({"counts": {"iac": {"UNKNOWN": 1}}})
	r.decision == "FAIL"
}

test_root_container_fails if {
	r := with_input({"container_rules": ["IMG_ROOT_USER"]})
	r.decision == "FAIL"
}

test_missing_scan_fails if {
	r := gate.result with input as json.patch(good, [{"op": "replace", "path": "/scans", "value": {}}])
	r.decision == "FAIL"
}

test_missing_sbom_fails if {
	r := with_input({"sbom_present": false})
	r.decision == "FAIL"
}

test_bad_signature_fails if {
	r := with_input({"signature": {"status": "failed"}})
	r.decision == "FAIL"
}

test_unverified_provenance_fails if {
	r := with_input({"provenance": {"status": "unverified"}})
	r.decision == "FAIL"
}

test_advisory_never_passes_with_violation if {
	r := with_input({"sbom_present": false, "policy": {"mode": "advisory"}})
	r.decision == "REVIEW_REQUIRED"
	not r.blocking
	not r.deployment_eligible
}

test_accepted_risk_needs_review if {
	r := with_input({"accepted_count": 1})
	r.decision == "REVIEW_REQUIRED"
}

test_scan_of_another_commit_fails if {
	r := with_input({"commit": "bbbbbbb", "scans": {"secrets": {"status": "succeeded", "commit": "aaaaaaa"}}})
	r.decision == "FAIL"
}

test_scan_without_commit_fails_when_commit_given if {
	r := with_input({"commit": "bbbbbbb"})
	r.decision == "FAIL"
}

test_short_commit_matches_full if {
	r := with_input({"commit": "aaaaaaabbbb", "scans": {"secrets": {"status": "succeeded", "commit": "aaaaaaa"}}})
	r.decision == "PASS"
}

test_old_scan_fails_when_age_limited if {
	r := with_input({
		"policy": {"rules": {"max_scan_age_hours": 24}},
		"scans": {"secrets": {"status": "succeeded", "age_hours": 25}},
	})
	r.decision == "FAIL"
}

test_inline_suppression_needs_review if {
	r := with_input({"scans": {"secrets": {"status": "succeeded", "suppressed": 2}}})
	r.decision == "REVIEW_REQUIRED"
}
