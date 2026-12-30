# SupplyGuard security gate. Single source of truth for the server and the CI CLI.
package supplyguard.gate

# Vulnerability counts from several sources are already deduplicated by the caller.
rules := input.policy.rules

violation contains v if {
	some kind in rules.required_scans
	not completed(kind)
	v := {"rule": "required_scan", "message": sprintf("Required %s scan has not completed successfully (status: %s).", [kind, scan_status(kind)])}
}

violation contains v if {
	count_of("vulnerability", "CRITICAL") > rules.max_critical
	v := {"rule": "critical_vulnerabilities", "message": sprintf("%d critical vulnerabilities; the limit is %d.", [count_of("vulnerability", "CRITICAL"), rules.max_critical])}
}

violation contains v if {
	count_of("vulnerability", "HIGH") > rules.max_high
	v := {"rule": "high_vulnerabilities", "message": sprintf("%d high vulnerabilities; the limit is %d.", [count_of("vulnerability", "HIGH"), rules.max_high])}
}

violation contains v if {
	n := total("secret")
	n > rules.max_secrets
	v := {"rule": "exposed_secrets", "message": sprintf("%d unresolved secret findings; the limit is %d.", [n, rules.max_secrets])}
}

# Open-source Checkov reports no severity, so infrastructure checks are counted.
violation contains v if {
	n := total("iac")
	n > rules.max_iac_failures
	v := {"rule": "infrastructure_security", "message": sprintf("%d failed infrastructure checks; the limit is %d.", [n, rules.max_iac_failures])}
}

violation contains v if {
	some item in input.container_rules
	item in rules.disallowed_container_rules
	v := {"rule": "container_configuration", "message": sprintf("Disallowed container configuration: %s.", [item])}
}

violation contains v if {
	rules.require_sbom
	not input.sbom_present
	v := {"rule": "sbom_required", "message": "No SBOM exists for this project or artifact."}
}

violation contains v if {
	rules.require_signature
	input.signature.status != "verified"
	v := {"rule": "artifact_signature", "message": sprintf("A verified signature from a trusted signer is required (status: %s).", [input.signature.status])}
}

violation contains v if {
	rules.require_provenance
	input.provenance.status != "verified"
	v := {"rule": "provenance", "message": sprintf("Verified provenance is required (status: %s).", [input.provenance.status])}
}

# Results must describe the commit being released, not an earlier one.
violation contains v if {
	object.get(input, "commit", "") != ""
	some kind in rules.required_scans
	completed(kind)
	not for_commit(object.get(input.scans[kind], "commit", null))
	v := {"rule": "stale_scan", "message": sprintf("The latest %s scan is not for commit %s.", [kind, input.commit])}
}

violation contains v if {
	limit := object.get(rules, "max_scan_age_hours", 0)
	limit > 0
	some kind in rules.required_scans
	completed(kind)
	age := object.get(input.scans[kind], "age_hours", 0)
	age > limit
	v := {"rule": "stale_scan", "message": sprintf("The latest %s scan is %d hours old; the limit is %d.", [kind, age, limit])}
}

# Conditions that need a person but do not break a mandatory rule.
review contains r if {
	n := count_of("vulnerability", "UNKNOWN")
	n > 0
	r := {"rule": "unknown_severity", "message": sprintf("%d vulnerabilities have no severity rating.", [n])}
}

review contains r if {
	some kind, scan in input.scans
	count(object.get(scan, "engines_failed", [])) > 0
	r := {"rule": "partial_scan", "message": sprintf("The %s scan completed with only part of its engines: %s failed.", [kind, concat(", ", scan.engines_failed)])}
}

review contains r if {
	some kind, scan in input.scans
	object.get(scan, "suppressed", 0) > 0
	r := {"rule": "suppressed_checks", "message": sprintf("%d %s checks were switched off by comments in the scanned code.", [scan.suppressed, kind])}
}

review contains r if {
	input.accepted_count > 0
	r := {"rule": "accepted_risk", "message": sprintf("%d findings are excluded by time-limited risk acceptance.", [input.accepted_count])}
	rules.review_accepted_risk
}

completed(kind) if input.scans[kind].status == "succeeded"

# Short and full forms of one commit id match; anything under 7 characters never does.
for_commit(value) if {
	is_string(value)
	count(value) >= 7
	startswith(value, input.commit)
}

for_commit(value) if {
	is_string(value)
	count(value) >= 7
	startswith(input.commit, value)
}

scan_status(kind) := object.get(object.get(input.scans, kind, {}), "status", "never run")

count_of(category, severity) := object.get(object.get(input.counts, category, {}), severity, 0)

total(category) := sum([n | some n in object.get(input.counts, category, {})])

enforced if input.policy.mode == "enforced"

default decision := "REVIEW_REQUIRED"

decision := "PASS" if {
	count(violation) == 0
	count(review) == 0
}

decision := "FAIL" if {
	enforced
	count(violation) > 0
}

# Advisory mode reports violations as REVIEW_REQUIRED, never PASS, and does not block.
default blocking := false

blocking if decision == "FAIL"

default deployment_eligible := false

deployment_eligible if decision == "PASS"

result := {
	"decision": decision,
	"blocking": blocking,
	"deployment_eligible": deployment_eligible,
	"violations": sort([v | some v in violation]),
	"reviews": sort([r | some r in review]),
}
