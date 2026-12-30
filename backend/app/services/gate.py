"""Builds the gate input and asks OPA for the decision. Fails closed."""

import json
from collections import Counter

from pydantic import BaseModel, ConfigDict, Field

from ..config import get_settings
from ..scanners import runner

SCAN_KINDS = ("dependencies", "secrets", "iac", "image", "sbom")


class PolicyRules(BaseModel):
    model_config = ConfigDict(extra="forbid")
    required_scans: list[str] = Field(default=["dependencies", "secrets", "iac", "sbom"])
    max_critical: int = Field(0, ge=0)
    max_high: int = Field(5, ge=0)
    max_secrets: int = Field(0, ge=0)
    max_iac_failures: int = Field(0, ge=0)
    disallowed_container_rules: list[str] = Field(default=["IMG_ROOT_USER", "IMG_SECRET_ENV"])
    require_sbom: bool = True
    require_signature: bool = True
    require_provenance: bool = True
    review_accepted_risk: bool = True
    trusted_builders: list[str] = Field(default_factory=list)
    max_scan_age_hours: int = Field(0, ge=0)  # 0 disables the age limit


DEFAULT_POLICY = {"mode": "enforced", "rules": PolicyRules().model_dump()}


def build_input(
    *,
    policy: dict,
    scans: dict,
    findings: list[dict],
    sbom_present: bool,
    signature: str = "missing",
    provenance: str = "missing",
    commit: str | None = None,
) -> dict:
    """`findings` are unresolved ones: {category, severity, rule_id, accepted}."""
    counts: dict[str, Counter] = {}
    for item in findings:
        if not item.get("accepted"):
            counts.setdefault(item["category"], Counter())[item["severity"]] += 1
    return {
        "policy": policy,
        "scans": scans,
        "commit": commit or "",
        "counts": {k: dict(v) for k, v in counts.items()},
        "container_rules": sorted(
            {f["rule_id"] for f in findings if f["category"] == "container" and not f.get("accepted")}
        ),
        "accepted_count": sum(1 for f in findings if f.get("accepted")),
        "sbom_present": sbom_present,
        "signature": {"status": signature},
        "provenance": {"status": provenance},
    }


def evaluate(gate_input: dict) -> dict:
    try:
        out = runner.run(
            "opa",
            [
                "eval",
                "--format",
                "json",
                "--stdin-input",
                "--data",
                str(get_settings().policy_dir / "gate.rego"),
                "data.supplyguard.gate.result",
            ],
            stdin=json.dumps(gate_input),
            timeout=60,
        ).stdout
        return json.loads(out)["result"][0]["expressions"][0]["value"]
    except (runner.ToolError, KeyError, IndexError, json.JSONDecodeError) as exc:
        enforced = gate_input["policy"].get("mode") == "enforced"
        return {
            "decision": "REVIEW_REQUIRED",
            "blocking": enforced,
            "deployment_eligible": False,
            "violations": [],
            "reviews": [{"rule": "policy_engine", "message": f"Policy could not be evaluated: {exc}"}],
        }
