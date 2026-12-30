"""Command line: create users, run a worker, and evaluate the gate from CI report files."""

import argparse
import getpass
import json
import os
import sys
import threading
from pathlib import Path

from .config import get_settings
from .scanners import parsers
from .scanners.findings import merge
from .scanners.image import config_findings, inspect
from .services import gate

KIND_BY_FILE = {
    "dependencies-trivy.json": ("dependencies", "trivy"),
    "dependencies-grype.json": ("dependencies", "grype"),
    "image-trivy.json": ("image", "trivy"),
    "image-grype.json": ("image", "grype"),
    "secrets-gitleaks.json": ("secrets", "gitleaks"),
    "iac-checkov.json": ("iac", "checkov"),
    "sbom.cdx.json": ("sbom", "syft"),
}
ENGINES = {
    "dependencies": {"trivy", "grype"},
    "image": {"trivy", "grype"},
    "secrets": {"gitleaks"},
    "iac": {"checkov"},
    "sbom": {"syft"},
}


def load_reports(
    directory: Path, image: Path | None = None, commit: str | None = None
) -> tuple[dict, list, bool]:
    """A missing or unreadable report means that engine did not run."""
    ran: dict[str, set] = {}
    findings, sbom, suppressed = [], False, 0
    for name, (kind, tool) in KIND_BY_FILE.items():
        path = directory / name
        if not path.is_file():
            continue
        try:
            data = parsers.load(path.read_text())
            if tool == "trivy":
                findings += parsers.parse_trivy(data)
            elif tool == "grype":
                findings += parsers.parse_grype(data)
            elif tool == "gitleaks":
                findings += parsers.parse_gitleaks(data)
            elif tool == "checkov":
                failed, totals = parsers.parse_checkov(data)
                findings += failed
                suppressed = totals["skipped"]
            else:
                parsers.parse_cyclonedx(data)
                sbom = True
        except (parsers.ReportError, KeyError, TypeError, AttributeError) as exc:
            print(f"warning: ignoring unreadable report {name}: {type(exc).__name__}", file=sys.stderr)
            continue
        ran.setdefault(kind, set()).add(tool)
    if image:
        findings += config_findings(inspect(image), image.name)
    scans = {
        kind: {"status": "succeeded", "engines_failed": sorted(ENGINES[kind] - tools)}
        | ({"commit": commit} if commit else {})
        | ({"suppressed": suppressed} if kind == "iac" and suppressed else {})
        for kind, tools in ran.items()
    }
    return scans, merge(findings), sbom


def markdown(result: dict) -> str:
    lines = [f"## SupplyGuard gate: {result['decision']}", ""]
    for title, key in (("Violations", "violations"), ("Needs review", "reviews")):
        if result[key]:
            lines += [f"### {title}", ""] + [f"- **{v['rule']}**: {v['message']}" for v in result[key]] + [""]
    return "\n".join(lines)


def run_gate(args) -> int:
    policy = json.loads(Path(args.policy).read_text())
    rules = gate.PolicyRules(**policy["rules"]).model_dump()
    if policy["mode"] not in ("advisory", "enforced"):
        raise SystemExit("policy mode must be advisory or enforced")
    scans, findings, sbom = load_reports(
        Path(args.reports), Path(args.image) if args.image else None, args.commit
    )
    gate_input = gate.build_input(
        policy={"mode": policy["mode"], "rules": rules},
        scans=scans,
        findings=[f.to_dict() for f in findings],
        sbom_present=sbom,
        signature=args.signature,
        provenance=args.provenance,
        commit=args.commit,
    )
    result = gate.evaluate(gate_input)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "gate.json").write_text(json.dumps({"result": result, "input": gate_input}, indent=2))
    (out / "gate.md").write_text(markdown(result))
    print(markdown(result))
    if result["blocking"]:
        return 1
    return 2 if args.fail_on_review and result["decision"] == "REVIEW_REQUIRED" else 0


def create_user(args) -> int:
    from .db import SessionLocal
    from .models import User
    from .security import ROLES, hash_password

    if args.role not in ROLES:
        raise SystemExit(f"role must be one of {', '.join(ROLES)}")
    password = os.environ.get("SUPPLYGUARD_NEW_PASSWORD") or getpass.getpass("Password (12+ characters): ")
    with SessionLocal() as db:
        db.add(User(username=args.username, role=args.role, password_hash=hash_password(password)))
        db.commit()
    print(f"created {args.role} user {args.username}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="supplyguard")
    commands = parser.add_subparsers(dest="command", required=True)
    user = commands.add_parser("create-user")
    user.add_argument("username")
    user.add_argument("--role", default="admin")
    commands.add_parser("worker", help=f"run a scan worker (timeout {get_settings().scan_timeout_seconds}s)")
    check = commands.add_parser("gate", help="evaluate report files against a policy")
    check.add_argument("--reports", required=True)
    check.add_argument("--policy", required=True)
    check.add_argument("--image", help="docker-archive to check for configuration issues")
    check.add_argument("--commit", help="commit the reports were produced from, recorded in gate.json")
    check.add_argument("--output", default="gate-output")
    # Set these only from the exit status of a real verification step.
    states = ["verified", "failed", "unverified", "missing", "not_run"]
    check.add_argument("--signature", choices=states, default="missing")
    check.add_argument("--provenance", choices=states, default="missing")
    check.add_argument("--fail-on-review", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "gate":
        return run_gate(args)
    if args.command == "create-user":
        return create_user(args)
    from .main import configure_logging
    from .services.scans import worker_loop

    configure_logging()
    worker_loop(threading.Event())
    return 0


if __name__ == "__main__":
    sys.exit(main())
