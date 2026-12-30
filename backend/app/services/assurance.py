"""Signature and provenance verification, and the project security gate."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Artifact, Finding, GateRun, Policy, Project, Sbom, Scan, TrustedSigner, Verification, now
from ..scanners import cosign, runner
from ..scanners.findings import SEVERITIES
from . import gate, paths, provenance

DIRECTORY_KINDS = ("dependencies", "secrets", "iac")


def signers_for(db: Session, project_id: int) -> list[cosign.Signer]:
    rows = db.scalars(select(TrustedSigner).where(TrustedSigner.project_id == project_id))
    return [cosign.Signer(r.name, r.kind, r.public_key, r.identity, r.issuer) for r in rows]


def _current_file(project: Project, artifact: Artifact):
    """The artifact on disk, only if its bytes still match the registered digest."""
    path = paths.resolve(project.key, artifact.path)
    if paths.sha256_file(path) != artifact.digest:
        raise paths.PathError("artifact content no longer matches its registered digest")
    return path


def verify(
    db: Session, project: Project, artifact: Artifact, kind: str, actor: str, builders: list[str]
) -> Verification:
    """Runs Cosign now. Stored history is never reused as proof."""
    bundle = artifact.signature_bundle if kind == "signature" else artifact.provenance_bundle
    status, signer, claims = "failed", None, {}
    if not bundle:
        if kind == "provenance" and artifact.provenance:
            status, detail = "unverified", "provenance is unsigned demonstration metadata"
        else:
            status, detail = "missing", f"no {kind} is attached to this artifact"
    else:
        try:
            path = _current_file(project, artifact)
            signer, detail = cosign.verify(path, bundle, signers_for(db, project.id), kind == "provenance")
            if signer:
                status = "verified"
                if kind == "provenance":
                    problems, claims = provenance.check_claims(
                        cosign.statement(bundle),
                        digest=artifact.digest,
                        repository=project.repository_url,
                        builders=builders,
                    )
                    if problems:
                        status, detail = "failed", "; ".join(problems)
        except runner.ToolUnavailable as exc:
            status, detail = "not_run", str(exc)
        except (paths.PathError, runner.ToolError, ValueError, KeyError) as exc:
            detail = str(exc)
    row = Verification(
        artifact_id=artifact.id,
        kind=kind,
        status=status,
        signer=signer,
        detail=detail[:1000],
        claims=claims,
        performed_by=actor,
    )
    db.add(row)
    return row


def distinct_issues(rows) -> list[dict]:
    """Count one vulnerability once, however many scans saw it. Accepted only if every sighting is."""
    issues: dict[tuple, dict] = {}
    for f in rows:
        accepted = f.status == "accepted" and f.accepted_until is not None and f.accepted_until > now()
        if f.category == "vulnerability":
            key = (f.rule_id, (f.package or "").lower(), f.installed_version)
        else:
            key = (f.category, f.rule_id, f.location, f.line, f.package)
        issue = issues.setdefault(
            key, {"category": f.category, "severity": f.severity, "rule_id": f.rule_id, "accepted": accepted}
        )
        issue["accepted"] = issue["accepted"] and accepted
        issue["severity"] = min(issue["severity"], f.severity, key=SEVERITIES.index)
    return list(issues.values())


def run_gate(
    db: Session, project: Project, artifact: Artifact | None, actor: str, commit: str | None = None
) -> GateRun:
    commit = commit or (artifact.commit if artifact else None)
    policy = db.get(Policy, project.policy_id)
    scans: dict[str, dict] = {}
    query = select(Scan).where(Scan.project_id == project.id).order_by(Scan.id.desc())
    for scan in db.scalars(query):
        # A scan of a sub-directory must not satisfy a whole-project requirement.
        if scan.kind in DIRECTORY_KINDS and scan.target != ".":
            continue
        # A scan of some other image says nothing about this artifact.
        if artifact and scan.kind == "image" and scan.target_digest != artifact.digest:
            continue
        scans.setdefault(
            scan.kind,
            {
                "id": scan.id,
                "status": scan.status,
                "commit": scan.commit,
                "source": scan.source,
                "age_hours": int((now() - scan.created_at).total_seconds() // 3600),
                "engines_failed": sorted(scan.summary.get("engines_failed") or {}),
                "suppressed": scan.summary.get("skipped", 0),
            },
        )
    unresolved = db.scalars(
        select(Finding).where(Finding.project_id == project.id, Finding.status != "resolved")
    )
    findings = distinct_issues(unresolved)
    sbom_query = select(Sbom.id).where(Sbom.project_id == project.id)
    signature = prov = "missing"
    if artifact:
        sbom_query = sbom_query.where(Sbom.artifact_digest == artifact.digest)
        builders = policy.rules.get("trusted_builders") or []
        signature = verify(db, project, artifact, "signature", actor, builders).status
        checked = verify(db, project, artifact, "provenance", actor, builders)
        prov = checked.status
        built_from = checked.claims.get("commit") if checked.claims else None
        if prov == "verified" and commit and built_from and not built_from.startswith(commit):
            prov = "failed"
            checked.status, checked.detail = "failed", "provenance is for a different commit"
    gate_input = gate.build_input(
        policy={"mode": policy.mode, "rules": policy.rules},
        scans=scans,
        findings=findings,
        sbom_present=db.scalar(sbom_query.limit(1)) is not None,
        signature=signature,
        provenance=prov,
        commit=commit,
    )
    result = gate.evaluate(gate_input)
    # Deployment is always of a specific artifact.
    run = GateRun(
        project_id=project.id,
        artifact_id=artifact.id if artifact else None,
        policy_id=policy.id,
        commit=commit,
        decision=result["decision"],
        deployment_eligible=result["deployment_eligible"] and artifact is not None,
        result=result,
        input=gate_input,
        triggered_by=actor,
    )
    db.add(run)
    return run
