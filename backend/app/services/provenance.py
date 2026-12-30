"""SLSA v1 provenance: building the predicate and checking a verified statement's claims."""

from datetime import UTC, datetime

LOCAL_BUILDER = "https://supplyguard.local/builders/demo"
BUILD_TYPE = "https://supplyguard.local/buildtypes/demo/v1"


def predicate(*, builder_id: str, repository: str, commit: str, workflow: str, invocation: str) -> dict:
    return {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {"repository": repository, "workflow": workflow},
            "resolvedDependencies": [{"uri": f"git+{repository}", "digest": {"gitCommit": commit}}],
        },
        "runDetails": {
            "builder": {"id": builder_id},
            "metadata": {"invocationId": invocation, "startedOn": datetime.now(UTC).isoformat()},
        },
    }


def check_claims(
    statement: dict, *, digest: str, repository: str, builders: list[str]
) -> tuple[list[str], dict]:
    """Compare a statement with what we expect. Returns (problems, extracted claims)."""
    definition = (statement.get("predicate") or {}).get("buildDefinition") or {}
    details = (statement.get("predicate") or {}).get("runDetails") or {}
    dependencies = definition.get("resolvedDependencies") or [{}]
    external = definition.get("externalParameters") or {}
    workflow, source = external.get("workflow"), external.get("repository")
    if isinstance(workflow, dict):  # GitHub Actions attestations nest these under "workflow"
        source = source or workflow.get("repository")
        workflow = workflow.get("path")
    claims = {
        "builder_id": (details.get("builder") or {}).get("id"),
        "repository": source,
        "workflow": workflow,
        "commit": (dependencies[0].get("digest") or {}).get("gitCommit"),
        "built_at": (details.get("metadata") or {}).get("startedOn"),
    }
    problems = []
    subjects = {"sha256:" + s.get("digest", {}).get("sha256", "") for s in statement.get("subject") or []}
    if digest not in subjects:
        problems.append("subject digest does not match the artifact")
    if statement.get("predicateType") != "https://slsa.dev/provenance/v1":
        problems.append("predicate type is not SLSA provenance v1")
    if (claims["repository"] or "").removesuffix(".git") != repository.removesuffix(".git"):
        problems.append("source repository does not match the project")
    if claims["builder_id"] not in builders:
        problems.append("builder is not in the policy's trusted builder list")
    if not claims["commit"]:
        problems.append("no source commit recorded")
    return problems, claims
