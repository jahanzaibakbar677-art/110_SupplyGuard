"""Cosign adapter. Trust comes only from a successful verification against a trusted signer."""

import base64
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ..config import get_settings
from . import runner

_LOCAL_SIGN = ["--use-signing-config=false", "--tlog-upload=false"]
SLSA_TYPE = "slsaprovenance1"


@dataclass
class Signer:
    name: str
    kind: str  # key | keyless
    public_key: str | None = None
    identity: str | None = None
    issuer: str | None = None


def _key() -> tuple[str, dict]:
    settings = get_settings()
    if not settings.cosign_key or not settings.cosign_key.is_file():
        raise runner.ToolUnavailable("signing is disabled: SUPPLYGUARD_COSIGN_KEY is not configured")
    return str(settings.cosign_key), {"COSIGN_PASSWORD": settings.cosign_password}


def sign(artifact: Path) -> str:
    key, env = _key()
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp, "bundle.json")
        runner.run(
            "cosign",
            ["sign-blob", "--key", key, *_LOCAL_SIGN, "--bundle", str(bundle), "--yes", str(artifact)],
            env=env,
        )
        return bundle.read_text()


def attest(artifact: Path, predicate: dict) -> str:
    key, env = _key()
    with tempfile.TemporaryDirectory() as tmp:
        bundle, pred = Path(tmp, "bundle.json"), Path(tmp, "predicate.json")
        pred.write_text(json.dumps(predicate))
        runner.run(
            "cosign",
            [
                "attest-blob",
                "--key",
                key,
                *_LOCAL_SIGN,
                "--predicate",
                str(pred),
                "--type",
                SLSA_TYPE,
                "--bundle",
                str(bundle),
                "--yes",
                str(artifact),
            ],
            env=env,
        )
        return bundle.read_text()


def _trust_args(signer: Signer, tmp: str) -> list[str]:
    if signer.kind == "key":
        key = Path(tmp, "trusted.pub")
        key.write_text(signer.public_key or "")
        # Key-based demo signatures are not logged in Rekor.
        return ["--key", str(key), "--insecure-ignore-tlog=true"]
    return ["--certificate-identity", signer.identity, "--certificate-oidc-issuer", signer.issuer]


def verify(
    artifact: Path, bundle: str, signers: list[Signer], attestation: bool = False
) -> tuple[str | None, str]:
    """Returns (name of the trusted signer that verified, detail). None means not verified."""
    if not signers:
        return None, "no trusted signer is configured for this project"
    command = ["verify-blob-attestation", "--type", SLSA_TYPE] if attestation else ["verify-blob"]
    reasons = []
    for signer in signers:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "bundle.json")
            path.write_text(bundle)
            try:
                runner.run(
                    "cosign",
                    [*command, *_trust_args(signer, tmp), "--bundle", str(path), str(artifact)],
                    timeout=120,
                )
                return signer.name, f"cosign {command[0]} succeeded for trusted signer '{signer.name}'"
            except runner.ToolUnavailable:
                raise
            except runner.ToolError:
                reasons.append(signer.name)
    return None, f"signature did not verify against trusted signer(s): {', '.join(reasons)}"


def statement(bundle: str) -> dict:
    """Decode the in-toto statement. Only meaningful after `verify` succeeded."""
    return json.loads(base64.b64decode(json.loads(bundle)["dsseEnvelope"]["payload"]))
