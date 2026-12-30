from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .services.gate import SCAN_KINDS, PolicyRules

Kind = Literal["dependencies", "secrets", "iac", "image", "sbom"]
Environment = Literal["development", "staging", "production"]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Body):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)


class UserIn(Body):
    username: str = Field(pattern=r"^[a-z0-9_.-]{3,64}$")
    password: str = Field(min_length=12, max_length=200)
    role: Literal["admin", "security", "developer", "viewer"]


def _repository(value: str) -> str:
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("must be an https URL without credentials, query or fragment")
    return value


class ProjectIn(Body):
    key: str = Field(pattern=r"^[a-z][a-z0-9-]{1,49}$")
    name: str = Field(min_length=1, max_length=120)
    repository_url: str = Field(max_length=300)
    provider: Literal["github", "gitlab", "bitbucket", "other"] = "github"
    default_branch: str = Field("main", pattern=r"^[\w./-]{1,120}$")
    technologies: list[str] = Field(default_factory=list, max_length=20)
    owner: str = Field(max_length=64)
    environment: Environment = "development"
    policy_id: int | None = None

    _check_url = field_validator("repository_url")(_repository)


class ProjectPatch(Body):
    name: str | None = Field(None, min_length=1, max_length=120)
    repository_url: str | None = Field(None, max_length=300)
    default_branch: str | None = Field(None, pattern=r"^[\w./-]{1,120}$")
    technologies: list[str] | None = Field(None, max_length=20)
    owner: str | None = Field(None, max_length=64)
    environment: Environment | None = None
    policy_id: int | None = None

    @field_validator("repository_url")
    @classmethod
    def check_url(cls, value):
        return value if value is None else _repository(value)

    @model_validator(mode="after")
    def no_nulls(self):
        if any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("fields cannot be set to null")
        return self


class ScanIn(Body):
    kind: Kind
    target: str = Field(".", max_length=300)
    commit: str | None = Field(None, pattern=r"^[a-f0-9]{7,64}$")
    artifact_id: int | None = None


class Report(Body):
    tool: Literal["trivy", "grype", "gitleaks", "checkov", "syft"]
    report: Any


class IngestIn(Body):
    kind: Kind
    reports: list[Report] = Field(min_length=1, max_length=3)
    commit: str | None = Field(None, pattern=r"^[a-f0-9]{7,64}$")
    target: str = Field(".", max_length=300)
    artifact_id: int | None = None


class FindingPatch(Body):
    status: Literal["open", "accepted"]
    note: str = Field(min_length=5, max_length=1000)
    accepted_until: datetime | None = None


class PolicyIn(Body):
    name: str = Field(pattern=r"^[a-z][a-z0-9-]{2,79}$")
    description: str = Field("", max_length=500)
    mode: Literal["advisory", "enforced"]
    rules: PolicyRules

    @field_validator("rules")
    @classmethod
    def known_scans(cls, rules):
        if not set(rules.required_scans) <= set(SCAN_KINDS):
            raise ValueError(f"required_scans must be among {', '.join(SCAN_KINDS)}")
        return rules


class ArtifactIn(Body):
    name: str = Field(min_length=1, max_length=200)
    path: str = Field(max_length=300)
    commit: str | None = Field(None, pattern=r"^[a-f0-9]{7,64}$")


class UserPatch(Body):
    role: Literal["admin", "security", "developer", "viewer"] | None = None
    active: bool | None = None


class SignerIn(Body):
    name: str = Field(min_length=1, max_length=80)
    kind: Literal["key", "keyless"]
    public_key: str | None = Field(None, max_length=2000)
    identity: str | None = Field(None, max_length=300)
    issuer: str | None = Field(None, max_length=300)

    @model_validator(mode="after")
    def complete(self):
        if self.kind == "key":
            if not (self.public_key or "").startswith("-----BEGIN PUBLIC KEY-----"):
                raise ValueError("a key signer needs a PEM public key")
        elif not (self.identity and self.issuer and self.issuer.startswith("https://")):
            raise ValueError("a keyless signer needs an identity and an https issuer")
        return self


class ProvenanceIn(Body):
    """Claims for a locally generated demonstration attestation."""

    commit: str = Field(pattern=r"^[a-f0-9]{40}$")
    workflow: str = Field("local-demo", max_length=200)
    sign: bool = True


class BundleIn(Body):
    """A signature or attestation bundle produced elsewhere, for example by CI."""

    bundle: str = Field(max_length=200_000)


class GateIn(Body):
    artifact_id: int | None = None
    commit: str | None = Field(None, pattern=r"^[a-f0-9]{7,64}$")
