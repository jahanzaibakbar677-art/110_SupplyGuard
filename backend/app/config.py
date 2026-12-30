"""Runtime settings. Every value comes from SUPPLYGUARD_* environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SUPPLYGUARD_", env_file=None)

    database_url: str = "postgresql+psycopg://supplyguard@localhost:5432/supplyguard"
    jwt_secret: str = ""  # required by the API, at least 32 characters
    token_minutes: int = 60
    workspace_root: Path = REPO_ROOT / "workspace"
    policy_dir: Path = REPO_ROOT / "policies"
    tools_dir: Path | None = None  # directory holding scanner binaries; PATH if unset
    scan_timeout_seconds: int = 600
    max_report_bytes: int = 20_000_000
    max_attempts: int = 3
    run_worker: bool = True
    offline_scanners: bool = False  # never let scanners download databases
    trivy_cache_dir: Path | None = None
    grype_db_cache_dir: Path | None = None
    allowed_registries: str = ""  # comma separated, e.g. "ghcr.io/my-org"
    cosign_key: Path | None = None  # private key; signing is disabled when unset
    cosign_password: str = ""
    cors_origins: str = "http://localhost:5173"


@lru_cache
def get_settings() -> Settings:
    return Settings()
