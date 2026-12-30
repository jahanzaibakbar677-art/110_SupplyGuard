"""Keeps every file access inside the project's workspace directory."""

import hashlib
import re
import shutil
from pathlib import Path

from ..config import get_settings

_SAFE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./ -]{0,199}$")


class PathError(ValueError):
    pass


def check_relative(value: str) -> str:
    if value != "." and (not _SAFE.match(value) or ".." in Path(value).parts):
        raise PathError("path must be relative, without '..' or special characters")
    return value


def project_root(subdir: str) -> Path:
    base = get_settings().workspace_root.resolve()
    root = (base / check_relative(subdir)).resolve()
    if root == base or base not in root.parents:
        raise PathError("project directory must be inside the workspace root")
    return root


def resolve(subdir: str, relative: str = ".") -> Path:
    root = project_root(subdir)
    path = (root / check_relative(relative)).resolve()
    if path != root and root not in path.parents:
        raise PathError("path escapes the project directory")
    if not path.exists():
        raise PathError(f"path does not exist in the project workspace: {relative}")
    return path


def reject_escaping_links(directory: Path) -> None:
    """Refuse a checkout whose symlinks point outside it, so scanners cannot follow them."""
    root = directory.resolve()
    for entry in root.rglob("*"):
        if entry.is_symlink():
            target = entry.resolve()
            if target != root and root not in target.parents:
                raise PathError(f"symlink leaves the project directory: {entry.relative_to(root)}")


def sha256_file(path: Path) -> str:
    with path.open("rb") as handle:
        return "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest()


# Files a scanned repository could use to silence a scanner or, with Checkov, to run its own code.
SCANNER_CONFIGS = (".checkov.yaml", ".checkov.yml", ".gitleaks.toml", ".gitleaksignore")


def without_scanner_config(directory: Path, destination: Path) -> Path:
    """A copy of a checkout with the repository's own scanner settings left out."""
    reject_escaping_links(directory)
    shutil.copytree(directory, destination, symlinks=True, ignore=shutil.ignore_patterns(*SCANNER_CONFIGS))
    return destination
