"""The only place SupplyGuard starts a process.

No shell, no user-supplied flags, a resolved binary, a scrubbed environment, a timeout
that kills the whole process group, and a cap on captured output.
"""

import os
import shutil
import signal
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ..config import get_settings

TOOLS = {"trivy", "grype", "gitleaks", "syft", "checkov", "cosign", "opa"}


class ToolError(Exception):
    """A scanner failed. `retryable` marks transient failures."""

    def __init__(self, message: str, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


class ToolUnavailable(ToolError):
    """The tool or something it needs is missing, so the scan did NOT run."""


class ToolTimeout(ToolError):
    pass


@dataclass
class Result:
    code: int
    stdout: str
    stderr: str


def locate(tool: str) -> str:
    if tool not in TOOLS:
        raise ToolError(f"tool not allowlisted: {tool}")
    tools_dir = get_settings().tools_dir
    found = shutil.which(tool, path=str(tools_dir)) if tools_dir else shutil.which(tool)
    if not found:
        raise ToolUnavailable(f"{tool} is not installed")
    return found


def run(
    tool: str,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    ok_codes: tuple[int, ...] = (0,),
    timeout: int | None = None,
    stdin: str | None = None,
) -> Result:
    settings = get_settings()
    binary = locate(tool)
    limit = settings.max_report_bytes
    with tempfile.TemporaryDirectory(prefix="sg-run-") as home:
        # Server secrets (database URL, JWT secret) are deliberately not inherited.
        child_env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": home,
            "TMPDIR": home,
            "LANG": "C.UTF-8",
            **{k: v for k, v in os.environ.items() if k.upper().endswith("_PROXY")},
            **({"SSL_CERT_FILE": os.environ["SSL_CERT_FILE"]} if "SSL_CERT_FILE" in os.environ else {}),
            **(env or {}),
        }
        out_path, err_path = Path(home, "stdout"), Path(home, "stderr")
        with out_path.open("wb") as out, err_path.open("wb") as err:
            process = subprocess.Popen(
                [binary, *args],
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                env=child_env,
                cwd=home,
                start_new_session=True,
            )
            try:
                process.communicate(
                    stdin.encode() if stdin is not None else None,
                    timeout=timeout or settings.scan_timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise ToolTimeout(f"{tool} exceeded its time limit") from None
        if out_path.stat().st_size > limit:
            raise ToolError(f"{tool} produced more than {limit} bytes of output")
        stdout = out_path.read_text(errors="replace")
        stderr = err_path.read_text(errors="replace")[-4000:]
    if process.returncode not in ok_codes:
        raise ToolError(f"{tool} exited {process.returncode}: {stderr.strip()[-600:]}")
    return Result(process.returncode, stdout, stderr)
