import os

import pytest

from app.config import get_settings
from app.scanners import parsers, runner, tools
from app.services import paths


def fake_tool(tmp_path, monkeypatch, name, script):
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)
    monkeypatch.setattr(get_settings(), "tools_dir", tmp_path)


def test_only_allowlisted_tools_run():
    with pytest.raises(runner.ToolError, match="allowlisted"):
        runner.run("bash", ["-c", "true"])


def test_missing_tool_is_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "tools_dir", tmp_path)
    with pytest.raises(runner.ToolUnavailable):
        runner.run("trivy", [])


def test_timeout_kills_the_process(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, "trivy", "sleep 30\n")
    with pytest.raises(runner.ToolTimeout):
        runner.run("trivy", [], timeout=1)


def test_server_secrets_are_not_passed_to_tools(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, "syft", "env\n")
    out = runner.run("syft", []).stdout
    assert "SUPPLYGUARD" not in out and os.environ["SUPPLYGUARD_JWT_SECRET"] not in out


def test_missing_database_never_looks_clean(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, "grype", "echo 'unable to load vulnerability db' >&2; exit 1\n")
    with pytest.raises(runner.ToolUnavailable):
        tools.grype("dir:/nowhere")


@pytest.mark.parametrize("value", ["../x", "/etc/passwd", "a/../../b", "-rf", "a;b", "$(id)"])
def test_bad_paths_are_rejected(value):
    with pytest.raises(paths.PathError):
        paths.check_relative(value)


def test_symlink_out_of_project_is_refused(tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    (project / "link").symlink_to("/etc")
    with pytest.raises(paths.PathError):
        paths.reject_escaping_links(project)


def test_image_references_need_an_allowed_registry(monkeypatch):
    with pytest.raises(parsers.ReportError):
        tools.check_image_ref("ghcr.io/org/app:1")
    monkeypatch.setattr(get_settings(), "allowed_registries", "ghcr.io/org")
    assert tools.check_image_ref("ghcr.io/org/app:1")
    for bad in ("ghcr.io/org-evil/app", "--help", "ghcr.io/org/../x"):
        with pytest.raises(parsers.ReportError):
            tools.check_image_ref(bad)
