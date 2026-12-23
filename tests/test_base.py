"""Tests for the shared subprocess wrapper."""
from src.stages.base import _tool_env, run_tool


def test_tool_env_puts_recon_dirs_first():
    path = _tool_env()["PATH"]
    assert path.split(":")[0] in ("/opt/homebrew/bin", "/usr/local/bin")


def test_dry_run_does_not_execute():
    result = run_tool("echo", ["echo", "hi"], dry_run=True)
    assert result.success
    assert result.command_str == "echo hi"
    assert "[dry-run]" in result.stdout


def test_real_run_captures_stdout():
    result = run_tool("echo", ["echo", "hi"])
    assert result.success
    assert "hi" in result.stdout


def test_shell_pipeline_runs():
    result = run_tool("pipe", "echo a | cat", shell=True)
    assert result.success
    assert result.stdout.strip() == "a"


def test_missing_binary_is_not_a_crash():
    result = run_tool("no-such-cmd", ["no-such-cmd-xyz"])
    assert not result.success
    assert "not found" in (result.error or "").lower()
