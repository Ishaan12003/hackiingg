"""Base subprocess runner. Every external tool goes through :func:`run_tool`.

Design goals (see PLAN.md section 3 / DECISIONS.md D3-D5):
- One tool failing never crashes the run: we always return a ToolResult, never raise.
- ``dry_run`` prints the command without executing it, so the whole pipeline works
  before the tools are installed.
- Missing binary (exit 127) is a clean, logged result - not a traceback.
- Raw stdout is saved to a canonical path; stderr is kept next to it for debugging.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ToolResult:
    tool: str
    command: str | list[str]
    exit_code: int
    success: bool
    duration: float
    stdout: str = ""
    stderr: str = ""
    error: str | None = None
    output_path: Path | None = None

    @property
    def command_str(self) -> str:
        if isinstance(self.command, str):
            return self.command
        return " ".join(self.command)

    def summary(self) -> str:
        state = "ok" if self.success else "FAIL"
        return f"[{state}] {self.tool} ({self.duration:.1f}s): {self.command_str}"


# Recon-tool install dirs go first on PATH so a same-named Python CLI in
# .venv/bin (e.g. the `httpx` package) never shadows ProjectDiscovery's tool.
_TOOL_DIRS = ["/opt/homebrew/bin", "/usr/local/bin"]


def _tool_env() -> dict[str, str]:
    env = dict(os.environ)
    dirs = [d for d in _TOOL_DIRS if Path(d).is_dir()]
    if dirs:
        env["PATH"] = os.pathsep.join(dirs + [env.get("PATH", "")])
    return env


def _decode(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode(errors="replace")
    return data


def run_tool(
    tool: str,
    command: str | list[str],
    *,
    timeout: int = 900,
    cwd: Path | None = None,
    dry_run: bool = False,
    shell: bool = False,
    write_stdout: Path | None = None,
) -> ToolResult:
    """Run one external tool. Never raises; always returns a ToolResult.

    Args:
        command: argv list, or a shell string when ``shell=True``.
        write_stdout: if set and the run succeeds, stdout is written here.
    """
    if dry_run:
        text = command if isinstance(command, str) else " ".join(command)
        return ToolResult(tool, command, 0, True, 0.0, stdout=f"[dry-run] {text}")

    exe = "sh" if shell else command[0]  # type: ignore[index]
    env = _tool_env()
    if shutil.which(exe, path=env["PATH"]) is None:
        return ToolResult(tool, command, 127, False, 0.0,
                          error=f"tool not found: {exe} (installed yet? see PLAN.md s10)")

    start = time.monotonic()
    try:
        proc = subprocess.run(
            command,
            check=False,
            shell=shell,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
        dur = time.monotonic() - start
        result = ToolResult(
            tool, command, proc.returncode, proc.returncode == 0, dur,
            _decode(proc.stdout), _decode(proc.stderr),
        )
    except subprocess.TimeoutExpired as exc:
        dur = time.monotonic() - start
        result = ToolResult(tool, command, -1, False, dur,
                            _decode(exc.stdout), _decode(exc.stderr),
                            error=f"timeout after {timeout}s")
    except OSError as exc:
        result = ToolResult(tool, command, -1, False, time.monotonic() - start,
                            error=str(exc))

    if write_stdout is not None:
        out_path = Path(write_stdout)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if result.success:
            out_path.write_text(result.stdout)
            result.output_path = out_path
        if result.stderr.strip():
            out_path.with_suffix(".err").write_text(result.stderr)

    return result
