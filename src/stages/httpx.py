"""Stage 1: probe which subs are live, capture title + tech + status."""
from .base import run_tool


def run(config, paths):
    if "httpx" in config.skip:
        return []
    return [run_tool(
        "httpx",
        ["httpx", "-l", str(paths.subs), "-title", "-tech-detect",
         "-status-code", "-o", str(paths.live)],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
