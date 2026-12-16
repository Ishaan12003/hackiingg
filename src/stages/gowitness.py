"""Stage 1: screenshot every live page. Visual evidence for the report."""
from .base import run_tool


def run(config, paths):
    if "gowitness" in config.skip:
        return []
    return [run_tool(
        "gowitness",
        ["gowitness", "scan", "-f", str(paths.live), "--write-db"],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
