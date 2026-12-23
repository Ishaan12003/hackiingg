"""Stage 1: screenshot every live page. Visual evidence for the report."""
from .base import run_tool
from .httpx import _plain_live


def run(config, paths):
    if "gowitness" in config.skip:
        return []
    return [run_tool(
        "gowitness",
        ["gowitness", "scan", "file", "-f", str(_plain_live(paths)), "--write-db"],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
