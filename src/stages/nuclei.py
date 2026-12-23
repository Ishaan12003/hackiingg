"""Stage 3: template-based vuln scan (loud). Published bugs only = source 'known'."""
from .base import run_tool
from .httpx import _plain_live


def run(config, paths):
    if "nuclei" in config.skip:
        return []
    return [run_tool(
        "nuclei",
        ["nuclei", "-l", str(_plain_live(paths)), "-severity", "medium,high,critical",
         "-rl", str(config.rate_limit), "-jsonl", "-o", str(paths.nuclei)],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
