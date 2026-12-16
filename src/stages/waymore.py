"""Stage 1: pull deleted / historical URLs from the Wayback Machine."""
from .base import run_tool


def run(config, paths):
    if "waymore" in config.skip:
        return []
    return [run_tool(
        "waymore",
        ["waymore", "-i", config.domain, "-mode", "U", "-oU", str(paths.old_urls)],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
