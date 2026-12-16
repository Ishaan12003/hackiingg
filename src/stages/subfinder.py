"""Stage 1: passive subdomain enumeration (low noise)."""
from .base import run_tool


def run(config, paths):
    if "subfinder" in config.skip:
        return []
    return [run_tool(
        "subfinder",
        ["subfinder", "-d", config.domain, "-o", str(paths.subs)],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
