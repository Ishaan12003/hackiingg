"""Stage 1: crawl live links + JS files."""
from .base import run_tool
from .httpx import _plain_live


def run(config, paths):
    if "katana" in config.skip:
        return []
    return [run_tool(
        "katana",
        ["katana", "-list", str(_plain_live(paths)), "-jc", "-d", "3", "-o", str(paths.crawl)],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
