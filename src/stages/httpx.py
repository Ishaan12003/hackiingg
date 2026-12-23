"""Stage 1: probe which subs are live, capture title + tech + status."""
import re
from pathlib import Path

from .base import run_tool

_URL_RE = re.compile(r"""https?://[^\s\[\]\"']+""")


def _plain_live(paths) -> Path:
    """Use the derived plain URL list when present; fall back to annotated live.txt."""
    return paths.live_urls if Path(paths.live_urls).exists() else paths.live


def _write_plain_live(paths) -> None:
    """httpx -title/-status-code annotates lines, which katana/gowitness reject."""
    try:
        urls = []
        for line in Path(paths.live).read_text().splitlines():
            m = _URL_RE.search(line)
            if m and m.group(0) not in urls:
                urls.append(m.group(0))
    except OSError:
        return
    if urls:
        Path(paths.live_urls).write_text("\n".join(urls) + "\n")


def run(config, paths):
    if "httpx" in config.skip:
        return []
    results = [run_tool(
        "httpx",
        ["httpx", "-l", str(paths.subs), "-title", "-tech-detect",
         "-status-code", "-o", str(paths.live)],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
    if not config.dry_run and results[0].success:
        _write_plain_live(paths)
    return results
