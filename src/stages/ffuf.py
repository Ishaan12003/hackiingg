"""Stage 3: brute-force unlinked paths (loud). Downloads the wordlist first."""
from pathlib import Path

from .base import run_tool

WORDLIST_URL = ("https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
                "Discovery/Web-Content/raft-medium-directories.txt")


def _scheme_for(paths) -> str:
    """Probe the scheme httpx actually found live, else default to https."""
    try:
        for line in Path(paths.live).read_text().splitlines():
            if line.startswith(("http://", "https://")):
                return line.split("://", 1)[0]
    except OSError:
        pass
    return "https"


def run(config, paths):
    if "ffuf" in config.skip:
        return []
    words = Path(config.recon_root) / "words.txt"
    results = [run_tool(
        "curl-words", ["curl", "-sLo", str(words), WORDLIST_URL],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
    results.append(run_tool(
        "ffuf",
        ["ffuf", "-u", f"{_scheme_for(paths)}://{config.domain}/FUZZ", "-w", str(words),
         "-rate", str(config.rate_limit), "-ac"],
        write_stdout=paths.ffuf,
        timeout=config.timeout,
        dry_run=config.dry_run,
    ))
    return results
