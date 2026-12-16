"""Helpers shared by the network-layer stage wrappers."""
from __future__ import annotations

import re
from pathlib import Path

_URL_RE = re.compile(r"""https?://[^\s\[\]"']+""")


def extract_hosts(url_file: Path) -> list[str]:
    """Pull bare hostnames out of an httpx/katana URL list (deduped, order kept)."""
    path = Path(url_file)
    if not path.exists():
        return []
    seen = set()
    hosts: list[str] = []
    for line in path.read_text().splitlines():
        match = _URL_RE.search(line)
        if not match:
            continue
        host = match.group(0).split("//", 1)[1]
        host = host.split("/", 1)[0].split(":", 1)[0].strip()
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts
