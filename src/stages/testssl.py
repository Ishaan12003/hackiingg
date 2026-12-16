"""Stage 2: TLS configuration audit per live host (weak ciphers, expired certs)."""
import shlex

from .base import run_tool
from .hosts import extract_hosts


def run(config, paths):
    if "testssl" in config.skip:
        return []
    hosts = extract_hosts(paths.live)
    if not hosts:
        return []
    quoted = " ".join(shlex.quote(h) for h in hosts)
    script = f"for h in {quoted}; do testssl.sh $h; done"
    return [run_tool(
        "testssl", script, shell=True,
        write_stdout=paths.tls,
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
