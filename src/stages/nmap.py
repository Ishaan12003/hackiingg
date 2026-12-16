"""Stage 2: port + service scan. (The source guide skips this; we do not.)"""
from .base import run_tool
from .hosts import extract_hosts


def run(config, paths):
    if "nmap" in config.skip:
        return []
    hosts = extract_hosts(paths.live)
    if not hosts:
        return []
    hosts_file = paths.base / "hosts.txt"
    hosts_file.write_text("\n".join(hosts) + "\n")
    return [run_tool(
        "nmap",
        ["nmap", "-sV", "-sC", "-iL", str(hosts_file), "-oN", str(paths.ports)],
        timeout=config.timeout,
        dry_run=config.dry_run,
    )]
