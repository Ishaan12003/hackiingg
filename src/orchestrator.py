"""The pipeline. Runs each stage in order, normalizes, scores, writes reports.

One target failing never stops the batch (AGENTS.md hard rule 6).
"""
from __future__ import annotations

import traceback
from pathlib import Path

from .config import ScanConfig
from .normalize import normalize_all
from .report import build_report, write_reports
from .schema import TargetReport
from .stages import (
    attack,
    ffuf,
    gowitness,
    httpx,
    jsluice,
    katana,
    llm_probe,
    llm_surface,
    nmap,
    nuclei,
    subfinder,
    testssl,
    waymore,
)

# Ordered exactly as PLAN.md section 6. LLM surface runs before the probe battery.
STAGES = [
    ("subfinder", subfinder),
    ("httpx", httpx),
    ("gowitness", gowitness),
    ("waymore", waymore),
    ("katana", katana),
    ("jsluice", jsluice),
    ("nmap", nmap),
    ("testssl", testssl),
    ("ffuf", ffuf),
    ("nuclei", nuclei),
    ("attack", attack),
    ("llm-surface", llm_surface),
    ("llm-probe", llm_probe),
]


def run_target(config: ScanConfig) -> TargetReport:
    paths = config.paths
    config.write_scope(paths)
    for name, module in STAGES:
        if name in config.skip:
            continue
        try:
            for result in module.run(config, paths):
                print(result.summary())
        except Exception:  # noqa: BLE001  one stage failing must not stop the chain
            traceback.print_exc()
    findings = normalize_all(config, paths)
    report = build_report(config, findings)
    write_reports(config, report)
    return report


def parse_targets(csv_path: Path) -> list[tuple[str, str, str, bool]]:
    """rows: domain, subdomains, notes, auth (last two optional)."""
    rows: list[tuple[str, str, str, bool]] = []
    csv_path = Path(csv_path)
    if not csv_path.exists():
        return rows
    for line in csv_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if not parts or not parts[0]:
            continue
        domain = parts[0]
        subs = parts[1] if len(parts) > 1 else ""
        notes = parts[2] if len(parts) > 2 else ""
        auth = (parts[3].lower() == "true") if len(parts) > 3 else False
        rows.append((domain, subs, notes, auth))
    return rows


def scan(csv_path: Path, **config_kwargs) -> list[TargetReport]:
    reports: list[TargetReport] = []
    for domain, subs, notes, auth in parse_targets(csv_path):
        config = ScanConfig(domain=domain, subdomains=subs, notes=notes,
                            auth=auth, **config_kwargs)
        try:
            reports.append(run_target(config))
        except Exception:  # noqa: BLE001  one target failing must not stop the batch
            traceback.print_exc()
    return reports
