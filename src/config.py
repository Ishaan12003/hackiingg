"""Scan configuration and the canonical file layout for one target's recon outputs.

``ReconPaths`` is the single source of truth for where every tool writes.
``ScanConfig`` carries everything the orchestrator needs and mirrors the safety
rules in PLAN.md / AGENTS.md: 50 req/s default, loud tools gated behind ``auto``,
and a ``dry_run`` mode that prints commands without running them (so the pipeline
works before the tools are installed).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class ReconPaths:
    """Where every tool writes for one domain. base = recon_root / domain."""

    domain: str
    recon_root: Path = Path("recon")

    @property
    def base(self) -> Path:
        return Path(self.recon_root) / self.domain

    def __post_init__(self) -> None:
        self.base.mkdir(parents=True, exist_ok=True)

    @property
    def scope(self) -> Path:
        return self.base / "scope.txt"

    @property
    def subs(self) -> Path:
        return self.base / "subs.txt"

    @property
    def live(self) -> Path:
        return self.base / "live.txt"

    @property
    def live_urls(self) -> Path:
        """Plain one-URL-per-line list derived from live.txt for katana/gowitness/nuclei."""
        return self.base / "live-urls.txt"

    @property
    def old_urls(self) -> Path:
        return self.base / "old-urls.txt"

    @property
    def crawl(self) -> Path:
        return self.base / "crawl.txt"

    @property
    def api_routes(self) -> Path:
        return self.base / "api-routes.txt"

    @property
    def js_secrets(self) -> Path:
        return self.base / "js-secrets.txt"

    @property
    def llm_surface(self) -> Path:
        return self.base / "llm-surface.txt"

    @property
    def ports(self) -> Path:
        return self.base / "ports.txt"

    @property
    def tls(self) -> Path:
        return self.base / "tls.txt"

    @property
    def ffuf(self) -> Path:
        return self.base / "ffuf.txt"

    @property
    def nuclei(self) -> Path:
        return self.base / "nuclei.jsonl"

    @property
    def attack(self) -> Path:
        return self.base / "attack.json"

    @property
    def llm_probes(self) -> Path:
        return self.base / "llm-probes.json"


@dataclass
class ScanConfig:
    """Everything the orchestrator needs to scan one target."""

    domain: str
    recon_root: Path = Path("recon")
    out_root: Path = Path("out")
    rate_limit: int = 50
    subdomains: str = ""
    auto: bool = False
    dry_run: bool = True
    skip: list[str] = field(default_factory=list)
    timeout: int = 900
    notes: str = ""
    auth: bool = False
    llm_api_key: str = ""

    @property
    def paths(self) -> ReconPaths:
        return ReconPaths(self.domain, recon_root=Path(self.recon_root))

    @property
    def out_dir(self) -> Path:
        path = Path(self.out_root) / self.domain
        path.mkdir(parents=True, exist_ok=True)
        return path

    def in_scope(self, url: str) -> bool:
        """Scope gate (AGENTS.md hard rule 1). Explicit subdomain list wins."""
        if not url.startswith("http"):
            return True
        host = url.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0]
        explicit = self._explicit_subs()
        if explicit:
            return host in explicit
        return host == self.domain or host.endswith("." + self.domain)

    def _explicit_subs(self) -> list[str]:
        return [s.strip() for s in self.subdomains.split(",") if s.strip()]

    def scope_list(self) -> list[str]:
        """Explicit list wins; otherwise apex + wildcard subdomains are in scope."""
        explicit = self._explicit_subs()
        return explicit or [self.domain, f"*.{self.domain}"]

    def write_scope(self, paths: ReconPaths) -> Path:
        paths.scope.write_text("\n".join(self.scope_list()) + "\n")
        return paths.scope
