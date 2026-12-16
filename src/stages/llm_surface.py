"""Detect LLM/AI endpoints from recon output (PLAN.md section 12, Stage 1 step 9).

Passive and cheap - no network. Flags an endpoint if any signal fires:
a chat/completions/agent-style path, a streaming content-type, or a vendor/model
name. Writes one line per endpoint to llm-surface.txt for the probe battery.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .base import ToolResult

PATH_PATTERNS = [
    "/chat", "/completions", "/ask", "/agent", "/prompt", "/generate",
    "/embeddings", "/mcp", "/api/ai", "/api/bot", "/api/assistant",
    "/v1/chat/completions",
]
VENDOR_PATTERNS = [
    "openai", "anthropic", "claude", "gemini", "gpt", "llama",
    "langchain", "mcp", "gpt-4", "claude-3", "gemini-1.5",
]
STREAM_CONTENT_TYPE = "text/event-stream"
_URL_RE = re.compile(r"""https?://[^\s\[\]"']+""")


@dataclass
class LlmEndpoint:
    url: str
    reasons: list[str] = field(default_factory=list)


def _reasons_for(line: str) -> list[str]:
    reasons: list[str] = []
    lower = line.lower()
    for pat in PATH_PATTERNS:
        if pat in lower:
            reasons.append(f"path:{pat}")
    for pat in VENDOR_PATTERNS:
        if pat in lower:
            reasons.append(f"vendor:{pat}")
    if STREAM_CONTENT_TYPE in lower:
        reasons.append("streaming:text/event-stream")
    return reasons


def _key_for(line: str) -> str:
    match = _URL_RE.search(line)
    return match.group(0) if match else line.strip()


def detect(paths) -> list[LlmEndpoint]:
    """Scan crawl + api-routes + live + old-urls for LLM surface signals."""
    found: dict[str, LlmEndpoint] = {}
    for src in (paths.crawl, paths.api_routes, paths.live, paths.old_urls):
        path = src
        if not path.exists():
            continue
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            reasons = _reasons_for(line)
            if not reasons:
                continue
            key = _key_for(line)
            endpoint = found.setdefault(key, LlmEndpoint(key))
            for reason in reasons:
                if reason not in endpoint.reasons:
                    endpoint.reasons.append(reason)
    return list(found.values())


def run(config, paths):
    if "llm-surface" in config.skip:
        return []
    endpoints = detect(paths)
    lines = [f"{ep.url}\t{','.join(ep.reasons)}" for ep in endpoints]
    paths.llm_surface.write_text("\n".join(lines) + ("\n" if lines else ""))
    return [ToolResult(
        "llm-surface", "detect LLM endpoints", 0, True, 0.0,
        stdout=f"{len(endpoints)} endpoint(s)",
        output_path=paths.llm_surface,
    )]
