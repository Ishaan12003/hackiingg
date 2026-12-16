"""The finding schema. Every tool's output is normalized into this (PLAN.md section 5)."""
from __future__ import annotations

import hashlib

from pydantic import BaseModel, Field, model_validator

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITIES = tuple(SEVERITY_ORDER)
SOURCES = ("known", "custom")
CONFIDENCES = ("probable", "confirmed")


class LlmEvidence(BaseModel):
    """Non-deterministic probes need the baseline plus repeated samples as proof."""

    payload: str
    baseline: str
    samples: list[str] = Field(default_factory=list)
    verdict_rule: str


def _derive_id(target: str, url: str, vuln_class: str) -> str:
    digest = hashlib.sha1(f"{target}|{url}|{vuln_class}".encode()).hexdigest()[:10]
    return digest


class Finding(BaseModel):
    id: str = ""
    target: str
    url: str
    vuln_class: str
    severity: str
    confidence: str
    source: str
    title: str
    impact: str
    evidence: str
    command: str | None = None
    llm: LlmEvidence | None = None
    fix: str | None = None
    raw_ref: str | None = None

    @model_validator(mode="after")
    def _assign_id(self) -> Finding:
        if not self.id:
            self.id = _derive_id(self.target, self.url, self.vuln_class)
        return self


class TargetReport(BaseModel):
    """Per-target output: a risk score, severity counts, and the findings, worst first."""

    target: str
    risk_score: float
    findings: list[Finding] = Field(default_factory=list)
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    top_fixes: list[Finding] = Field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return self.counts_by_severity
