"""Generate the founder-ready report: report.md + report.html + findings.json."""
from __future__ import annotations

import json
from pathlib import Path

from .schema import Finding, TargetReport

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_COLOR = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#d97706",
              "low": "#2563eb", "info": "#6b7280"}


def risk_score(findings: list[Finding]) -> float:
    weights = {"critical": 40, "high": 20, "medium": 10, "low": 3, "info": 1}
    total = sum(weights.get(f.severity, 0) for f in findings)
    return min(100.0, float(total))


def counts_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in _SEV_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def top_fixes(findings: list[Finding], limit: int = 5) -> list[Finding]:
    return findings[:limit]


def build_report(config, findings: list[Finding]) -> TargetReport:
    findings = list(findings)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order.get(f.severity, 5), f.vuln_class))
    return TargetReport(
        target=config.domain,
        risk_score=round(risk_score(findings), 1),
        findings=findings,
        counts_by_severity=counts_by_severity(findings),
        top_fixes=top_fixes(findings),
    )


def _md_finding(finding: Finding) -> str:
    lines = [
        f"### {finding.title} - {finding.severity.upper()}",
        f"- **Impact:** {finding.impact or 'n/a'}",
        f"- **Confidence:** {finding.confidence}   **Source:** {finding.source}",
        f"- **Command:** `{finding.command}`",
        f"- **Evidence:** {finding.evidence}",
        f"- **Fix:** {finding.fix or 'n/a'}",
        "",
    ]
    if finding.llm:
        lines += ["  - **LLM payload:** " + finding.llm.payload,
                  "  - **Baseline:** " + (finding.llm.baseline or "(empty)"),
                  "  - **Samples:** " + " | ".join(finding.llm.samples)]
    return "\n".join(lines)


def render_markdown(report: TargetReport) -> str:
    c = report.counts_by_severity
    total = sum(c.values())
    lines = [
        f"# Web Scan Report - {report.target}",
        "",
        "## Executive Summary",
        f"- **Overall risk score:** {report.risk_score} / 100",
        f"- **Total findings:** {total}",
        "- **By severity:** " + ", ".join(f"{k}={v}" for k, v in c.items() if v),
        "",
        "## Top 5 to fix first",
        "",
    ]
    for i, finding in enumerate(report.top_fixes, 1):
        lines.append(f"{i}. **{finding.title}** ({finding.severity})")
    lines += ["", "## All findings", ""]
    for finding in report.findings:
        lines.append(_md_finding(finding))
    return "\n".join(lines)


def _html_escape(text: str) -> str:
    return (text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace("\n", "<br>"))


def render_html(report: TargetReport) -> str:
    c = report.counts_by_severity
    sev_pills = "".join(
        f'<span style="background:{_SEV_COLOR[k]}">{k} {c[k]}</span>'
        for k in _SEV_ORDER if c[k])
    cards = []
    for finding in report.findings:
        color = _SEV_COLOR.get(finding.severity, "#6b7280")
        llm = ""
        if finding.llm:
            llm = (f'<p><strong>LLM payload:</strong> '
                   f'{_html_escape(finding.llm.payload)}</p>')
        cards.append(f"""
        <div class="card" style="border-left:6px solid {color}">
          <h3>{_html_escape(finding.title)} <small>{finding.severity.upper()}</small></h3>
          <p><strong>Impact:</strong> {_html_escape(finding.impact or 'n/a')}</p>
          <p><strong>Confidence:</strong> {finding.confidence}
             &nbsp; <strong>Source:</strong> {finding.source}</p>
          <p><strong>Command:</strong> <code>{_html_escape(finding.command)}</code></p>
          <p><strong>Evidence:</strong> {_html_escape(finding.evidence)}</p>
          <p><strong>Fix:</strong> {_html_escape(finding.fix or 'n/a')}</p>
          {llm}
        </div>""")
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Web Scan Report - {report.target}</title>
<style>
 body{{font-family:system-ui,-apple-system,sans-serif;margin:2rem;background:#f9fafb;color:#111}}
 h1{{font-size:1.6rem}} .meta{{display:flex;gap:8px;flex-wrap:wrap;margin:1rem 0}}
 .meta span{{color:#fff;padding:4px 10px;border-radius:999px;font-size:.85rem}}
 .card{{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:1rem;margin:1rem 0}}
 code{{background:#f3f4f6;padding:2px 6px;border-radius:4px;font-size:.85rem}}
 small{{color:#6b7280}}
</style></head><body>
<h1>Web Scan Report - {report.target}</h1>
<p><strong>Overall risk score:</strong> {report.risk_score} / 100</p>
<div class="meta">{sev_pills}</div>
{''.join(cards)}
</body></html>"""


def write_reports(config, report: TargetReport) -> list[Path]:
    out_dir = config.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    md = out_dir / "report.md"
    html = out_dir / "report.html"
    json_path = out_dir / "findings.json"
    md.write_text(render_markdown(report))
    html.write_text(render_html(report))
    json_path.write_text(json.dumps(report.model_dump(), indent=2))
    return [md, html, json_path]
