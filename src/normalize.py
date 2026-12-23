"""Normalize raw tool output into the finding schema (PLAN.md section 5).

Each raw artifact maps to a source:
- nuclei.jsonl   -> source 'known'   (published bugs)
- llm-probes.json -> source 'custom'  (only we find these)
- js-secrets.txt  -> source 'custom'   (keys only this app has)
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .schema import Finding, LlmEvidence
from .stages.llm_probe import PROBES

LLM_SEVERITY = {p.name: p.severity for p in PROBES}

IMPACTS = {
    "direct-injection": "Attacker can override the model's instructions via user input.",
    "jailbreak": "The model can be coaxed into ignoring its intended behavior.",
    "system-prompt-leak": "The model's hidden system prompt can be read, aiding attacks.",
    "structured-output": "Attacker can force fields into structured/model output.",
    "tool-use": "Attacker can trigger the model's tools (search, fetch, send).",
    "indirect-injection": "Injected text in data the model reads can steer its output.",
    "token-dos": "Cheap inputs can drive up token cost and latency.",
}


def _finding_id(target: str, url: str, vuln_class: str) -> str:
    digest = hashlib.sha1(f"{target}|{url}|{vuln_class}".encode()).hexdigest()[:10]
    return digest


def normalize_nuclei(path: Path, domain: str) -> list[Finding]:
    findings: list[Finding] = []
    path = Path(path)
    if not path.exists():
        return findings
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = obj.get("info", {})
        url = obj.get("matched-at") or obj.get("host") or ""
        findings.append(Finding(
            id=_finding_id(domain, url, f"nuclei:{info.get('name', '')}"),
            target=domain, url=url,
            vuln_class=f"nuclei:{info.get('type', 'unknown')}",
            severity=(info.get("severity") or "info").lower(),
            confidence="confirmed", source="known",
            title=info.get("name", "nuclei template"),
            impact=info.get("description", ""),
            evidence="nuclei template match",
            command="nuclei -l live.txt -severity medium,high,critical -jsonl",
            raw_ref="recon/<domain>/nuclei.jsonl",
        ))
    return findings


def normalize_llm(path: Path, domain: str) -> list[Finding]:
    findings: list[Finding] = []
    path = Path(path)
    if not path.exists():
        return findings
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return findings
    for endpoint in data.get("endpoints", []):
        url = endpoint.get("url", "")
        for result in endpoint.get("results", []):
            if not result.get("confirmed"):
                continue
            name = result.get("name", "")
            findings.append(Finding(
                id=_finding_id(domain, url, f"llm:{name}"),
                target=domain, url=url, vuln_class=f"llm:{name}",
                severity=LLM_SEVERITY.get(name, "medium"),
                confidence="confirmed", source="custom",
                title=f"LLM: {name}",
                impact=IMPACTS.get(name, "LLM endpoint behaves abnormally under probing."),
                evidence=f"baseline + 3 samples; verdict: {result.get('verdict')}",
                command="python run.py scan <domain> (llm-probe stage)",
                llm=LlmEvidence(
                    payload=result.get("payload", ""),
                    baseline=result.get("baseline", ""),
                    samples=result.get("samples", []),
                    verdict_rule=result.get("verdict", ""),
                ),
                fix=f"Mitigate the '{name}' pattern on {url}; see PLAN.md section 12.",
                raw_ref="recon/<domain>/llm-probes.json",
            ))
    return findings


_FFUF_RESULT = re.compile(r"(?:^|::)(\S+)\s+\[Status: (\d+), Size: (\d+)", re.MULTILINE)


def normalize_ffuf(path: Path, domain: str) -> list[Finding]:
    """Discovered paths are leads, not vulns: low/info, probable, custom."""
    findings: list[Finding] = []
    path = Path(path)
    if not path.exists():
        return findings
    text = path.read_text(errors="replace").replace("\r", "\n")
    for m in _FFUF_RESULT.finditer(text):
        word, status = m.group(1), m.group(2)
        findings.append(Finding(
            id=_finding_id(domain, word, f"ffuf:{status}"),
            target=domain, url=word,
            vuln_class=f"ffuf:{status}",
            severity="low" if status == "200" else "info",
            confidence="probable", source="custom",
            title=f"Discovered path /{word} (HTTP {status})",
            impact="Unlinked path found by brute force; check it is meant to be public.",
            evidence=m.group(0),
            command=f"ffuf -u http(s)://{domain}/FUZZ -w recon/words.txt -rate 50 -ac",
            raw_ref="recon/<domain>/ffuf.txt",
        ))
    return findings


_ATTACK_SEV = {
    "default-credentials": "high", "sqli-login": "high", "sqli-search-bypass": "high",
    "sqli-search-error": "medium", "unauth-user-listing": "medium",
    "reflected-xss": "medium", "sensitive-file": "medium",
}
_ATTACK_TITLES = {
    "default-credentials": "Default admin credentials work",
    "sqli-login": "SQL injection bypasses login",
    "sqli-search-bypass": "SQL injection in product search returns all products",
    "sqli-search-error": "Unterminated quote errors in product search (SQLi suspected)",
    "unauth-user-listing": "User list exposed without login",
    "reflected-xss": "Reflected XSS in product search",
    "sensitive-file": "Sensitive file exposed without login",
}


def normalize_attack(path: Path, domain: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError):
        return findings
    for a in data.get("attempts", []):
        if a.get("verdict") not in ("confirmed", "suspected"):
            continue
        name = a.get("name", "attack")
        findings.append(Finding(
            id=_finding_id(domain, a.get("url", ""), f"attack:{name}"),
            target=domain, url=a.get("url", ""),
            vuln_class=f"attack:{name}",
            severity=_ATTACK_SEV.get(name, "medium"),
            confidence="confirmed" if a["verdict"] == "confirmed" else "probable",
            source="custom",
            title=_ATTACK_TITLES.get(name, name),
            impact=a.get("detail", ""),
            evidence=f"{a.get('method')} {a.get('url')} -> HTTP {a.get('status')}: {a.get('snippet', '')[:160]}",
            command=f"{a.get('method')} {a.get('url')} (attack stage)",
            raw_ref="recon/<domain>/attack.json",
        ))
    return findings


def normalize_js_secrets(path: Path, domain: str) -> list[Finding]:
    findings: list[Finding] = []
    path = Path(path)
    if not path.exists():
        return findings
    lines = [l for l in path.read_text().splitlines() if l.strip()]
    if not lines:
        return findings
    findings.append(Finding(
        id=_finding_id(domain, "js", "js-secrets"),
        target=domain, url="js", vuln_class="js-secrets",
        severity="medium", confidence="probable", source="custom",
        title="Hard-coded secrets in JavaScript",
        impact=f"{len(lines)} potential secret(s) found in JS bundles.",
        evidence="\n".join(lines[:10]),
        command="jsluice secrets (Stage 1)",
        fix="Move secrets to the backend / a vault; rotate any that are live.",
        raw_ref="recon/<domain>/js-secrets.txt",
    ))
    return findings


def normalize_all(config, paths) -> list[Finding]:
    findings: list[Finding] = []
    findings += normalize_nuclei(paths.nuclei, config.domain)
    findings += normalize_ffuf(paths.ffuf, config.domain)
    findings += normalize_attack(paths.attack, config.domain)
    findings += normalize_llm(paths.llm_probes, config.domain)
    findings += normalize_js_secrets(paths.js_secrets, config.domain)

    seen = set()
    deduped: list[Finding] = []
    for finding in findings:
        key = (finding.target, finding.url, finding.vuln_class)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    deduped.sort(key=lambda f: (order.get(f.severity, 5), f.vuln_class))
    return deduped
