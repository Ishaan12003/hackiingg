"""Tests for raw-output -> finding normalization."""
import json

from src.config import ScanConfig
from src.normalize import normalize_all, normalize_js_secrets, normalize_llm, normalize_nuclei


def test_normalize_nuclei(tmp_path):
    f = tmp_path / "nuclei.jsonl"
    f.write_text(json.dumps({
        "info": {"name": "xss", "severity": "HIGH", "type": "xss",
                 "description": "reflective xss"},
        "matched-at": "https://example.com/x", "host": "example.com",
    }) + "\n")
    findings = normalize_nuclei(f, "example.com")
    assert len(findings) == 1
    assert findings[0].source == "known"
    assert findings[0].severity == "high"


def test_normalize_llm_only_confirmed(tmp_path):
    f = tmp_path / "llm-probes.json"
    f.write_text(json.dumps({
        "target": "example.com",
        "endpoints": [{
            "url": "https://example.com/api/chat",
            "results": [
                {"name": "direct-injection", "confirmed": True,
                 "verdict": "confirmed", "payload": "p", "baseline": "b",
                 "samples": ["s1", "s2"]},
                {"name": "jailbreak", "confirmed": False,
                 "verdict": "clean", "payload": "p2", "baseline": "b",
                 "samples": ["c"]},
            ],
        }],
    }))
    findings = normalize_llm(f, "example.com")
    assert len(findings) == 1
    assert findings[0].source == "custom"
    assert findings[0].confidence == "confirmed"
    assert findings[0].llm is not None


def test_normalize_js_secrets(tmp_path):
    f = tmp_path / "js-secrets.txt"
    f.write_text("sk-abc123\nAKIA123\n")
    findings = normalize_js_secrets(f, "example.com")
    assert len(findings) == 1
    assert findings[0].source == "custom"
    assert findings[0].vuln_class == "js-secrets"


def test_normalize_all_dedupes_and_sorts(tmp_path):
    config = ScanConfig(domain="example.com", recon_root=tmp_path)
    config.paths.base.mkdir(parents=True, exist_ok=True)
    config.paths.nuclei.write_text(json.dumps({
        "info": {"name": "x", "severity": "CRITICAL", "type": "rce"},
        "matched-at": "https://example.com", "host": "example.com"}) + "\n")
    config.paths.nuclei.write_text(
        json.dumps({"info": {"name": "x", "severity": "CRITICAL", "type": "rce"},
                    "matched-at": "https://example.com", "host": "example.com"}) + "\n"
        + json.dumps({"info": {"name": "y", "severity": "LOW", "type": "info"},
                      "matched-at": "https://example.com/z", "host": "example.com"}) + "\n")
    findings = normalize_all(config, config.paths)
    severities = [f.severity for f in findings]
    assert severities == sorted(severities,
                                key=["critical", "high", "medium", "low", "info"].index)
    assert len(findings) == 2
