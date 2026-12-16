"""Tests for risk scoring and report rendering (md + html + json)."""
from src.config import ScanConfig
from src.report import build_report, render_html, render_markdown, risk_score, write_reports
from src.schema import Finding


def _finding(sev, title, vuln):
    return Finding(target="example.com", url="u", vuln_class=vuln,
                   severity=sev, confidence="confirmed", source="custom",
                   title=title, impact="imp", evidence="ev", command="cmd",
                   fix="fix")


def test_risk_score_bounded():
    findings = [_finding("critical", "a", "a"), _finding("high", "b", "b")]
    assert risk_score(findings) == 60.0
    assert risk_score([_finding("critical", "a", "a")] * 10) == 100.0


def test_build_report_counts_and_top():
    report = build_report(
        ScanConfig(domain="example.com"),
        [_finding("high", "h", "h"), _finding("medium", "m", "m"),
         _finding("critical", "c", "c")])
    assert report.counts_by_severity["critical"] == 1
    assert report.counts_by_severity["high"] == 1
    assert report.top_fixes[0].severity == "critical"


def test_markdown_and_html_contain_key_bits():
    report = build_report(ScanConfig(domain="example.com"),
                          [_finding("high", "MyVuln", "x")])
    md = render_markdown(report)
    html = render_html(report)
    assert "MyVuln" in md and "Executive Summary" in md
    assert "MyVuln" in html and "example.com" in html


def test_write_reports_creates_files(tmp_path):
    config = ScanConfig(domain="example.com", recon_root=tmp_path,
                        out_root=tmp_path / "out")
    report = build_report(config, [_finding("medium", "m", "m")])
    files = write_reports(config, report)
    assert all(f.exists() for f in files)
    assert (config.out_dir / "report.md").exists()
    assert (config.out_dir / "report.html").exists()
    assert (config.out_dir / "findings.json").exists()
