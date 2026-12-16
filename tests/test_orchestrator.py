"""End-to-end pipeline tests (dry-run, no network)."""
from src.orchestrator import parse_targets, scan


def test_parse_targets(tmp_path):
    csv = tmp_path / "targets.csv"
    csv.write_text("# comment\nexample.com, api.example.com, note, true\n"
                   "other.org\n")
    rows = parse_targets(csv)
    assert rows == [("example.com", "api.example.com", "note", True),
                    ("other.org", "", "", False)]


def test_dry_run_end_to_end_writes_artifacts(tmp_path):
    csv = tmp_path / "targets.csv"
    csv.write_text("example.com\n")
    reports = scan(csv, dry_run=True, recon_root=tmp_path / "recon",
                   out_root=tmp_path / "out")
    assert len(reports) == 1
    recon = tmp_path / "recon" / "example.com"
    out = tmp_path / "out" / "example.com"
    assert (recon / "llm-surface.txt").exists()
    assert (out / "report.md").exists()
    assert (out / "report.html").exists()
    assert (out / "findings.json").exists()
    assert reports[0].target == "example.com"


def test_missing_csv_is_not_a_crash(tmp_path):
    assert parse_targets(tmp_path / "nope.csv") == []
