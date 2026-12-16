"""Tests for config, canonical recon paths, and scope enforcement."""
from src.config import ReconPaths, ScanConfig


def test_paths_are_canonical(tmp_path):
    recon = tmp_path / "recon"
    paths = ReconPaths("example.com", recon_root=recon)
    assert paths.base == recon / "example.com"
    assert paths.live == recon / "example.com" / "live.txt"
    assert paths.llm_surface == recon / "example.com" / "llm-surface.txt"


def test_dry_run_is_default():
    config = ScanConfig(domain="example.com")
    assert config.dry_run is True
    assert config.auto is False


def test_subdomain_in_scope():
    config = ScanConfig(domain="example.com")
    assert config.in_scope("https://example.com/x")
    assert config.in_scope("https://api.example.com/x")
    assert not config.in_scope("https://evil.com/x")


def test_explicit_sublist_wins():
    config = ScanConfig(domain="example.com",
                        subdomains="api.example.com, www.example.com")
    assert config.in_scope("https://api.example.com/x")
    assert not config.in_scope("https://example.com/x")
