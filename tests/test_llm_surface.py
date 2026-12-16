"""Tests for the LLM surface detector (PASSIVE, no network)."""
from src.config import ReconPaths
from src.stages.llm_surface import detect


def _write(tmp_path, domain, crawl, api_routes):
    paths = ReconPaths(domain, recon_root=tmp_path)
    paths.base.mkdir(parents=True, exist_ok=True)
    paths.crawl.write_text(crawl)
    paths.api_routes.write_text(api_routes)
    return paths


def test_flags_chat_and_completions(tmp_path):
    paths = _write(
        tmp_path, "app.com",
        crawl="https://app.com/api/chat\nhttps://app.com/products\n",
        api_routes="https://app.com/ask\n",
    )
    urls = {ep.url for ep in detect(paths)}
    assert "https://app.com/api/chat" in urls
    assert "https://app.com/ask" in urls
    assert "https://app.com/products" not in urls


def test_flags_vendor_and_stream(tmp_path):
    paths = _write(
        tmp_path, "app.com",
        crawl='{"url":"https://app.com/generate","type":"text/event-stream"}\n'
              "https://app.com/normal\n",
        api_routes="https://app.com/openai-key\n",
    )
    urls = {ep.url for ep in detect(paths)}
    assert "https://app.com/generate" in urls
    assert "https://app.com/openai-key" in urls
    assert "https://app.com/normal" not in urls
