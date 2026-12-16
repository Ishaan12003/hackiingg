"""Stage 1: mine JS for API routes and hard-coded secrets (two shell pipelines)."""
import shlex

from .base import run_tool


def run(config, paths):
    if "jsluice" in config.skip:
        return []
    crawl = shlex.quote(str(paths.crawl))
    urls_script = (
        f"grep '\\.js' {crawl} | sort -u | xargs jsluice urls | jq -r .url | sort -u"
    )
    secrets_script = f"grep '\\.js' {crawl} | sort -u | xargs jsluice secrets"
    return [
        run_tool(
            "jsluice-urls", urls_script, shell=True,
            write_stdout=paths.api_routes,
            timeout=config.timeout, dry_run=config.dry_run,
        ),
        run_tool(
            "jsluice-secrets", secrets_script, shell=True,
            write_stdout=paths.js_secrets,
            timeout=config.timeout, dry_run=config.dry_run,
        ),
    ]
