# AGENTS.md - Web Scan Pipeline Runbook

You are the scan agent. You run the pipeline in `PLAN.md` for every target in scope.
This file wires the stages together. Each stage reads the file the previous stage wrote.
Follow it in order. Do not skip a handoff.

## Hard rules (always on)

1. Only touch what is in `recon/<domain>/scope.txt`. Out of scope = stop and ask.
2. Stay under 50 requests/second per target. If a tool asks for more, lower it.
3. Loud tools (`ffuf`, `nuclei`) send thousands of requests. Confirm with the human before
   running them, unless `--auto` was given.
4. Never log in, change, or delete anything on the target. Read-only by default.
5. Save every tool's raw output under `recon/<domain>/`. Never delete it.
6. One target failing must not stop the batch. Catch, record, move to the next.
7. If an AI on a free model runs this and the model may train on input, keep client data off it.
8. LLM probes: send a baseline first, run each payload 3x (models are non-deterministic),
   cap the count per endpoint, and gate tool-use probes that mutate state behind `--auto`.

## Scope

- `targets.csv` rows: `domain, subdomains, notes, auth` (last two optional).
- Build `scope.txt` per domain before anything touches the site.
- Subdomains: explicit list wins. Otherwise all of `<domain>` and its subdomains are in scope.

## The chain (run top to bottom, per target)

### Stage 1 - Map the surface (low noise, passive first)

```
subfinder -d <domain> -o recon/subs.txt
# human filter: drop subs on other companies' services, drop out-of-scope names
httpx -l recon/subs.txt -title -tech-detect -status-code -o recon/live.txt
gowitness scan -f recon/live.txt --write-db        # screenshots = visual evidence
waymore -i <domain> -mode U -oU recon/old-urls.txt # deleted / historical URLs
katana -list recon/live.txt -jc -d 3 -o recon/crawl.txt   # live links + JS files
grep '\.js' recon/crawl.txt | sort -u | xargs jsluice urls    | jq -r .url | sort -u > recon/api-routes.txt
grep '\.js' recon/crawl.txt | sort -u | xargs jsluice secrets > recon/js-secrets.txt
# LLM surface: flag chat/completions/ask/agent/prompt/mcp endpoints, text/event-stream,
# and vendor signals (OpenAI/Anthropic/Claude/Gemini/GPT/LangChain/MCP) from
# api-routes.txt + crawl.txt + httpx tech-detect  ->  recon/llm-surface.txt
# (empty llm-surface.txt = skip the LLM probe battery in Stage 3)
```

Handoff: `subs.txt -> live.txt -> crawl.txt -> api-routes.txt / js-secrets.txt / llm-surface.txt`.
`js-secrets.txt` and `llm-surface.txt` findings are tagged `source = custom`.

### Stage 2 - Network layer (the guide skips this; we do not)

```
nmap -sV -sC -oN recon/ports.txt <live-hosts>
testssl.sh <live-host> > recon/tls.txt
```

Handoff: live hosts from `live.txt` feed nmap + testssl. Weak TLS / open ports = findings.

### Stage 3 - Vulnerability probe (loud)

```
curl -sLo recon/words.txt https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt
ffuf -u https://<target>/FUZZ -w recon/words.txt -rate 50 -ac > recon/ffuf.txt
nuclei -l recon/live.txt -severity medium,high,critical -rl 50 -jsonl > recon/nuclei.jsonl
# LLM probe battery against each endpoint in recon/llm-surface.txt (design in PLAN.md section 12):
# baseline first, then the injection payloads, each run 3x  ->  recon/llm-probes.json
```

Handoff: `live.txt` feeds nuclei. `ffuf` finds unlinked pages (e.g. hidden `/admin`).
`llm-surface.txt` feeds the LLM probe battery.
Tag: nuclei = `source = known` (published bugs only - a clean nuclei run is NOT a clean site).
Tag: LLM findings = `source = custom`; `confidence = confirmed` only on a sentinel token.

## Triage (after the chain, per target)

1. Parse every `recon/<domain>/*` output into the finding schema in `PLAN.md` section 5.
2. Dedupe on (target, url, vuln-class).
3. Every finding needs: severity, confidence, `source` (known|custom), and `evidence`
   (the exact command + request/response that proves it). No evidence, no finding.
   LLM findings carry the baseline + all 3 samples as evidence (PLAN.md section 12).
4. Compute the per-target risk score.

## Report (last step, per target)

Write `out/<domain>/report.md` and `report.html`, plus `findings.json`.
Per finding, in order: title + severity, plain-English impact, evidence (command + req/resp),
source tag, and a concrete fix. Start the report with an executive summary:
overall risk, counts by severity, top 5 to fix first.

Then tell the human, in plain words: what you found, the command behind each finding,
and what to check by hand first (custom findings before known ones).

## Practice

`docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop`
scope = `localhost:3000`, skip subfinder + waymore. Known-broken, safe, fast.
