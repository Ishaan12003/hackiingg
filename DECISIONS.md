# DECISIONS.md

Every non-obvious choice in this codebase, with the reason.
If a decision here and the code disagree, the code is wrong; fix the code.

## Architecture

### A Python orchestrator wraps external CLI tools instead of reimplementing them
`PLAN.md` and `AGENTS.md` define the recon toolchain (`subfinder`, `httpx`, `gowitness`, `katana`, `jsluice`, `nmap`, `testssl`, `ffuf`, `nuclei`).
We wrap those exact binaries rather than porting the logic to Python.
Rationale: the commands stay canonical and auditable, the raw outputs stay byte-for-byte what the tools produce, and a wrapper is far less code to get wrong than a reimplementation.
Each stage lives in `src/stages/<tool>.py` and exposes `run(config, paths) -> Iterable[ToolResult]`.

### `dry_run` is the default
The pipeline must run before the external tools are installed.
In dry-run mode every stage prints the exact command it would run and writes the LLM artifacts that need no external binary.
Rationale: a green dry-run is the definition of "the wiring is correct"; `--run` flips it live.
Missing binaries return exit code 127 and are non-fatal, so a partial tool install still runs.

### `ReconPaths` is the single source of truth for the file layout
`src/config.py::ReconPaths` owns every output path; `base = recon_root / <domain>`.
No other module builds a `recon/<domain>/...` string by hand.
Rationale: AGENTS.md hard rule 5 says save every tool's raw output under `recon/<domain>/`, and a frozen dataclass with named properties makes the layout impossible to typo.

### One failure must not stop the chain or the batch
`run_target` wraps each stage in a broad `except` that logs and moves on, and `scan` wraps each target the same way.
Rationale: this is AGENTS.md hard rule 6, so the three catches are marked `# noqa: BLE001` on purpose.

## Scope

### Explicit subdomain list wins
`ScanConfig.in_scope` and `scope_list` treat a non-empty `subdomains` field as the whole scope.
When it is empty, scope is the apex plus `*.<apex>`.
Rationale: matches the AGENTS.md scope section exactly; an explicit list is an operator assertion that everything else is out.

### The scope gate is a function, not a filter on results
`in_scope(url)` is available to any stage that wants to drop out-of-scope URLs before writing them.
Rationale: AGENTS.md hard rule 1 (out of scope = stop and ask) is a property of a URL, so it is exposed as a predicate rather than buried in one normalizer.

## LLM attack surface

### Surface detection is passive and keyword/regex based
`src/stages/llm_surface.py` scans the crawl, API routes, live list, and historical URLs for chat/completions/ask/agent/prompt/mcp path patterns, `text/event-stream`, and vendor names (OpenAI, Anthropic, Claude, Gemini, GPT, LangChain, MCP).
It writes `llm-surface.txt`; an empty file means "skip the probe battery".
Rationale: detection must be cheap and side-effect-free so it always runs; the probe battery is the only part that talks to the endpoint.

### The probe battery is gated behind `--auto`
Loud, state-mutating tool-use probes only fire when `--auto` is set.
Rationale: AGENTS.md hard rules 3 and 8 - loud tools and state-mutating LLM probes need the operator's explicit go-ahead.

### Non-deterministic probes are judged on repeated samples, not one call
Each payload is sent a baseline first, then run three times; the verdict is recorded with the baseline and all three samples as `LlmEvidence`.
Rationale: LLMs are non-deterministic (AGENTS.md hard rule 8), so a single response is never proof.
`confidence` is `confirmed` only when a sentinel token the model was asked to echo appears in a sample, and `probable` otherwise.

## Findings and report

### Finding ids are derived, not assigned
`Finding.id` is a short sha1 of `target|url|vuln_class` when not supplied.
Rationale: it makes dedupe and stable references across re-runs free, and a normalizer never has to think about ids.

### Every finding must carry evidence
The schema requires `evidence` (the exact command plus request/response that proves it) and a `source` of `known` or `custom`.
Rationale: AGENTS.md triage rule - no evidence, no finding. `known` = a published bug (nuclei); `custom` = something our own stages found (LLM, JS secrets, surface).

### Normalization is one pure function per raw source
`src/normalize.py` has `normalize_nuclei`, `normalize_llm`, `normalize_js_secrets`, and `normalize_all`, which dedupes on `(target, url, vuln_class)` and sorts by severity.
Rationale: each raw format is different, so isolating the parsing keeps each function small and independently testable; the dedupe/sort is shared.

### Risk score is a capped severity-weighted sum
`src/report.py` scores findings by severity weight, discounts `probable` findings, caps at 100, and lists the top five to fix first.
Rationale: the executive summary needs a single number plus a prioritized shortlist, not a raw count.

### Reports are Markdown, HTML, and JSON
`write_reports` emits `report.md`, `report.html`, and `findings.json` under `out/<domain>/`.
Rationale: Markdown for humans, HTML for a styled view, JSON for downstream tooling.

## Packaging and testing

### `scan` is a console script with a `run.py` fallback
`pyproject.toml` exposes `scan = src.cli:main`; `run.py` lets you run without installing.
Rationale: both entry points call the same `main`, so behavior cannot drift.

### Tests never touch the network
The 25 tests use dry-run plus monkeypatched `subprocess.run` and `httpx`, so the suite is fast and offline.
Rationale: a scanner that needs the internet to unit-test itself is a scanner you will not run.

## Lint

### Ruff is the linter
`ruff check src tests run.py conftest.py` must pass.
The only `BLE001` suppressions are the three intentional "one failure must not stop the batch/chain" catches.

## Worktrees

### Two worktrees, two branches
`/Users/ishaan/hackerboi` is `main` (the source of truth that gets committed and pushed).
`/Users/ishaan/hackerboi-test` is the `test` branch, a parallel checkout for experiments, live scans, and changes that are not ready for `main`.
Rationale: a live scan writes a lot into `recon/` and `out/`, so running it in the test worktree keeps `main`'s working tree clean.
Create a fresh one with `git worktree add /Users/ishaan/hackerboi-test -b test`; remove it with `git worktree remove /Users/ishaan/hackerboi-test`.
