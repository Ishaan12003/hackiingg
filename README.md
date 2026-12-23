# hackscan

Multi-site web vulnerability scanner. It maps a target's attack surface, probes for
holes, and emits founder-friendly reports with evidence and fixes.

This is an **orchestrator**, not a detection engine. It wraps battle-tested tools
(`subfinder`, `httpx`, `katana`, `nuclei`, ...) and adds the parts they lack: a
normalized finding schema, per-target isolation, and an LLM probe battery.

## Docs
- `PLAN.md` - the design. Read this first.
- `AGENTS.md` - the runbook that wires the stages together.
- `DECISIONS.md` - a log of every non-obvious decision and why.

## Layout
```
src/
  orchestrator.py     # drives stages 0-5 per target
  stages/             # one file per tool wrapper
  normalize.py        # raw tool output -> finding schema
  report.py           # findings -> markdown + HTML
  llm_surface.py      # (in stages/) detect LLM endpoints
  llm_probe.py        # (in stages/) LLM probe battery + verdict engine
recon/<domain>/       # raw tool outputs (kept locally)
out/<domain>/         # report.md, report.html, findings.json
```

## Quick start
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python run.py example.com           # dry-run: print the commands it would run
python run.py example.com --run     # actually run the pipeline
python run.py --csv targets.csv     # a whole batch, sequentially
```

The 10 external tools are installed separately (see PLAN.md section 10). Until they are
installed, run with `--run` only for stages whose tool is present; `--dry-run` (the
default) needs no tools.
