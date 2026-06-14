# SIFT-CRS Argus

SIFT-CRS is a Team-Atlanta-inspired DFIR cyber reasoning system for Protocol
SIFT. It turns forensic investigation into a controlled loop:

```text
Register evidence -> run typed MCP tools -> generate candidate findings -> verify -> self-correct -> report
```

Non-negotiable rule:

```text
No evidence reference -> no finding.
No verifier pass -> no confirmed claim.
No execution log -> no report inclusion.
```

This repository currently implements Phases 1 through 5:

- repository and Python package skeleton
- JSON Schemas and validating example JSON files
- evidence registration with SHA-256 hashing
- evidence ledger writing
- append-only execution log JSONL
- typed mock forensic tools with schema-validated inputs and outputs
- candidate finding generation from tool output
- deterministic verifier decisions for finding status and confidence
- bounded deterministic self-correction with targeted typed-tool follow-up
- deterministic unit tests for schemas, evidence registration, typed tools, and
  verifier/self-correction behavior

It does not implement arbitrary shell execution, final report generation, or a
web UI yet.

## Local Setup

Use Python 3.10 or newer. On this box, the interpreter is `python3`. A virtual
environment is recommended because some Linux distributions block direct
system-wide `pip` installs.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
```

Run the test suite:

```bash
python3 -m pytest -q
```

For a no-install checkout using the system packages already on this box, prefix
CLI commands with `PYTHONPATH=src`.

## Demo Evidence Registration

Register the included demo evidence fixture:

```bash
python -m sift_crs demo examples/demo_evidence.txt --case-id case-001 --analysis-root analysis
```

No-install equivalent:

```bash
PYTHONPATH=src python3 -m sift_crs demo examples/demo_evidence.txt --case-id case-001 --analysis-root analysis
```

Expected Phase 2 outputs:

```text
analysis/
  case-001/
    evidence_ledger.json
    execution_log.jsonl
```

Register any local evidence file explicitly:

```bash
python -m sift_crs register-evidence /path/to/evidence.bin --case-id case-001 --analysis-root analysis --evidence-id ev-disk01
```

Registration reads evidence bytes to compute SHA-256 and file size. It does not
write to the evidence path. Mutable project outputs are kept under the selected
analysis root.

## Verifier Demo

Run the Phase 4 verifier demo:

```bash
PYTHONPATH=src python3 -m sift_crs verifier-demo examples/demo_evidence.txt --case-id case-001 --analysis-root analysis --evidence-id ev-demo
```

The demo registers evidence, runs the typed `mock_analyze_prefetch` tool, writes
a candidate finding that overclaims persistence from Prefetch execution output,
and deterministically downgrades it. Expected outputs include:

```text
analysis/
  case-001/
    evidence_ledger.json
    execution_log.jsonl
    findings.json
    verifier_report.json
    tool_runs/
```

Verifier decisions are appended to `execution_log.jsonl` as
`finding_verifier_decision` events. Rejected findings are not reportable;
report-facing findings are limited to `verified`, `downgraded`, or
`needs_human_review`.

## Self-Correction Demo

Run the Phase 5 bounded self-correction demo:

```bash
PYTHONPATH=src python3 -m sift_crs self-correction-demo examples/demo_evidence.txt --case-id case-001 --analysis-root analysis --evidence-id ev-demo --max-iterations 2
```

The demo registers evidence, runs `mock_analyze_prefetch`, writes a candidate
persistence finding that overclaims from Prefetch output, lets the verifier
downgrade it, then runs a targeted `mock_parse_registry_run_key` follow-up. The
finding is re-verified only after that typed tool output exists.

Expected Phase 5 outputs include:

```text
analysis/
  case-001/
    evidence_ledger.json
    execution_log.jsonl
    findings.json
    verifier_report.json
    correction_trace.json
    tool_runs/
```

Correction actions are appended to `execution_log.jsonl` as
`self_correction_iteration` events. Each event records the iteration index,
trigger, typed action selected, and outcome. The hard `--max-iterations` cap
prevents runaway correction attempts.

## Schema Examples

The examples in `examples/*.json` validate against the schemas in `schemas/`.
The unit tests perform this validation with `jsonschema`.
