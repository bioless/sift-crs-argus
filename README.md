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

This repository currently implements Phase 1 and Phase 2 only:

- repository and Python package skeleton
- JSON Schemas and validating example JSON files
- evidence registration with SHA-256 hashing
- evidence ledger writing
- append-only execution log JSONL
- deterministic unit tests for schemas and evidence registration

It does not implement forensic parsers, arbitrary shell execution, a verifier,
report generation, or a web UI yet.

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
python -m pytest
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

## Schema Examples

The examples in `examples/*.json` validate against the schemas in `schemas/`.
The unit tests perform this validation with `jsonschema`.
