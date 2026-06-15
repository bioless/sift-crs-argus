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

This repository currently implements Phases 1 through 6:

- repository and Python package skeleton
- JSON Schemas and validating example JSON files
- evidence registration with SHA-256 hashing
- evidence ledger writing
- append-only execution log JSONL
- typed mock forensic tools and one real EVTX parser wrapper with
  schema-validated inputs and outputs
- candidate finding generation from tool output
- deterministic verifier decisions for finding status and confidence
- bounded deterministic self-correction with targeted typed-tool follow-up
- structured markdown investigative report generation from verified and
  downgraded findings only
- audit-package export containing the report, ledgers, verifier output, and
  append-only execution log
- deterministic unit tests for schemas, evidence registration, typed tools, and
  verifier/self-correction/reporting behavior

It does not implement arbitrary shell execution or a web UI.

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

## Real EVTX Parser

`parse_evtx_real` is a typed read-only wrapper around python-evtx's
`evtx_dump`. It accepts only a registered `evidence_id`; raw evidence paths are
rejected by the input schema.

Before invoking the parser, the wrapper re-hashes the registered evidence file.
If the current on-disk SHA-256 differs from the evidence ledger hash, the
tool-run returns `status: failure` and writes a structured
`evidence_hash_mismatch` artifact that records the freshly computed hash.

Parser resolution avoids attacker-influenced `PATH` lookup. Resolution order is:

1. `sys.executable -m <python-evtx evtx_dump module>` for known module names.
2. Trusted absolute `/usr/local/bin/evtx_dump.py`, run via `sys.executable`.
3. Trusted absolute `/usr/local/bin/evtx_dump`, only when it is executable.

Readable non-executable Python scripts at the trusted absolute location are run
through the current interpreter. `PATH` and `~/.local/bin` are not searched.

The subprocess stdout is streamed to a temp file under the tool-run directory,
bounded by `max_output_bytes`, and parsed from disk. Runtime is bounded by the
input `timeout_seconds`, which defaults to one hour for large forensic logs.

Example:

```bash
PYTHONPATH=src python3 -m sift_crs register-evidence /cases/security.evtx --case-id case-001 --analysis-root analysis --evidence-id ev-security
```

```bash
PYTHONPATH=src python3 - <<'PY'
from pathlib import Path
from sift_crs.evidence import CaseStore
from sift_crs.tools import builtin_tool_registry

store = CaseStore(Path("analysis"), "case-001")
tool_run = builtin_tool_registry().run(
    "parse_evtx_real",
    {
        "case_id": "case-001",
        "evidence_id": "ev-security",
        "timeout_seconds": 3600,
        "max_output_bytes": 536870912,
    },
    store,
)
print(tool_run["status"])
print(tool_run["output_path"])
PY
```

The parser output contains `artifact_type`, `evidence_id`, source SHA-256,
record count, and normalized records with EventID, channel, provider, timestamp,
and `source.record_number` from the EVTX `EventRecordID`. It does not advertise
byte offsets because standard python-evtx XML does not expose a reliable record
offset. If `evtx_dump` is missing, the file is empty, the input is not `.evtx`,
the subprocess exceeds its timeout or output cap, or parsing fails, the typed
tool-run returns `status: failure` and writes a structured failure artifact
instead of crashing.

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

## Report Generation

Generate the Phase 6 structured investigative report after verifier or
self-correction output exists:

```bash
PYTHONPATH=src python3 -m sift_crs report --case-id case-001 --analysis-root analysis --reports-root reports
```

Expected output:

```text
reports/
  case-001/
    final_report.md
```

The report is a narrative, not a raw execution log. It includes:

- an executive summary
- a structured investigative narrative built only from `verified` and
  `downgraded` findings
- a findings table with evidence-ID links and selected audit-log links
- a self-correction summary
- an evidence appendix with ID, path, SHA-256, size, and read-only intent

Rejected findings are excluded from report conclusions.

## Audit Package Export

Bundle the case audit artifacts into one export directory:

```bash
PYTHONPATH=src python3 -m sift_crs audit-package --case-id case-001 --analysis-root analysis --reports-root reports --export-root exports
```

Expected output:

```text
exports/
  case-001/
    audit_package/
      evidence_ledger.json
      execution_log.jsonl
      findings.json
      verifier_report.json
      correction_trace.json
      final_report.md
```

The export command regenerates `final_report.md` first, appends an
`audit_package_exported` event, and copies the append-only execution log into the
package.

## Schema Examples

The examples in `examples/*.json` validate against the schemas in `schemas/`.
The unit tests perform this validation with `jsonschema`.
