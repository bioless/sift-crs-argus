# Quality Review

## Scope Reviewed

- `src/sift_crs/*`: evidence registration, audit logging, typed tool execution,
  deterministic verifier, self-correction, reporting, audit package export, CLI.
- `schemas/*`: evidence ledger, finding, tool-run, execution-log, typed tool
  input schemas, plugin manifest schema.
- `tests/*`: coverage for registrar, typed tools, verifier, self-correction,
  reporting, schema validation, real EVTX wrapper.
- `README.md`: documented guardrails, demos, report/export behavior.

## Issues Found

- Medium: generated execution logs could violate their own schema after report
  or audit package generation. The code emitted `report_generated` and
  `audit_package_exported`, but `execution-log.schema.json` did not allow those
  event types.
- Medium: path-like identifiers were not rejected at the earliest boundary.
  `case_id`, caller-supplied `evidence_id`, and caller-supplied `tool_run_id`
  could contain characters outside the schema identifier pattern before later
  path confinement checks ran.
- High: verifier support was too coarse for content-bearing artifacts. A
  supported artifact type was enough to verify a claim even when the claim named
  an executable or event ID not present in the parsed artifact content.

## Fixes Made

- Added `report_generated` and `audit_package_exported` to the execution-log
  schema and added report/export tests that validate generated JSONL events.
- Added shared identifier validation for `case_id`, `evidence_id`, and
  `tool_run_id`, plus a schema pattern for `tool_run_id`.
- Added deterministic verifier content checks for current artifact outputs:
  Prefetch program names, Registry Run key value/command text, and EVTX event
  IDs. Claims that name absent executable or event identifiers are rejected.
- Added regression tests for path-like identifiers and claim/artifact content
  mismatch.

## Left As-Is

- Report generation continues to include only `verified` and `downgraded`
  findings as conclusions. `needs_human_review` remains excluded from
  conclusions because the project guardrail is that unverified claims must not
  become report conclusions.
- The real EVTX parser still invokes a specific parser subprocess without a
  shell. This is a typed tool implementation detail, not an exposed arbitrary
  `run_shell(command: string)` capability.
- Artifact payloads remain locally structured JSON rather than separately
  schema-validated artifact schemas. The existing tool-run contract and
  verifier checks are now stricter, and adding artifact schemas would be a
  larger contract expansion than this review required.

## PR #6 review responses

- P1 integrity: `parse_evtx_real` now re-hashes the registered EVTX file before
  parser resolution or parsing. A mismatch returns a failed tool-run with an
  `evidence_hash_mismatch` artifact containing the freshly observed SHA-256 and
  the registered ledger SHA-256. Successful and failed real-parser artifacts use
  the freshly computed `source_sha256`.
- P1 supply-chain: parser resolution no longer searches `PATH` or
  `~/.local/bin`. The documented order is current-interpreter module execution
  first, then trusted absolute `/usr/local/bin/evtx_dump.py`, then trusted
  absolute `/usr/local/bin/evtx_dump`.
- P1 robustness: subprocess stdout is streamed to files under the tool-run
  directory instead of buffered in memory. `max_output_bytes` is configurable and
  produces an `output_too_large` failure artifact when exceeded.
- P2 timeout: `timeout_seconds` is now a typed input with a one-hour default.
  Timeout failures return structured `subprocess_timeout` artifacts.
- P2 correctness: real EVTX records now document and emit
  `source.record_number` only. `record_offset` was removed because standard
  python-evtx XML does not expose a reliable offset.
- Lookup fallback: trusted readable non-executable `evtx_dump.py` scripts are
  run with `sys.executable`, so `/usr/local/bin/evtx_dump.py` does not need the
  executable bit.
- Test portability: fake parser helpers now use `#!/usr/bin/env python3`.
