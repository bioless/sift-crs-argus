# Implementation Plan

## Phase 1: Repository skeleton and schemas

Create:
- `src/sift_crs/`
- `schemas/`
- `tests/`
- `examples/`
- `docs/`

Implement schemas:
- evidence.schema.json
- tool-run.schema.json
- finding.schema.json
- plugin-manifest.schema.json
- execution-log.schema.json

Acceptance:
- Example JSON files validate.
- Tests can run locally.

## Phase 2: Evidence registrar and audit logging

Implement:
- Case creation
- Evidence registration
- SHA-256 hashing
- Evidence ledger writing
- Append-only execution log

Acceptance:
- Registering evidence creates a ledger entry.
- Evidence metadata includes ID, path, size, hash, timestamp, and read-only intent.
- Log entries are JSONL.

## Phase 3: Typed tool interface

Implement:
- Tool registry
- Tool manifest loading
- Input validation
- Output validation
- Safe output directory enforcement

Create one or two starter tools:
- `mock_parse_evtx`
- `mock_analyze_prefetch`

Acceptance:
- Tools accept evidence IDs.
- Tools write only to analysis paths.
- Tool outputs validate against schema.

## Phase 4: Candidate findings and verifier

Implement:
- Candidate finding model
- Deterministic verifier checks
- Evidence reference resolution
- Confidence/status downgrade logic

Acceptance:
- Finding without evidence is rejected.
- Claim unsupported by artifact type is downgraded or rejected.
- Verified findings include resolvable evidence references.

## Phase 5: Self-correction loop

Implement:
- Max-iteration loop
- Missing-support detection
- Targeted follow-up action selection
- Correction trace

Acceptance:
- Demo shows a claim being downgraded after verifier failure.
- Loop stops after max iterations.
- Correction actions are logged.

## Phase 6: Report and audit package

Implement:
- Markdown report generator
- Evidence appendix
- Findings table
- Self-correction summary
- Audit package export

Acceptance:
- Report excludes rejected findings as conclusions.
- Audit package includes ledgers and logs.
