# Acceptance Criteria

## System-level acceptance

The project is acceptable when the following command or equivalent flow works:

```bash
python -m sift_crs demo examples/demo_case.yaml
```

Expected outputs:

```text
analysis/
  case-001/
    evidence_ledger.json
    execution_log.jsonl
    tool_runs/
    findings.json
    verifier_report.json
    correction_trace.json
reports/
  case-001/
    final_report.md
```

## Functional acceptance

- Evidence registration records file hash, size, path, and evidence ID.
- Tool calls are typed and schema-validated.
- Tool calls write only to analysis output directories.
- Findings require evidence references.
- Verifier blocks unsupported confirmed claims.
- Self-correction loop runs at least once in the demo.
- Final report includes only verified, downgraded, or clearly caveated findings.
- Audit log records every major action.

## Security acceptance

- No arbitrary shell tool is exposed.
- Evidence paths are not write targets.
- Plugin manifests declare permissions.
- Unsafe plugin manifests fail validation.
- Tests include evidence write-protection checks.

## Demo acceptance

The demo should visibly show:

1. Evidence registered.
2. Tool outputs produced.
3. Candidate finding created.
4. Verifier rejects or downgrades an overclaim.
5. Correction step runs.
6. Final report uses cautious evidence-backed language.
