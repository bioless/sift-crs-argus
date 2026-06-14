# Architecture Decisions

## ADR-001: Typed tools instead of arbitrary shell

Decision:
Use typed MCP-style forensic functions instead of exposing arbitrary command execution.

Rationale:
Forensic agent safety depends on what the system makes possible. If no destructive tool is exposed, the agent cannot call one accidentally.

Example allowed tool:
```json
{
  "name": "analyze_prefetch",
  "input": {
    "case_id": "case-001",
    "evidence_id": "disk01",
    "program_name_filter": "rclone"
  }
}
```

Example disallowed tool:
```json
{
  "name": "run_shell",
  "input": {
    "command": "rm -rf /evidence"
  }
}
```

## ADR-002: Evidence IDs instead of raw paths

Decision:
Agents refer to `evidence_id` values, not arbitrary raw paths.

Rationale:
This allows the evidence registrar and policy layer to control what files are accessible and how outputs are written.

## ADR-003: Finding verification is mandatory

Decision:
The finding generator can create candidate findings only. The verifier is the only component that can mark a finding verified.

Rationale:
This prevents agent-generated conclusions from entering the final report without structured evidence checks.

## ADR-004: Reporter reads only reportable findings

Decision:
The reporter can read verified, downgraded, and human-review findings. It must not present rejected findings as incident conclusions.

Rationale:
This keeps unsupported claims out of the final narrative.

## ADR-005: Extensibility is manifest-driven

Decision:
Plugins require a manifest, schemas, declared permissions, tests, and limitations documentation.

Rationale:
The system should be extensible without allowing contributors to weaken evidence safety.
