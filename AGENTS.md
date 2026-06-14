# AGENTS.md

## Project

You are working on SIFT-CRS: a DFIR cyber reasoning system inspired by Team Atlanta / OSS-CRS patterns and adapted for Protocol SIFT-style investigations.

The system should prioritize evidence integrity, typed tool execution, claim verification, self-correction, and judge-readable audit logs.

## Working agreements

Before coding:
- Read `docs/CODEX_GOAL.md`.
- Read `docs/ARCHITECTURE_DECISIONS.md`.
- Read `docs/IMPLEMENTATION_PLAN.md`.
- Read `docs/ACCEPTANCE_CRITERIA.md`.
- Propose a concise plan and file map before major implementation.

## Safety and architecture constraints

Do not expose arbitrary shell execution to agents.

Allowed pattern:
- Typed MCP-style forensic tools with JSON schemas.
- Registered evidence IDs instead of raw, untrusted file paths.
- Writes only to approved analysis/report/export directories.
- Append-only execution logs.
- Verifier-controlled finding status.

Disallowed pattern:
- `run_shell(command: string)` exposed to the agent.
- Tools that write to `/evidence`, mounted evidence, or original media.
- Report generation from unverified findings.
- Plugins that bypass the verifier.
- Hidden network calls.
- Silent modification of evidence.

## Required design principles

Use contracts before prompts:
- Specs
- Schemas
- Tool manifests
- Verifier rules
- Tests

Treat all agent output as untrusted until verified.

Use these finding statuses:
- candidate
- verified
- downgraded
- rejected
- needs_human_review

Use these confidence levels:
- confirmed
- high
- medium
- low
- inference
- rejected

## Minimum viable system

Implement a narrow, testable vertical slice:

1. Evidence registration
2. Evidence ledger schema
3. Tool-run schema
4. Finding schema
5. Execution log JSONL
6. Typed MCP-style tool interface
7. One or two fake or local parser tools for demo/testing
8. Candidate finding generation from tool output
9. Deterministic verifier
10. Self-correction state machine
11. Final report generated only from verified/downgraded findings
12. Plugin manifest spec

## Testing expectations

Add tests for:
- Evidence registration records hash/size/path metadata.
- Tools cannot write to evidence paths.
- Findings require evidence references.
- Verifier rejects unsupported claims.
- Reporter excludes rejected findings.
- Plugin manifest validates against schema.
- Tool outputs validate against schemas.

Use deterministic tests where possible. Do not rely on an LLM for tests.

## Definition of done

A phase is done only when:
- Code is implemented.
- Unit tests pass.
- Schemas validate example files.
- README instructions are updated.
- The audit log format is demonstrated.
- Unsafe patterns remain blocked.
