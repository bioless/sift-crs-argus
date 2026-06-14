You are working in the SIFT-CRS repository.

Read these files first:
- AGENTS.md
- docs/CODEX_GOAL.md
- docs/ARCHITECTURE_DECISIONS.md
- docs/IMPLEMENTATION_PLAN.md
- docs/ACCEPTANCE_CRITERIA.md
- docs/PLUGIN_SPEC.md

Goal:
Build the initial local prototype for SIFT-CRS.

Scope:
Implement Phase 1 and Phase 2 only:
1. Repository skeleton
2. JSON schemas
3. Example JSON files
4. Evidence registrar
5. Append-only execution log
6. Unit tests for schema validation and evidence registration

Constraints:
- Do not expose arbitrary shell execution.
- Do not implement real forensic parsing yet.
- Do not build a web UI.
- Do not add unnecessary dependencies.
- Evidence registration should never write to the evidence file path.
- Prefer simple, testable Python.

Plan first:
Before modifying files, inspect the repo and propose:
- file map
- implementation steps
- tests to add
- commands to run

Done when:
- Tests pass.
- Example schema validation passes.
- README has local run instructions.
- The code can register a demo evidence file and write an evidence ledger plus execution log.
