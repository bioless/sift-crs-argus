Goal:
Implement Phase 3: typed tool interface.

Read:
- AGENTS.md
- docs/IMPLEMENTATION_PLAN.md
- docs/PLUGIN_SPEC.md
- schemas/

Build:
- Tool registry
- Tool manifest loader
- Input schema validation
- Output schema validation
- Safe output directory enforcement
- Two mock tools:
  - mock_parse_evtx
  - mock_analyze_prefetch

Constraints:
- No arbitrary shell execution.
- Tools must accept case_id and evidence_id.
- Tools must write only to analysis/case_id/tool_runs/tool_run_id/.
- Tool outputs must validate against schema.
- Every tool call must append a JSONL execution log event.

Done when:
- Tests cover successful tool execution.
- Tests reject unsafe output paths.
- Tests reject malformed tool output.
