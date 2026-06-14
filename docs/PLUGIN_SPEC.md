# Plugin Spec

## Supported plugin types

- artifact_parser
- timeline_enricher
- verifier_rule
- investigation_playbook
- report_template
- benchmark_case

## Required plugin fields

```yaml
plugin:
  name: windows-prefetch
  version: 0.1.0
  type: artifact_parser
  author: example
  license: Apache-2.0

capabilities:
  artifacts:
    - prefetch
  supports_findings:
    - program_execution
    - approximate_execution_time

mcp_tools:
  - name: analyze_prefetch
    safety_class: read_only
    input_schema: schemas/analyze_prefetch.input.schema.json
    output_schema: schemas/analyze_prefetch.output.schema.json

permissions:
  read:
    - registered_evidence
    - analysis_outputs
  write:
    - analysis_outputs
  network:
    allowed: false
  shell:
    allowed: false

tests:
  required:
    - tests/test_schema.py
    - tests/test_no_evidence_write.py

documentation:
  usage: docs/usage.md
  limitations: docs/limitations.md
```

## Plugin rules

Plugins may:
- Add parsers.
- Add verifier rules.
- Add playbooks.
- Add report templates.
- Add benchmark cases.

Plugins may not:
- Expose arbitrary shell execution.
- Modify source evidence.
- Bypass the verifier.
- Mark findings as confirmed directly.
- Make unlogged network calls.
- Hide tool output from the audit trail.
