# Codex Goal: Build SIFT-CRS

## Goal

Build the initial implementation of SIFT-CRS: a controlled, extensible DFIR cyber reasoning framework that uses typed forensic tools, an evidence ledger, deterministic finding verification, and a self-correction loop.

The intended hackathon framing:

> A Team-Atlanta-inspired cyber reasoning system for Protocol SIFT that treats forensic claims like CRS findings: discover, verify, correct, and report with traceable evidence.

## Primary outcome

Create a working local prototype that can:

1. Register a case and evidence files.
2. Store immutable evidence metadata.
3. Run typed MCP-style tool wrappers against registered evidence.
4. Normalize tool outputs into JSON.
5. Generate candidate findings.
6. Verify or reject findings using deterministic checks.
7. Trigger a correction step when support is missing.
8. Produce a final markdown report.
9. Produce an audit package containing:
   - evidence ledger
   - tool-run log
   - findings ledger
   - verifier report
   - self-correction trace

## Non-goals for the first implementation

Do not build:
- A full web UI.
- Dozens of forensic parsers.
- Arbitrary shell execution.
- Cloud deployment.
- A polished SIEM.
- Exploit development or offensive automation.

## Implementation style

Prefer a small, correct vertical slice over broad coverage.

The first version may use mock/sample parser outputs as long as the interfaces, schemas, verifier, logs, and report generation are real and testable.
