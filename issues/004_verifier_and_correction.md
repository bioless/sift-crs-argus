# Issue 004: Verifier and self-correction loop

## Goal
Implement deterministic finding verification and a visible self-correction trace.

## Acceptance criteria
- Unsupported claims are rejected or downgraded.
- Missing support triggers a correction step.
- Correction loop has a max iteration cap.
- The demo shows an overclaim corrected into a cautious evidence-backed finding.
