Goal:
Implement Phase 4: candidate findings and deterministic verifier.

Build:
- Finding model
- Candidate finding writer
- Verifier
- Evidence reference resolver
- Confidence/status downgrade logic
- Verifier report

Rules:
- Finding without evidence_refs is rejected.
- Finding referencing failed tool output is rejected.
- Persistence claims require persistence-supporting artifact types.
- Execution-only artifacts may support program execution but cannot prove persistence, exfiltration, or malware classification by themselves.
- Reporter-facing findings must be verified, downgraded, or needs_human_review.

Done when:
- Tests prove unsupported claims are rejected or downgraded.
- Tests prove verified findings have resolvable evidence refs.
