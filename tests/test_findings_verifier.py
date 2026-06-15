from __future__ import annotations

import json
from pathlib import Path

from sift_crs.evidence import CaseStore
from sift_crs.findings import (
    DeterministicVerifier,
    FindingStore,
    candidate_from_tool_run,
    reportable_findings,
)
from sift_crs.schema_validation import SCHEMA_ROOT, validate_json
from sift_crs.tools import builtin_tool_registry


def read_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def read_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def make_store_with_evidence(tmp_path: Path) -> tuple[CaseStore, str]:
    evidence = tmp_path / "evidence.bin"
    evidence.write_bytes(b"registered evidence\n")
    store = CaseStore(tmp_path / "analysis", "case-test")
    entry = store.register_evidence(evidence, evidence_id="ev-demo")
    return store, entry.evidence_id


def run_prefetch_tool(store: CaseStore, evidence_id: str) -> dict:
    return builtin_tool_registry().run(
        "mock_analyze_prefetch",
        {
            "case_id": store.case_id,
            "evidence_id": evidence_id,
            "program_name_filter": "rclone.exe",
        },
        store,
        tool_run_id="tool-run-prefetch",
    )


def test_finding_without_evidence_reference_is_rejected_and_logged(
    tmp_path: Path,
) -> None:
    store, _evidence_id = make_store_with_evidence(tmp_path)

    decision = DeterministicVerifier(store).verify(
        {
            "finding_id": "finding-no-evidence",
            "case_id": store.case_id,
            "claim": "An unsupported claim with no evidence.",
            "claim_type": "program_execution",
            "status": "candidate",
            "confidence": "medium",
            "evidence_refs": [],
        }
    )

    assert decision.status == "rejected"
    assert decision.confidence == "rejected"
    assert decision.evidence_refs == []
    validate_json(decision.to_dict(), SCHEMA_ROOT / "finding.schema.json")

    events = read_jsonl(store.execution_log_path)
    assert events[-1]["event_type"] == "finding_verifier_decision"
    assert events[-1]["details"]["finding_id"] == "finding-no-evidence"
    validate_json(events[-1], SCHEMA_ROOT / "execution-log.schema.json")


def test_unresolved_evidence_reference_is_rejected(tmp_path: Path) -> None:
    store, _evidence_id = make_store_with_evidence(tmp_path)

    decision = DeterministicVerifier(store).verify(
        {
            "finding_id": "finding-missing-evidence",
            "case_id": store.case_id,
            "claim": "A claim referencing unregistered evidence.",
            "claim_type": "program_execution",
            "status": "candidate",
            "confidence": "medium",
            "evidence_refs": ["ev-missing"],
        }
    )

    assert decision.status == "rejected"
    assert decision.confidence == "rejected"
    assert "ev-missing" in decision.verifier_notes[-1]


def test_supported_prefetch_program_execution_is_verified_with_resolvable_refs(
    tmp_path: Path,
) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    candidate = candidate_from_tool_run(
        tool_run,
        finding_id="finding-prefetch-execution",
        claim="rclone.exe execution was observed in Prefetch output.",
        claim_type="program_execution",
    )

    decision = DeterministicVerifier(store).verify(candidate)

    assert decision.status == "verified"
    assert decision.confidence == "confirmed"
    assert decision.evidence_refs == [evidence_id]
    assert store.get_evidence_entry(decision.evidence_refs[0]).evidence_id == evidence_id
    validate_json(decision.to_dict(), SCHEMA_ROOT / "finding.schema.json")


def test_prefetch_program_execution_rejects_claim_for_absent_executable(
    tmp_path: Path,
) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    candidate = candidate_from_tool_run(
        tool_run,
        finding_id="finding-prefetch-wrong-program",
        claim="notepad.exe execution was observed in Prefetch output.",
        claim_type="program_execution",
    )

    decision = DeterministicVerifier(store).verify(candidate)

    assert decision.status == "rejected"
    assert decision.confidence == "rejected"
    assert "absent from Prefetch program records" in decision.verifier_notes[-1]


def test_prefetch_persistence_overclaim_is_downgraded(tmp_path: Path) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    candidate = candidate_from_tool_run(
        tool_run,
        finding_id="finding-prefetch-persistence",
        claim="rclone.exe persistence is present based only on Prefetch output.",
        claim_type="persistence",
        confidence="high",
    )

    decision = DeterministicVerifier(store).verify(candidate)

    assert decision.status == "downgraded"
    assert decision.confidence == "inference"
    assert "cannot confirm" in decision.verifier_notes[-1]


def test_prefetch_exfiltration_overclaim_is_rejected(tmp_path: Path) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    candidate = candidate_from_tool_run(
        tool_run,
        finding_id="finding-prefetch-exfiltration",
        claim="rclone.exe exfiltrated data based only on Prefetch output.",
        claim_type="exfiltration",
        confidence="confirmed",
    )

    decision = DeterministicVerifier(store).verify(candidate)

    assert decision.status == "rejected"
    assert decision.confidence == "rejected"
    assert "does not support" in decision.verifier_notes[-1]


def test_finding_referencing_failed_tool_output_is_rejected(tmp_path: Path) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run_dir = store.case_dir / "tool_runs" / "tool-run-failed"
    tool_run_dir.mkdir(parents=True)
    failed_tool_run = {
        "tool_run_id": "tool-run-failed",
        "case_id": store.case_id,
        "tool_name": "mock_analyze_prefetch",
        "status": "failure",
        "started_at": "2026-06-14T00:00:00Z",
        "completed_at": "2026-06-14T00:00:01Z",
        "output_path": str(tool_run_dir / "failed.json"),
        "evidence_ids": [evidence_id],
        "warnings": ["simulated failure"],
    }
    (tool_run_dir / "tool_run.json").write_text(
        json.dumps(failed_tool_run),
        encoding="utf-8",
    )

    decision = DeterministicVerifier(store).verify(
        {
            "finding_id": "finding-failed-tool-output",
            "case_id": store.case_id,
            "claim": "rclone.exe execution was observed in failed tool output.",
            "claim_type": "program_execution",
            "status": "candidate",
            "confidence": "medium",
            "evidence_refs": [evidence_id],
            "source_tool_run_id": "tool-run-failed",
        }
    )

    assert decision.status == "rejected"
    assert decision.confidence == "rejected"
    assert "status is 'failure'" in decision.verifier_notes[-1]


def test_verify_all_persists_findings_report_and_audit_events(tmp_path: Path) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    candidate = candidate_from_tool_run(
        tool_run,
        finding_id="finding-verify-all",
        claim="rclone.exe execution was observed in Prefetch output.",
        claim_type="program_execution",
    )
    finding_store = FindingStore(store)
    finding_store.write_candidate(candidate)

    report = DeterministicVerifier(store).verify_all(finding_store.load_findings())

    assert report["decisions"][0]["status"] == "verified"
    assert read_json(finding_store.findings_path)["findings"][0]["status"] == "verified"
    assert read_json(finding_store.verifier_report_path) == report

    event_types = [event["event_type"] for event in read_jsonl(store.execution_log_path)]
    assert "finding_candidate_written" in event_types
    assert "finding_verifier_decision" in event_types
    assert "findings_written" in event_types
    assert "verifier_report_written" in event_types


def test_reportable_findings_exclude_rejected_and_candidate() -> None:
    findings = [
        {
            "finding_id": "finding-verified",
            "case_id": "case-test",
            "claim": "Verified claim.",
            "claim_type": "program_execution",
            "status": "verified",
            "confidence": "confirmed",
            "evidence_refs": ["ev-demo"],
        },
        {
            "finding_id": "finding-downgraded",
            "case_id": "case-test",
            "claim": "Downgraded claim.",
            "claim_type": "persistence",
            "status": "downgraded",
            "confidence": "inference",
            "evidence_refs": ["ev-demo"],
        },
        {
            "finding_id": "finding-human-review",
            "case_id": "case-test",
            "claim": "Human review claim.",
            "claim_type": "unknown",
            "status": "needs_human_review",
            "confidence": "low",
            "evidence_refs": ["ev-demo"],
        },
        {
            "finding_id": "finding-rejected",
            "case_id": "case-test",
            "claim": "Rejected claim.",
            "claim_type": "exfiltration",
            "status": "rejected",
            "confidence": "rejected",
            "evidence_refs": ["ev-demo"],
        },
        {
            "finding_id": "finding-candidate",
            "case_id": "case-test",
            "claim": "Candidate claim.",
            "claim_type": "program_execution",
            "status": "candidate",
            "confidence": "medium",
            "evidence_refs": ["ev-demo"],
        },
    ]

    reportable = reportable_findings(findings)

    assert [finding.status for finding in reportable] == [
        "verified",
        "downgraded",
        "needs_human_review",
    ]
