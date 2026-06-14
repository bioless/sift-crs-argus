from __future__ import annotations

import json
from pathlib import Path

from sift_crs.evidence import CaseStore
from sift_crs.findings import (
    DeterministicVerifier,
    FindingStore,
    candidate_from_tool_run,
)
from sift_crs.schema_validation import SCHEMA_ROOT, validate_json
from sift_crs.self_correction import (
    SelfCorrectionLoop,
    detect_missing_support,
)
from sift_crs.tools import (
    ToolContext,
    ToolDefinition,
    ToolHandlerResult,
    ToolRegistry,
    builtin_tool_registry,
)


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


def persistence_candidate(tool_run: dict) -> dict:
    return candidate_from_tool_run(
        tool_run,
        finding_id="finding-prefetch-persistence",
        claim="rclone.exe persistence is present based only on Prefetch output.",
        claim_type="persistence",
        confidence="high",
    ).to_dict()


def test_self_correction_upgrades_downgraded_claim_with_follow_up_support(
    tmp_path: Path,
) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    finding_store = FindingStore(store)
    candidate = finding_store.write_candidate(persistence_candidate(tool_run))

    result = SelfCorrectionLoop(store, max_iterations=2).run(candidate)

    assert result.initial_decision.status == "downgraded"
    assert result.final_decision.status == "verified"
    assert result.final_decision.confidence == "confirmed"
    assert result.stopped_reason == "verified"
    assert len(result.trace) == 1
    assert result.trace[0]["iteration_index"] == 0
    assert result.trace[0]["trigger"] == "unsupported_claim_type"
    assert result.trace[0]["action_taken"]["tool_name"] == (
        "mock_parse_registry_run_key"
    )
    assert result.trace[0]["outcome"]["final_status"] == "verified"

    findings = read_json(finding_store.findings_path)["findings"]
    assert findings[0]["status"] == "verified"
    assert read_json(result.trace_path)["trace"][0]["iteration_index"] == 0

    events = read_jsonl(store.execution_log_path)
    correction_events = [
        event for event in events if event["event_type"] == "self_correction_iteration"
    ]
    assert len(correction_events) == 1
    assert correction_events[0]["details"]["iteration_index"] == 0
    assert correction_events[0]["details"]["outcome"]["final_status"] == "verified"
    validate_json(correction_events[0], SCHEMA_ROOT / "execution-log.schema.json")


def test_self_correction_stops_at_max_iterations_after_failed_follow_up(
    tmp_path: Path,
) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)

    result = SelfCorrectionLoop(
        store,
        tool_registry=failing_registry_run_key_registry(),
        max_iterations=1,
    ).run(persistence_candidate(tool_run))

    assert result.initial_decision.status == "downgraded"
    assert result.final_decision.status == "downgraded"
    assert result.stopped_reason == "max_iterations"
    assert len(result.trace) == 1
    assert result.trace[0]["iteration_index"] == 0
    assert result.trace[0]["outcome"]["reverified_status"] == "rejected"
    assert result.trace[0]["outcome"]["final_status"] == "downgraded"

    correction_events = [
        event
        for event in read_jsonl(store.execution_log_path)
        if event["event_type"] == "self_correction_iteration"
    ]
    assert [event["details"]["iteration_index"] for event in correction_events] == [0]


def test_missing_support_detection_covers_verifier_failure_reasons(
    tmp_path: Path,
) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    verifier = DeterministicVerifier(store)

    missing_evidence = verifier.verify(
        {
            "finding_id": "finding-no-evidence",
            "case_id": store.case_id,
            "claim": "No evidence.",
            "claim_type": "program_execution",
            "status": "candidate",
            "confidence": "medium",
            "evidence_refs": [],
        }
    )
    assert detect_missing_support(missing_evidence, store).trigger == (
        "missing_evidence_ref"
    )

    unresolved = verifier.verify(
        {
            "finding_id": "finding-unresolved",
            "case_id": store.case_id,
            "claim": "Unresolved evidence.",
            "claim_type": "program_execution",
            "status": "candidate",
            "confidence": "medium",
            "evidence_refs": ["ev-missing"],
        }
    )
    assert detect_missing_support(unresolved, store).trigger == (
        "unresolved_evidence_ref"
    )

    tool_run = run_prefetch_tool(store, evidence_id)
    unsupported = verifier.verify(persistence_candidate(tool_run))
    assert detect_missing_support(unsupported, store).trigger == (
        "unsupported_claim_type"
    )

    failed_tool_run = write_failed_tool_run(store, evidence_id)
    failed_output = verifier.verify(
        {
            "finding_id": "finding-failed-output",
            "case_id": store.case_id,
            "claim": "rclone.exe execution was observed in failed output.",
            "claim_type": "program_execution",
            "status": "candidate",
            "confidence": "medium",
            "evidence_refs": [evidence_id],
            "source_tool_run_id": failed_tool_run["tool_run_id"],
        }
    )
    assert detect_missing_support(failed_output, store).trigger == "failed_tool_output"


def failing_registry_run_key_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="mock_parse_registry_run_key",
            input_schema_path=SCHEMA_ROOT
            / "mock_parse_registry_run_key.input.schema.json",
            output_schema_path=SCHEMA_ROOT / "tool-run.schema.json",
            handler=failing_registry_run_key_handler,
        )
    )
    return registry


def failing_registry_run_key_handler(
    tool_input: dict,
    context: ToolContext,
) -> ToolHandlerResult:
    evidence_entry = context.get_evidence_entry(tool_input["evidence_id"])
    output_path = context.write_json(
        "failed_registry_run_key.json",
        {
            "artifact_type": "registry_run_key",
            "evidence_id": evidence_entry.evidence_id,
            "source_sha256": evidence_entry.sha256,
            "error": "simulated parser failure",
        },
    )
    return ToolHandlerResult(
        status="failure",
        output_path=output_path,
        evidence_ids=[evidence_entry.evidence_id],
        warnings=["simulated parser failure"],
    )


def write_failed_tool_run(store: CaseStore, evidence_id: str) -> dict:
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
    return failed_tool_run
