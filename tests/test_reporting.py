from __future__ import annotations

import json
from pathlib import Path

from sift_crs.cli import main
from sift_crs.evidence import CaseStore
from sift_crs.findings import (
    DeterministicVerifier,
    FindingStore,
    candidate_from_tool_run,
)
from sift_crs.reporting import export_audit_package, generate_markdown_report
from sift_crs.schema_validation import SCHEMA_ROOT, validate_json
from sift_crs.self_correction import SelfCorrectionLoop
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


def persistence_candidate(tool_run: dict) -> dict:
    return candidate_from_tool_run(
        tool_run,
        finding_id="finding-prefetch-persistence",
        claim="rclone.exe persistence is present based only on Prefetch output.",
        claim_type="persistence",
        confidence="high",
    ).to_dict()


def test_markdown_report_excludes_rejected_conclusions_and_links_evidence_and_logs(
    tmp_path: Path,
) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    finding_store = FindingStore(store)
    finding_store.write_candidate(
        candidate_from_tool_run(
            tool_run,
            finding_id="finding-prefetch-execution",
            claim="rclone.exe execution was observed in Prefetch output.",
            claim_type="program_execution",
            confidence="medium",
        )
    )
    finding_store.write_candidate(persistence_candidate(tool_run))
    finding_store.write_candidate(
        candidate_from_tool_run(
            tool_run,
            finding_id="finding-prefetch-exfiltration",
            claim="rclone.exe exfiltrated data based only on Prefetch output.",
            claim_type="exfiltration",
            confidence="high",
        )
    )
    DeterministicVerifier(store).verify_all(finding_store.load_findings())

    result = generate_markdown_report(store, reports_root=tmp_path / "reports")
    markdown = result.report_path.read_text(encoding="utf-8")

    assert result.included_finding_ids == [
        "finding-prefetch-execution",
        "finding-prefetch-persistence",
    ]
    assert result.excluded_counts == {"rejected": 1}
    assert "rclone.exe execution was observed in Prefetch output." in markdown
    assert "rclone.exe persistence is present based only on Prefetch output." in markdown
    assert "rclone.exe exfiltrated data based only on Prefetch output." not in markdown
    assert "finding-prefetch-exfiltration" not in markdown
    assert "[`ev-demo`](#evidence-ev-demo)" in markdown
    assert "#log-log-case-test-" in markdown
    assert "| Evidence ID | Path | SHA-256 | Size Bytes | Read-Only Intent |" in markdown
    assert "`ev-demo`" in markdown
    assert "true" in markdown

    events = read_jsonl(store.execution_log_path)
    assert events[-1]["event_type"] == "report_generated"
    for event in events:
        validate_json(event, SCHEMA_ROOT / "execution-log.schema.json")


def test_report_summarizes_self_correction_transition(tmp_path: Path) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    finding_store = FindingStore(store)
    candidate = finding_store.write_candidate(persistence_candidate(tool_run))

    SelfCorrectionLoop(store, max_iterations=2).run(candidate)
    result = generate_markdown_report(store, reports_root=tmp_path / "reports")
    markdown = result.report_path.read_text(encoding="utf-8")

    assert "Iterations run: 1." in markdown
    assert "was downgraded, then upgraded to `verified`" in markdown
    assert "action `mock_parse_registry_run_key`" in markdown


def test_audit_package_exports_report_ledgers_logs_and_verifier_outputs(
    tmp_path: Path,
) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    finding_store = FindingStore(store)
    candidate = finding_store.write_candidate(persistence_candidate(tool_run))
    SelfCorrectionLoop(store, max_iterations=2).run(candidate)

    result = export_audit_package(
        store,
        reports_root=tmp_path / "reports",
        export_root=tmp_path / "exports",
    )

    exported_names = {path.name for path in result.files}
    assert exported_names == {
        "evidence_ledger.json",
        "execution_log.jsonl",
        "verifier_report.json",
        "final_report.md",
        "findings.json",
        "correction_trace.json",
    }
    for path in result.files:
        assert path.exists()
        assert path.parent == result.package_dir

    assert read_json(result.package_dir / "evidence_ledger.json") == read_json(
        store.ledger_path
    )
    assert read_json(result.package_dir / "verifier_report.json") == read_json(
        finding_store.verifier_report_path
    )

    package_events = read_jsonl(result.package_dir / "execution_log.jsonl")
    event_types = [event["event_type"] for event in package_events]
    assert "report_generated" in event_types
    assert "audit_package_exported" in event_types
    for event in package_events:
        validate_json(event, SCHEMA_ROOT / "execution-log.schema.json")


def test_report_and_audit_package_cli_commands(tmp_path: Path) -> None:
    store, evidence_id = make_store_with_evidence(tmp_path)
    tool_run = run_prefetch_tool(store, evidence_id)
    finding_store = FindingStore(store)
    candidate = finding_store.write_candidate(persistence_candidate(tool_run))
    SelfCorrectionLoop(store, max_iterations=2).run(candidate)

    reports_root = tmp_path / "cli-reports"
    export_root = tmp_path / "cli-exports"

    assert (
        main(
            [
                "report",
                "--case-id",
                store.case_id,
                "--analysis-root",
                str(store.analysis_root),
                "--reports-root",
                str(reports_root),
            ]
        )
        == 0
    )
    assert (reports_root / store.case_id / "final_report.md").exists()

    assert (
        main(
            [
                "audit-package",
                "--case-id",
                store.case_id,
                "--analysis-root",
                str(store.analysis_root),
                "--reports-root",
                str(reports_root),
                "--export-root",
                str(export_root),
            ]
        )
        == 0
    )
    assert (export_root / store.case_id / "audit_package" / "execution_log.jsonl").exists()
