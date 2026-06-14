from __future__ import annotations

import argparse
import json
from pathlib import Path

from sift_crs.evidence import CaseStore
from sift_crs.findings import (
    DeterministicVerifier,
    FindingStore,
    candidate_from_tool_run,
)
from sift_crs.reporting import export_audit_package, generate_markdown_report
from sift_crs.self_correction import SelfCorrectionLoop
from sift_crs.tools import builtin_tool_registry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sift-crs",
        description="SIFT-CRS Phase 1/2 evidence registration utilities.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_case = subparsers.add_parser("init-case", help="Create a case directory.")
    init_case.add_argument("--case-id", required=True)
    init_case.add_argument("--analysis-root", default="analysis")

    register = subparsers.add_parser(
        "register-evidence",
        help="Register an evidence file without modifying it.",
    )
    register.add_argument("evidence_path")
    register.add_argument("--case-id", required=True)
    register.add_argument("--analysis-root", default="analysis")
    register.add_argument("--evidence-id")

    demo = subparsers.add_parser(
        "demo",
        help="Register demo evidence and write ledger/log artifacts.",
    )
    demo.add_argument("evidence_path", nargs="?", default="examples/demo_evidence.txt")
    demo.add_argument("--case-id", default="case-001")
    demo.add_argument("--analysis-root", default="analysis")
    demo.add_argument("--evidence-id")

    verifier_demo = subparsers.add_parser(
        "verifier-demo",
        help="Run a Phase 4 candidate finding and deterministic verifier demo.",
    )
    verifier_demo.add_argument(
        "evidence_path",
        nargs="?",
        default="examples/demo_evidence.txt",
    )
    verifier_demo.add_argument("--case-id", default="case-001")
    verifier_demo.add_argument("--analysis-root", default="analysis")
    verifier_demo.add_argument("--evidence-id", default="ev-demo")
    verifier_demo.add_argument("--program-name", default="rclone.exe")

    correction_demo = subparsers.add_parser(
        "self-correction-demo",
        help="Run the Phase 5 bounded self-correction loop demo.",
    )
    correction_demo.add_argument(
        "evidence_path",
        nargs="?",
        default="examples/demo_evidence.txt",
    )
    correction_demo.add_argument("--case-id", default="case-001")
    correction_demo.add_argument("--analysis-root", default="analysis")
    correction_demo.add_argument("--evidence-id", default="ev-demo")
    correction_demo.add_argument("--program-name", default="rclone.exe")
    correction_demo.add_argument("--max-iterations", type=int, default=2)

    report = subparsers.add_parser(
        "report",
        help="Generate the Phase 6 structured investigative markdown report.",
    )
    report.add_argument("--case-id", required=True)
    report.add_argument("--analysis-root", default="analysis")
    report.add_argument("--reports-root", default="reports")

    audit_package = subparsers.add_parser(
        "audit-package",
        help="Export report, ledgers, verifier output, and logs into one directory.",
    )
    audit_package.add_argument("--case-id", required=True)
    audit_package.add_argument("--analysis-root", default="analysis")
    audit_package.add_argument("--reports-root", default="reports")
    audit_package.add_argument("--export-root", default="exports")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    store = CaseStore(Path(args.analysis_root), args.case_id)

    if args.command == "init-case":
        ledger = store.init_case()
        print(json.dumps(ledger, indent=2, sort_keys=True))
        return 0

    if args.command == "register-evidence":
        entry = store.register_evidence(
            Path(args.evidence_path),
            evidence_id=args.evidence_id,
        )
        print(json.dumps(entry.to_dict(), indent=2, sort_keys=True))
        return 0

    if args.command == "demo":
        entry = store.register_evidence(
            Path(args.evidence_path),
            evidence_id=args.evidence_id,
        )
        store.log.append(
            case_id=args.case_id,
            event_type="demo_completed",
            details={
                "evidence_id": entry.evidence_id,
                "ledger_path": str(store.ledger_path),
                "execution_log_path": str(store.execution_log_path),
            },
        )
        print(
            json.dumps(
                {
                    "case_id": args.case_id,
                    "evidence_id": entry.evidence_id,
                    "evidence_ledger": str(store.ledger_path),
                    "execution_log": str(store.execution_log_path),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "verifier-demo":
        entry = store.register_evidence(
            Path(args.evidence_path),
            evidence_id=args.evidence_id,
        )
        registry = builtin_tool_registry()
        tool_run = registry.run(
            "mock_analyze_prefetch",
            {
                "case_id": args.case_id,
                "evidence_id": entry.evidence_id,
                "program_name_filter": args.program_name,
            },
            store,
        )
        candidate = candidate_from_tool_run(
            tool_run,
            finding_id=f"finding-{tool_run['tool_run_id']}-persistence",
            claim=(
                f"{args.program_name} persistence is present based only on "
                "Prefetch execution output."
            ),
            claim_type="persistence",
            confidence="high",
        )
        finding_store = FindingStore(store)
        candidate = finding_store.write_candidate(candidate)
        verifier_report = DeterministicVerifier(store).verify_all([candidate])
        decision = verifier_report["decisions"][0]
        print(
            json.dumps(
                {
                    "case_id": args.case_id,
                    "evidence_id": entry.evidence_id,
                    "tool_run_id": tool_run["tool_run_id"],
                    "candidate_finding_id": candidate.finding_id,
                    "decision": decision,
                    "findings": str(finding_store.findings_path),
                    "verifier_report": str(finding_store.verifier_report_path),
                    "execution_log": str(store.execution_log_path),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "self-correction-demo":
        entry = store.register_evidence(
            Path(args.evidence_path),
            evidence_id=args.evidence_id,
        )
        registry = builtin_tool_registry()
        tool_run = registry.run(
            "mock_analyze_prefetch",
            {
                "case_id": args.case_id,
                "evidence_id": entry.evidence_id,
                "program_name_filter": args.program_name,
            },
            store,
        )
        candidate = candidate_from_tool_run(
            tool_run,
            finding_id=f"finding-{tool_run['tool_run_id']}-persistence",
            claim=(
                f"{args.program_name} persistence is present based only on "
                "Prefetch execution output."
            ),
            claim_type="persistence",
            confidence="high",
        )
        finding_store = FindingStore(store)
        candidate = finding_store.write_candidate(candidate)
        result = SelfCorrectionLoop(
            store,
            tool_registry=registry,
            max_iterations=args.max_iterations,
        ).run(candidate)
        print(
            json.dumps(
                {
                    "case_id": args.case_id,
                    "evidence_id": entry.evidence_id,
                    "initial_status": result.initial_decision.status,
                    "final_status": result.final_decision.status,
                    "final_confidence": result.final_decision.confidence,
                    "stopped_reason": result.stopped_reason,
                    "trace": result.trace,
                    "findings": str(finding_store.findings_path),
                    "verifier_report": str(finding_store.verifier_report_path),
                    "correction_trace": str(result.trace_path),
                    "execution_log": str(store.execution_log_path),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "report":
        result = generate_markdown_report(
            store,
            reports_root=Path(args.reports_root),
        )
        print(
            json.dumps(
                {
                    "case_id": args.case_id,
                    **result.to_dict(),
                    "execution_log": str(store.execution_log_path),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "audit-package":
        result = export_audit_package(
            store,
            reports_root=Path(args.reports_root),
            export_root=Path(args.export_root),
        )
        print(
            json.dumps(
                {
                    "case_id": args.case_id,
                    **result.to_dict(),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    parser.error(f"unknown command: {args.command}")
    return 2
