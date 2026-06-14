from __future__ import annotations

import argparse
import json
from pathlib import Path

from sift_crs.evidence import CaseStore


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

    parser.error(f"unknown command: {args.command}")
    return 2
