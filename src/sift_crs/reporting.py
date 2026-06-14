from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from sift_crs.evidence import CaseStore
from sift_crs.findings import Finding, FindingStore
from sift_crs.tools import ensure_within_directory


REPORT_CONCLUSION_STATUSES = {"verified", "downgraded"}
DEFAULT_REPORTS_ROOT = Path("reports")
DEFAULT_EXPORT_ROOT = Path("exports")


@dataclass(frozen=True)
class ReportGenerationResult:
    report_path: Path
    included_finding_ids: list[str]
    excluded_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_path": str(self.report_path),
            "included_finding_ids": self.included_finding_ids,
            "excluded_counts": self.excluded_counts,
        }


@dataclass(frozen=True)
class AuditPackageResult:
    package_dir: Path
    files: list[Path]

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_dir": str(self.package_dir),
            "files": [str(path) for path in self.files],
        }


def generate_markdown_report(
    case_store: CaseStore,
    *,
    reports_root: Path = DEFAULT_REPORTS_ROOT,
) -> ReportGenerationResult:
    report_dir = reports_root / case_store.case_id
    ensure_within_directory(report_dir, reports_root)
    report_path = report_dir / "final_report.md"
    ensure_within_directory(report_path, report_dir)

    markdown, included, excluded_counts = render_markdown_report(case_store)
    _write_text(report_path, markdown, report_dir)
    case_store.log.append(
        case_id=case_store.case_id,
        event_type="report_generated",
        actor="sift_crs.reporter",
        details={
            "report_path": str(report_path),
            "included_finding_ids": [finding.finding_id for finding in included],
            "excluded_counts": excluded_counts,
        },
    )
    return ReportGenerationResult(
        report_path=report_path,
        included_finding_ids=[finding.finding_id for finding in included],
        excluded_counts=excluded_counts,
    )


def render_markdown_report(
    case_store: CaseStore,
) -> tuple[str, list[Finding], dict[str, int]]:
    ledger = _load_required_json(case_store.ledger_path, "evidence ledger")
    findings = FindingStore(case_store).load_findings()
    log_entries = _load_jsonl(case_store.execution_log_path)
    verifier_report = _load_optional_json(
        FindingStore(case_store).verifier_report_path,
    )
    correction_trace = _load_optional_json(case_store.case_dir / "correction_trace.json")

    included = [
        finding for finding in findings if finding.status in REPORT_CONCLUSION_STATUSES
    ]
    excluded_counts = _excluded_status_counts(findings)
    selected_log_entries = _selected_log_entries(included, log_entries)

    lines: list[str] = [
        f"# SIFT-CRS Investigative Report: {case_store.case_id}",
        "",
        "## Executive Summary",
        "",
        _summary_sentence(included, excluded_counts, verifier_report),
        "",
        (
            "This report states conclusions only from verifier-controlled "
            "`verified` and `downgraded` findings. Other finding statuses are "
            "counted for audit awareness but are not presented as conclusions."
        ),
        "",
        "## Structured Investigative Narrative",
        "",
        *_narrative_lines(included, selected_log_entries),
        "",
        "## Findings Table",
        "",
        *_findings_table_lines(included, selected_log_entries),
        "",
        "## Self-Correction Summary",
        "",
        *_self_correction_lines(correction_trace),
        "",
        "## Evidence Appendix",
        "",
        *_evidence_appendix_lines(ledger),
        "",
        "## Audit Log References",
        "",
        *_audit_reference_lines(selected_log_entries),
        "",
    ]
    return "\n".join(lines), included, excluded_counts


def export_audit_package(
    case_store: CaseStore,
    *,
    reports_root: Path = DEFAULT_REPORTS_ROOT,
    export_root: Path = DEFAULT_EXPORT_ROOT,
    package_dir: Path | None = None,
) -> AuditPackageResult:
    report_result = generate_markdown_report(case_store, reports_root=reports_root)
    package_dir = package_dir or export_root / case_store.case_id / "audit_package"
    ensure_within_directory(package_dir, export_root)

    finding_store = FindingStore(case_store)
    required_sources = [
        case_store.ledger_path,
        case_store.execution_log_path,
        finding_store.verifier_report_path,
        report_result.report_path,
    ]
    for source in required_sources:
        if not source.exists():
            raise FileNotFoundError(f"required audit package source is missing: {source}")

    optional_sources = [
        finding_store.findings_path,
        case_store.case_dir / "correction_trace.json",
    ]
    sources = required_sources + [source for source in optional_sources if source.exists()]
    destination_paths = [package_dir / source.name for source in sources]

    case_store.log.append(
        case_id=case_store.case_id,
        event_type="audit_package_exported",
        actor="sift_crs.reporter",
        details={
            "package_dir": str(package_dir),
            "files": [str(path) for path in destination_paths],
        },
    )

    package_dir.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for source, destination in zip(sources, destination_paths, strict=True):
        shutil.copy2(source, destination)
        copied.append(destination)
    return AuditPackageResult(package_dir=package_dir, files=copied)


def _summary_sentence(
    included: list[Finding],
    excluded_counts: dict[str, int],
    verifier_report: dict[str, Any] | None,
) -> str:
    verified_count = sum(1 for finding in included if finding.status == "verified")
    downgraded_count = sum(1 for finding in included if finding.status == "downgraded")
    generated = ""
    if verifier_report is not None:
        generated_at = verifier_report.get("generated_at")
        if generated_at:
            generated = f" The verifier report was generated at `{generated_at}`."
    excluded = _count_summary(excluded_counts) or "none"
    return (
        f"The report contains {verified_count} verified conclusion(s) and "
        f"{downgraded_count} downgraded inference(s). Non-conclusion findings: "
        f"{excluded}.{generated}"
    )


def _narrative_lines(
    findings: list[Finding],
    log_entries_by_finding: dict[str, list[dict[str, Any]]],
) -> list[str]:
    if not findings:
        return ["No verified or downgraded findings are available for reporting."]

    lines: list[str] = []
    for finding in findings:
        evidence_links = _evidence_links(finding.evidence_refs)
        log_links = _log_links(log_entries_by_finding.get(finding.finding_id, []))
        if finding.status == "verified":
            conclusion = "The verifier confirmed this conclusion"
        else:
            conclusion = (
                "The verifier retained this as a downgraded inference, not a "
                "confirmed conclusion"
            )
        lines.extend(
            [
                f"### Finding `{finding.finding_id}`",
                "",
                (
                    f"{conclusion}: {finding.claim} Evidence: {evidence_links}. "
                    f"Audit log: {log_links}."
                ),
                "",
                (
                    f"Status: `{finding.status}`. Confidence: "
                    f"`{finding.confidence}`. Claim type: `{finding.claim_type}`."
                ),
                "",
            ]
        )
        if finding.verifier_notes:
            lines.extend(
                [
                    "Verifier notes:",
                    "",
                    *[f"- {_plain_text(note)}" for note in finding.verifier_notes],
                    "",
                ]
            )
    return lines


def _findings_table_lines(
    findings: list[Finding],
    log_entries_by_finding: dict[str, list[dict[str, Any]]],
) -> list[str]:
    header = "| ID | Status | Confidence | Evidence Refs | Log Entries | Claim |"
    separator = "| --- | --- | --- | --- | --- | --- |"
    if not findings:
        return [header, separator]

    rows = [header, separator]
    for finding in findings:
        rows.append(
            "| "
            + " | ".join(
                [
                    _md_cell(f"`{finding.finding_id}`"),
                    _md_cell(f"`{finding.status}`"),
                    _md_cell(f"`{finding.confidence}`"),
                    _md_cell(_evidence_links(finding.evidence_refs)),
                    _md_cell(_log_links(log_entries_by_finding.get(finding.finding_id, []))),
                    _md_cell(finding.claim),
                ]
            )
            + " |"
        )
    return rows


def _self_correction_lines(trace: dict[str, Any] | None) -> list[str]:
    if not trace:
        return ["Iterations run: 0. No self-correction trace is present."]

    entries = trace.get("trace") or []
    finding_id = trace.get("finding_id", "unknown")
    initial_status = trace.get("initial_status", "unknown")
    final_status = trace.get("final_status", "unknown")
    lines = [
        f"Iterations run: {len(entries)}.",
        _correction_transition_sentence(finding_id, initial_status, final_status),
    ]
    for entry in entries:
        action = entry.get("action_taken") or {}
        outcome = entry.get("outcome") or {}
        tool_name = action.get("tool_name", "none")
        lines.append(
            "- Iteration "
            f"{entry.get('iteration_index', 'unknown')}: trigger "
            f"`{entry.get('trigger', 'unknown')}`, action `{tool_name}`, outcome "
            f"`{outcome.get('final_status', outcome.get('status', 'unknown'))}`."
        )
    return lines


def _correction_transition_sentence(
    finding_id: str,
    initial_status: str,
    final_status: str,
) -> str:
    if initial_status == "downgraded" and final_status == "verified":
        return (
            f"Finding `{finding_id}` was downgraded, then upgraded to `verified` "
            "after typed follow-up support."
        )
    if initial_status == "downgraded" and final_status == "downgraded":
        return (
            f"Finding `{finding_id}` was downgraded and left `downgraded` after "
            "self-correction."
        )
    return (
        f"Finding `{finding_id}` moved from `{initial_status}` to "
        f"`{final_status}` during self-correction."
    )


def _evidence_appendix_lines(ledger: dict[str, Any]) -> list[str]:
    rows = [
        "| Evidence ID | Path | SHA-256 | Size Bytes | Read-Only Intent |",
        "| --- | --- | --- | --- | --- |",
    ]
    for entry in ledger.get("evidence", []):
        evidence_id = entry["evidence_id"]
        rows.append(
            "| "
            + " | ".join(
                [
                    _md_cell(
                        f'<a id="{_anchor("evidence", evidence_id)}"></a>'
                        f"`{evidence_id}`"
                    ),
                    _md_cell(f"`{entry['path']}`"),
                    _md_cell(f"`{entry['sha256']}`"),
                    _md_cell(str(entry["size_bytes"])),
                    _md_cell(str(entry["read_only_intent"]).lower()),
                ]
            )
            + " |"
        )
    return rows


def _audit_reference_lines(log_entries_by_finding: dict[str, list[dict[str, Any]]]) -> list[str]:
    entries = _unique_entries(
        entry
        for entries in log_entries_by_finding.values()
        for entry in entries
    )
    if not entries:
        return ["No finding-linked audit log entries were found."]

    lines = []
    for event in entries:
        event_id = event["event_id"]
        details = event.get("details") or {}
        lines.append(
            f'<a id="{_anchor("log", event_id)}"></a>'
            f"- `{event_id}` sequence `{event['sequence']}` "
            f"`{event['event_type']}`: {_detail_summary(details)}"
        )
    return lines


def _selected_log_entries(
    findings: list[Finding],
    log_entries: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    return {
        finding.finding_id: [
            entry for entry in log_entries if _event_matches_finding(entry, finding)
        ]
        for finding in findings
    }


def _event_matches_finding(event: dict[str, Any], finding: Finding) -> bool:
    details = event.get("details") or {}
    event_finding_id = _first_key_value(details, "finding_id")
    if event_finding_id is not None:
        return event_finding_id == finding.finding_id
    if _walk_contains(details, finding.finding_id):
        return True
    if finding.source_tool_run_id and _walk_contains(details, finding.source_tool_run_id):
        return True
    for evidence_id in finding.evidence_refs:
        if event.get("event_type") == "evidence_registered" and _walk_contains(
            details,
            evidence_id,
        ):
            return True
    return False


def _first_key_value(value: Any, key: str) -> Any:
    if isinstance(value, dict):
        if key in value:
            return value[key]
        for item in value.values():
            found = _first_key_value(item, key)
            if found is not None:
                return found
    if isinstance(value, list):
        for item in value:
            found = _first_key_value(item, key)
            if found is not None:
                return found
    return None


def _walk_contains(value: Any, target: str) -> bool:
    if value == target:
        return True
    if isinstance(value, dict):
        return any(_walk_contains(item, target) for item in value.values())
    if isinstance(value, list):
        return any(_walk_contains(item, target) for item in value)
    return False


def _evidence_links(evidence_refs: Iterable[str]) -> str:
    refs = list(evidence_refs)
    if not refs:
        return "none"
    return ", ".join(
        f"[`{evidence_id}`](#{_anchor('evidence', evidence_id)})"
        for evidence_id in refs
    )


def _log_links(log_entries: list[dict[str, Any]]) -> str:
    if not log_entries:
        return "none"
    return ", ".join(
        f"[`{entry['event_id']}`](#{_anchor('log', entry['event_id'])})"
        for entry in log_entries
    )


def _excluded_status_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        if finding.status in REPORT_CONCLUSION_STATUSES:
            continue
        counts[finding.status] = counts.get(finding.status, 0) + 1
    return counts


def _count_summary(counts: dict[str, int]) -> str:
    return ", ".join(f"{status}={count}" for status, count in sorted(counts.items()))


def _detail_summary(details: dict[str, Any]) -> str:
    keys = [
        "finding_id",
        "tool_run_id",
        "source_tool_run_id",
        "evidence_id",
        "evidence_ids",
        "status",
        "final_status",
        "verifier_report_path",
        "findings_path",
    ]
    parts = []
    for key in keys:
        if key in details:
            parts.append(f"{key}={_plain_text(details[key])}")
    if not parts:
        return "selected finding-related event"
    return ", ".join(parts)


def _unique_entries(entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for entry in entries:
        by_id.setdefault(entry["event_id"], entry)
    return sorted(by_id.values(), key=lambda item: item["sequence"])


def _anchor(prefix: str, raw: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.:-]+", "-", raw).strip("-").lower()
    return f"{prefix}-{slug or 'item'}"


def _md_cell(value: str) -> str:
    return _plain_text(value).replace("|", "\\|")


def _plain_text(value: Any) -> str:
    return str(value).replace("\n", " ").strip()


def _load_required_json(path: Path, name: str) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"missing {name}: {path}")
    return _load_json(path)


def _load_optional_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    return _load_json(path)


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _write_text(path: Path, text: str, allowed_dir: Path) -> None:
    ensure_within_directory(path, allowed_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    with temp_path.open("w", encoding="utf-8") as handle:
        handle.write(text)
    temp_path.replace(path)
