from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from sift_crs.audit import utc_now_iso
from sift_crs.evidence import CaseStore
from sift_crs.findings import (
    DeterministicVerifier,
    Finding,
    FindingStore,
    artifact_support_decision,
)
from sift_crs.schema_validation import SCHEMA_ROOT, validate_json
from sift_crs.tools import (
    ToolRegistry,
    UnsafeOutputPathError,
    builtin_tool_registry,
    ensure_within_directory,
)


CORRECTABLE_STATUSES = {"downgraded", "rejected"}
NO_ACTION_TRIGGERS = {"missing_evidence_ref", "unresolved_evidence_ref", "none"}

TOOL_BY_CLAIM_TYPE = {
    "windows_event": "mock_parse_evtx",
    "program_execution": "mock_analyze_prefetch",
    "approximate_execution_time": "mock_analyze_prefetch",
    "persistence": "mock_parse_registry_run_key",
}


@dataclass(frozen=True)
class MissingSupport:
    trigger: str
    reason: str
    evidence_id: str | None = None
    source_tool_run_id: str | None = None
    artifact_type: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "trigger": self.trigger,
            "reason": self.reason,
        }
        if self.evidence_id is not None:
            payload["evidence_id"] = self.evidence_id
        if self.source_tool_run_id is not None:
            payload["source_tool_run_id"] = self.source_tool_run_id
        if self.artifact_type is not None:
            payload["artifact_type"] = self.artifact_type
        return payload


@dataclass(frozen=True)
class CorrectionAction:
    tool_name: str
    tool_input: dict[str, Any]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "typed_tool",
            "tool_name": self.tool_name,
            "tool_input": self.tool_input,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class SelfCorrectionResult:
    initial_decision: Finding
    final_decision: Finding
    decisions: list[Finding]
    trace: list[dict[str, Any]]
    stopped_reason: str
    trace_path: Path

    def to_dict(self) -> dict[str, Any]:
        return {
            "initial_decision": self.initial_decision.to_dict(),
            "final_decision": self.final_decision.to_dict(),
            "decisions": [decision.to_dict() for decision in self.decisions],
            "trace": self.trace,
            "stopped_reason": self.stopped_reason,
            "trace_path": str(self.trace_path),
        }


class SelfCorrectionLoop:
    """Bounded deterministic self-correction around verifier decisions."""

    def __init__(
        self,
        case_store: CaseStore,
        *,
        tool_registry: ToolRegistry | None = None,
        max_iterations: int = 2,
    ) -> None:
        if max_iterations < 0:
            raise ValueError("max_iterations must be >= 0")
        self.case_store = case_store
        self.tool_registry = tool_registry or builtin_tool_registry()
        self.max_iterations = max_iterations
        self.verifier = DeterministicVerifier(case_store)
        self.finding_store = FindingStore(case_store)
        self.trace_path = case_store.case_dir / "correction_trace.json"

    def run(self, finding: Finding | dict[str, Any]) -> SelfCorrectionResult:
        candidate = Finding.from_dict(_as_dict(finding)).as_candidate()
        initial_decision = self.verifier.verify(candidate)
        decisions = [initial_decision]
        final_decision = initial_decision
        trace: list[dict[str, Any]] = []
        stopped_reason = _stopped_reason_for_status(final_decision.status)

        for iteration_index in range(self.max_iterations):
            if final_decision.status not in CORRECTABLE_STATUSES:
                stopped_reason = _stopped_reason_for_status(final_decision.status)
                break

            issue = detect_missing_support(final_decision, self.case_store)
            action = select_follow_up_action(
                issue,
                final_decision,
                self.case_store,
                self.tool_registry,
            )
            trace_entry = {
                "iteration_index": iteration_index,
                "finding_id": final_decision.finding_id,
                "trigger": issue.trigger,
                "missing_support": issue.to_dict(),
                "action_taken": {"type": "none", "rationale": "no action selected"},
                "outcome": {
                    "status": "no_action",
                    "final_status": final_decision.status,
                    "final_confidence": final_decision.confidence,
                },
            }

            if action is None:
                trace_entry["action_taken"] = {
                    "type": "none",
                    "rationale": _no_action_reason(issue, final_decision),
                }
                self._append_trace_event(trace_entry)
                trace.append(trace_entry)
                stopped_reason = "no_follow_up_action"
                break

            trace_entry["action_taken"] = action.to_dict()
            try:
                tool_run = self.tool_registry.run(
                    action.tool_name,
                    action.tool_input,
                    self.case_store,
                    tool_run_id=_correction_tool_run_id(
                        final_decision.finding_id,
                        action.tool_name,
                        iteration_index,
                    ),
                )
                revised_candidate = _candidate_with_tool_support(
                    final_decision,
                    tool_run,
                    issue,
                    iteration_index,
                )
                reverified_decision = self.verifier.verify(revised_candidate)
                decisions.append(reverified_decision)
                final_decision = _merge_reverified_decision(
                    final_decision,
                    reverified_decision,
                )
                trace_entry["outcome"] = {
                    "status": "reverified",
                    "tool_run_id": tool_run["tool_run_id"],
                    "reverified_status": reverified_decision.status,
                    "reverified_confidence": reverified_decision.confidence,
                    "final_status": final_decision.status,
                    "final_confidence": final_decision.confidence,
                }
            except Exception as exc:
                trace_entry["outcome"] = {
                    "status": "action_failed",
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "final_status": final_decision.status,
                    "final_confidence": final_decision.confidence,
                }

            self._append_trace_event(trace_entry)
            trace.append(trace_entry)
            stopped_reason = _stopped_reason_for_status(final_decision.status)

        else:
            if final_decision.status in CORRECTABLE_STATUSES:
                stopped_reason = "max_iterations"

        self._persist_final_decision(final_decision)
        self._write_trace_file(
            initial_decision=initial_decision,
            final_decision=final_decision,
            trace=trace,
            stopped_reason=stopped_reason,
        )
        return SelfCorrectionResult(
            initial_decision=initial_decision,
            final_decision=final_decision,
            decisions=decisions,
            trace=trace,
            stopped_reason=stopped_reason,
            trace_path=self.trace_path,
        )

    def _append_trace_event(self, trace_entry: dict[str, Any]) -> None:
        self.case_store.log.append(
            case_id=self.case_store.case_id,
            event_type="self_correction_iteration",
            actor="sift_crs.self_correction",
            details=trace_entry,
        )

    def _persist_final_decision(self, final_decision: Finding) -> None:
        findings = self.finding_store.load_findings()
        updated: list[Finding] = []
        replaced = False
        for finding in findings:
            if finding.finding_id == final_decision.finding_id:
                updated.append(final_decision)
                replaced = True
            else:
                updated.append(finding)
        if not replaced:
            updated.append(final_decision)
        self.finding_store.write_findings(updated)
        self.finding_store.write_verifier_report(updated)

    def _write_trace_file(
        self,
        *,
        initial_decision: Finding,
        final_decision: Finding,
        trace: list[dict[str, Any]],
        stopped_reason: str,
    ) -> None:
        payload = {
            "case_id": self.case_store.case_id,
            "generated_at": utc_now_iso(),
            "finding_id": final_decision.finding_id,
            "max_iterations": self.max_iterations,
            "stopped_reason": stopped_reason,
            "initial_status": initial_decision.status,
            "final_status": final_decision.status,
            "trace": trace,
        }
        _write_json(self.trace_path, payload, self.case_store.case_dir)
        self.case_store.log.append(
            case_id=self.case_store.case_id,
            event_type="self_correction_trace_written",
            actor="sift_crs.self_correction",
            details={
                "correction_trace_path": str(self.trace_path),
                "finding_id": final_decision.finding_id,
                "iteration_count": len(trace),
                "stopped_reason": stopped_reason,
            },
        )


def detect_missing_support(
    finding: Finding | dict[str, Any],
    case_store: CaseStore,
) -> MissingSupport:
    decision = Finding.from_dict(_as_dict(finding))
    first_resolvable_ref = _first_resolvable_evidence_ref(
        decision.evidence_refs,
        case_store,
    )

    if not decision.evidence_refs:
        return MissingSupport(
            trigger="missing_evidence_ref",
            reason="Finding has no evidence_refs; evidence is mandatory.",
            source_tool_run_id=decision.source_tool_run_id,
        )

    unresolved_refs = _unresolved_evidence_refs(decision.evidence_refs, case_store)
    if unresolved_refs:
        return MissingSupport(
            trigger="unresolved_evidence_ref",
            reason="Finding references unregistered evidence IDs: "
            + ", ".join(sorted(unresolved_refs))
            + ".",
            evidence_id=unresolved_refs[0],
            source_tool_run_id=decision.source_tool_run_id,
        )

    if not decision.source_tool_run_id:
        return MissingSupport(
            trigger="failed_tool_output",
            reason="Finding has no source_tool_run_id for artifact support checks.",
            evidence_id=first_resolvable_ref,
        )

    tool_run, tool_run_error = _load_tool_run(
        case_store,
        decision.source_tool_run_id,
    )
    if tool_run is None:
        return MissingSupport(
            trigger="failed_tool_output",
            reason=tool_run_error,
            evidence_id=first_resolvable_ref,
            source_tool_run_id=decision.source_tool_run_id,
        )

    if tool_run["case_id"] != case_store.case_id:
        return MissingSupport(
            trigger="failed_tool_output",
            reason=f"Tool run case_id {tool_run['case_id']!r} does not match "
            f"{case_store.case_id!r}.",
            evidence_id=first_resolvable_ref,
            source_tool_run_id=decision.source_tool_run_id,
        )

    tool_evidence = set(tool_run["evidence_ids"])
    decision_evidence = set(decision.evidence_refs)
    selected_evidence_id = _first_resolvable_evidence_ref(
        list(tool_evidence & decision_evidence) or decision.evidence_refs,
        case_store,
    )

    if tool_run["status"] != "success":
        return MissingSupport(
            trigger="failed_tool_output",
            reason=f"Source tool run {tool_run['tool_run_id']!r} status is "
            f"{tool_run['status']!r}; only successful tool output can support "
            "findings.",
            evidence_id=selected_evidence_id,
            source_tool_run_id=decision.source_tool_run_id,
        )

    if not decision_evidence.issubset(tool_evidence):
        missing = sorted(decision_evidence - tool_evidence)
        return MissingSupport(
            trigger="failed_tool_output",
            reason="Finding evidence_refs are not all present in the source tool run: "
            + ", ".join(missing)
            + ".",
            evidence_id=selected_evidence_id,
            source_tool_run_id=decision.source_tool_run_id,
        )

    artifact, artifact_error = _load_tool_artifact(case_store, tool_run)
    if artifact is None:
        return MissingSupport(
            trigger="failed_tool_output",
            reason=artifact_error,
            evidence_id=selected_evidence_id,
            source_tool_run_id=decision.source_tool_run_id,
        )

    artifact_type = artifact.get("artifact_type")
    if not artifact_type:
        return MissingSupport(
            trigger="failed_tool_output",
            reason="Source tool artifact does not declare artifact_type.",
            evidence_id=selected_evidence_id,
            source_tool_run_id=decision.source_tool_run_id,
        )

    artifact_evidence_id = artifact.get("evidence_id")
    if artifact_evidence_id not in decision_evidence:
        return MissingSupport(
            trigger="failed_tool_output",
            reason="Source artifact evidence_id is not one of the finding evidence_refs.",
            evidence_id=selected_evidence_id,
            source_tool_run_id=decision.source_tool_run_id,
            artifact_type=artifact_type,
        )

    evidence_entry = case_store.get_evidence_entry(artifact_evidence_id)
    if artifact.get("source_sha256") != evidence_entry.sha256:
        return MissingSupport(
            trigger="failed_tool_output",
            reason="Source artifact hash does not match the registered evidence hash.",
            evidence_id=artifact_evidence_id,
            source_tool_run_id=decision.source_tool_run_id,
            artifact_type=artifact_type,
        )

    status, _confidence, support_note = artifact_support_decision(
        artifact_type,
        decision.claim_type,
    )
    if status in CORRECTABLE_STATUSES:
        return MissingSupport(
            trigger="unsupported_claim_type",
            reason=support_note,
            evidence_id=artifact_evidence_id,
            source_tool_run_id=decision.source_tool_run_id,
            artifact_type=artifact_type,
        )

    return MissingSupport(
        trigger="none",
        reason="Verifier decision has no missing support trigger.",
        evidence_id=artifact_evidence_id,
        source_tool_run_id=decision.source_tool_run_id,
        artifact_type=artifact_type,
    )


def select_follow_up_action(
    issue: MissingSupport,
    finding: Finding | dict[str, Any],
    case_store: CaseStore,
    tool_registry: ToolRegistry,
) -> CorrectionAction | None:
    decision = Finding.from_dict(_as_dict(finding))
    if issue.trigger in NO_ACTION_TRIGGERS:
        return None

    evidence_id = issue.evidence_id or _first_resolvable_evidence_ref(
        decision.evidence_refs,
        case_store,
    )
    if evidence_id is None:
        return None

    tool_name = TOOL_BY_CLAIM_TYPE.get(decision.claim_type)
    if tool_name is None or tool_name not in tool_registry.tool_names():
        return None

    tool_input = _tool_input_for_finding(tool_name, decision, case_store, evidence_id)
    return CorrectionAction(
        tool_name=tool_name,
        tool_input=tool_input,
        rationale=f"Gather typed artifact support for claim_type={decision.claim_type}.",
    )


def _tool_input_for_finding(
    tool_name: str,
    finding: Finding,
    case_store: CaseStore,
    evidence_id: str,
) -> dict[str, Any]:
    tool_input: dict[str, Any] = {
        "case_id": case_store.case_id,
        "evidence_id": evidence_id,
    }
    if tool_name == "mock_analyze_prefetch":
        program_name = _first_executable_name(finding.claim)
        if program_name is not None:
            tool_input["program_name_filter"] = program_name
    elif tool_name == "mock_parse_registry_run_key":
        tool_input["value_name_filter"] = _first_executable_name(
            finding.claim,
        ) or "mock-autostart"
    elif tool_name == "mock_parse_evtx":
        event_id = _first_integer(finding.claim)
        if event_id is not None:
            tool_input["event_id_filter"] = event_id
    return tool_input


def _candidate_with_tool_support(
    finding: Finding,
    tool_run: dict[str, Any],
    issue: MissingSupport,
    iteration_index: int,
) -> Finding:
    return Finding(
        finding_id=finding.finding_id,
        case_id=finding.case_id,
        claim=finding.claim,
        claim_type=finding.claim_type,
        status="candidate",
        confidence=finding.confidence,
        evidence_refs=list(tool_run["evidence_ids"]),
        source_tool_run_id=tool_run["tool_run_id"],
        verifier_notes=[
            *finding.verifier_notes,
            "Self-correction iteration "
            f"{iteration_index} ran follow-up support for trigger "
            f"{issue.trigger!r}.",
        ],
    ).as_candidate()


def _merge_reverified_decision(
    previous_decision: Finding,
    reverified_decision: Finding,
) -> Finding:
    if reverified_decision.status == "verified":
        return reverified_decision
    if (
        previous_decision.status == "downgraded"
        and reverified_decision.status != "verified"
    ):
        return previous_decision
    return reverified_decision


def _load_tool_run(
    case_store: CaseStore,
    source_tool_run_id: str,
) -> tuple[dict[str, Any] | None, str]:
    tool_run_path = (
        case_store.case_dir / "tool_runs" / source_tool_run_id / "tool_run.json"
    )
    try:
        ensure_within_directory(tool_run_path, case_store.case_dir / "tool_runs")
    except UnsafeOutputPathError as exc:
        return None, str(exc)
    if not tool_run_path.exists():
        return None, f"Source tool run record does not exist: {source_tool_run_id!r}."
    try:
        tool_run = _load_json(tool_run_path)
        validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
        return tool_run, ""
    except Exception as exc:
        return None, f"Source tool run record is invalid: {exc}."


def _load_tool_artifact(
    case_store: CaseStore,
    tool_run: dict[str, Any],
) -> tuple[dict[str, Any] | None, str]:
    artifact_path = Path(tool_run["output_path"])
    try:
        ensure_within_directory(artifact_path, case_store.case_dir / "tool_runs")
    except UnsafeOutputPathError as exc:
        return None, str(exc)
    if not artifact_path.exists():
        return None, f"Source tool artifact does not exist: {artifact_path}."
    try:
        return _load_json(artifact_path), ""
    except Exception as exc:
        return None, f"Source tool artifact is not valid JSON: {exc}."


def _unresolved_evidence_refs(
    evidence_refs: Iterable[str],
    case_store: CaseStore,
) -> list[str]:
    unresolved = []
    for evidence_id in evidence_refs:
        try:
            case_store.get_evidence_entry(evidence_id)
        except ValueError:
            unresolved.append(evidence_id)
    return unresolved


def _first_resolvable_evidence_ref(
    evidence_refs: Iterable[str],
    case_store: CaseStore,
) -> str | None:
    for evidence_id in evidence_refs:
        try:
            case_store.get_evidence_entry(evidence_id)
            return evidence_id
        except ValueError:
            continue
    return None


def _first_executable_name(claim: str) -> str | None:
    match = re.search(r"\b[A-Za-z0-9_.-]+\.exe\b", claim)
    return match.group(0) if match else None


def _first_integer(claim: str) -> int | None:
    match = re.search(r"\b\d+\b", claim)
    return int(match.group(0)) if match else None


def _correction_tool_run_id(
    finding_id: str,
    tool_name: str,
    iteration_index: int,
) -> str:
    raw = f"tool-run-correction-{finding_id}-{tool_name}-{iteration_index}"
    return re.sub(r"[^A-Za-z0-9._:-]+", "-", raw).strip("-")


def _stopped_reason_for_status(status: str) -> str:
    if status == "verified":
        return "verified"
    if status == "needs_human_review":
        return "needs_human_review"
    if status in CORRECTABLE_STATUSES:
        return "max_iterations"
    return f"status_{status}"


def _no_action_reason(issue: MissingSupport, finding: Finding) -> str:
    if issue.trigger == "missing_evidence_ref":
        return "cannot run a typed tool without a registered evidence reference"
    if issue.trigger == "unresolved_evidence_ref":
        return "cannot run a typed tool against an unregistered evidence ID"
    if TOOL_BY_CLAIM_TYPE.get(finding.claim_type) is None:
        return f"no typed follow-up tool declared for claim_type={finding.claim_type}"
    return "no safe deterministic follow-up action is available"


def _as_dict(finding: Finding | dict[str, Any]) -> dict[str, Any]:
    if isinstance(finding, Finding):
        return finding.to_dict()
    return finding


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _write_json(path: Path, payload: dict[str, Any], allowed_dir: Path) -> None:
    ensure_within_directory(path, allowed_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    with temp_path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    temp_path.replace(path)
