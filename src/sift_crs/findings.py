from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from sift_crs.audit import utc_now_iso
from sift_crs.evidence import CaseStore
from sift_crs.schema_validation import SCHEMA_ROOT, validate_json
from sift_crs.tools import UnsafeOutputPathError, ensure_within_directory


FINDING_STATUSES = {
    "candidate",
    "verified",
    "downgraded",
    "rejected",
    "needs_human_review",
}
CONFIDENCE_LEVELS = {
    "confirmed",
    "high",
    "medium",
    "low",
    "inference",
    "rejected",
}
REPORTABLE_STATUSES = {"verified", "downgraded", "needs_human_review"}
CLAIM_TYPES = {
    "windows_event",
    "program_execution",
    "approximate_execution_time",
    "persistence",
    "exfiltration",
    "malware_classification",
    "unknown",
}

SUPPORTED_CLAIMS_BY_ARTIFACT = {
    "evtx": {"windows_event"},
    "prefetch": {"program_execution", "approximate_execution_time"},
    "service_config": {"persistence"},
    "scheduled_task": {"persistence"},
    "registry_run_key": {"persistence"},
}
EXECUTION_ONLY_ARTIFACTS = {"prefetch"}
DOWNGRADABLE_OVERCLAIMS = {"persistence"}


@dataclass(frozen=True)
class Finding:
    finding_id: str
    case_id: str
    claim: str
    claim_type: str
    status: str
    confidence: str
    evidence_refs: list[str] = field(default_factory=list)
    source_tool_run_id: str | None = None
    verifier_notes: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        evidence_refs = data.get("evidence_refs") or []
        verifier_notes = data.get("verifier_notes") or []
        return cls(
            finding_id=data.get("finding_id") or default_finding_id(),
            case_id=data.get("case_id", ""),
            claim=data.get("claim", ""),
            claim_type=_known_value(data.get("claim_type"), CLAIM_TYPES, "unknown"),
            status=_known_value(data.get("status"), FINDING_STATUSES, "candidate"),
            confidence=_known_value(
                data.get("confidence"), CONFIDENCE_LEVELS, "medium"
            ),
            evidence_refs=list(evidence_refs),
            source_tool_run_id=data.get("source_tool_run_id"),
            verifier_notes=list(verifier_notes),
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "finding_id": self.finding_id,
            "case_id": self.case_id,
            "claim": self.claim,
            "claim_type": self.claim_type,
            "status": self.status,
            "confidence": self.confidence,
            "evidence_refs": self.evidence_refs,
            "verifier_notes": self.verifier_notes,
        }
        if self.source_tool_run_id is not None:
            payload["source_tool_run_id"] = self.source_tool_run_id
        return payload

    def as_candidate(self) -> "Finding":
        notes = list(self.verifier_notes)
        confidence = self.confidence
        if confidence == "confirmed":
            confidence = "high"
            notes.append(
                "Candidate writer reduced confirmed confidence pending verifier review."
            )
        if confidence == "rejected":
            confidence = "low"
            notes.append(
                "Candidate writer replaced rejected confidence pending verifier review."
            )
        return Finding(
            finding_id=self.finding_id,
            case_id=self.case_id,
            claim=self.claim,
            claim_type=self.claim_type,
            status="candidate",
            confidence=confidence,
            evidence_refs=list(self.evidence_refs),
            source_tool_run_id=self.source_tool_run_id,
            verifier_notes=notes,
        )


class FindingStore:
    def __init__(self, case_store: CaseStore):
        self.case_store = case_store
        self.findings_path = case_store.case_dir / "findings.json"
        self.verifier_report_path = case_store.case_dir / "verifier_report.json"

    def load_findings(self) -> list[Finding]:
        if not self.findings_path.exists():
            return []
        payload = _load_json(self.findings_path)
        return [Finding.from_dict(item) for item in payload.get("findings", [])]

    def write_candidate(self, finding: Finding | dict[str, Any]) -> Finding:
        candidate = Finding.from_dict(_as_dict(finding)).as_candidate()
        validate_json(candidate.to_dict(), SCHEMA_ROOT / "finding.schema.json")
        findings = self.load_findings()
        findings.append(candidate)
        self.write_findings(findings, event_type=None)
        self.case_store.log.append(
            case_id=self.case_store.case_id,
            event_type="finding_candidate_written",
            actor="sift_crs.finding_writer",
            details={
                "finding_id": candidate.finding_id,
                "findings_path": str(self.findings_path),
                "evidence_refs": candidate.evidence_refs,
                "source_tool_run_id": candidate.source_tool_run_id,
            },
        )
        return candidate

    def write_findings(
        self,
        findings: Iterable[Finding | dict[str, Any]],
        *,
        event_type: str | None = "findings_written",
    ) -> Path:
        normalized = [Finding.from_dict(_as_dict(finding)) for finding in findings]
        payload = {
            "case_id": self.case_store.case_id,
            "generated_at": utc_now_iso(),
            "findings": [finding.to_dict() for finding in normalized],
        }
        for finding in payload["findings"]:
            validate_json(finding, SCHEMA_ROOT / "finding.schema.json")
        _write_json(self.findings_path, payload, self.case_store.case_dir)
        if event_type is not None:
            self.case_store.log.append(
                case_id=self.case_store.case_id,
                event_type=event_type,
                actor="sift_crs.finding_store",
                details={
                    "findings_path": str(self.findings_path),
                    "finding_count": len(payload["findings"]),
                },
            )
        return self.findings_path

    def write_verifier_report(self, findings: Iterable[Finding]) -> dict[str, Any]:
        decisions = [decision_summary(finding) for finding in findings]
        report = {
            "case_id": self.case_store.case_id,
            "generated_at": utc_now_iso(),
            "decisions": decisions,
        }
        _write_json(self.verifier_report_path, report, self.case_store.case_dir)
        self.case_store.log.append(
            case_id=self.case_store.case_id,
            event_type="verifier_report_written",
            actor="sift_crs.verifier",
            details={
                "verifier_report_path": str(self.verifier_report_path),
                "decision_count": len(decisions),
            },
        )
        return report


class DeterministicVerifier:
    """Verifier-controlled finding status updates without LLM calls."""

    def __init__(self, case_store: CaseStore):
        self.case_store = case_store

    def verify(self, finding: Finding | dict[str, Any]) -> Finding:
        candidate = Finding.from_dict(_as_dict(finding))
        notes = list(candidate.verifier_notes)

        if candidate.case_id != self.case_store.case_id:
            notes.append(
                f"Finding case_id {candidate.case_id!r} does not match "
                f"{self.case_store.case_id!r}."
            )
            return self._decision(candidate, "rejected", "rejected", notes)

        if not candidate.evidence_refs:
            notes.append("Finding has no evidence_refs; evidence is mandatory.")
            return self._decision(candidate, "rejected", "rejected", notes)

        unresolved_refs = self._unresolved_evidence_refs(candidate.evidence_refs)
        if unresolved_refs:
            notes.append(
                "Finding references unregistered evidence IDs: "
                + ", ".join(sorted(unresolved_refs))
                + "."
            )
            return self._decision(candidate, "rejected", "rejected", notes)

        if not candidate.source_tool_run_id:
            notes.append(
                "Finding has resolvable evidence_refs but no source_tool_run_id for "
                "artifact support checks."
            )
            return self._decision(candidate, "needs_human_review", "low", notes)

        tool_run, tool_run_note = self._load_tool_run(candidate.source_tool_run_id)
        if tool_run is None:
            notes.append(tool_run_note)
            return self._decision(candidate, "rejected", "rejected", notes)

        if tool_run["case_id"] != self.case_store.case_id:
            notes.append(
                f"Tool run case_id {tool_run['case_id']!r} does not match "
                f"{self.case_store.case_id!r}."
            )
            return self._decision(candidate, "rejected", "rejected", notes)

        if tool_run["status"] != "success":
            notes.append(
                f"Source tool run {tool_run['tool_run_id']!r} status is "
                f"{tool_run['status']!r}; only successful tool output can support "
                "findings."
            )
            return self._decision(candidate, "rejected", "rejected", notes)

        tool_evidence = set(tool_run["evidence_ids"])
        candidate_evidence = set(candidate.evidence_refs)
        if not candidate_evidence.issubset(tool_evidence):
            missing = sorted(candidate_evidence - tool_evidence)
            notes.append(
                "Finding evidence_refs are not all present in the source tool run: "
                + ", ".join(missing)
                + "."
            )
            return self._decision(candidate, "rejected", "rejected", notes)

        artifact, artifact_note = self._load_tool_artifact(tool_run)
        if artifact is None:
            notes.append(artifact_note)
            return self._decision(candidate, "rejected", "rejected", notes)

        artifact_type = artifact.get("artifact_type")
        if not artifact_type:
            notes.append("Source tool artifact does not declare artifact_type.")
            return self._decision(candidate, "rejected", "rejected", notes)

        artifact_evidence_id = artifact.get("evidence_id")
        if artifact_evidence_id not in candidate_evidence:
            notes.append(
                "Source artifact evidence_id is not one of the finding evidence_refs."
            )
            return self._decision(candidate, "rejected", "rejected", notes)

        evidence_entry = self.case_store.get_evidence_entry(artifact_evidence_id)
        source_sha256 = artifact.get("source_sha256")
        if source_sha256 != evidence_entry.sha256:
            notes.append(
                "Source artifact hash does not match the registered evidence hash."
            )
            return self._decision(candidate, "rejected", "rejected", notes)

        status, confidence, support_note = artifact_support_decision(
            artifact_type,
            candidate.claim_type,
        )
        if status in {"verified", "downgraded"}:
            content_supported, content_note = claim_content_support_decision(
                artifact,
                candidate.claim_type,
                candidate.claim,
            )
            if not content_supported:
                notes.append(support_note)
                notes.append(content_note)
                return self._decision(candidate, "rejected", "rejected", notes)
            notes.append(content_note)
        notes.append(support_note)
        return self._decision(candidate, status, confidence, notes)

    def verify_all(
        self,
        findings: Iterable[Finding | dict[str, Any]],
    ) -> dict[str, Any]:
        decisions = [self.verify(finding) for finding in findings]
        store = FindingStore(self.case_store)
        store.write_findings(decisions)
        return store.write_verifier_report(decisions)

    def _decision(
        self,
        candidate: Finding,
        status: str,
        confidence: str,
        notes: list[str],
    ) -> Finding:
        decision = Finding(
            finding_id=candidate.finding_id,
            case_id=candidate.case_id,
            claim=candidate.claim,
            claim_type=candidate.claim_type,
            status=status,
            confidence=confidence,
            evidence_refs=list(candidate.evidence_refs),
            source_tool_run_id=candidate.source_tool_run_id,
            verifier_notes=notes,
        )
        validate_json(decision.to_dict(), SCHEMA_ROOT / "finding.schema.json")
        self.case_store.log.append(
            case_id=self.case_store.case_id,
            event_type="finding_verifier_decision",
            actor="sift_crs.verifier",
            details=decision_summary(decision),
        )
        return decision

    def _unresolved_evidence_refs(self, evidence_refs: Iterable[str]) -> list[str]:
        unresolved = []
        for evidence_id in evidence_refs:
            try:
                self.case_store.get_evidence_entry(evidence_id)
            except ValueError:
                unresolved.append(evidence_id)
        return unresolved

    def _load_tool_run(
        self,
        source_tool_run_id: str,
    ) -> tuple[dict[str, Any] | None, str]:
        tool_run_path = (
            self.case_store.case_dir
            / "tool_runs"
            / source_tool_run_id
            / "tool_run.json"
        )
        try:
            ensure_within_directory(tool_run_path, self.case_store.case_dir / "tool_runs")
        except UnsafeOutputPathError as exc:
            return None, str(exc)
        if not tool_run_path.exists():
            return (
                None,
                f"Source tool run record does not exist: {source_tool_run_id!r}.",
            )
        try:
            tool_run = _load_json(tool_run_path)
            validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
        except Exception as exc:
            return None, f"Source tool run record is invalid: {exc}."
        return tool_run, ""

    def _load_tool_artifact(
        self,
        tool_run: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str]:
        artifact_path = Path(tool_run["output_path"])
        try:
            ensure_within_directory(
                artifact_path,
                self.case_store.case_dir / "tool_runs",
            )
        except UnsafeOutputPathError as exc:
            return None, str(exc)
        if not artifact_path.exists():
            return None, f"Source tool artifact does not exist: {artifact_path}."
        try:
            artifact = _load_json(artifact_path)
        except Exception as exc:
            return None, f"Source tool artifact is not valid JSON: {exc}."
        return artifact, ""


def candidate_from_tool_run(
    tool_run: dict[str, Any],
    *,
    claim: str,
    claim_type: str,
    confidence: str = "medium",
    finding_id: str | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id or default_finding_id(tool_run["tool_run_id"]),
        case_id=tool_run["case_id"],
        claim=claim,
        claim_type=claim_type,
        status="candidate",
        confidence=_known_value(confidence, CONFIDENCE_LEVELS, "medium"),
        evidence_refs=list(tool_run["evidence_ids"]),
        source_tool_run_id=tool_run["tool_run_id"],
        verifier_notes=[],
    ).as_candidate()


def artifact_support_decision(
    artifact_type: str,
    claim_type: str,
) -> tuple[str, str, str]:
    supported_claims = SUPPORTED_CLAIMS_BY_ARTIFACT.get(artifact_type, set())
    if claim_type in supported_claims:
        return (
            "verified",
            "confirmed",
            f"Artifact type {artifact_type!r} supports claim type {claim_type!r}.",
        )

    if (
        artifact_type in EXECUTION_ONLY_ARTIFACTS
        and claim_type in DOWNGRADABLE_OVERCLAIMS
    ):
        return (
            "downgraded",
            "inference",
            f"Artifact type {artifact_type!r} can support execution context but "
            f"cannot confirm claim type {claim_type!r} by itself.",
        )

    return (
        "rejected",
        "rejected",
        f"Artifact type {artifact_type!r} does not support claim type {claim_type!r}.",
    )


def claim_content_support_decision(
    artifact: dict[str, Any],
    claim_type: str,
    claim: str,
) -> tuple[bool, str]:
    artifact_type = artifact.get("artifact_type")
    claim_executables = _extract_executable_names(claim)

    if artifact_type == "prefetch":
        program_names = {
            str(program.get("program_name", "")).lower()
            for program in artifact.get("programs", [])
            if program.get("program_name")
        }
        if not program_names:
            return False, "Prefetch artifact contains no program records."
        if claim_executables and program_names.isdisjoint(claim_executables):
            return (
                False,
                "Claim executable name is absent from Prefetch program records.",
            )
        return True, "Claim content is consistent with Prefetch program records."

    if artifact_type == "registry_run_key" and claim_type == "persistence":
        run_keys = artifact.get("run_keys", [])
        run_key_text = {
            str(value).lower()
            for item in run_keys
            for value in (item.get("value_name"), item.get("command"))
            if value
        }
        if not run_key_text:
            return False, "Registry Run key artifact contains no run key records."
        if claim_executables and not any(
            executable in value
            for executable in claim_executables
            for value in run_key_text
        ):
            return (
                False,
                "Claim executable name is absent from Registry Run key records.",
            )
        return True, "Claim content is consistent with Registry Run key records."

    if artifact_type == "evtx" and claim_type == "windows_event":
        event_ids = {
            record.get("event_id")
            for record in artifact.get("records", [])
            if record.get("event_id") is not None
        }
        if not event_ids:
            return False, "EVTX artifact contains no event records."
        claim_numbers = _extract_integers(claim)
        if claim_numbers and event_ids.isdisjoint(claim_numbers):
            return False, "Claim event ID is absent from EVTX records."
        return True, "Claim content is consistent with EVTX records."

    return True, "No additional deterministic content check is defined."


def reportable_findings(findings: Iterable[Finding | dict[str, Any]]) -> list[Finding]:
    return [
        finding
        for finding in (Finding.from_dict(_as_dict(item)) for item in findings)
        if finding.status in REPORTABLE_STATUSES
    ]


def decision_summary(finding: Finding) -> dict[str, Any]:
    return {
        "finding_id": finding.finding_id,
        "status": finding.status,
        "confidence": finding.confidence,
        "claim_type": finding.claim_type,
        "evidence_refs": finding.evidence_refs,
        "source_tool_run_id": finding.source_tool_run_id,
        "verifier_notes": finding.verifier_notes,
    }


def default_finding_id(seed: str | None = None) -> str:
    if seed is None:
        return f"finding-{uuid.uuid4().hex[:12]}"
    slug = re.sub(r"[^A-Za-z0-9._:-]+", "-", seed).strip("-") or "candidate"
    return f"finding-{slug}"


def _known_value(value: Any, allowed: set[str], default: str) -> str:
    return value if isinstance(value, str) and value in allowed else default


def _extract_executable_names(text: str) -> set[str]:
    return {match.lower() for match in re.findall(r"\b[A-Za-z0-9_.-]+\.exe\b", text)}


def _extract_integers(text: str) -> set[int]:
    return {int(match) for match in re.findall(r"\b\d+\b", text)}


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
