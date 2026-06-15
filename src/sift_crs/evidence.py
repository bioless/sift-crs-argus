from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sift_crs.audit import ExecutionLog, utc_now_iso


BUFFER_SIZE = 1024 * 1024
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


@dataclass(frozen=True)
class EvidenceEntry:
    evidence_id: str
    case_id: str
    path: str
    sha256: str
    size_bytes: int
    registered_at: str
    read_only_intent: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceEntry":
        return cls(
            evidence_id=data["evidence_id"],
            case_id=data["case_id"],
            path=data["path"],
            sha256=data["sha256"],
            size_bytes=data["size_bytes"],
            registered_at=data["registered_at"],
            read_only_intent=data["read_only_intent"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "case_id": self.case_id,
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "registered_at": self.registered_at,
            "read_only_intent": self.read_only_intent,
        }


class CaseStore:
    """Case-scoped storage for Phase 1/2 ledgers and execution logs."""

    def __init__(self, analysis_root: Path, case_id: str):
        validate_identifier(case_id, "case_id")
        self.analysis_root = analysis_root
        self.case_id = case_id
        self.case_dir = analysis_root / case_id
        self.ledger_path = self.case_dir / "evidence_ledger.json"
        self.execution_log_path = self.case_dir / "execution_log.jsonl"
        self.log = ExecutionLog(self.execution_log_path)

    def init_case(self) -> dict[str, Any]:
        created = not self.case_dir.exists()
        self.case_dir.mkdir(parents=True, exist_ok=True)
        if not self.ledger_path.exists():
            ledger = self._empty_ledger()
            self._write_ledger(ledger)
        else:
            ledger = self._load_ledger()
        if created:
            self.log.append(
                case_id=self.case_id,
                event_type="case_created",
                details={"case_dir": str(self.case_dir)},
            )
        return ledger

    def register_evidence(
        self,
        evidence_path: Path,
        *,
        evidence_id: str | None = None,
    ) -> EvidenceEntry:
        resolved_path = evidence_path.resolve(strict=True)
        if not resolved_path.is_file():
            raise ValueError(f"evidence path is not a file: {resolved_path}")

        ledger = self.init_case()
        digest = sha256_file(resolved_path)
        size_bytes = resolved_path.stat().st_size
        evidence_id = evidence_id or default_evidence_id(resolved_path, digest)
        validate_identifier(evidence_id, "evidence_id")
        entry = EvidenceEntry(
            evidence_id=evidence_id,
            case_id=self.case_id,
            path=str(resolved_path),
            sha256=digest,
            size_bytes=size_bytes,
            registered_at=utc_now_iso(),
            read_only_intent=True,
        )

        existing = self._find_entry(ledger, evidence_id)
        if existing is not None:
            existing_entry = EvidenceEntry.from_dict(existing)
            if _same_evidence(existing_entry, entry):
                self.log.append(
                    case_id=self.case_id,
                    event_type="evidence_registration_reused",
                    details={
                        "evidence_id": evidence_id,
                        "path": str(resolved_path),
                        "sha256": digest,
                    },
                )
                return existing_entry
            raise ValueError(
                f"evidence_id {evidence_id!r} already exists with different metadata"
            )

        ledger["evidence"].append(entry.to_dict())
        ledger["generated_at"] = utc_now_iso()
        self._write_ledger(ledger)
        self.log.append(
            case_id=self.case_id,
            event_type="evidence_registered",
            details={
                "evidence_id": evidence_id,
                "path": str(resolved_path),
                "sha256": digest,
                "size_bytes": size_bytes,
            },
        )
        self.log.append(
            case_id=self.case_id,
            event_type="ledger_written",
            details={
                "ledger_path": str(self.ledger_path),
                "entries": len(ledger["evidence"]),
            },
        )
        return entry

    def load_ledger(self) -> dict[str, Any]:
        if not self.ledger_path.exists():
            return self.init_case()
        return self._load_ledger()

    def get_evidence_entry(self, evidence_id: str) -> EvidenceEntry:
        ledger = self.load_ledger()
        entry = self._find_entry(ledger, evidence_id)
        if entry is None:
            raise ValueError(f"unknown evidence_id: {evidence_id!r}")
        return EvidenceEntry.from_dict(entry)

    def _empty_ledger(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "case_id": self.case_id,
            "generated_at": utc_now_iso(),
            "evidence": [],
        }

    def _load_ledger(self) -> dict[str, Any]:
        with self.ledger_path.open("r", encoding="utf-8") as handle:
            ledger = json.load(handle)
        if ledger["case_id"] != self.case_id:
            raise ValueError(
                f"ledger case_id {ledger['case_id']!r} does not match {self.case_id!r}"
            )
        return ledger

    def _write_ledger(self, ledger: dict[str, Any]) -> None:
        self.case_dir.mkdir(parents=True, exist_ok=True)
        temp_path = self.ledger_path.with_suffix(".json.tmp")
        with temp_path.open("w", encoding="utf-8") as handle:
            json.dump(ledger, handle, indent=2, sort_keys=True)
            handle.write("\n")
        temp_path.replace(self.ledger_path)

    @staticmethod
    def _find_entry(
        ledger: dict[str, Any],
        evidence_id: str,
    ) -> dict[str, Any] | None:
        for entry in ledger["evidence"]:
            if entry["evidence_id"] == evidence_id:
                return entry
        return None


def sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(BUFFER_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def default_evidence_id(path: Path, digest: str) -> str:
    stem = path.stem.lower()
    slug = re.sub(r"[^a-z0-9._-]+", "-", stem).strip("-") or "evidence"
    return f"ev-{slug}-{digest[:12]}"


def validate_identifier(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value or IDENTIFIER_RE.fullmatch(value) is None:
        raise ValueError(
            f"{field_name} must match ^[A-Za-z0-9._:-]+$ and must not be empty"
        )


def _same_evidence(existing: EvidenceEntry, candidate: EvidenceEntry) -> bool:
    return (
        existing.case_id == candidate.case_id
        and existing.path == candidate.path
        and existing.sha256 == candidate.sha256
        and existing.size_bytes == candidate.size_bytes
        and existing.read_only_intent is True
    )
