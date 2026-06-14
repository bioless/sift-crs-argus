from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from sift_crs.audit import utc_now_iso
from sift_crs.evidence import CaseStore, EvidenceEntry
from sift_crs.schema_validation import PROJECT_ROOT, SCHEMA_ROOT, load_json, validate_json


ToolHandler = Callable[[dict[str, Any], "ToolContext"], "ToolHandlerResult"]


class ToolError(Exception):
    """Base exception for typed tool execution failures."""


class UnknownToolError(ToolError):
    """Raised when a requested typed tool is not registered."""


class UnsafeOutputPathError(ToolError):
    """Raised when a tool attempts to write outside its run directory."""


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    input_schema_path: Path
    output_schema_path: Path
    handler: ToolHandler
    safety_class: str = "read_only"


@dataclass(frozen=True)
class ToolHandlerResult:
    status: str
    output_path: Path
    evidence_ids: list[str]
    warnings: list[str]


@dataclass(frozen=True)
class ToolContext:
    case_store: CaseStore
    tool_name: str
    tool_run_id: str
    output_dir: Path

    def get_evidence_entry(self, evidence_id: str) -> EvidenceEntry:
        return self.case_store.get_evidence_entry(evidence_id)

    def write_json(self, relative_path: str | Path, payload: dict[str, Any]) -> Path:
        destination = self.output_dir / relative_path
        ensure_within_directory(destination, self.output_dir)
        ensure_not_registered_evidence_path(destination, self.case_store)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        return destination


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    @classmethod
    def from_manifest(
        cls,
        manifest_path: Path,
        handlers: dict[str, ToolHandler],
    ) -> "ToolRegistry":
        manifest = load_tool_manifest(manifest_path)
        registry = cls()
        for manifest_tool in manifest["mcp_tools"]:
            tool_name = manifest_tool["name"]
            if tool_name not in handlers:
                raise ValueError(f"no handler registered for manifest tool {tool_name!r}")
            registry.register(
                ToolDefinition(
                    name=tool_name,
                    safety_class=manifest_tool["safety_class"],
                    input_schema_path=resolve_manifest_path(
                        manifest_path,
                        manifest_tool["input_schema"],
                    ),
                    output_schema_path=resolve_manifest_path(
                        manifest_path,
                        manifest_tool["output_schema"],
                    ),
                    handler=handlers[tool_name],
                )
            )
        return registry

    def register(self, definition: ToolDefinition) -> None:
        if definition.safety_class != "read_only":
            raise ValueError(
                f"tool {definition.name!r} must declare safety_class='read_only'"
            )
        if definition.name == "run_shell":
            raise ValueError("run_shell is not an allowed typed forensic tool")
        self._tools[definition.name] = definition

    def tool_names(self) -> list[str]:
        return sorted(self._tools)

    def run(
        self,
        tool_name: str,
        tool_input: dict[str, Any],
        case_store: CaseStore,
        *,
        tool_run_id: str | None = None,
    ) -> dict[str, Any]:
        tool_run_id = tool_run_id or default_tool_run_id(tool_name)
        if tool_name not in self._tools:
            case_store.log.append(
                case_id=case_store.case_id,
                event_type="tool_run_failed",
                details={
                    "tool_name": tool_name,
                    "tool_run_id": tool_run_id,
                    "error": f"unknown tool: {tool_name}",
                    "error_type": "UnknownToolError",
                    "stage": "dispatch",
                },
            )
            raise UnknownToolError(f"unknown tool: {tool_name}")

        definition = self._tools[tool_name]
        case_id = case_store.case_id
        started_logged = False

        try:
            validate_json(tool_input, definition.input_schema_path)

            case_id = tool_input["case_id"]
            if case_id != case_store.case_id:
                raise ValueError(
                    f"tool input case_id {case_id!r} does not match store case_id "
                    f"{case_store.case_id!r}"
                )

            evidence_entry = case_store.get_evidence_entry(tool_input["evidence_id"])
            output_dir = case_store.case_dir / "tool_runs" / tool_run_id
            ensure_within_directory(output_dir, case_store.case_dir / "tool_runs")
            output_dir.mkdir(parents=True, exist_ok=True)

            started_at = utc_now_iso()
            context = ToolContext(
                case_store=case_store,
                tool_name=tool_name,
                tool_run_id=tool_run_id,
                output_dir=output_dir,
            )
            case_store.log.append(
                case_id=case_id,
                event_type="tool_run_started",
                details={
                    "tool_name": tool_name,
                    "tool_run_id": tool_run_id,
                    "evidence_ids": [evidence_entry.evidence_id],
                    "output_dir": str(output_dir),
                },
            )
            started_logged = True

            result = definition.handler(tool_input, context)
            ensure_within_directory(result.output_path, output_dir)
            ensure_not_registered_evidence_path(result.output_path, case_store)
            if evidence_entry.evidence_id not in result.evidence_ids:
                raise ValueError(
                    f"tool output did not reference input evidence_id "
                    f"{evidence_entry.evidence_id!r}"
                )
            for evidence_id in result.evidence_ids:
                case_store.get_evidence_entry(evidence_id)
            completed_at = utc_now_iso()
            tool_run = {
                "tool_run_id": tool_run_id,
                "case_id": case_id,
                "tool_name": tool_name,
                "status": result.status,
                "started_at": started_at,
                "completed_at": completed_at,
                "output_path": str(result.output_path),
                "evidence_ids": result.evidence_ids,
                "warnings": result.warnings,
            }
            validate_json(tool_run, definition.output_schema_path)
            tool_record_path = context.write_json("tool_run.json", tool_run)
            case_store.log.append(
                case_id=case_id,
                event_type="tool_run_completed",
                details={
                    "tool_name": tool_name,
                    "tool_run_id": tool_run_id,
                    "status": result.status,
                    "output_path": str(result.output_path),
                    "tool_run_path": str(tool_record_path),
                },
            )
            return tool_run
        except Exception as exc:
            case_store.log.append(
                case_id=case_id,
                event_type="tool_run_failed",
                details={
                    "tool_name": tool_name,
                    "tool_run_id": tool_run_id,
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                    "stage": "execution" if started_logged else "validation",
                },
            )
            raise


def load_tool_manifest(manifest_path: Path) -> dict[str, Any]:
    manifest = load_json(manifest_path)
    validate_json(manifest, SCHEMA_ROOT / "plugin-manifest.schema.json")
    return manifest


def resolve_manifest_path(manifest_path: Path, raw_path: str) -> Path:
    path = Path(raw_path)
    candidates = [path]
    if not path.is_absolute():
        candidates.extend([manifest_path.parent / path, PROJECT_ROOT / path])
    for candidate in candidates:
        if candidate.exists():
            return candidate.resolve()
    raise FileNotFoundError(f"manifest path does not exist: {raw_path}")


def ensure_within_directory(path: Path, allowed_dir: Path) -> None:
    resolved_path = path.resolve(strict=False)
    resolved_allowed = allowed_dir.resolve(strict=False)
    if resolved_path == resolved_allowed or resolved_allowed in resolved_path.parents:
        return
    raise UnsafeOutputPathError(
        f"unsafe output path {resolved_path} is outside {resolved_allowed}"
    )


def ensure_not_registered_evidence_path(path: Path, case_store: CaseStore) -> None:
    resolved_path = path.resolve(strict=False)
    ledger = case_store.load_ledger()
    for entry in ledger["evidence"]:
        evidence_path = Path(entry["path"]).resolve(strict=False)
        if resolved_path == evidence_path:
            raise UnsafeOutputPathError(
                f"unsafe output path {resolved_path} targets registered evidence "
                f"{entry['evidence_id']!r}"
            )


def default_tool_run_id(tool_name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._:-]+", "-", tool_name).strip("-") or "tool"
    return f"tool-run-{slug}-{uuid.uuid4().hex[:12]}"


def builtin_tool_registry() -> ToolRegistry:
    return ToolRegistry.from_manifest(
        PROJECT_ROOT / "examples" / "plugin_manifest.example.json",
        {
            "mock_parse_evtx": mock_parse_evtx,
            "mock_analyze_prefetch": mock_analyze_prefetch,
            "mock_parse_registry_run_key": mock_parse_registry_run_key,
        },
    )


def mock_parse_evtx(
    tool_input: dict[str, Any],
    context: ToolContext,
) -> ToolHandlerResult:
    evidence = context.get_evidence_entry(tool_input["evidence_id"])
    record = {
        "artifact_type": "evtx",
        "evidence_id": evidence.evidence_id,
        "source_sha256": evidence.sha256,
        "records": [
            {
                "event_id": tool_input.get("event_id_filter", 4624),
                "channel": "Security",
                "message": "Mock EVTX logon event parsed from registered evidence.",
            }
        ],
    }
    output_path = context.write_json("parsed_evtx.json", record)
    return ToolHandlerResult(
        status="success",
        output_path=output_path,
        evidence_ids=[evidence.evidence_id],
        warnings=[],
    )


def mock_analyze_prefetch(
    tool_input: dict[str, Any],
    context: ToolContext,
) -> ToolHandlerResult:
    evidence = context.get_evidence_entry(tool_input["evidence_id"])
    program_name = tool_input.get("program_name_filter") or "mock_program.exe"
    record = {
        "artifact_type": "prefetch",
        "evidence_id": evidence.evidence_id,
        "source_sha256": evidence.sha256,
        "programs": [
            {
                "program_name": program_name,
                "run_count": 1,
                "last_run_time": "2026-06-14T00:00:00Z",
            }
        ],
    }
    output_path = context.write_json("prefetch_analysis.json", record)
    return ToolHandlerResult(
        status="success",
        output_path=output_path,
        evidence_ids=[evidence.evidence_id],
        warnings=[],
    )


def mock_parse_registry_run_key(
    tool_input: dict[str, Any],
    context: ToolContext,
) -> ToolHandlerResult:
    evidence = context.get_evidence_entry(tool_input["evidence_id"])
    value_name = tool_input.get("value_name_filter") or "mock-autostart"
    record = {
        "artifact_type": "registry_run_key",
        "evidence_id": evidence.evidence_id,
        "source_sha256": evidence.sha256,
        "run_keys": [
            {
                "hive": "HKCU",
                "key_path": r"Software\Microsoft\Windows\CurrentVersion\Run",
                "value_name": value_name,
                "command": value_name,
            }
        ],
    }
    output_path = context.write_json("registry_run_key.json", record)
    return ToolHandlerResult(
        status="success",
        output_path=output_path,
        evidence_ids=[evidence.evidence_id],
        warnings=[],
    )
