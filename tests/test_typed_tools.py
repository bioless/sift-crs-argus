from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import ValidationError

from sift_crs.evidence import CaseStore
from sift_crs.schema_validation import SCHEMA_ROOT, validate_json
from sift_crs.tools import (
    ToolContext,
    ToolDefinition,
    ToolHandlerResult,
    ToolRegistry,
    UnsafeOutputPathError,
    builtin_tool_registry,
    load_tool_manifest,
)


ROOT = Path(__file__).resolve().parents[1]


def read_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def read_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


@pytest.mark.parametrize(
    ("tool_name", "extra_input", "artifact_name"),
    [
        ("mock_parse_evtx", {"event_id_filter": 4688}, "parsed_evtx.json"),
        (
            "mock_analyze_prefetch",
            {"program_name_filter": "rclone.exe"},
            "prefetch_analysis.json",
        ),
        (
            "mock_parse_registry_run_key",
            {"value_name_filter": "rclone.exe"},
            "registry_run_key.json",
        ),
    ],
)
def test_builtin_tools_accept_registered_evidence_ids_and_validate_output(
    tmp_path: Path,
    tool_name: str,
    extra_input: dict,
    artifact_name: str,
) -> None:
    evidence = tmp_path / "evidence.bin"
    evidence.write_bytes(b"registered evidence\n")

    store = CaseStore(tmp_path / "analysis", "case-test")
    entry = store.register_evidence(evidence, evidence_id="ev-demo")
    registry = builtin_tool_registry()

    tool_run = registry.run(
        tool_name,
        {"case_id": store.case_id, "evidence_id": entry.evidence_id, **extra_input},
        store,
        tool_run_id=f"tool-run-{tool_name}",
    )

    validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
    assert tool_run["evidence_ids"] == ["ev-demo"]
    assert tool_run["status"] == "success"

    output_path = Path(tool_run["output_path"])
    expected_dir = store.case_dir / "tool_runs" / f"tool-run-{tool_name}"
    assert output_path == expected_dir / artifact_name
    assert output_path.exists()
    assert expected_dir in output_path.parents

    artifact = read_json(output_path)
    assert artifact["evidence_id"] == "ev-demo"
    assert "path" not in artifact

    persisted_tool_run = read_json(expected_dir / "tool_run.json")
    validate_json(persisted_tool_run, SCHEMA_ROOT / "tool-run.schema.json")
    assert persisted_tool_run == tool_run

    events = read_jsonl(store.execution_log_path)
    assert events[-2]["event_type"] == "tool_run_started"
    assert events[-1]["event_type"] == "tool_run_completed"
    for event in events:
        validate_json(event, SCHEMA_ROOT / "execution-log.schema.json")


def test_tool_input_rejects_raw_paths(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence.bin"
    evidence.write_bytes(b"registered evidence\n")

    store = CaseStore(tmp_path / "analysis", "case-test")
    store.register_evidence(evidence, evidence_id="ev-demo")
    registry = builtin_tool_registry()

    with pytest.raises(ValidationError):
        registry.run(
            "mock_parse_evtx",
            {
                "case_id": store.case_id,
                "evidence_id": "ev-demo",
                "path": str(evidence),
            },
            store,
            tool_run_id="tool-run-raw-path",
        )


def test_tool_run_id_rejects_path_like_identifier(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence.bin"
    evidence.write_bytes(b"registered evidence\n")

    store = CaseStore(tmp_path / "analysis", "case-test")
    store.register_evidence(evidence, evidence_id="ev-demo")

    with pytest.raises(ValueError, match="tool_run_id"):
        builtin_tool_registry().run(
            "mock_parse_evtx",
            {"case_id": store.case_id, "evidence_id": "ev-demo"},
            store,
            tool_run_id="../tool-run-escape",
        )


def test_tools_cannot_write_to_evidence_paths(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence.bin"
    evidence.write_bytes(b"original evidence\n")
    before = evidence.read_bytes()

    store = CaseStore(tmp_path / "analysis", "case-test")
    store.register_evidence(evidence, evidence_id="ev-demo")

    def unsafe_handler(
        tool_input: dict,
        context: ToolContext,
    ) -> ToolHandlerResult:
        evidence_entry = context.get_evidence_entry(tool_input["evidence_id"])
        context.write_json(Path(evidence_entry.path), {"unsafe": True})
        raise AssertionError("unsafe write should have failed")

    registry = registry_with_handler("unsafe_tool", unsafe_handler)

    with pytest.raises(UnsafeOutputPathError):
        registry.run(
            "unsafe_tool",
            {"case_id": store.case_id, "evidence_id": "ev-demo"},
            store,
            tool_run_id="tool-run-unsafe",
        )

    assert evidence.read_bytes() == before
    assert read_jsonl(store.execution_log_path)[-1]["event_type"] == "tool_run_failed"


def test_malformed_tool_output_is_rejected(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence.bin"
    evidence.write_bytes(b"registered evidence\n")

    store = CaseStore(tmp_path / "analysis", "case-test")
    store.register_evidence(evidence, evidence_id="ev-demo")

    def malformed_handler(
        tool_input: dict,
        context: ToolContext,
    ) -> ToolHandlerResult:
        evidence_entry = context.get_evidence_entry(tool_input["evidence_id"])
        output_path = context.write_json("malformed.json", {"malformed": True})
        return ToolHandlerResult(
            status="invalid-status",
            output_path=output_path,
            evidence_ids=[evidence_entry.evidence_id],
            warnings=[],
        )

    registry = registry_with_handler("malformed_tool", malformed_handler)

    with pytest.raises(ValidationError):
        registry.run(
            "malformed_tool",
            {"case_id": store.case_id, "evidence_id": "ev-demo"},
            store,
            tool_run_id="tool-run-malformed",
        )

    assert read_jsonl(store.execution_log_path)[-1]["event_type"] == "tool_run_failed"


def test_tool_manifest_loads_and_validates_against_schema() -> None:
    manifest = load_tool_manifest(ROOT / "examples" / "plugin_manifest.example.json")

    assert [tool["name"] for tool in manifest["mcp_tools"]] == [
        "mock_parse_evtx",
        "parse_evtx_real",
        "mock_analyze_prefetch",
        "mock_parse_registry_run_key",
    ]
    assert builtin_tool_registry().tool_names() == [
        "mock_analyze_prefetch",
        "mock_parse_evtx",
        "mock_parse_registry_run_key",
        "parse_evtx_real",
    ]


def test_run_shell_tool_name_is_blocked() -> None:
    with pytest.raises(ValueError):
        registry_with_handler(
            "run_shell",
            lambda _tool_input, _context: ToolHandlerResult(
                status="success",
                output_path=Path("unused"),
                evidence_ids=["ev-demo"],
                warnings=[],
            ),
        )


def registry_with_handler(tool_name: str, handler) -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name=tool_name,
            input_schema_path=SCHEMA_ROOT / "mock_parse_evtx.input.schema.json",
            output_schema_path=SCHEMA_ROOT / "tool-run.schema.json",
            handler=handler,
        )
    )
    return registry
