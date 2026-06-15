from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from jsonschema import ValidationError

from sift_crs.evidence import CaseStore, sha256_file
from sift_crs.schema_validation import SCHEMA_ROOT, validate_json
from sift_crs.tools import (
    EvtxDumpParser,
    builtin_tool_registry,
    evtx_dump_command,
    find_evtx_dump_binary,
    find_evtx_dump_parser,
)


ROOT = Path(__file__).resolve().parents[1]


def read_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_fake_binary(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def write_fake_script(path: Path, body: str, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(mode)
    return path


def register(tmp_path: Path, evidence_name: str, data: bytes) -> tuple[CaseStore, str]:
    evidence = tmp_path / evidence_name
    evidence.write_bytes(data)
    store = CaseStore(tmp_path / "analysis", "case-test")
    entry = store.register_evidence(evidence, evidence_id="ev-demo")
    return store, entry.evidence_id


def test_parse_evtx_real_rejects_raw_paths(tmp_path: Path) -> None:
    store, evidence_id = register(tmp_path, "sample.evtx", b"not really evtx")

    with pytest.raises(ValidationError):
        builtin_tool_registry().run(
            "parse_evtx_real",
            {
                "case_id": store.case_id,
                "evidence_id": evidence_id,
                "path": str(tmp_path / "sample.evtx"),
            },
            store,
            tool_run_id="tool-run-raw-path",
        )


def test_evtx_dump_lookup_ignores_path_and_prefers_current_python_module(
    tmp_path: Path,
) -> None:
    path_binary = write_fake_binary(tmp_path / "path-bin" / "evtx_dump", "pass\n")
    trusted_script = write_fake_script(
        tmp_path / "usr-local" / "evtx_dump.py",
        "pass\n",
    )

    assert find_evtx_dump_parser(
        path_env=str(path_binary.parent),
        home=tmp_path / "home",
        module_candidates=(),
        system_candidates=(),
    ) is None

    parser = find_evtx_dump_parser(
        path_env=str(path_binary.parent),
        module_candidates=("json",),
        system_candidates=(trusted_script,),
    )
    assert parser is not None
    assert parser.resolution == "python_module"
    assert parser.command_prefix == [sys.executable, "-m", "json"]


def test_evtx_dump_lookup_runs_readable_trusted_python_script_with_interpreter(
    tmp_path: Path,
) -> None:
    system_script = write_fake_script(
        tmp_path / "usr-local" / "evtx_dump.py",
        "pass\n",
        mode=0o644,
    )
    parser = find_evtx_dump_parser(
        module_candidates=(),
        system_candidates=(system_script,),
    )

    assert parser is not None
    assert parser.resolution == "trusted_python_script"
    assert find_evtx_dump_binary(
        path_env=str(tmp_path / "path-bin"),
        home=tmp_path / "home",
        system_candidates=(system_script,),
    ) == system_script
    assert evtx_dump_command(parser, Path("/evidence/security.evtx")) == [
        sys.executable,
        str(system_script),
        "/evidence/security.evtx",
    ]


def test_parse_evtx_real_returns_failure_when_binary_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, evidence_id = register(tmp_path, "sample.evtx", b"not really evtx")
    monkeypatch.setattr("sift_crs.tools.find_evtx_dump_parser", lambda: None)

    tool_run = builtin_tool_registry().run(
        "parse_evtx_real",
        {"case_id": store.case_id, "evidence_id": evidence_id},
        store,
        tool_run_id="tool-run-missing-binary",
    )

    validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
    assert tool_run["status"] == "failure"
    artifact = read_json(Path(tool_run["output_path"]))
    assert artifact["error"]["type"] == "binary_not_found"
    assert artifact["evidence_id"] == evidence_id
    assert "path" not in artifact


def test_parse_evtx_real_returns_failure_for_non_evtx_fixture(tmp_path: Path) -> None:
    store, evidence_id = register(tmp_path, "not-evtx.txt", b"tiny non-evtx fixture")

    tool_run = builtin_tool_registry().run(
        "parse_evtx_real",
        {"case_id": store.case_id, "evidence_id": evidence_id},
        store,
        tool_run_id="tool-run-non-evtx",
    )

    validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
    assert tool_run["status"] == "failure"
    artifact = read_json(Path(tool_run["output_path"]))
    assert artifact["error"]["type"] == "invalid_extension"
    assert artifact["records"] == []


def test_parse_evtx_real_returns_failure_for_subprocess_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = write_fake_script(
        tmp_path / "trusted" / "evtx_dump.py",
        "import sys\nsys.stderr.write('not an evtx\\n')\nsys.exit(7)\n",
    )
    store, evidence_id = register(tmp_path, "bad.evtx", b"tiny non-evtx fixture")
    monkeypatch.setattr(
        "sift_crs.tools.find_evtx_dump_parser",
        lambda: EvtxDumpParser(
            command_prefix=[sys.executable, str(script)],
            display_name="evtx_dump.py",
            binary=str(script),
            resolution="trusted_python_script",
        ),
    )

    tool_run = builtin_tool_registry().run(
        "parse_evtx_real",
        {"case_id": store.case_id, "evidence_id": evidence_id},
        store,
        tool_run_id="tool-run-subprocess-error",
    )

    validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
    assert tool_run["status"] == "failure"
    artifact = read_json(Path(tool_run["output_path"]))
    assert artifact["error"]["type"] == "subprocess_error"
    assert artifact["error"]["returncode"] == 7


def test_parse_evtx_real_parses_evtx_dump_xml_from_registered_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = write_fake_script(
        tmp_path / "trusted" / "evtx_dump.py",
        """print('''<?xml version="1.0" encoding="utf-8"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event" offset="4096">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4624</EventID>
    <TimeCreated SystemTime="2024-01-02T03:04:05.000000Z"/>
    <EventRecordID>123</EventRecordID>
    <Channel>Security</Channel>
  </System>
</Event>''')
""",
    )
    store, evidence_id = register(tmp_path, "sample.evtx", b"fake evtx bytes")
    monkeypatch.setattr(
        "sift_crs.tools.find_evtx_dump_parser",
        lambda: EvtxDumpParser(
            command_prefix=[sys.executable, str(script)],
            display_name="evtx_dump.py",
            binary=str(script),
            resolution="trusted_python_script",
        ),
    )

    tool_run = builtin_tool_registry().run(
        "parse_evtx_real",
        {"case_id": store.case_id, "evidence_id": evidence_id},
        store,
        tool_run_id="tool-run-real-evtx",
    )

    validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
    assert tool_run["status"] == "success"
    artifact = read_json(Path(tool_run["output_path"]))
    assert artifact["record_count"] == 1
    assert artifact["records"] == [
        {
            "event_id": 4624,
            "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing",
            "timestamp": "2024-01-02T03:04:05.000000Z",
            "source": {
                "record_number": 123,
            },
        }
    ]
    assert artifact["evidence_id"] == evidence_id
    assert artifact["source_sha256"] == sha256_file(tmp_path / "sample.evtx")
    assert "path" not in artifact


def test_parse_evtx_real_fails_when_registered_evidence_hash_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, evidence_id = register(tmp_path, "sample.evtx", b"original evtx bytes")
    evidence_path = tmp_path / "sample.evtx"
    evidence_path.write_bytes(b"tampered evtx bytes")
    monkeypatch.setattr("sift_crs.tools.find_evtx_dump_parser", lambda: None)

    tool_run = builtin_tool_registry().run(
        "parse_evtx_real",
        {"case_id": store.case_id, "evidence_id": evidence_id},
        store,
        tool_run_id="tool-run-hash-mismatch",
    )

    validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
    assert tool_run["status"] == "failure"
    artifact = read_json(Path(tool_run["output_path"]))
    current_sha256 = sha256_file(evidence_path)
    assert artifact["error"]["type"] == "evidence_hash_mismatch"
    assert artifact["source_sha256"] == current_sha256
    assert artifact["error"]["observed_sha256"] == current_sha256
    assert artifact["error"]["registered_sha256"] != current_sha256


def test_parse_evtx_real_fails_when_streamed_output_exceeds_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = write_fake_script(
        tmp_path / "trusted" / "evtx_dump.py",
        "import sys\nsys.stdout.write('x' * 4096)\n",
    )
    store, evidence_id = register(tmp_path, "sample.evtx", b"fake evtx bytes")
    monkeypatch.setattr(
        "sift_crs.tools.find_evtx_dump_parser",
        lambda: EvtxDumpParser(
            command_prefix=[sys.executable, str(script)],
            display_name="evtx_dump.py",
            binary=str(script),
            resolution="trusted_python_script",
        ),
    )

    tool_run = builtin_tool_registry().run(
        "parse_evtx_real",
        {
            "case_id": store.case_id,
            "evidence_id": evidence_id,
            "max_output_bytes": 1024,
        },
        store,
        tool_run_id="tool-run-output-too-large",
    )

    assert tool_run["status"] == "failure"
    artifact = read_json(Path(tool_run["output_path"]))
    assert artifact["error"]["type"] == "output_too_large"


def test_parse_evtx_real_uses_configurable_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = write_fake_script(
        tmp_path / "trusted" / "evtx_dump.py",
        "import time\ntime.sleep(2)\n",
    )
    store, evidence_id = register(tmp_path, "sample.evtx", b"fake evtx bytes")
    monkeypatch.setattr(
        "sift_crs.tools.find_evtx_dump_parser",
        lambda: EvtxDumpParser(
            command_prefix=[sys.executable, str(script)],
            display_name="evtx_dump.py",
            binary=str(script),
            resolution="trusted_python_script",
        ),
    )

    tool_run = builtin_tool_registry().run(
        "parse_evtx_real",
        {
            "case_id": store.case_id,
            "evidence_id": evidence_id,
            "timeout_seconds": 1,
        },
        store,
        tool_run_id="tool-run-timeout",
    )

    assert tool_run["status"] == "failure"
    artifact = read_json(Path(tool_run["output_path"]))
    assert artifact["error"]["type"] == "subprocess_timeout"


def test_parse_evtx_real_live_sample_if_available(tmp_path: Path) -> None:
    sample = ROOT / "tests" / "fixtures" / "sample.evtx"
    if not sample.exists():
        pytest.skip("tests/fixtures/sample.evtx not present")

    store = CaseStore(tmp_path / "analysis", "case-test")
    entry = store.register_evidence(sample, evidence_id="ev-sample")
    tool_run = builtin_tool_registry().run(
        "parse_evtx_real",
        {"case_id": store.case_id, "evidence_id": entry.evidence_id},
        store,
        tool_run_id="tool-run-live-sample",
    )

    validate_json(tool_run, SCHEMA_ROOT / "tool-run.schema.json")
    assert tool_run["status"] == "success"
    artifact = read_json(Path(tool_run["output_path"]))
    assert artifact["record_count"] > 0
    first_record = artifact["records"][0]
    assert "event_id" in first_record
    assert "timestamp" in first_record
    assert "source" in first_record
