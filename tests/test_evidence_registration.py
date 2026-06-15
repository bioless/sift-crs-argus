from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, RefResolver

from sift_crs.evidence import CaseStore, sha256_file


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"


def load_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def validator_for(schema_name: str) -> Draft202012Validator:
    schema = load_json(SCHEMAS / schema_name)
    store = {
        (SCHEMAS / path.name).as_uri(): load_json(path)
        for path in SCHEMAS.glob("*.schema.json")
    }
    store.update({path.name: schema for path in SCHEMAS.glob("*.schema.json")})
    resolver = RefResolver(
        base_uri=SCHEMAS.as_uri() + "/",
        referrer=schema,
        store=store,
    )
    return Draft202012Validator(
        schema,
        resolver=resolver,
        format_checker=FormatChecker(),
    )


def read_jsonl(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def test_register_evidence_writes_ledger_and_log_without_modifying_source(
    tmp_path: Path,
) -> None:
    evidence = tmp_path / "demo.bin"
    evidence.write_bytes(b"registered evidence\n")
    before_bytes = evidence.read_bytes()
    before_mtime = evidence.stat().st_mtime_ns

    store = CaseStore(tmp_path / "analysis", "case-test")
    entry = store.register_evidence(evidence, evidence_id="ev-demo")

    assert evidence.read_bytes() == before_bytes
    assert evidence.stat().st_mtime_ns == before_mtime
    assert entry.evidence_id == "ev-demo"
    assert entry.case_id == "case-test"
    assert entry.path == str(evidence.resolve())
    assert entry.sha256 == sha256_file(evidence)
    assert entry.size_bytes == len(before_bytes)
    assert entry.read_only_intent is True

    ledger = load_json(store.ledger_path)
    validator_for("evidence-ledger.schema.json").validate(ledger)
    assert ledger["evidence"] == [entry.to_dict()]

    log_entries = read_jsonl(store.execution_log_path)
    assert [event["event_type"] for event in log_entries] == [
        "case_created",
        "evidence_registered",
        "ledger_written",
    ]
    log_validator = validator_for("execution-log.schema.json")
    for event in log_entries:
        log_validator.validate(event)


def test_execution_log_is_appended_when_more_evidence_is_registered(
    tmp_path: Path,
) -> None:
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text("first\n", encoding="utf-8")
    second.write_text("second\n", encoding="utf-8")

    store = CaseStore(tmp_path / "analysis", "case-test")
    store.register_evidence(first, evidence_id="ev-first")
    original_lines = store.execution_log_path.read_text(encoding="utf-8").splitlines()

    store.register_evidence(second, evidence_id="ev-second")
    updated_lines = store.execution_log_path.read_text(encoding="utf-8").splitlines()

    assert updated_lines[: len(original_lines)] == original_lines
    assert len(updated_lines) == len(original_lines) + 2

    log_entries = [json.loads(line) for line in updated_lines]
    assert [event["sequence"] for event in log_entries] == [1, 2, 3, 4, 5]
    assert log_entries[-2]["event_type"] == "evidence_registered"
    assert log_entries[-1]["event_type"] == "ledger_written"


def test_duplicate_registration_reuses_identical_evidence_entry(tmp_path: Path) -> None:
    evidence = tmp_path / "demo.bin"
    evidence.write_bytes(b"same bytes\n")

    store = CaseStore(tmp_path / "analysis", "case-test")
    first = store.register_evidence(evidence, evidence_id="ev-demo")
    second = store.register_evidence(evidence, evidence_id="ev-demo")

    assert second == first
    ledger = load_json(store.ledger_path)
    assert len(ledger["evidence"]) == 1
    assert read_jsonl(store.execution_log_path)[-1]["event_type"] == (
        "evidence_registration_reused"
    )


def test_case_id_and_evidence_id_reject_path_like_identifiers(tmp_path: Path) -> None:
    evidence = tmp_path / "demo.bin"
    evidence.write_bytes(b"registered evidence\n")

    try:
        CaseStore(tmp_path / "analysis", "../case-escape")
    except ValueError as exc:
        assert "case_id" in str(exc)
    else:
        raise AssertionError("path-like case_id should have been rejected")

    store = CaseStore(tmp_path / "analysis", "case-test")
    try:
        store.register_evidence(evidence, evidence_id="../ev-escape")
    except ValueError as exc:
        assert "evidence_id" in str(exc)
    else:
        raise AssertionError("path-like evidence_id should have been rejected")
