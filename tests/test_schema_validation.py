from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker, RefResolver, ValidationError


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
EXAMPLES = ROOT / "examples"


EXAMPLE_SCHEMA_PAIRS = [
    ("evidence.example.json", "evidence.schema.json"),
    ("evidence_ledger.example.json", "evidence-ledger.schema.json"),
    ("execution_log.example.json", "execution-log.schema.json"),
    ("finding.example.json", "finding.schema.json"),
    ("tool_run.example.json", "tool-run.schema.json"),
    ("plugin_manifest.example.json", "plugin-manifest.schema.json"),
]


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
    Draft202012Validator.check_schema(schema)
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


@pytest.mark.parametrize(("example_name", "schema_name"), EXAMPLE_SCHEMA_PAIRS)
def test_example_validates_against_schema(example_name: str, schema_name: str) -> None:
    validator_for(schema_name).validate(load_json(EXAMPLES / example_name))


def test_finding_requires_evidence_reference() -> None:
    finding = load_json(EXAMPLES / "finding.example.json")
    finding["evidence_refs"] = []

    with pytest.raises(ValidationError):
        validator_for("finding.schema.json").validate(finding)


def test_confirmed_finding_must_be_verified() -> None:
    finding = load_json(EXAMPLES / "finding.example.json")
    finding["confidence"] = "confirmed"
    finding["status"] = "candidate"

    with pytest.raises(ValidationError):
        validator_for("finding.schema.json").validate(finding)


def test_plugin_manifest_blocks_shell_permission() -> None:
    manifest = load_json(EXAMPLES / "plugin_manifest.example.json")
    manifest["permissions"]["shell"]["allowed"] = True

    with pytest.raises(ValidationError):
        validator_for("plugin-manifest.schema.json").validate(manifest)
