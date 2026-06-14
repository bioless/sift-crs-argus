from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, RefResolver


PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_ROOT = PROJECT_ROOT / "schemas"


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def validator_for(schema_path: Path) -> Draft202012Validator:
    schema_path = schema_path.resolve()
    schema = load_json(schema_path)
    store = {
        (SCHEMA_ROOT / path.name).as_uri(): load_json(path)
        for path in SCHEMA_ROOT.glob("*.schema.json")
    }
    store.update({path.name: load_json(path) for path in SCHEMA_ROOT.glob("*.schema.json")})
    Draft202012Validator.check_schema(schema)
    resolver = RefResolver(
        base_uri=SCHEMA_ROOT.as_uri() + "/",
        referrer=schema,
        store=store,
    )
    return Draft202012Validator(
        schema,
        resolver=resolver,
        format_checker=FormatChecker(),
    )


def validate_json(instance: dict[str, Any], schema_path: Path) -> None:
    validator_for(schema_path).validate(instance)
