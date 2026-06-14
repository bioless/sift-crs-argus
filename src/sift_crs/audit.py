from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    """Return a UTC RFC 3339 timestamp with stable second precision."""
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


class ExecutionLog:
    """Append-only JSONL audit log for case actions."""

    def __init__(self, path: Path):
        self.path = path

    def append(
        self,
        *,
        case_id: str,
        event_type: str,
        details: dict[str, Any],
        actor: str = "sift_crs",
    ) -> dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        sequence = self._next_sequence()
        event = {
            "schema_version": "1.0",
            "event_id": f"log-{case_id}-{sequence:06d}",
            "sequence": sequence,
            "case_id": case_id,
            "event_type": event_type,
            "occurred_at": utc_now_iso(),
            "actor": actor,
            "details": details,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            json.dump(event, handle, sort_keys=True)
            handle.write("\n")
        return event

    def _next_sequence(self) -> int:
        if not self.path.exists():
            return 1
        with self.path.open("r", encoding="utf-8") as handle:
            return sum(1 for line in handle if line.strip()) + 1
