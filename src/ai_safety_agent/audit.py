"""Tamper-evident, append-only audit log.

Each record carries the SHA-256 of the previous record, so any edit,
deletion or reordering breaks the chain and is caught by :func:`verify`.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open() as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def record(self, event: str, **details: Any) -> dict[str, Any]:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            "details": details,
            "prev": self._last,
        }
        entry["hash"] = _hash(entry)
        with self.path.open("a") as fh:
            fh.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
        self._last = entry["hash"]
        return entry


def _hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def verify(path: str | Path) -> tuple[bool, str]:
    prev = GENESIS
    with Path(path).open() as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("prev") != prev:
                return False, f"chain broken at line {n}"
            if _hash(entry) != entry.get("hash"):
                return False, f"record altered at line {n}"
            prev = entry["hash"]
    return True, "ok"
