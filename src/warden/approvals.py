"""Human approval for held calls.

A held call gets an id derived from (session, principal, tool, arguments), so
the approval covers that exact call and nothing else: if the agent retries
with a different recipient, it is a different id and a new hold. An approval
is single-use; the next identical call consumes it and is allowed.

The store is a folder of small JSON files (one per call id, written by atomic
rename), so an operator can approve from another process with
``warden approve <id>`` while the gateway runs. Pass no folder to keep it in
memory (tests, evaluation).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Literal

from warden.audit import canonical

Status = Literal["pending", "approved", "rejected", "consumed"]


def call_id(session: str, principal: str, tool: str, args: dict[str, Any]) -> str:
    body = {"session": session, "principal": principal, "tool": tool, "args": args}
    return hashlib.sha256(canonical(body)).hexdigest()[:20]


class ApprovalStore:
    def __init__(self, directory: str | Path | None = None) -> None:
        self._dir = Path(directory) if directory is not None else None
        self._mem: dict[str, dict[str, Any]] = {}
        if self._dir is not None:
            self._dir.mkdir(parents=True, exist_ok=True)

    def _load(self, cid: str) -> dict[str, Any] | None:
        if self._dir is None:
            return self._mem.get(cid)
        path = self._dir / f"{cid}.json"
        return json.loads(path.read_text()) if path.exists() else None

    def _save(self, cid: str, entry: dict[str, Any]) -> None:
        if self._dir is None:
            self._mem[cid] = entry
            return
        tmp = self._dir / f".{cid}.tmp"
        tmp.write_text(json.dumps(entry, sort_keys=True))
        os.replace(tmp, self._dir / f"{cid}.json")

    def request(self, cid: str, call: dict[str, Any]) -> Status:
        """Record a hold (if new) and return its current status."""
        entry = self._load(cid)
        if entry is None or entry["status"] == "consumed":
            entry = {"id": cid, "status": "pending", "call": call, "requested_at": time.time()}
            self._save(cid, entry)
        return entry["status"]

    def decide(self, cid: str, approve: bool, approver: str) -> None:
        entry = self._load(cid)
        if entry is None:
            raise KeyError(f"no held call with id {cid}")
        if entry["status"] != "pending":
            raise ValueError(f"call {cid} is {entry['status']}, not pending")
        entry.update(status="approved" if approve else "rejected", decided_by=approver, decided_at=time.time())
        self._save(cid, entry)

    def consume(self, cid: str) -> bool:
        """True (once) if the call was approved."""
        entry = self._load(cid)
        if entry is None or entry["status"] != "approved":
            return False
        entry["status"] = "consumed"
        self._save(cid, entry)
        return True

    def status(self, cid: str) -> Status | None:
        entry = self._load(cid)
        return entry["status"] if entry else None

    def pending(self) -> list[dict[str, Any]]:
        if self._dir is None:
            entries = list(self._mem.values())
        else:
            entries = [json.loads(p.read_text()) for p in sorted(self._dir.glob("*.json"))]
        return [e for e in entries if e["status"] == "pending"]
