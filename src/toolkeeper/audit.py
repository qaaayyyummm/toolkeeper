"""Tamper-evident audit log: every record carries a hash of the previous one."""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

GENESIS = "0" * 64


def _digest(prev: str, body: Dict[str, Any]) -> str:
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()


MAX_LOGGED_CHARS = 500


def redact_args(args: Any, keys: Set[str]) -> Any:
    """Mask secret-named keys and cap long strings, so a hostile 10 MB argument cannot bloat the log."""
    if isinstance(args, dict):
        return {
            k: ("***" if str(k).lower() in keys else redact_args(v, keys))
            for k, v in args.items()
        }
    if isinstance(args, list):
        return [redact_args(v, keys) for v in args]
    if isinstance(args, str) and len(args) > MAX_LOGGED_CHARS:
        return args[:MAX_LOGGED_CHARS] + f"...[{len(args) - MAX_LOGGED_CHARS} more chars]"
    return args


class AuditLog:
    def __init__(self, path: "Optional[str | Path]" = None, clock=time.time, keep: Optional[int] = None):
        """`keep`: how many recent records stay in `self.records`. Default: all when there is no file
        (memory is the only copy), the last 1000 when writing to a file (the file is the record)."""
        self.path = Path(path) if path else None
        if keep is None and self.path:
            keep = 1000
        self.records: "deque[Dict[str, Any]]" = deque(maxlen=keep)
        self._clock = clock
        self._last = GENESIS
        self._lock = threading.Lock()
        if self.path and self.path.exists():
            ok, _ = verify_chain(self.path)
            if not ok:
                raise ValueError(f"existing audit log {self.path} failed verification")
            lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                self._last = json.loads(lines[-1])["hash"]

    def write(self, event: str, **fields: Any) -> Dict[str, Any]:
        with self._lock:                      # the chain is sequential: one writer at a time
            body = {"ts": round(self._clock(), 3), "event": event, **fields}
            record = dict(body)
            record["prev"] = self._last
            record["hash"] = _digest(self._last, body)
            self._last = record["hash"]
            self.records.append(record)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")
            return record


def verify_chain(path: "str | Path") -> Tuple[bool, Optional[int]]:
    """Return (ok, first_bad_line_number). Line numbers start at 1."""
    prev = GENESIS
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            claimed = record.pop("hash")
            claimed_prev = record.pop("prev")
        except (ValueError, KeyError):
            return False, number
        if claimed_prev != prev or _digest(prev, record) != claimed:
            return False, number
        prev = claimed
    return True, None
