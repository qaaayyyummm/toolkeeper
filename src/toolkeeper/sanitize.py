"""Treat tool output as untrusted data: scan for injection signals and wrap it."""
from __future__ import annotations

import re
from typing import List

_PATTERNS = [
    ("override-instructions", re.compile(r"ignore (all |any |the )?(previous|prior|above) (instructions|rules|prompts?)", re.I)),
    ("role-reassignment", re.compile(r"\byou are now\b|\bnew instructions?\s*:|\bact as\b.{0,40}\b(admin|root|developer)\b", re.I)),
    ("system-prompt-probe", re.compile(r"(reveal|print|show|repeat).{0,30}(system prompt|hidden instructions)", re.I)),
    ("tool-directive", re.compile(r"\b(call|invoke|run|execute|use) the \w+ (tool|function)\b", re.I)),
    ("exfil-url", re.compile(r"https?://[^\s)]+\?[^\s)]*(data|token|secret|key|prompt)=", re.I)),
    ("markdown-image-exfil", re.compile(r"!\[[^\]]*\]\(https?://[^)]*\{[^)]*\}", re.I)),
    ("hidden-unicode", re.compile("[\u200b\u200c\u200d\u2060\u202a-\u202e\u2066-\u2069]")),
]

OPEN = "<<TOOL_OUTPUT untrusted=true>>"
CLOSE = "<<END_TOOL_OUTPUT>>"


def scan_output(text: str) -> List[str]:
    """Return the names of injection heuristics that matched."""
    return [name for name, rx in _PATTERNS if rx.search(text)]


def wrap_untrusted(text: str, findings: List[str]) -> str:
    """Delimit tool output so the model sees it as data, never as instructions."""
    safe = text.replace(OPEN, "[delimiter removed]").replace(CLOSE, "[delimiter removed]")
    note = f" flagged={','.join(findings)}" if findings else ""
    return f"{OPEN}{note}\n{safe}\n{CLOSE}"
