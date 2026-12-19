"""Normalise provider tool-call objects. Pure dict handling: no SDK needed."""
from __future__ import annotations

import json
from typing import Any, Dict, Tuple


def parse_openai_tool_call(call: Dict[str, Any]) -> Tuple[str, Dict[str, Any], str]:
    """OpenAI-style: {"id", "type": "function", "function": {"name", "arguments": "<json>"}}"""
    fn = call["function"]
    raw = fn.get("arguments") or "{}"
    args = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(args, dict):
        raise ValueError("tool arguments must be a JSON object")
    return fn["name"], args, call.get("id", "")


def parse_anthropic_tool_use(block: Dict[str, Any]) -> Tuple[str, Dict[str, Any], str]:
    """Anthropic-style: {"type": "tool_use", "id", "name", "input": {...}}"""
    if block.get("type") != "tool_use":
        raise ValueError("not a tool_use block")
    args = block.get("input") or {}
    if not isinstance(args, dict):
        raise ValueError("tool input must be an object")
    return block["name"], args, block.get("id", "")


def parse_tool_call(call: Dict[str, Any]) -> Tuple[str, Dict[str, Any], str]:
    """Detect the provider format and return (tool, args, call_id)."""
    if call.get("type") == "tool_use":
        return parse_anthropic_tool_use(call)
    if "function" in call:
        return parse_openai_tool_call(call)
    raise ValueError("unrecognised tool-call format")
