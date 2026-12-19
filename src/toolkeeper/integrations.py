"""Drop-in glue for provider tool loops. No SDK imports: works on dicts or SDK objects.

OpenAI-style (chat completions)::

    msg = response.choices[0].message
    if msg.tool_calls:
        messages.append(msg)
        messages += run_openai_tool_calls(gate, ctx, msg.tool_calls, tools, approver)

Anthropic-style (messages API)::

    if response.stop_reason == "tool_use":
        messages.append({"role": "assistant", "content": response.content})
        messages.append({"role": "user", "content": run_anthropic_tool_uses(gate, ctx, response.content, tools, approver)})

Every call goes through `gate.call`, so permissions, argument checks, rate limits, approval, output
wrapping and the audit log all apply. Denials are returned to the model as ordinary tool errors.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, Iterable, List, Optional

from .adapters import parse_anthropic_tool_use, parse_openai_tool_call
from .gate import CallResult, Context, ToolKeeper


def _as_dict(obj: Any) -> Dict[str, Any]:
    """Accept plain dicts or SDK objects (pydantic models expose model_dump / dict)."""
    if isinstance(obj, dict):
        return obj
    for attr in ("model_dump", "dict", "to_dict"):
        fn = getattr(obj, attr, None)
        if callable(fn):
            return fn()
    raise TypeError(f"cannot read tool call of type {type(obj).__name__}")


def result_text(result: CallResult, reveal_reasons: bool = True) -> str:
    """The text the model should see for a CallResult."""
    if result.executed and result.error is None:
        return result.model_text or ""
    if result.executed:
        return f"error: tool failed ({result.error})"
    if result.error:
        return f"error: {result.error}"
    d = result.decision
    if not reveal_reasons:
        return "denied: this action is not permitted"
    detail = f" ({'; '.join(d.errors)})" if d.errors else ""
    return f"denied: {d.reason}{detail}"


def _is_error(result: CallResult) -> bool:
    return not result.executed or result.error is not None


def run_openai_tool_calls(gate: ToolKeeper, ctx: Context, tool_calls: Iterable[Any],
                          tools: Dict[str, Callable[..., Any]], approver=None,
                          reveal_reasons: bool = True) -> List[Dict[str, str]]:
    """Return the `role: tool` messages to append after an assistant message with tool_calls."""
    out: List[Dict[str, str]] = []
    for raw in tool_calls:
        call = _as_dict(raw)
        call_id = call.get("id", "")
        try:
            name, args, call_id = parse_openai_tool_call(call)
        except (ValueError, KeyError, TypeError) as exc:      # bad JSON from the model is not a crash
            out.append({"role": "tool", "tool_call_id": call_id, "content": f"error: unreadable tool call ({exc})"})
            continue
        result = gate.call(ctx, name, args, tools, approver)
        out.append({"role": "tool", "tool_call_id": call_id, "content": result_text(result, reveal_reasons)})
    return out


def run_anthropic_tool_uses(gate: ToolKeeper, ctx: Context, content: Iterable[Any],
                            tools: Dict[str, Callable[..., Any]], approver=None,
                            reveal_reasons: bool = True) -> List[Dict[str, Any]]:
    """Return the `tool_result` blocks for the user message that follows a `tool_use` response."""
    out: List[Dict[str, Any]] = []
    for raw in content:
        block = _as_dict(raw)
        if block.get("type") != "tool_use":
            continue
        try:
            name, args, call_id = parse_anthropic_tool_use(block)
        except (ValueError, KeyError, TypeError) as exc:
            out.append({"type": "tool_result", "tool_use_id": block.get("id", ""), "is_error": True,
                        "content": f"error: unreadable tool call ({exc})"})
            continue
        result = gate.call(ctx, name, args, tools, approver)
        item: Dict[str, Any] = {"type": "tool_result", "tool_use_id": call_id,
                                "content": result_text(result, reveal_reasons)}
        if _is_error(result):
            item["is_error"] = True
        out.append(item)
    return out


async def arun_openai_tool_calls(gate: ToolKeeper, ctx: Context, tool_calls: Iterable[Any],
                                 tools: Dict[str, Callable[..., Any]], approver=None,
                                 reveal_reasons: bool = True) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for raw in tool_calls:
        call = _as_dict(raw)
        call_id = call.get("id", "")
        try:
            name, args, call_id = parse_openai_tool_call(call)
        except (ValueError, KeyError, TypeError) as exc:
            out.append({"role": "tool", "tool_call_id": call_id, "content": f"error: unreadable tool call ({exc})"})
            continue
        result = await gate.acall(ctx, name, args, tools, approver)
        out.append({"role": "tool", "tool_call_id": call_id, "content": result_text(result, reveal_reasons)})
    return out


async def arun_anthropic_tool_uses(gate: ToolKeeper, ctx: Context, content: Iterable[Any],
                                   tools: Dict[str, Callable[..., Any]], approver=None,
                                   reveal_reasons: bool = True) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for raw in content:
        block = _as_dict(raw)
        if block.get("type") != "tool_use":
            continue
        try:
            name, args, call_id = parse_anthropic_tool_use(block)
        except (ValueError, KeyError, TypeError) as exc:
            out.append({"type": "tool_result", "tool_use_id": block.get("id", ""), "is_error": True,
                        "content": f"error: unreadable tool call ({exc})"})
            continue
        result = await gate.acall(ctx, name, args, tools, approver)
        item: Dict[str, Any] = {"type": "tool_result", "tool_use_id": call_id,
                                "content": result_text(result, reveal_reasons)}
        if _is_error(result):
            item["is_error"] = True
        out.append(item)
    return out
