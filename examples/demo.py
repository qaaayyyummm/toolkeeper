"""Runnable demo: an LLM agent's tool calls pass through ToolKeeper.

    python examples/demo.py

Synthetic tools and data only.
"""
from pathlib import Path

from toolkeeper import AuditLog, Context, ToolKeeper, load_policy, parse_tool_call, verify_chain

policy = load_policy(Path(__file__).with_name("ops_policy.yaml"))
log = Path(__file__).with_name("demo_audit.jsonl")
log.unlink(missing_ok=True)
gate = ToolKeeper(policy, audit=AuditLog(log))

TOOLS = {
    "search_vehicles": lambda plate: {"plate": plate, "last_seen": "08:14 gate G-3"},
    "get_device_status": lambda device_id: f"{device_id} online",
    "open_gate": lambda gate_id, reason: f"{gate_id} opened ({reason})",
    "export_report": lambda path: f"wrote {path}",
}

# Tool calls as an agent would emit them (OpenAI-style and Anthropic-style).
calls = [
    ("viewer", {"id": "1", "type": "function", "function": {"name": "search_vehicles", "arguments": '{"plate": "ABC 1234"}'}}),
    ("viewer", {"type": "tool_use", "id": "2", "name": "open_gate", "input": {"gate_id": "G-3", "reason": "delivery"}}),
    ("operator", {"type": "tool_use", "id": "3", "name": "open_gate", "input": {"gate_id": "G-3", "reason": "delivery"}}),
    ("admin", {"type": "tool_use", "id": "4", "name": "export_report", "input": {"path": "../../etc/passwd"}}),
    ("admin", {"type": "tool_use", "id": "5", "name": "export_report", "input": {"path": "reports/daily.csv"}}),
    ("viewer", {"type": "tool_use", "id": "6", "name": "get_device_status", "input": {"device_id": "cam-07", "debug": True}}),
]

for role, call in calls:
    name, args, call_id = parse_tool_call(call)
    result = gate.call(Context("demo-user", role), name, args, TOOLS, approver=lambda ctx, t, a: True)
    verdict = "EXECUTED" if result.executed else "BLOCKED "
    detail = result.output if result.executed else f"{result.decision.reason} {result.decision.errors}"
    print(f"[{role:<8}] {name:<17} {verdict} {detail}")

print("audit chain intact:", verify_chain(log)[0])
