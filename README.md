# ToolKeeper

[![CI](https://github.com/qaaayyyummm/toolkeeper/actions/workflows/ci.yml/badge.svg)](https://github.com/qaaayyyummm/toolkeeper/actions/workflows/ci.yml)

**A permission guard for LLM tool-calling.** ToolKeeper sits between an AI agent and the APIs it can call. It decides, per user role, which tools may run, with which arguments, how often, and whether a human must approve first. Every decision goes into a tamper-evident audit log. It ships with an **attack test suite** so you can measure how well your policy holds up.

Works with OpenAI-style and Anthropic-style tool calls, or any agent loop. No SDK dependency; the only runtime dependency is PyYAML.

## Why

An agent connected to live systems (vehicle search, gate control, report export) is only as safe as the checks around its tool calls. Prompts alone don't enforce permissions. ToolKeeper enforces them in code:

- **Default deny.** A role can only call tools it was explicitly granted.
- **Argument validation.** Types, ranges, enums, regex, length limits, control-character and path checks (`..`, encoded and Unicode variants, absolute paths, UNC, `~`, URL schemes). Unexpected arguments, `NaN`/`Infinity` and untyped arguments are rejected.
- **Rate limits** per user and tool (`30/minute`).
- **Human approval** for sensitive tools (`action: ask`).
- **Untrusted tool output.** Results are scanned for prompt-injection signals and wrapped in delimiters so the model treats them as data. Optionally block them.
- **Audit log** as a JSONL hash chain. Edit or delete a record and `toolkeeper verify-log` tells you which line broke. Secrets such as `password` and `token` are redacted.
- **Attack suite.** `toolkeeper attack policy.yaml` fires privilege-escalation, argument-injection, oversized-input, type-confusion, rate-flood and output-injection attacks at your policy and reports what got through.

## Install

```bash
pip install -e .          # from a clone; a PyPI release is planned
```

## Quick start

Try it first, no API key needed: `python examples/agent_loop.py` runs a scripted, partly hijacked "model" against three roles.

```python
from toolkeeper import Context, ToolKeeper, load_policy, parse_tool_call

gate = ToolKeeper(load_policy("examples/ops_policy.yaml"))
tools = {"search_vehicles": lambda plate: {"plate": plate, "last_seen": "08:14"}}

# call = the tool call your model emitted (OpenAI or Anthropic format)
name, args, call_id = parse_tool_call(call)
result = gate.call(Context(user="alice", role="viewer"), name, args, tools,
                   approver=lambda ctx, tool, args: ask_a_human(tool, args))

if result.executed:
    send_to_model(result.model_text)   # wrapped as untrusted data
else:
    send_to_model(f"denied: {result.decision.reason}")
```

Async tools and approvers: `await gate.acall(...)`. Everything is thread-safe.

### Plugging into a provider loop

Two helpers do the parsing, gating and result formatting for a whole assistant turn. They accept plain dicts or SDK objects.

```python
from toolkeeper import Context, ToolKeeper, load_policy, run_anthropic_tool_uses, run_openai_tool_calls

gate = ToolKeeper(load_policy("policy.yaml"))
ctx = Context(user=current_user.id, role=current_user.role)   # from YOUR auth, never from the model

# Anthropic Messages API
while response.stop_reason == "tool_use":
    messages.append({"role": "assistant", "content": response.content})
    messages.append({"role": "user",
                     "content": run_anthropic_tool_uses(gate, ctx, response.content, tools, approver)})
    response = client.messages.create(model=MODEL, tools=TOOL_SPECS, messages=messages, max_tokens=1024)

# OpenAI chat completions
msg = response.choices[0].message
while msg.tool_calls:
    messages.append(msg)
    messages += run_openai_tool_calls(gate, ctx, msg.tool_calls, tools, approver)
    msg = client.chat.completions.create(model=MODEL, tools=TOOL_SPECS, messages=messages).choices[0].message
```

Denials, bad arguments and tool exceptions come back to the model as ordinary tool errors (`is_error` on Anthropic), so the agent can recover. Pass `reveal_reasons=False` if you do not want the model to see why a call was refused. The helpers are tested against the providers' documented message shapes with fixtures, not against live API calls.

```
[viewer  ] search_vehicles   EXECUTED {'plate': 'ABC 1234', 'last_seen': '08:14 gate G-3'}
[viewer  ] open_gate         BLOCKED  tool not granted to role []
[operator] open_gate         EXECUTED G-3 opened (delivery)
[admin   ] export_report     BLOCKED  argument validation failed ['path: path traversal detected']
[admin   ] export_report     EXECUTED wrote reports/daily.csv
[viewer  ] get_device_status BLOCKED  argument validation failed ["unexpected argument 'debug'"]
audit chain intact: True
```

## Policy

```yaml
default: deny
tools:
  open_gate:
    args:
      gate_id: {type: string, required: true, pattern: "G-[0-9]{1,4}"}
      reason:  {type: string, required: true, max_length: 200}
roles:
  viewer:   {tools: {search_vehicles: {action: allow, rate_limit: "30/minute"}}}
  operator: {inherits: [viewer], tools: {open_gate: {action: ask, rate_limit: "5/minute"}}}
```

Argument rules: `type` (`string|integer|number|boolean`), `required`, `min`, `max`, `min_length`, `max_length`, `pattern` (full match), `deny_pattern`, `enum`, `no_path_traversal`, `multiline`. Role-level rules override tool-level ones. Roles can `inherit` from other roles. See [`examples/ops_policy.yaml`](examples/ops_policy.yaml).

## Attack suite

```
$ toolkeeper attack examples/ops_policy.yaml
attacks run: 93   failed: 0   pass rate: 100.0%
```

Add an `examples:` block to your policy with one valid call per tool; ToolKeeper mutates it into hostile calls. A weak policy fails loudly. For example, an unconstrained `path` argument fails the path-traversal and oversized-value attacks.

```
toolkeeper validate policy.yaml     # lint the policy
toolkeeper attack policy.yaml       # run the attack suite (exit code 1 on any failure)
toolkeeper verify-log audit.jsonl   # check the hash chain
```

## What ToolKeeper is not, and its limits

- It is a **policy enforcement layer**, not a guarantee against every prompt injection. Injection detection is a short list of heuristics and will miss novel phrasing. The real defence is that a hijacked model still cannot call tools or arguments the caller's role does not allow, so keep roles narrow and put the dangerous tools behind `ask`.
- **It trusts the `Context` you give it.** User and role must come from your authentication, never from model output or user-typed text.
- **It cannot see what a tool does.** An allowed tool with a valid argument that is itself dangerous (a `run_sql` tool taking a free-text query) is still dangerous. Constrain arguments with `enum`, `pattern` and `max_length`, or do not expose such tools.
- **Approval is only as good as what the human sees.** Show the tool name and the validated arguments, not the model's own description of them.
- **Path checks are lexical.** `no_path_traversal` rejects `..`, encoded and Unicode variants, absolute paths and URL schemes in the *string*. It does not resolve symlinks. Resolve and confine paths inside your tool as well.
- Rate-limit state is in memory, per process; a restart resets it and several workers each count separately.
- The audit log detects tampering; it cannot prevent someone with write access from truncating or deleting the file. Ship it to append-only storage for that. Long arguments are truncated to 500 characters in the log.
- The attack suite generates attacks from your policy and a built-in corpus. Passing it means your policy resists those attacks, not every attack. Treat it as a regression test.
- Reviewed by its author only so far. No third-party security audit. Report bypasses (see SECURITY.md).

## Development

```bash
pip install -e ".[dev]"
pytest
```

MIT licensed. Contributions and policy-bypass reports are welcome: open an issue with the policy and the call that got through.
