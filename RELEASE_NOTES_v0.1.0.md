# ToolKeeper v0.1.0

First public release.

- Per-role policy with inheritance, default deny and `allow` / `deny` / `ask` actions
- Argument validation: types, ranges, enums, regex, length, control characters, path traversal (encoded, Unicode, absolute, UNC, URL), non-finite numbers, unexpected arguments; every argument must declare a type
- Per-user, per-tool rate limits
- Human-approval hook for sensitive tools
- Tool output scanned for prompt-injection signals and wrapped as untrusted data (flag or block)
- Tamper-evident JSONL audit log (hash chain) with secret redaction, plus `toolkeeper verify-log`
- Attack suite: `toolkeeper attack policy.yaml` (93 attacks against the example policy, all blocked)
- OpenAI-style and Anthropic-style tool-call adapters and one-call loop helpers (`run_openai_tool_calls`, `run_anthropic_tool_uses`, async variants), no SDK dependency
- Thread-safe gate and audit log; async `acall`
- Offline examples: `examples/demo.py`, `examples/agent_loop.py`

Known limits: injection detection is heuristic; the caller must supply a trustworthy role; path checks are lexical; rate-limit state is per process; no third-party audit. See the README.
