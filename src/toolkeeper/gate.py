"""The gate: authorise, rate-limit, approve, execute, audit."""
from __future__ import annotations

import inspect
import json
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .audit import AuditLog, redact_args
from .policy import ALLOW, ASK, DENY, Policy, validate_args
from .sanitize import scan_output, wrap_untrusted


@dataclass(frozen=True)
class Context:
    user: str
    role: str


@dataclass
class Decision:
    action: str  # allow | deny | ask
    reason: str
    tool: str
    role: str
    errors: List[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action == ALLOW


@dataclass
class CallResult:
    decision: Decision
    executed: bool = False
    output: Any = None
    model_text: Optional[str] = None
    findings: List[str] = field(default_factory=list)
    blocked: bool = False
    error: Optional[str] = None


Approver = Callable[[Context, str, Dict[str, Any]], bool]


class ToolKeeper:
    def __init__(self, policy: Policy, audit: Optional[AuditLog] = None, clock: Callable[[], float] = time.time):
        self.policy = policy
        self.clock = clock
        self.audit = audit or AuditLog(clock=clock)
        self._hits: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)
        self._rate_lock = threading.Lock()

    # -- decision -----------------------------------------------------
    def authorize(self, ctx: Context, tool: str, args: Dict[str, Any], *, record: bool = True) -> Decision:
        decision = self._decide(ctx, tool, args)
        if record:
            self.audit.write(
                "decision",
                user=ctx.user, role=ctx.role, tool=tool,
                args=redact_args(args, self.policy.redact),
                action=decision.action, reason=decision.reason, errors=decision.errors,
            )
        return decision

    def _decide(self, ctx: Context, tool: str, args: Dict[str, Any]) -> Decision:
        def make(action: str, reason: str, errors: Optional[List[str]] = None) -> Decision:
            return Decision(action, reason, tool, ctx.role, errors or [])

        if ctx.role not in self.policy.roles:
            return make(DENY, "unknown role")
        rule = self.policy.rule_for(ctx.role, tool)
        if rule is None:
            if self.policy.default == ALLOW and tool in self.policy.arg_schemas:
                action = ALLOW
            else:
                return make(DENY, "tool not granted to role")
            rule_action, rate = action, None
        else:
            rule_action, rate = rule.action, rule.rate_limit
        if rule_action == DENY:
            return make(DENY, "tool explicitly denied")

        errors = validate_args(self.policy.schema_for(ctx.role, tool), args, self.policy.allow_extra_args)
        if errors:
            return make(DENY, "argument validation failed", errors)

        if rate is not None:
            key = (ctx.user, tool)
            with self._rate_lock:             # check-and-append must be atomic or threads can exceed the limit
                now = self.clock()
                window = self._hits[key]
                while window and now - window[0] >= rate.window:
                    window.popleft()
                if len(window) >= rate.count:
                    return make(DENY, f"rate limit exceeded ({rate.count}/{rate.window}s)")
                window.append(now)

        if rule_action == ASK:
            return make(ASK, "human approval required")
        return make(ALLOW, "allowed by policy")

    # -- execution ----------------------------------------------------
    def call(
        self,
        ctx: Context,
        tool: str,
        args: Dict[str, Any],
        tools: Dict[str, Callable[..., Any]],
        approver: Optional[Approver] = None,
    ) -> CallResult:
        """Authorise, (ask a human,) run the tool, scan its output. Never raises for tool failures."""
        decision = self.authorize(ctx, tool, args)
        if decision.action == ASK:
            approved = bool(approver and approver(ctx, tool, args))
            return self._run(ctx, tool, args, tools, decision, approved=approved)
        return self._run(ctx, tool, args, tools, decision)

    async def acall(
        self,
        ctx: Context,
        tool: str,
        args: Dict[str, Any],
        tools: Dict[str, Callable[..., Any]],
        approver: Optional[Callable[..., Any]] = None,
    ) -> CallResult:
        """Async version: tools and the approver may be plain functions or coroutine functions."""
        decision = self.authorize(ctx, tool, args)
        if decision.action == ASK:
            verdict = approver(ctx, tool, args) if approver else False
            if inspect.isawaitable(verdict):
                verdict = await verdict
            return await self._arun(ctx, tool, args, tools, decision, approved=bool(verdict))
        return await self._arun(ctx, tool, args, tools, decision)

    def _gate_check(self, ctx, tool, args, tools, decision, approved):
        """Shared pre-execution logic: returns (early_result, fn)."""
        if decision.action == ASK:
            self.audit.write("approval", user=ctx.user, tool=tool, approved=approved)
            if not approved:
                return CallResult(decision=Decision(DENY, "approval not granted", tool, ctx.role)), None
        elif not decision.allowed:
            return CallResult(decision=decision), None
        fn = tools.get(tool)
        if fn is None:
            self.audit.write("error", user=ctx.user, tool=tool, error="tool not registered")
            return CallResult(decision=decision, error="tool not registered"), None
        return None, fn

    def _finish(self, ctx, tool, decision, output) -> CallResult:
        text = output if isinstance(output, str) else json.dumps(output, default=str)
        findings = scan_output(text)
        blocked = bool(findings) and self.policy.on_injection == "block"
        self.audit.write("result", user=ctx.user, tool=tool, chars=len(text), findings=findings, blocked=blocked)
        if blocked:
            return CallResult(decision=decision, executed=True, findings=findings, blocked=True,
                              model_text="[tool output withheld: possible prompt injection]")
        return CallResult(decision=decision, executed=True, output=output,
                          model_text=wrap_untrusted(text, findings), findings=findings)

    def _fail(self, ctx, tool, decision, exc) -> CallResult:
        self.audit.write("error", user=ctx.user, tool=tool, error=type(exc).__name__)
        return CallResult(decision=decision, executed=True, error=f"{type(exc).__name__}: {exc}")

    def _run(self, ctx, tool, args, tools, decision, approved=False) -> CallResult:
        early, fn = self._gate_check(ctx, tool, args, tools, decision, approved)
        if early is not None:
            return early
        try:
            output = fn(**args)
        except Exception as exc:  # tool failures must never crash the agent loop
            return self._fail(ctx, tool, decision, exc)
        return self._finish(ctx, tool, decision, output)

    async def _arun(self, ctx, tool, args, tools, decision, approved=False) -> CallResult:
        early, fn = self._gate_check(ctx, tool, args, tools, decision, approved)
        if early is not None:
            return early
        try:
            output = fn(**args)
            if inspect.isawaitable(output):
                output = await output
        except Exception as exc:
            return self._fail(ctx, tool, decision, exc)
        return self._finish(ctx, tool, decision, output)
