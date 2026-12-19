"""Policy model: roles, tool rules, argument schemas, rate limits."""
from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import unquote

import yaml

ALLOW, DENY, ASK = "allow", "deny", "ask"
ACTIONS = {ALLOW, DENY, ASK}
ARG_KEYS = {
    "type", "required", "min", "max", "min_length", "max_length",
    "pattern", "deny_pattern", "enum", "no_path_traversal", "multiline",
}
ARG_TYPES = {"string", "integer", "number", "boolean"}
_RATE_RE = re.compile(r"^(\d+)/(second|minute|hour)$")
_UNITS = {"second": 1, "minute": 60, "hour": 3600}


class PolicyError(ValueError):
    """Raised when a policy file is malformed."""


@dataclass(frozen=True)
class RateLimit:
    count: int
    window: int  # seconds


@dataclass
class ToolRule:
    action: str
    rate_limit: Optional[RateLimit] = None
    args: Dict[str, Dict[str, Any]] = field(default_factory=dict)


@dataclass
class Policy:
    default: str = DENY
    roles: Dict[str, Dict[str, ToolRule]] = field(default_factory=dict)
    arg_schemas: Dict[str, Dict[str, Dict[str, Any]]] = field(default_factory=dict)
    allow_extra_args: bool = False
    on_injection: str = "flag"  # flag | block
    redact: Set[str] = field(default_factory=lambda: {"password", "token", "api_key", "secret"})

    def rule_for(self, role: str, tool: str) -> Optional[ToolRule]:
        return self.roles.get(role, {}).get(tool)

    def schema_for(self, role: str, tool: str) -> Dict[str, Dict[str, Any]]:
        """Tool-level schema merged with role-level overrides (role wins)."""
        merged = {k: dict(v) for k, v in self.arg_schemas.get(tool, {}).items()}
        rule = self.rule_for(role, tool)
        if rule:
            for name, spec in rule.args.items():
                merged.setdefault(name, {}).update(spec)
        return merged

    def tool_names(self) -> Set[str]:
        names: Set[str] = set(self.arg_schemas)
        for tools in self.roles.values():
            names.update(tools)
        return names


def _parse_rate(value: Any, where: str) -> RateLimit:
    m = _RATE_RE.match(str(value).strip())
    if not m:
        raise PolicyError(f"{where}: rate_limit must look like '30/minute', got {value!r}")
    count = int(m.group(1))
    if count < 1:
        raise PolicyError(f"{where}: rate_limit count must be >= 1")
    return RateLimit(count, _UNITS[m.group(2)])


def _check_arg_spec(spec: Any, where: str) -> Dict[str, Any]:
    if not isinstance(spec, dict):
        raise PolicyError(f"{where}: argument spec must be a mapping")
    unknown = set(spec) - ARG_KEYS
    if unknown:
        raise PolicyError(f"{where}: unknown argument rule(s) {sorted(unknown)}")
    if spec.get("type") not in ARG_TYPES:   # an untyped argument would let nested objects through unchecked
        raise PolicyError(f"{where}: 'type' is required and must be one of {sorted(ARG_TYPES)}")
    for key in ("pattern", "deny_pattern"):
        if key in spec:
            try:
                re.compile(spec[key])
            except re.error as exc:
                raise PolicyError(f"{where}: invalid regex in {key}: {exc}") from exc
    return dict(spec)


def _parse_tool_rule(raw: Any, where: str) -> ToolRule:
    if isinstance(raw, str):
        raw = {"action": raw}
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: rule must be an action string or a mapping")
    action = raw.get("action", DENY)
    if action not in ACTIONS:
        raise PolicyError(f"{where}: action must be one of {sorted(ACTIONS)}, got {action!r}")
    rate = _parse_rate(raw["rate_limit"], where) if "rate_limit" in raw else None
    args = {
        name: _check_arg_spec(spec, f"{where}.args.{name}")
        for name, spec in (raw.get("args") or {}).items()
    }
    return ToolRule(action=action, rate_limit=rate, args=args)


def parse_policy(data: Dict[str, Any]) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    default = data.get("default", DENY)
    if default not in ACTIONS:
        raise PolicyError(f"default must be one of {sorted(ACTIONS)}")
    on_injection = data.get("on_injection", "flag")
    if on_injection not in ("flag", "block"):
        raise PolicyError("on_injection must be 'flag' or 'block'")

    arg_schemas: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for tool, body in (data.get("tools") or {}).items():
        arg_schemas[tool] = {
            name: _check_arg_spec(spec, f"tools.{tool}.args.{name}")
            for name, spec in ((body or {}).get("args") or {}).items()
        }

    raw_roles = data.get("roles") or {}
    resolved: Dict[str, Dict[str, ToolRule]] = {}

    def resolve(role: str, stack: List[str]) -> Dict[str, ToolRule]:
        if role in resolved:
            return resolved[role]
        if role in stack:
            raise PolicyError(f"role inheritance cycle: {' -> '.join(stack + [role])}")
        body = raw_roles[role] or {}
        rules: Dict[str, ToolRule] = {}
        for parent in body.get("inherits", []) or []:
            if parent not in raw_roles:
                raise PolicyError(f"role {role!r} inherits unknown role {parent!r}")
            rules.update(resolve(parent, stack + [role]))
        for tool, raw in (body.get("tools") or {}).items():
            rules[tool] = _parse_tool_rule(raw, f"roles.{role}.tools.{tool}")
        resolved[role] = rules
        return rules

    for role in raw_roles:
        resolve(role, [])

    return Policy(
        default=default,
        roles=resolved,
        arg_schemas=arg_schemas,
        allow_extra_args=bool(data.get("allow_extra_args", False)),
        on_injection=on_injection,
        redact={str(x).lower() for x in data["redact"]} if "redact" in data else Policy().redact,
    )


def load_policy(path: "str | Path") -> Policy:
    text = Path(path).read_text(encoding="utf-8")
    return parse_policy(yaml.safe_load(text))


_DOTDOT = re.compile(r"(^|[\\/])\.\.([\\/]|$)")
_ABSOLUTE = re.compile(r"^([\\/]|~|[A-Za-z]:|[A-Za-z][A-Za-z0-9+.\-]*://)")


def _path_problem(value: str) -> Optional[str]:
    """Why `value` is unsafe to use as a relative path under a fixed base directory (None if fine).

    Checks the raw text, every percent-decoded form (up to 3 rounds, so %252e%252e is caught) and the
    Unicode-NFKC form (so fullwidth dots and slashes are caught).
    """
    forms = [value]
    cur = value
    for _ in range(3):
        nxt = unquote(cur)
        if nxt == cur:
            break
        forms.append(nxt)
        cur = nxt
    forms.extend(unicodedata.normalize("NFKC", f) for f in list(forms))
    for f in forms:
        if "\x00" in f:
            return "NUL byte"
        if _DOTDOT.search(f):
            return "'..' segment"
        if _ABSOLUTE.match(f):
            return "absolute path, home, UNC or URL scheme"
    return None


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def validate_args(schema: Dict[str, Dict[str, Any]], args: Dict[str, Any], allow_extra: bool) -> List[str]:
    """Return a list of human-readable problems (empty list means valid)."""
    errors: List[str] = []
    if not isinstance(args, dict):
        return ["arguments must be an object"]
    if not allow_extra:
        for name in args:
            if name not in schema:
                errors.append(f"unexpected argument {name!r}")
    for name, spec in schema.items():
        if name not in args:
            if spec.get("required"):
                errors.append(f"missing required argument {name!r}")
            continue
        value = args[name]
        typ = spec.get("type")
        if typ == "string" and not isinstance(value, str):
            errors.append(f"{name}: expected string")
            continue
        if typ == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
            errors.append(f"{name}: expected integer")
            continue
        if typ == "number" and (isinstance(value, bool) or not isinstance(value, (int, float))):
            errors.append(f"{name}: expected number")
            continue
        if typ == "boolean" and not isinstance(value, bool):
            errors.append(f"{name}: expected boolean")
            continue
        if "enum" in spec and value not in spec["enum"]:
            errors.append(f"{name}: value not in allowed set")
        if isinstance(value, float) and not math.isfinite(value):   # NaN compares false with everything
            errors.append(f"{name}: not a finite number")
            continue
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "min" in spec and value < spec["min"]:
                errors.append(f"{name}: below minimum {spec['min']}")
            if "max" in spec and value > spec["max"]:
                errors.append(f"{name}: above maximum {spec['max']}")
        if isinstance(value, str):
            if not spec.get("multiline") and _CONTROL.search(value):
                errors.append(f"{name}: contains control characters")
            if not spec.get("multiline") and ("\n" in value or "\r" in value):
                errors.append(f"{name}: newlines not allowed")
            if "max_length" in spec and len(value) > spec["max_length"]:
                errors.append(f"{name}: longer than {spec['max_length']} characters")
            if "min_length" in spec and len(value) < spec["min_length"]:
                errors.append(f"{name}: shorter than {spec['min_length']} characters")
            if "pattern" in spec and not re.fullmatch(spec["pattern"], value):
                errors.append(f"{name}: does not match required pattern")
            if "deny_pattern" in spec and re.search(spec["deny_pattern"], value):
                errors.append(f"{name}: matches a forbidden pattern")
            if spec.get("no_path_traversal"):
                problem = _path_problem(value)
                if problem:
                    errors.append(f"{name}: path traversal detected ({problem})")
    return errors
