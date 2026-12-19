"""Command line: validate a policy, run the attack suite, verify an audit log."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from .attacks import run_attacks
from .audit import verify_chain
from .policy import PolicyError, load_policy


def _examples(path: str):
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return data.get("examples") or {}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="toolkeeper", description="Permission guard for LLM tool-calling")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_val = sub.add_parser("validate", help="check a policy file for mistakes")
    p_val.add_argument("policy")
    p_atk = sub.add_parser("attack", help="run the built-in attack suite against a policy")
    p_atk.add_argument("policy")
    p_atk.add_argument("--json", action="store_true", help="machine-readable output")
    p_log = sub.add_parser("verify-log", help="verify an audit log's hash chain")
    p_log.add_argument("logfile")
    args = parser.parse_args(argv)

    if args.cmd == "verify-log":
        ok, bad = verify_chain(args.logfile)
        print("audit log OK" if ok else f"audit log TAMPERED at line {bad}")
        return 0 if ok else 1

    try:
        policy = load_policy(args.policy)
    except (PolicyError, OSError, yaml.YAMLError) as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2

    if args.cmd == "validate":
        n_tools = len(policy.tool_names())
        print(f"policy OK: {len(policy.roles)} roles, {n_tools} tools, default={policy.default}")
        return 0

    report = run_attacks(policy, _examples(args.policy))
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"attacks run: {report.total}   failed: {len(report.failed)}   pass rate: {report.pass_rate:.1%}")
        for r in report.failed:
            print(f"  FAIL {r.name} role={r.role} tool={r.tool} -> {r.detail}")
        for s in report.skipped:
            print(f"  skipped {s}")
    return 0 if not report.failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
