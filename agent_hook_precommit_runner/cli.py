"""CLI for Agent Hook Precommit Runner."""
import argparse
import json
from typing import List, Optional
from .core import AgentHookRunner

_DEMO_RULES = [
    {
        "rule_id": "deny-force-push",
        "action": "deny",
        "phases": ["pre_tool"],
        "tool_patterns": ["bash*", "run_command"],
        "command_regex": r"git\s+push\s+.*--force",
        "reason": "Force push is prohibited",
    },
    {
        "rule_id": "ask-prod-config",
        "action": "ask",
        "phases": ["pre_tool"],
        "path_globs": ["config/prod*.json"],
        "reason": "Production config edits require confirmation",
    },
    {
        "rule_id": "post-py-test",
        "action": "allow",
        "phases": ["post_tool"],
        "path_globs": ["src/**/*.py"],
        "follow_up_checks": ["pytest -q", "ruff check src"],
        "reason": "Run Python verification hooks after edit",
    },
]

_DEMO_EVENTS = [
    {"phase": "pre_tool", "tool_name": "edit_file", "file_path": "src/service.py"},
    {"phase": "post_tool", "tool_name": "edit_file", "file_path": "src/service.py"},
]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate coding-agent pre/post tool hooks against policy rules")
    parser.add_argument("--policy", help="Path to JSON rules list")
    parser.add_argument("--events", help="Path to JSON or JSONL hook events")
    parser.add_argument("--mode", choices=["strict_precedence", "first_match"], default="strict_precedence")
    args = parser.parse_args(argv)

    if args.policy:
        with open(args.policy, "r", encoding="utf-8") as fh:
            rules = json.load(fh)
    else:
        rules = _DEMO_RULES

    if args.events:
        with open(args.events, "r", encoding="utf-8") as fh:
            raw = fh.read().strip()
        events = json.loads(raw) if raw.startswith("[") else [json.loads(ln) for ln in raw.splitlines() if ln.strip()]
    else:
        events = _DEMO_EVENTS

    runner = AgentHookRunner(rules=rules, mode=args.mode)
    report = runner.evaluate_batch(events)
    print(json.dumps(report.to_dict(), indent=2))
    return report.overall_exit_code


if __name__ == "__main__":
    raise SystemExit(main())
