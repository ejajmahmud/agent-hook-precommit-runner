"""Lifecycle hook evaluator for coding-agent pre-tool and post-tool policy rules."""
import fnmatch
import json
import posixpath
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Pattern, Sequence


class HookPhase(str, Enum):
    PRE_TOOL = "pre_tool"
    POST_TOOL = "post_tool"


class HookAction(str, Enum):
    DENY = "deny"
    ASK = "ask"
    ALLOW = "allow"


_ACTION_EXIT_CODES: Dict[HookAction, int] = {
    HookAction.ALLOW: 0,
    HookAction.DENY: 2,
    HookAction.ASK: 3,
}

_ACTION_PRECEDENCE: Dict[HookAction, int] = {
    HookAction.DENY: 3,
    HookAction.ASK: 2,
    HookAction.ALLOW: 1,
}


def _normalize_path(raw: str) -> str:
    p = raw.strip().replace("\\", "/")
    if p.startswith("./"):
        p = p[2:]
    return p


def _escapes_workspace(path: str) -> bool:
    norm = _normalize_path(path)
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p and p != "."]
    depth = 0
    for part in parts:
        if part == "..":
            depth -= 1
            if depth < 0:
                return True
        else:
            depth += 1
    return False


def _glob_matches(path: str, pattern: str) -> bool:
    norm = _normalize_path(path)
    pat = _normalize_path(pattern)
    if pat in {"*", "**", "**/*"}:
        return True
    if fnmatch.fnmatch(norm, pat):
        return True
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    if pat.startswith("**/"):
        tail = pat[3:]
        if fnmatch.fnmatch(norm, tail) or fnmatch.fnmatch(posixpath.basename(norm), tail):
            return True
    return False


@dataclass
class HookEvent:
    """Normalized pre-tool or post-tool lifecycle event."""

    phase: HookPhase
    tool_name: str
    command: str = ""
    file_path: str = ""
    output: str = ""
    args: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HookEvent":
        raw_phase = str(data.get("phase", "pre_tool")).lower()
        phase = HookPhase(raw_phase)
        args = dict(data.get("args", {}))
        fpath = str(data.get("file_path", args.get("file_path", args.get("path", ""))))
        cmd = str(data.get("command", args.get("command", "")))
        return cls(
            phase=phase,
            tool_name=str(data.get("tool_name", data.get("tool", ""))),
            command=cmd,
            file_path=_normalize_path(fpath),
            output=str(data.get("output", "")),
            args=args,
        )


@dataclass
class PolicyRule:
    """Declarative deny/ask/allow lifecycle hook rule."""

    rule_id: str
    action: HookAction
    phases: List[HookPhase] = field(default_factory=lambda: [HookPhase.PRE_TOOL])
    tool_patterns: List[str] = field(default_factory=list)
    command_regex: Optional[str] = None
    output_regex: Optional[str] = None
    path_globs: List[str] = field(default_factory=list)
    reason: str = ""
    follow_up_checks: List[str] = field(default_factory=list)
    priority: int = 0
    _compiled_cmd: Optional[Pattern[str]] = field(default=None, init=False, repr=False)
    _compiled_out: Optional[Pattern[str]] = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.command_regex:
            self._compiled_cmd = re.compile(self.command_regex)
        if self.output_regex:
            self._compiled_out = re.compile(self.output_regex)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PolicyRule":
        return cls(
            rule_id=str(data["rule_id"]),
            action=HookAction(str(data["action"]).lower()),
            phases=[HookPhase(str(p).lower()) for p in data.get("phases", ["pre_tool"])],
            tool_patterns=[str(t) for t in data.get("tool_patterns", [])],
            command_regex=data.get("command_regex"),
            output_regex=data.get("output_regex"),
            path_globs=[str(g) for g in data.get("path_globs", [])],
            reason=str(data.get("reason", "")),
            follow_up_checks=[str(c) for c in data.get("follow_up_checks", [])],
            priority=int(data.get("priority", 0)),
        )

    def matches(self, event: HookEvent) -> bool:
        if self.phases and event.phase not in self.phases:
            return False
        if self.tool_patterns:
            if not any(fnmatch.fnmatch(event.tool_name, pat) for pat in self.tool_patterns):
                return False
        if self._compiled_cmd is not None:
            if not event.command or not self._compiled_cmd.search(event.command):
                return False
        if self._compiled_out is not None:
            if not event.output or not self._compiled_out.search(event.output):
                return False
        if self.path_globs:
            if not event.file_path or not any(_glob_matches(event.file_path, g) for g in self.path_globs):
                return False
        return True


@dataclass
class HookDecision:
    """Evaluation verdict for a single hook event."""

    action: HookAction
    exit_code: int
    matched_rule_id: Optional[str]
    matched_rules: List[str]
    reason: str
    follow_up_checks: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action.value,
            "exit_code": self.exit_code,
            "matched_rule_id": self.matched_rule_id,
            "matched_rules": list(self.matched_rules),
            "reason": self.reason,
            "follow_up_checks": list(self.follow_up_checks),
        }


@dataclass
class HookBatchReport:
    """Summary of evaluating a batch of agent lifecycle events."""

    total_events: int
    allow_count: int
    ask_count: int
    deny_count: int
    overall_exit_code: int
    decisions: List[HookDecision] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_events": self.total_events,
            "allow_count": self.allow_count,
            "ask_count": self.ask_count,
            "deny_count": self.deny_count,
            "overall_exit_code": self.overall_exit_code,
            "decisions": [d.to_dict() for d in self.decisions],
        }


class AgentHookRunner:
    """Evaluates pre-tool and post-tool events against ordered deny/ask/allow rules."""

    def __init__(
        self,
        rules: Optional[Sequence[Any]] = None,
        mode: str = "strict_precedence",
        default_action: HookAction = HookAction.ALLOW,
        block_path_traversal: bool = True,
    ) -> None:
        if mode not in {"strict_precedence", "first_match"}:
            raise ValueError(f"Unsupported evaluation mode: {mode!r}")
        self.mode = mode
        self.default_action = default_action
        self.block_path_traversal = block_path_traversal
        self.rules: List[PolicyRule] = [
            r if isinstance(r, PolicyRule) else PolicyRule.from_dict(r)
            for r in (rules or [])
        ]

    def evaluate(self, raw_event: Any) -> HookDecision:
        event = raw_event if isinstance(raw_event, HookEvent) else HookEvent.from_dict(raw_event)

        if self.block_path_traversal and event.file_path and _escapes_workspace(event.file_path):
            return HookDecision(
                action=HookAction.DENY,
                exit_code=_ACTION_EXIT_CODES[HookAction.DENY],
                matched_rule_id="__builtin_path_traversal__",
                matched_rules=["__builtin_path_traversal__"],
                reason=f"Path traversal outside workspace blocked: {event.file_path}",
            )

        matched = [rule for rule in self.rules if rule.matches(event)]
        if not matched:
            return HookDecision(
                action=self.default_action,
                exit_code=_ACTION_EXIT_CODES[self.default_action],
                matched_rule_id=None,
                matched_rules=[],
                reason="No policy rule matched; applied default action",
            )

        follow_ups: List[str] = []
        for r in matched:
            for chk in r.follow_up_checks:
                if chk not in follow_ups:
                    follow_ups.append(chk)

        if self.mode == "first_match":
            chosen = matched[0]
        else:
            chosen = max(matched, key=lambda r: (_ACTION_PRECEDENCE[r.action], r.priority))

        return HookDecision(
            action=chosen.action,
            exit_code=_ACTION_EXIT_CODES[chosen.action],
            matched_rule_id=chosen.rule_id,
            matched_rules=[r.rule_id for r in matched],
            reason=chosen.reason or f"Matched rule {chosen.rule_id} ({chosen.action.value})",
            follow_up_checks=follow_ups,
        )

    def evaluate_batch(self, events: Sequence[Any]) -> HookBatchReport:
        decisions = [self.evaluate(ev) for ev in events]
        allows = sum(1 for d in decisions if d.action == HookAction.ALLOW)
        asks = sum(1 for d in decisions if d.action == HookAction.ASK)
        denies = sum(1 for d in decisions if d.action == HookAction.DENY)

        if denies > 0:
            overall = _ACTION_EXIT_CODES[HookAction.DENY]
        elif asks > 0:
            overall = _ACTION_EXIT_CODES[HookAction.ASK]
        else:
            overall = _ACTION_EXIT_CODES[HookAction.ALLOW]

        return HookBatchReport(
            total_events=len(decisions),
            allow_count=allows,
            ask_count=asks,
            deny_count=denies,
            overall_exit_code=overall,
            decisions=decisions,
        )
