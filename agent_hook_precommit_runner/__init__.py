"""Agent Hook Precommit Runner for pre-tool and post-tool lifecycle gates."""
from .core import (
    AgentHookRunner,
    HookAction,
    HookBatchReport,
    HookDecision,
    HookEvent,
    HookPhase,
    PolicyRule,
)

__version__ = "0.1.0"
__all__ = [
    "AgentHookRunner",
    "HookAction",
    "HookBatchReport",
    "HookDecision",
    "HookEvent",
    "HookPhase",
    "PolicyRule",
]
