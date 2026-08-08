"""Non-deployable BGOW-001.06 IAM policy fixture contract."""

from .policy import Decision, admit_active_runtime, evaluate, evaluate_component_definitions

__all__ = [
    "Decision",
    "admit_active_runtime",
    "evaluate",
    "evaluate_component_definitions",
]
