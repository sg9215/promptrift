"""PromptRift — the semantic diff for prompt versions.

Offline, deterministic, evidence-cited review of what actually changed
between two prompts: safety regressions, contradictions, threshold drift,
permission deltas, and injection-scoped signals on entering text.

Zero dependencies beyond the Python standard library (3.10+). No network,
no subprocess, no eval/exec anywhere in the package.
"""

__version__ = "1.0.0"

__all__ = ["__version__"]
