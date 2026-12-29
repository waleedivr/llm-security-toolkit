"""Defensive checks for LLM prompts, model output and agent tool access.

Three scanners, one idea: make the unsafe parts of an LLM application visible
before they reach a user or an action.

``scan_prompt``      prompt injection and jailbreak signals in untrusted text
``scan_output``      sensitive data leaking out through model output
``audit_tools``      dangerous or under-guarded tools handed to an agent

Everything is rule based and runs offline. No model calls, no dependencies.
"""
from .injection import scan_prompt, DetectionResult, Finding
from .leaks import scan_output, redact, LeakResult, Leak
from .tools_audit import audit_tools, AuditResult, AuditFinding

__version__ = "1.0.0"
__all__ = [
    "scan_prompt", "DetectionResult", "Finding",
    "scan_output", "redact", "LeakResult", "Leak",
    "audit_tools", "AuditResult", "AuditFinding",
    "__version__",
]
