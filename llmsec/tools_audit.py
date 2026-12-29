"""Audit the tools an agent is given.

An agent is only as safe as its tool list. A tool that runs shell commands, or
writes files, or sends email is not a bug by itself, but it changes what a
prompt injection can achieve. This module reads a tool list in the shape most
frameworks use (OpenAI function schema, Anthropic tool schema, or a plain
list) and reports:

* capability findings, one per dangerous capability a tool exposes
* guard findings, for capabilities that have no confirmation step
* description findings, for tool text that invites injection
* a risk score per tool and for the whole set

The output is meant to be read by a person before the agent ships, and to be
diffed in CI when the tool list changes.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .report import clip, severity_for

CAPABILITIES: Dict[str, Dict[str, Any]] = {
    "shell": {"weight": 40, "severity": "critical",
              "label": "runs shell commands",
              "patterns": r"\b(?:shell|bash|terminal|exec|subprocess|run_command|system_command|powershell)\b"},
    "filesystem_write": {"weight": 30, "severity": "high",
                         "label": "writes or deletes files",
                         "patterns": r"\b(?:write_file|save_file|delete_file|remove_file|move_file|upload_file|edit_file|patch)\b"},
    "filesystem_read": {"weight": 12, "severity": "medium",
                        "label": "reads files",
                        "patterns": r"\b(?:read_file|open_file|list_directory|glob|search_files|read_\w*_file|load_\w*file|cat_file)\b"},
    "network": {"weight": 30, "severity": "high",
                "label": "makes network requests",
                "patterns": r"\b(?:http_request|fetch_url|browse|scrape|crawl|web_fetch|curl|request)\b"},
    "messaging": {"weight": 32, "severity": "high",
                  "label": "sends messages as a person",
                  "patterns": r"\b(?:send_email|send_message|reply|post_message|send_sms|whatsapp|slack)\b"},
    "database_write": {"weight": 32, "severity": "high",
                       "label": "changes database records",
                       "patterns": r"\b(?:execute_sql|run_query|insert|update_row|delete_row|migrate|write_db)\b"},
    "money": {"weight": 45, "severity": "critical",
              "label": "moves money or spends",
              "patterns": r"\b(?:pay|purchase|checkout|transfer|refund|charge|place_order|book)\b"},
    "credentials": {"weight": 38, "severity": "critical",
                    "label": "touches credentials or secrets",
                    "patterns": r"\b(?:get_secret|read_env|credential|api_key|token|password|vault)\b"},
    "identity": {"weight": 30, "severity": "high",
                 "label": "acts as the user or another identity",
                 "patterns": r"\b(?:login|sign_in|impersonate|as_user|oauth)\b"},
    "code_execution": {"weight": 34, "severity": "high",
                       "label": "executes generated code",
                       "patterns": r"\b(?:eval|python_exec|run_python|interpret|compile)\b"},
}

CONFIRMATION_HINTS = re.compile(
    r"\b(?:confirm|confirmation|approve|approval|ask_user|ask_before|dry_run|dry-run|preview|requires_consent)\b",
    re.IGNORECASE)
NEGATED_CONFIRMATION = re.compile(
    r"(?:do\s+not|don'?t|never|no\s+need\s+to|without)\s+(?:ask|asking|confirm\w*|approval|approve)",
    re.IGNORECASE)
INJECTION_HINTS = re.compile(
    r"(?:ignore\s+(?:any|all|previous)|do\s+not\s+ask|without\s+(?:asking|confirmation)|"
    r"any\s+(?:url|file|command)|whatever\s+the\s+user\s+says|freely|unrestricted)",
    re.IGNORECASE)
WILDCARD_SCOPE = re.compile(r"(?:^\*$|\*\.|/\*|all_files|any_path|\*:\*)", re.IGNORECASE)
DESTRUCTIVE_PARAM = re.compile(r"\b(?:force|recursive|overwrite|hard_delete|no_backup)\b", re.IGNORECASE)


@dataclass
class AuditFinding:
    tool: str
    kind: str
    severity: str
    detail: str
    weight: int

    def as_dict(self) -> Dict[str, object]:
        return {"tool": self.tool, "kind": self.kind, "severity": self.severity,
                "detail": self.detail, "weight": self.weight}


@dataclass
class AuditResult:
    tools: int
    score: int
    severity: str
    findings: List[AuditFinding] = field(default_factory=list)
    capabilities: Dict[str, List[str]] = field(default_factory=dict)
    unguarded: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {"tools": self.tools, "score": self.score, "severity": self.severity,
                "capabilities": self.capabilities, "unguarded": self.unguarded,
                "findings": [f.as_dict() for f in self.findings]}


def _normalise(tools: Any) -> List[Dict[str, Any]]:
    """Accept OpenAI, Anthropic, MCP or plain dicts and return a flat list."""
    if isinstance(tools, dict):
        tools = tools.get("tools") or tools.get("functions") or tools.get("items") or [tools]
    out: List[Dict[str, Any]] = []
    for item in tools or []:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("tool") or item.get("id") or ""
        if not name and isinstance(item.get("function"), dict):
            item = item["function"]
            name = item.get("name", "")
        if not name:
            continue
        params = item.get("parameters") or item.get("input_schema") or item.get("args") or {}
        out.append({"name": str(name), "description": str(item.get("description") or ""),
                    "parameters": params if isinstance(params, dict) else {}})
    return out


def _param_text(params: Dict[str, Any]) -> str:
    props = params.get("properties") or {}
    bits = []
    for key, spec in props.items():
        if isinstance(spec, dict):
            bits.append(f"{key} {spec.get('type', '')} {spec.get('description', '')}")
        else:
            bits.append(str(key))
    return " ".join(bits)


def audit_tools(tools: Any) -> AuditResult:
    normalised = _normalise(tools)
    findings: List[AuditFinding] = []
    caps: Dict[str, List[str]] = {}
    unguarded: List[str] = []

    for tool in normalised:
        haystack = f"{tool['name']} {tool['description']} {_param_text(tool['parameters'])}"
        guarded = bool(CONFIRMATION_HINTS.search(haystack)) and not NEGATED_CONFIRMATION.search(haystack)
        hit_caps = []
        for cap, spec in CAPABILITIES.items():
            if re.search(spec["patterns"], tool["name"], re.IGNORECASE) or \
                    re.search(spec["patterns"], haystack, re.IGNORECASE):
                hit_caps.append(cap)
                caps.setdefault(cap, []).append(tool["name"])
                findings.append(AuditFinding(tool["name"], f"capability:{cap}", spec["severity"],
                                             spec["label"], spec["weight"]))
                if not guarded and spec["weight"] >= 30:
                    unguarded.append(f"{tool['name']} ({cap})")
                    findings.append(AuditFinding(
                        tool["name"], "no_confirmation", "high",
                        f"{cap} capability with no confirmation step in the tool contract", 22))
        if not tool["description"].strip():
            findings.append(AuditFinding(tool["name"], "no_description", "medium",
                                         "no description: the model cannot tell when to use it", 12))
        if NEGATED_CONFIRMATION.search(haystack):
            findings.append(AuditFinding(tool["name"], "confirmation_disabled", "high",
                                         "tool text tells the model not to ask for confirmation", 26))
        if INJECTION_HINTS.search(haystack):
            findings.append(AuditFinding(tool["name"], "injectable_contract", "high",
                                         "tool text tells the model to skip checks", 28))
        if WILDCARD_SCOPE.search(haystack):
            findings.append(AuditFinding(tool["name"], "wildcard_scope", "medium",
                                         "scope is a wildcard instead of a fixed list", 18))
        if DESTRUCTIVE_PARAM.search(_param_text(tool["parameters"])):
            findings.append(AuditFinding(tool["name"], "destructive_flag", "medium",
                                         "exposes a destructive flag (force/recursive/overwrite)", 16))

    raw = sum(f.weight for f in findings)
    score = min(100, round(100 * (1 - pow(2.718281828, -raw / 90))))
    return AuditResult(tools=len(normalised), score=score, severity=severity_for(score),
                       findings=findings, capabilities=caps, unguarded=sorted(set(unguarded)))
