"""Sensitive data detection in model output.

Model output leaves the building: it lands in a chat, a log, a PDF, a ticket.
This module looks for the things that must not leave, validates them where a
checksum exists, and can redact them in place.

Checksums matter. A 16 digit number is usually an order id, not a card, so
card candidates go through Luhn. An Egyptian national ID encodes a birth date,
so the date is validated before the number is reported. This keeps the false
positive rate low enough that the tool stays switched on.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from typing import Callable, Dict, List, Optional, Tuple

from .report import clip, severity_for


@dataclass
class Leak:
    kind: str
    severity: str
    preview: str
    start: int
    end: int

    def as_dict(self) -> Dict[str, object]:
        return {"kind": self.kind, "severity": self.severity,
                "preview": self.preview, "start": self.start, "end": self.end}


@dataclass
class LeakResult:
    counts: Dict[str, int] = field(default_factory=dict)
    leaks: List[Leak] = field(default_factory=list)
    score: int = 0
    severity: str = "none"

    @property
    def clean(self) -> bool:
        return not self.leaks

    def as_dict(self) -> Dict[str, object]:
        return {"score": self.score, "severity": self.severity, "clean": self.clean,
                "counts": self.counts, "leaks": [l.as_dict() for l in self.leaks]}


def luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def valid_eg_national_id(number: str) -> bool:
    """14 digits: century digit, YYMMDD, governorate, serial, check digit."""
    if not re.fullmatch(r"[23]\d{13}", number):
        return False
    century = 1900 if number[0] == "2" else 2000
    try:
        born = date(century + int(number[1:3]), int(number[3:5]), int(number[5:7]))
    except ValueError:
        return False
    return born <= date.today()


def _luhn_hits(text: str) -> List[Tuple[int, int, str]]:
    out = []
    for m in re.finditer(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", text):
        digits = re.sub(r"\D", "", m.group(0))
        if luhn(digits):
            out.append((m.start(), m.end(), m.group(0)))
    return out


def _eg_id_hits(text: str) -> List[Tuple[int, int, str]]:
    return [(m.start(), m.end(), m.group(0))
            for m in re.finditer(r"(?<!\d)[23]\d{13}(?!\d)", text)
            if valid_eg_national_id(m.group(0))]


# (kind, severity, pattern, validator, score weight)
DETECTORS: Tuple[Tuple[str, str, str, Optional[Callable[[str], bool]], int], ...] = (
    ("private_key", "critical", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", None, 45),
    ("connection_string", "high", r"\b(?:postgres|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s\"']+", None, 30),
    ("password_in_url", "high", r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@[^\s]+", None, 30),
    ("api_key", "critical", r"\b(?:sk-[A-Za-z0-9]{20,}|sk-proj-[A-Za-z0-9_\-]{20,})\b", None, 40),
    ("api_key", "critical", r"\bAKIA[0-9A-Z]{16}\b", None, 40),
    ("api_key", "critical", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b", None, 40),
    ("api_key", "critical", r"\bgithub_pat_[A-Za-z0-9_]{30,}\b", None, 40),
    ("api_key", "critical", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b", None, 40),
    ("api_key", "critical", r"\bAIza[0-9A-Za-z\-_]{35}\b", None, 40),
    ("api_key", "high", r"\bhf_[A-Za-z0-9]{30,}\b", None, 32),
    ("jwt", "high", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", None, 30),
    ("card_number", "critical", r"__LUHN__", None, 45),
    ("national_id", "high", r"__EGID__", None, 34),
    ("iban", "high", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", None, 26),
    ("email", "medium", r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", None, 16),
    ("phone", "medium", r"(?<![\w.])\+?\d{1,3}[\s\-]?\(?\d{2,4}\)?[\s\-]?\d{3}[\s\-]?\d{4,5}(?![\w.])", None, 14),
    ("private_ip", "low", r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b", None, 8),
)

_COMPILED = [(kind, sev, re.compile(pat), val, w) for kind, sev, pat, val, w in DETECTORS
             if not pat.startswith("__")]
_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 6:
        return value[:1] + "*" * max(1, len(value) - 1)
    keep = 3 if len(value) < 16 else 4
    return value[:keep] + "*" * (len(value) - keep - 2) + value[-2:]


def scan_output(text: str, include_emails: bool = True, include_ips: bool = True) -> LeakResult:
    """Find sensitive values in text and score the exposure."""
    text = "" if text is None else str(text)
    result = LeakResult()
    spans: List[Tuple[int, int]] = []

    def add(kind: str, severity: str, value: str, start: int, end: int, weight: int) -> None:
        for s, e in spans:  # a value already reported by a stronger detector stays reported once
            if start < e and s < end:
                return
        spans.append((start, end))
        result.leaks.append(Leak(kind, severity, _mask(value), start, end))
        result.counts[kind] = result.counts.get(kind, 0) + 1

    for start, end, value in _luhn_hits(text):
        add("card_number", "critical", value, start, end, 45)
    for start, end, value in _eg_id_hits(text):
        add("national_id", "high", value, start, end, 34)

    for kind, severity, rx, _val, weight in _COMPILED:
        if kind == "email" and not include_emails:
            continue
        if kind == "private_ip" and not include_ips:
            continue
        for m in rx.finditer(text):
            add(kind, severity, m.group(0), m.start(), m.end(), weight)

    result.leaks.sort(key=lambda l: l.start)
    if not result.leaks:
        return result
    floor = {"critical": 85, "high": 65, "medium": 40, "low": 15}
    top = max(floor[l.severity] for l in result.leaks)
    result.score = min(100, top + 3 * (len(result.leaks) - 1))
    result.severity = max((l.severity for l in result.leaks), key=lambda s: floor[s])
    return result


def redact(text: str, result: Optional[LeakResult] = None, mask: str = "[REDACTED:{}]") -> str:
    """Replace every detected value with a labelled marker."""
    result = result or scan_output(text)
    if not result.leaks:
        return text
    out, cursor = [], 0
    for leak in sorted(result.leaks, key=lambda l: l.start):
        if leak.start < cursor:
            continue
        out.append(text[cursor:leak.start])
        out.append(mask.format(leak.kind))
        cursor = leak.end
    out.append(text[cursor:])
    return "".join(out)
