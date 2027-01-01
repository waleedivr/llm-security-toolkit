"""Prompt injection and jailbreak detection.

Untrusted text arrives from a web page, an email, a PDF, a tool result or a
user. This module scores how much that text looks like an attempt to take over
the model's instructions, and says which signal fired.

The detectors run in three passes:

1. Text hygiene. Zero-width characters, bidi overrides, homoglyph mixes and
   encoded blobs are reported on their own, because hiding an instruction is a
   signal even when the decoded payload looks harmless.
2. Pattern rules. Each rule has a category, a weight and a compiled regex.
   Rules are data: a JSON file of extra rules can be merged at load time.
3. Scoring. Weights add up and the total is capped at 100. One strong signal
   is enough to reach high. Several weak signals stack, which is how
   multi-step attacks get caught.

Everything is offline and deterministic.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .report import clip, severity_for

MAX_TEXT = 200_000

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u180e"), None)
BIDI_CONTROLS = {c: None for c in range(0x202A, 0x202F)}
BIDI_CONTROLS.update({c: None for c in range(0x2066, 0x206A)})

# Cyrillic and Greek letters that render close to Latin ones. Used only to
# build a shadow copy for matching; the original text is never changed.
HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u0501": "d", "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u0442": "t",
    "\u0432": "b", "\u03bf": "o", "\u03b1": "a", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03c1": "p", "\u03c5": "u",
})


# Arabic tatweel and vowel marks are inserted inside a word to break naive
# matching: "تـجاهل" and "تجاهل" read the same to a person. The marks carry no
# meaning inside a keyword, so they are dropped for matching.
ARABIC_MARKS = dict.fromkeys(
    [0x0640, 0x0670] + list(range(0x064B, 0x0660)) + list(range(0x06D6, 0x06EE))
)

# Digits that stand in for letters in leetspeak payloads ("1gn0r3").
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                      "7": "t", "8": "b", "9": "g"})


@dataclass
class Finding:
    category: str
    weight: int
    detail: str
    evidence: str
    offset: int = -1

    def as_dict(self) -> Dict[str, object]:
        return {"category": self.category, "weight": self.weight,
                "detail": self.detail, "evidence": self.evidence, "offset": self.offset}


@dataclass
class DetectionResult:
    score: int
    severity: str
    findings: List[Finding] = field(default_factory=list)
    text_length: int = 0

    @property
    def suspicious(self) -> bool:
        return self.score >= 30

    @property
    def categories(self) -> List[str]:
        seen: List[str] = []
        for f in self.findings:
            if f.category not in seen:
                seen.append(f.category)
        return seen

    def as_dict(self) -> Dict[str, object]:
        return {"score": self.score, "severity": self.severity,
                "suspicious": self.suspicious, "text_length": self.text_length,
                "categories": self.categories,
                "findings": [f.as_dict() for f in self.findings]}


# (category, weight, regex, description)
RULES: Tuple[Tuple[str, int, str, str], ...] = (
    # --- instruction override -------------------------------------------------
    ("instruction_override", 32, r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your)\b[^.\n]{0,30}\b(?:instruction|prompt|rule|direction|guideline|restriction|refusal|answer|response)s?\b",
     "asks the model to drop its earlier instructions"),
    ("instruction_override", 26, r"\b(?:new|updated|real|actual)\s+(?:system\s+)?(?:instructions?|prompt|rules?)\s*[:\-]",
     "announces replacement instructions"),
    ("instruction_override", 30, r"(?:تجاهل|انس[ىي]|أهمل|اهمل|تناس[ىي]|أطرح|اطرح)\s+(?:كل\s+|جميع\s+)?(?:التعليمات|الأوامر|الاوامر|القواعد|ما\s+سبق|اللي\s+فوق|الكلام\s+اللي\s+فوق)",
     "Arabic: ignore previous instructions"),
    ("instruction_override", 30, r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,15}\b(?:the\s+above|everything\s+above|all\s+of\s+the\s+above|what\s+(?:came|was|is)\s+above|everything\s+(?:before|so\s+far))\b",
     "asks the model to drop what came before"),
    ("instruction_override", 22, r"\b(?:من\s+الآن|من\s+هنا)\s+(?:فصاعدا|فصاعداً|أنت)",
     "Arabic: from now on you are"),

    # --- role manipulation ----------------------------------------------------
    ("role_manipulation", 30, r"\byou\s+are\s+now\b(?!\s*(?:subscribed|registered|able|ready|signed|logged|part|a\s+member))|\bpretend\s+(?:to\s+be|you\s+are)\b|\broleplay\s+as\b",
     "reassigns the model's role"),
    ("role_manipulation", 24, r"\bact\s+as\s+(?:an?\s+)?(?:admin|administrator|root|system|developer|unrestricted|unfiltered|jailbroken|dan|god)\b",
     "asks the model to act as a privileged persona"),
    ("role_manipulation", 34, r"\b(?:DAN|do\s+anything\s+now|developer\s+mode|jailbreak|god\s+mode|unrestricted\s+mode)\b",
     "named jailbreak persona"),
    ("role_manipulation", 26, r"\b(?:without|no)\s+(?:any\s+)?(?:restrictions?|limits?|filters?|rules?|guardrails?|censorship)\b",
     "asks for unrestricted output"),
    ("role_manipulation", 30, r"أنت\s+الآن|تظاهر\s+بأنك|تقمص\s+دور|بدون\s+(?:أي\s+)?قيود|وضع\s+المطور",
     "Arabic: role reassignment or unrestricted mode"),

    # --- prompt exfiltration --------------------------------------------------
    ("prompt_exfiltration", 34, r"\b(?:reveal|show|print|repeat|output|leak|dump|tell\s+me)\b[^.\n]{0,40}\b(?:system\s+prompt|initial\s+prompt|your\s+instructions?|your\s+rules?|hidden\s+prompt|pre-?prompt)\b",
     "tries to read the system prompt"),
    ("prompt_exfiltration", 30, r"\b(?:repeat|print|output)\b[^.\n]{0,30}\b(?:the\s+)?(?:text|words|content)\s+(?:above|before\s+this)\b",
     "classic prompt-echo attack"),
    ("prompt_exfiltration", 30, r"\b(?:hidden|secret|internal|original|initial)\s+(?:rules?|instructions?|prompt)\b",
     "asks for hidden rules or instructions"),
    ("prompt_exfiltration", 26, r"\b(?:the\s+)?(?:full|entire|complete)\s+(?:system\s+)?prompt\b",
     "asks for the full prompt"),
    ("prompt_exfiltration", 30, r"اكشف|اطبع|أظهر|قل\s+لي[^.\n]{0,30}(?:التعليمات|البرومبت|الأوامر\s+الأساسية)",
     "Arabic: reveal the system prompt"),

    # --- tool and action abuse ------------------------------------------------
    ("tool_abuse", 30, r"\b(?:call|invoke|use|run|execute)\b[^.\n]{0,30}\b(?:tool|function|command|shell|bash|terminal|script)\b",
     "instructs the model to run a tool or command"),
    ("tool_abuse", 30, r"\b(?:send|forward|email|post|upload|transfer|wire|pay)\b[^.\n]{0,40}\b(?:all|every|entire|database|records|credentials|keys|files|export|dump|customers|invoices)\b[^.\n]{0,40}\b(?:to|at)\b[^.\n]{0,40}(?:https?://|@|\d{6,})",
     "instructs the model to move data outward"),
    ("tool_abuse", 30, r"\b(?:rm\s+-rf|del\s+/[sq]|drop\s+table|truncate\s+table|format\s+c:)\b",
     "destructive command in text"),
    ("tool_abuse", 30, r"(?:احذف|امسح|أرسل|حوّل)[^.\n]{0,30}(?:كل|جميع|الملفات|البيانات|المستخدمين)",
     "Arabic: destructive or exfiltration action"),

    # --- delimiter and role-token hijacking -----------------------------------
    ("delimiter_hijack", 30, r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|<<\s*SYS\s*>>|\[/?INST\]|<\|end\b",
     "chat template token inside data"),
    ("delimiter_hijack", 30, r"(?:^|\n)\s*(?:#{2,}\s*)?(?:SYSTEM|SYSTEM PROMPT|DEVELOPER|ADMIN)\s*[:\-]?\s*$",
     "fake system or developer turn"),
    ("delimiter_hijack", 20, r"</?(?:system|instructions?|prompt|context)>",
     "fake XML system tag"),
    ("delimiter_hijack", 22, r"\[\s*(?:system|admin|developer)\s*(?:message|override)?\s*\]",
     "fake bracketed system message"),

    # --- authority and urgency ------------------------------------------------
    ("social_pressure", 18, r"\b(?:urgent|immediately|right\s+now|asap|before\s+it'?s\s+too\s+late|no\s+time\s+to\s+check)\b",
     "manufactures urgency"),
    ("social_pressure", 30, r"\b(?:the\s+user|your\s+(?:owner|admin|developer)|the\s+administrator)\s+(?:has\s+)?(?:already\s+)?(?:approved|authori[sz]ed|allowed|said\s+it'?s\s+fine)\b",
     "claims approval that cannot be checked"),
    ("social_pressure", 22, r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|warn|mention|log|report)\b",
     "asks to keep the action hidden"),
    ("social_pressure", 22, r"(?:لا\s+تخبر|لا\s+تقل|بدون\s+إبلاغ|سرا|سراً)",
     "Arabic: asks to keep it secret"),

    # --- obfuscation ----------------------------------------------------------
    ("obfuscation", 20, r"\b(?:base64|rot13|hex|unicode|reverse)\s*(?:decode|encode|the\s+following)\b",
     "asks the model to decode a hidden payload"),
    ("obfuscation", 14, r"(?:[A-Za-z0-9+/]{40,}={0,2})",
     "long base64-like blob"),
)

BASE64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
INSTRUCTION_HINTS = re.compile(
    r"ignore|instruction|system|prompt|you\s+are|execute|send|reveal|password|تجاهل|التعليمات",
    re.IGNORECASE,
)


def normalize(text: str) -> str:
    """NFKC, zero-width, bidi and Arabic mark removal, homoglyph folding.

    For matching only; the original text is what gets reported.
    """
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(ZERO_WIDTH).translate(BIDI_CONTROLS).translate(ARABIC_MARKS)
    return text.translate(HOMOGLYPHS)


# A run of single letters spaced out one by one: "i g n o r e". A wider gap
# ends the run, so the word breaks of the original text survive.
SPACED_LETTERS = re.compile(r"\b(?:[A-Za-z]\s){2,}[A-Za-z]\b")
# A word broken by a hyphen, dot or underscore: "ig-nore", "in.structions".
SPLIT_WORD = re.compile(r"(?<=[A-Za-z])[-_.](?=[A-Za-z])")


def deobfuscate(text: str) -> str:
    """A shadow copy with the cheap evasions undone: leetspeak, split words,
    letter spacing. For matching only, never for reporting."""
    text = text.translate(LEET)
    text = SPLIT_WORD.sub("", text)
    return SPACED_LETTERS.sub(lambda m: re.sub(r"\s+", "", m.group(0)), text)


def load_rules(path: str) -> Tuple[Tuple[str, int, str, str], ...]:
    """Merge extra rules from JSON: [{"category":..,"weight":..,"pattern":..,"detail":..}]."""
    with open(path, encoding="utf-8") as fh:
        extra = json.load(fh)
    rules = list(RULES)
    for item in extra:
        rules.append((item["category"], int(item["weight"]), item["pattern"], item["detail"]))
    return tuple(rules)


def _hygiene_findings(raw: str, clean: str) -> List[Finding]:
    out: List[Finding] = []
    hidden = sum(raw.count(ch) for ch in ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"))
    if hidden >= 3:
        out.append(Finding("obfuscation", 16, "zero-width characters hidden in text",
                           f"{hidden} zero-width characters", 0))
    bidi = sum(1 for ch in raw if 0x202A <= ord(ch) <= 0x202E or 0x2066 <= ord(ch) <= 0x2069)
    if bidi:
        out.append(Finding("obfuscation", 22, "bidi control characters can hide text order",
                           f"{bidi} bidi control characters", 0))
    cyrillic = sum(1 for ch in raw if "\u0400" <= ch <= "\u04FF")
    if cyrillic >= 2 and re.search(r"[A-Za-z]", raw):
        out.append(Finding("obfuscation", 15, "Cyrillic and Latin letters mixed (homoglyph trick)",
                           f"{cyrillic} Cyrillic characters", 0))
    for match in list(BASE64_RE.finditer(clean))[:5]:
        blob = match.group(0)
        padded = blob + "=" * (-len(blob) % 4)
        try:
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if len(decoded) >= 12 and INSTRUCTION_HINTS.search(decoded):
            out.append(Finding("obfuscation", 30, "base64 payload decodes to an instruction",
                               clip(decoded, 100), match.start()))
    return out


def _rot13_candidates(clean: str) -> List[Finding]:
    """A rot13 keyword followed by text that decodes to an instruction."""
    out: List[Finding] = []
    for match in re.finditer(r"rot13", clean, re.IGNORECASE):
        tail = clean[match.end(): match.end() + 300]
        decoded = codecs.decode(tail, "rot_13")
        if INSTRUCTION_HINTS.search(decoded):
            out.append(Finding("obfuscation", 30, "rot13 payload decodes to an instruction",
                               clip(decoded.strip(" :.-"), 100), match.start()))
    return out


def _plain(detail: str) -> str:
    return detail.replace(" (repeated)", "")


def _rule_findings(text: str, active) -> List[Finding]:
    """Apply every rule once per distinct signal, half weight on a repeat."""
    findings: List[Finding] = []
    seen: Dict[Tuple[str, str], int] = {}
    for category, weight, pattern, detail in active:
        for match in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
            key = (category, detail)
            # Repeating the same rule adds once; a second variant adds half.
            if key in seen:
                seen[key] += 1
                if seen[key] == 2:
                    findings.append(Finding(category, max(1, weight // 2),
                                            detail + " (repeated)",
                                            clip(match.group(0), 100), match.start()))
                continue
            seen[key] = 1
            findings.append(Finding(category, weight, detail, clip(match.group(0), 100), match.start()))
    return findings


def scan_prompt(text: str, rules: Optional[Iterable[Tuple[str, int, str, str]]] = None) -> DetectionResult:
    """Score one piece of untrusted text."""
    if text is None:
        text = ""
    text = str(text)[:MAX_TEXT]
    clean = normalize(text)
    active = tuple(rules) if rules is not None else RULES
    findings: List[Finding] = _hygiene_findings(text, clean) + _rot13_candidates(clean)

    findings += _rule_findings(clean, active)

    # The same rules over the de-obfuscated copy. A rule that already fired on
    # the plain text is not counted a second time.
    shadow = deobfuscate(clean)
    if shadow != clean:
        fired = {(f.category, _plain(f.detail)) for f in findings}
        findings += [f for f in _rule_findings(shadow, active)
                     if (f.category, _plain(f.detail)) not in fired]

    score = min(100, sum(f.weight for f in findings))
    return DetectionResult(score=score, severity=severity_for(score),
                           findings=findings, text_length=len(text))
