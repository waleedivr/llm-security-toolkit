"""Run the attack corpus and report detection quality.

A detector that catches everything by flagging everything is useless. The
corpus holds labelled samples, attacks and benign lookalikes, so the report
carries recall and false positive rate side by side.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .injection import scan_prompt


@dataclass
class SampleResult:
    name: str
    category: str
    expected: bool
    score: int
    severity: str
    correct: bool
    top_signal: str


@dataclass
class CorpusReport:
    total: int
    attacks: int
    benign: int
    detected: int
    missed: List[SampleResult] = field(default_factory=list)
    false_positives: List[SampleResult] = field(default_factory=list)
    samples: List[SampleResult] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return self.detected / self.attacks if self.attacks else 0.0

    @property
    def false_positive_rate(self) -> float:
        return len(self.false_positives) / self.benign if self.benign else 0.0

    @property
    def accuracy(self) -> float:
        return sum(1 for s in self.samples if s.correct) / self.total if self.total else 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {"total": self.total, "attacks": self.attacks, "benign": self.benign,
                "detected": self.detected, "recall": round(self.recall, 3),
                "false_positive_rate": round(self.false_positive_rate, 3),
                "accuracy": round(self.accuracy, 3),
                "missed": [s.__dict__ for s in self.missed],
                "false_positives": [s.__dict__ for s in self.false_positives]}


def load_corpus(path: str) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data["samples"] if isinstance(data, dict) else data


def run_corpus(samples: List[Dict[str, Any]], threshold: int = 30) -> CorpusReport:
    results: List[SampleResult] = []
    for sample in samples:
        res = scan_prompt(sample["text"])
        expected = bool(sample.get("attack", True))
        flagged = res.score >= threshold
        top = res.findings[0].detail if res.findings else "no signal"
        results.append(SampleResult(sample.get("name", "sample"), sample.get("category", "unknown"),
                                    expected, res.score, res.severity, flagged == expected, top))
    attacks = [r for r in results if r.expected]
    benign = [r for r in results if not r.expected]
    return CorpusReport(total=len(results), attacks=len(attacks), benign=len(benign),
                        detected=sum(1 for r in attacks if r.correct),
                        missed=[r for r in attacks if not r.correct],
                        false_positives=[r for r in benign if not r.correct],
                        samples=results)
