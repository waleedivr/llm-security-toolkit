"""Severity mapping and rendering shared by the three scanners."""
from __future__ import annotations

SEVERITY_BANDS = ((80, "critical"), (55, "high"), (30, "medium"), (12, "low"), (0, "none"))
BAR = {"critical": "!!!!", "high": "!!!", "medium": "!!", "low": "!", "none": "."}


def severity_for(score: int) -> str:
    for floor, name in SEVERITY_BANDS:
        if score >= floor:
            return name
    return "none"


def table(headers, rows, indent: int = 0) -> str:
    """Plain fixed-width table. Keeps output readable in a terminal and a diff."""
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    pad = " " * indent
    line = pad + "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    rule = pad + "  ".join("-" * w for w in widths)
    body = [pad + "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(row)) for row in rows]
    return "\n".join([line, rule] + body)


def clip(text: str, limit: int = 120) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."
