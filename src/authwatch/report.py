"""Text and JSON output. The JSON is the contract; the text is for humans."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .models import Finding, Severity


def build_payload(*, log_path: str, findings: list[Finding], events: int, skipped: int,
                  window_start: datetime | None, window_end: datetime | None,
                  reference_year: int) -> dict:
    return {
        "tool": "authwatch",
        "log": log_path,
        "reference_year": reference_year,
        "events_parsed": events,
        "lines_skipped": skipped,
        "first_event": window_start.isoformat(sep=" ") if window_start else None,
        "last_event": window_end.isoformat(sep=" ") if window_end else None,
        "summary": {
            "findings": len(findings),
            "high": sum(1 for finding in findings if finding.severity is Severity.HIGH),
            "medium": sum(1 for finding in findings if finding.severity is Severity.MEDIUM),
            "low": sum(1 for finding in findings if finding.severity is Severity.LOW),
        },
        "findings": [finding.to_dict() for finding in findings],
    }


def render_text(payload: dict) -> str:
    lines = [
        f"authwatch - {payload['log']}",
        f"events parsed: {payload['events_parsed']}   lines skipped: {payload['lines_skipped']}",
        f"window: {payload['first_event']} -> {payload['last_event']}",
        "",
    ]

    if not payload["findings"]:
        lines.append("no findings.")
        return "\n".join(lines)

    summary = payload["summary"]
    lines.append(f"{summary['findings']} finding(s): {summary['high']} high, {summary['medium']} medium, {summary['low']} low")
    lines.append("")

    for finding in payload["findings"]:
        lines.append(f"[{finding['severity'].upper()}] {finding['rule']} - {finding['subject']}")
        lines.append(f"  {finding['title']}")
        lines.append(f"  {finding['first_seen']} -> {finding['last_seen']}  (count {finding['count']})")
        for evidence in finding["evidence"][:2]:
            lines.append(f"    | {evidence}")
        lines.append(f"  advice: {finding['advice']}")
        lines.append("")

    return "\n".join(lines)


def write_json(payload: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def worst_severity(findings: list[Finding]) -> Severity | None:
    if not findings:
        return None
    return max(finding.severity for finding in findings)
