"""Text and JSON rendering for zonelint."""

from __future__ import annotations

import json
from typing import List, Sequence

from .checks import Finding, SEVERITY_TAG, count_by_severity


def render_text(findings: Sequence[Finding], origin: str) -> str:
    lines: List[str] = []
    if not findings:
        return f"zonelint: no findings in {origin}"
    for finding in findings:
        tag = SEVERITY_TAG.get(finding.severity, finding.severity.upper())
        location = f"line {finding.line}" if finding.line else "zone"
        owner = f"  {finding.owner}" if finding.owner else ""
        lines.append(f"  {tag:<4} {location:<9} {finding.check}{owner}")
        lines.append(f"       {finding.message}")
    counts = count_by_severity(findings)
    lines.append("")
    lines.append(
        f"summary: {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low in {origin}"
    )
    return "\n".join(lines)


def render_json(findings: Sequence[Finding], origin: str, records: int) -> str:
    counts = count_by_severity(findings)
    payload = {
        "origin": origin,
        "records": records,
        "summary": counts,
        "findings": [f.as_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)
