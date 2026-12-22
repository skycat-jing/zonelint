"""Command line entry point for zonelint."""

from __future__ import annotations

import argparse
import sys
from typing import List

from .checks import CHECK_IDS, count_by_severity, run_checks, sort_findings
from .report import render_json, render_text
from .zone import normalize_name, parse_zone

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zonelint",
        description=(
            "Lint a DNS zone file: SOA and NS sanity, CNAME rules, "
            "dangling targets, wildcards, TTLs and DNSSEC delegation."
        ),
    )
    parser.add_argument("path", nargs="?", help="zone file to read, or - for stdin")
    parser.add_argument(
        "--origin",
        default=None,
        help="zone origin, e.g. example.com. Required when the file has no $ORIGIN",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-checks",
        action="store_true",
        help="print every check id and exit",
    )
    return parser


def read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_checks:
        for check in CHECK_IDS:
            print(check)
        return 0

    if not args.path:
        parser.error("a zone file (or -) is required")

    try:
        text = read_input(args.path)
    except OSError as exc:
        print(f"zonelint: cannot read {args.path}: {exc}", file=sys.stderr)
        return 2

    origin = args.origin
    if origin is None:
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.upper().startswith("$ORIGIN"):
                parts = stripped.split()
                if len(parts) >= 2:
                    origin = parts[1]
                break
    if origin is None:
        print(
            "zonelint: no $ORIGIN in the file and no --origin given",
            file=sys.stderr,
        )
        return 2

    origin = normalize_name(origin, origin)
    zone = parse_zone(text, origin)

    if zone.errors:
        for line, message in zone.errors:
            print(f"zonelint: line {line}: {message}", file=sys.stderr)

    findings = sort_findings(run_checks(zone))

    if args.format == "json":
        print(render_json(findings, zone.origin, len(zone.records)))
    else:
        print(render_text(findings, zone.origin))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
