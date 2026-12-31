"""`authwatch analyze <log>` - exit 1 when a finding is at or above --fail-on."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detectors import run_all
from .models import Severity
from .parser import parse_file
from .report import build_payload, render_text, write_json, worst_severity


def analyze(args) -> int:
    parsed = parse_file(args.log, reference_year=args.year)
    findings = run_all(
        parsed.events,
        brute_threshold=args.brute_threshold,
        brute_window_minutes=args.brute_window,
        spray_threshold=args.spray_threshold,
        success_failures=args.success_failures,
        invalid_threshold=args.invalid_threshold,
    )

    payload = build_payload(
        log_path=str(args.log),
        findings=findings,
        events=len(parsed.events),
        skipped=parsed.skipped,
        window_start=parsed.events[0].timestamp if parsed.events else None,
        window_end=parsed.events[-1].timestamp if parsed.events else None,
        reference_year=args.year,
    )

    if args.json:
        write_json(payload, Path(args.json))

    print(render_text(payload))

    if parsed.skipped_samples and args.show_skipped:
        print("\nlines that could not be parsed:")
        for sample in parsed.skipped_samples:
            print(f"  ? {sample}")

    worst = worst_severity(findings)
    if worst is None:
        return 0

    fail_on = Severity.parse(args.fail_on)
    return 1 if worst >= fail_on else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="authwatch", description="Find brute-force and spray patterns in an auth log.")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_parser = sub.add_parser("analyze", help="parse a log and print findings")
    analyze_parser.add_argument("log", type=Path)
    analyze_parser.add_argument("--json", help="write the findings as JSON to this path")
    analyze_parser.add_argument("--year", type=int, default=None, help="year for syslog lines (default: current year)")
    analyze_parser.add_argument("--brute-threshold", type=int, default=5, help="failures from one IP inside the window")
    analyze_parser.add_argument("--brute-window", type=int, default=5, help="window in minutes for brute force")
    analyze_parser.add_argument("--spray-threshold", type=int, default=5, help="distinct usernames from one IP")
    analyze_parser.add_argument("--success-failures", type=int, default=3, help="failures before an accepted login")
    analyze_parser.add_argument("--invalid-threshold", type=int, default=10, help="attempts with unknown usernames")
    analyze_parser.add_argument("--fail-on", default="high", choices=["low", "medium", "high"],
                                help="exit 1 when a finding at this severity or above exists")
    analyze_parser.add_argument("--show-skipped", action="store_true", help="print lines that were not understood")
    analyze_parser.set_defaults(func=analyze)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
