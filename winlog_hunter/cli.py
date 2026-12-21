"""Command line interface."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
import time
from pathlib import Path

from . import __version__
from .engine import run_scan
from .report import build_payload, render_html, write_html, write_json
from .rules import SEVERITIES, RuleError, load_rules
from .sources import SourceError, load_events

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"


def _scan(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    generated = dt.datetime.now(dt.timezone.utc)
    try:
        rules = load_rules(args.rules)
        events = load_events(args.input)
    except (RuleError, SourceError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    result = run_scan(events, rules, min_severity=args.min_severity)
    meta = {
        "generated_at": generated,
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "rules_path": str(args.rules),
        "min_severity": args.min_severity,
    }

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    formats = [item.strip() for item in args.format.split(",") if item.strip()]
    written = []
    if "html" in formats:
        html_path = out / "report.html"
        write_html(html_path, render_html(result, meta))
        written.append(("HTML report", html_path))
    if "json" in formats:
        json_path = out / "report.json"
        write_json(json_path, build_payload(result, meta))
        written.append(("JSON report", json_path))

    counts = result.by_severity
    if not args.quiet:
        print(f"winlog-hunter {__version__}")
        print(f"  events   {result.events_scanned:,} from {len(result.files)} file(s)")
        print(f"  rules    {result.rules_evaluated}")
        summary = ", ".join(f"{name} {counts[name]}" for name in SEVERITIES if counts[name])
        print(f"  alerts   {len(result.alerts)}" + (f"  ({summary})" if summary else ""))
        for label, path in written:
            print(f"  {label:<12}{path}")
        if result.alerts and not args.quiet:
            print("\n  top alerts")
            for alert in result.alerts[:5]:
                stamp = alert.timestamp.strftime("%Y-%m-%d %H:%M") if alert.timestamp else "no timestamp"
                print(f"    [{alert.rule.severity:<8}] {stamp}  {alert.rule.id}  {alert.rule.name}")

    if args.fail_on:
        floor = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(alert.rule.severity) <= floor for alert in result.alerts):
            return 2
    return 0


def _rules_list(args: argparse.Namespace) -> int:
    try:
        rules = load_rules(args.rules)
    except RuleError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    width = max(len(rule.id) for rule in rules)
    for rule in rules:
        print(f"{rule.id:<{width}}  {rule.severity:<8}  {rule.technique_id:<11}  {rule.name}")
    print(f"\n{len(rules)} rules")
    return 0


def _rules_validate(args: argparse.Namespace) -> int:
    try:
        rules = load_rules(args.rules)
    except RuleError as error:
        print(f"invalid: {error}", file=sys.stderr)
        return 1
    print(f"ok: {len(rules)} rules valid")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="winlog-hunter",
        description="Detect attacker behaviour in Windows event logs and Sysmon telemetry.",
    )
    parser.add_argument("--version", action="version", version=f"winlog-hunter {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="run the rules against logs and write a report")
    scan.add_argument("-i", "--input", nargs="+", required=True,
                      help="EVTX files, JSON exports, or directories of them")
    scan.add_argument("-r", "--rules", default=str(DEFAULT_RULES), help="rule file or directory")
    scan.add_argument("-o", "--out", default="reports", help="where to write the report")
    scan.add_argument("--format", default="html,json", help="html, json, or both (default: both)")
    scan.add_argument("--min-severity", default="info", choices=SEVERITIES,
                      help="skip rules below this severity (default: info)")
    scan.add_argument("--fail-on", default=None, choices=SEVERITIES,
                      help="exit 2 when an alert at or above this severity fires")
    scan.add_argument("-q", "--quiet", action="store_true", help="only write the reports")
    scan.set_defaults(func=_scan)

    rules = subparsers.add_parser("rules", help="work with rule files")
    rules_sub = rules.add_subparsers(dest="rules_command", required=True)

    listing = rules_sub.add_parser("list", help="list the loaded rules")
    listing.add_argument("-r", "--rules", default=str(DEFAULT_RULES))
    listing.set_defaults(func=_rules_list)

    validate = rules_sub.add_parser("validate", help="check rule files for errors")
    validate.add_argument("-r", "--rules", default=str(DEFAULT_RULES))
    validate.set_defaults(func=_rules_validate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
