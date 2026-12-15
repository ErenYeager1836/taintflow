"""Command-line interface."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .engine import scan
from .report import render_json, render_sarif, render_text
from .rules import RULES

SEVERITIES = ["low", "medium", "high", "critical"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="taintflow",
        description="Interprocedural taint analysis for Python: find injection vulnerabilities.",
    )
    p.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write the report to a file")
    p.add_argument("--severity", choices=SEVERITIES, default="low",
                   help="only report findings at or above this severity")
    p.add_argument("--rule", action="append", choices=sorted(RULES), metavar="RULE",
                   help="only run these rules (repeatable)")
    p.add_argument("--exclude", action="append", default=[], metavar="DIR",
                   help="directory name to skip (repeatable)")
    p.add_argument("--local-sources", action="store_true",
                   help="also treat sys.argv, stdin and input() as attacker-controlled")
    p.add_argument("--exit-zero", action="store_true", help="exit 0 even when findings exist")
    p.add_argument("--list-rules", action="store_true", help="print the rule catalog and exit")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"taintflow {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_rules:
        for r in RULES.values():
            print(f"{r.id:24} CWE-{r.cwe:<5} {r.severity:9} {r.name}")
        return 0

    project = scan(args.paths, args.exclude, args.local_sources)
    threshold = SEVERITIES.index(args.severity)
    findings = [f for f in project.results
                if SEVERITIES.index(f.meta.severity) >= threshold
                and (not args.rule or f.rule in args.rule)]

    if args.format == "json":
        out = render_json(project, findings)
    elif args.format == "sarif":
        out = render_sarif(project, findings)
    else:
        out = render_text(project, findings,
                          color=False if (args.no_color or args.output) else None)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)

    if not project.modules and project.errors:
        return 2
    return 0 if (args.exit_zero or not findings) else 1


if __name__ == "__main__":
    raise SystemExit(main())
