"""Text, JSON and SARIF 2.1.0 output."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from . import __version__
from .engine import Finding, Project
from .rules import RULES

_C = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
      "dim": "\033[2m", "bold": "\033[1m", "reset": "\033[0m"}


def _snippet(file: str, line: int) -> str:
    try:
        return Path(file).read_text(encoding="utf-8", errors="replace").splitlines()[line - 1].strip()
    except (OSError, IndexError):
        return ""


def render_text(project: Project, findings: list[Finding], color: bool | None = None) -> str:
    if color is None:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ

    def c(k: str, s: str) -> str:
        return f"{_C[k]}{s}{_C['reset']}" if color else s

    out: list[str] = []
    for f in findings:
        m = f.meta
        out.append(f"{c(m.severity, m.severity.upper())} {c('bold', m.name)} "
                   f"(CWE-{m.cwe}, {f.rule})  {f.file}:{f.line}:{f.col + 1}")
        snippet = _snippet(f.file, f.line)
        if snippet:
            out.append(f"    {snippet}")
        for i, step in enumerate(f.trace):
            arrow = "└─" if i == len(f.trace) - 1 else "├─"
            out.append(c("dim", f"    {arrow} {step.file}:{step.line}  {step.note}"))
        out.append(c("dim", f"    fix: {m.remediation}"))
        out.append("")
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.meta.severity] = counts.get(f.meta.severity, 0) + 1
    files = len(project.modules)
    if findings:
        summary = ", ".join(f"{n} {s}" for s, n in counts.items())
        out.append(f"{len(findings)} finding(s) in {files} file(s): {summary}")
    else:
        out.append(f"No tainted flows found in {files} file(s).")
    out += [c("dim", f"error: {e}") for e in project.errors]
    return "\n".join(out) + "\n"


def render_json(project: Project, findings: list[Finding]) -> str:
    return json.dumps({
        "tool": "taintflow",
        "version": __version__,
        "files_scanned": len(project.modules),
        "findings": [f.to_dict() for f in findings],
        "errors": project.errors,
    }, indent=2) + "\n"


_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SCORE = {"critical": "9.8", "high": "8.0", "medium": "5.5", "low": "3.0"}


def render_sarif(project: Project, findings: list[Finding], root: str = ".") -> str:
    base = Path(root).resolve()

    def uri(p: str) -> str:
        path = Path(p).resolve()
        try:
            return path.relative_to(base).as_posix()
        except ValueError:
            return path.as_posix()

    def loc(file: str, line: int, col: int = 0, msg: str | None = None) -> dict:
        d: dict = {"physicalLocation": {"artifactLocation": {"uri": uri(file)},
                                        "region": {"startLine": line, "startColumn": col + 1}}}
        if msg:
            d["message"] = {"text": msg}
        return d

    rules = [{
        "id": r.id,
        "name": r.name.title().replace(" ", ""),
        "shortDescription": {"text": r.name},
        "help": {"text": r.remediation},
        "defaultConfiguration": {"level": _LEVEL[r.severity]},
        "properties": {"tags": ["security", f"external/cwe/cwe-{r.cwe}"],
                       "security-severity": _SCORE[r.severity]},
    } for r in RULES.values()]

    results = [{
        "ruleId": f.rule,
        "level": _LEVEL[f.meta.severity],
        "message": {"text": f"{f.meta.name}: {f.source.desc} reaches {f.sink}()"},
        "locations": [loc(f.file, f.line, f.col)],
        "codeFlows": [{"threadFlows": [{"locations": [
            {"location": loc(s.file, s.line, msg=s.note)} for s in f.trace
        ]}]}],
        "partialFingerprints": {"taintflow/v1": f"{f.rule}:{uri(f.file)}:{f.sink}:{f.source.desc}"},
    } for f in findings]

    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "taintflow", "version": __version__,
                                "informationUri": "https://github.com/ErenYeager1836/taintflow",
                                "rules": rules}},
            "results": results,
        }],
    }, indent=2) + "\n"
