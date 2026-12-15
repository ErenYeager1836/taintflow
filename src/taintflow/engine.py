"""Interprocedural taint analysis over the Python AST.

The analysis is flow-sensitive within a function (a clean re-assignment kills
taint), path-insensitive across branches (taint from either branch survives),
and interprocedural through *function summaries*:

* which parameters flow to the return value,
* which parameters reach a sink inside the function (transitively),
* whether the function returns attacker-controlled data by itself.

Summaries are computed to a fixpoint across every file in the project, so a
source in one module reaching a sink in a helper in another module is found.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import cache
from pathlib import Path

from .rules import (
    NON_INPUT_PARAM_NAMES,
    NON_INPUT_PARAM_TYPES,
    REQUEST_ATTRS,
    ROUTE_DECORATORS,
    RULES,
    SANITIZERS,
    SINKS,
    SOURCE_ATTRS,
    SOURCE_CALLS,
    Sink,
)

FuncDef = ast.FunctionDef | ast.AsyncFunctionDef


# --------------------------------------------------------------------------- #
# Taint values
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Step:
    file: str
    line: int
    note: str


@dataclass(frozen=True)
class Source:
    desc: str
    step: Step


@dataclass(frozen=True)
class Param:
    index: int


Label = Source | Param


@dataclass(frozen=True)
class Taint:
    labels: frozenset[Label]
    cleared: frozenset[str] = frozenset()  # rule ids neutralised by sanitizers

    def merge(self, other: Taint | None) -> Taint:
        if other is None:
            return self
        return Taint(self.labels | other.labels, self.cleared & other.cleared)

    def clear(self, rules: frozenset[str]) -> Taint | None:
        if "*" in rules:
            return None
        return Taint(self.labels, self.cleared | rules)

    def blocks(self, rule: str) -> bool:
        return rule in self.cleared


def union(values: Iterable[Taint | None]) -> Taint | None:
    out: Taint | None = None
    for v in values:
        if v is not None:
            out = v if out is None else out.merge(v)
    return out


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class SinkHit:
    rule: str
    sink: str
    step: Step
    col: int
    trail: tuple[Step, ...] = ()  # call sites between the parameter and the sink

    @property
    def location(self) -> tuple:
        return (self.rule, self.step, self.col)


@dataclass
class Finding:
    rule: str
    sink: str
    file: str
    line: int
    col: int
    source: Source
    trace: list[Step]

    @property
    def meta(self):
        return RULES[self.rule]

    @property
    def key(self) -> tuple:
        return (self.rule, self.file, self.line, self.col, self.source.step)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "name": self.meta.name,
            "cwe": f"CWE-{self.meta.cwe}",
            "severity": self.meta.severity,
            "file": self.file,
            "line": self.line,
            "column": self.col + 1,
            "sink": self.sink,
            "source": self.source.desc,
            "trace": [{"file": s.file, "line": s.line, "note": s.note} for s in self.trace],
            "remediation": self.meta.remediation,
        }


@dataclass
class Summary:
    name: str
    params: list[str]
    is_method: bool
    returns_params: set[int] = field(default_factory=set)
    returns_source: Taint | None = None
    param_sinks: dict[int, dict[tuple, SinkHit]] = field(default_factory=dict)

    def signature(self) -> tuple:
        return (
            frozenset(self.returns_params),
            self.returns_source,
            frozenset((k, frozenset(v)) for k, v in self.param_sinks.items()),  # keys only
        )


# --------------------------------------------------------------------------- #
# Name resolution
# --------------------------------------------------------------------------- #

def import_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def dotted(node: ast.AST, aliases: dict[str, str]) -> str | None:
    """``sp.run`` -> ``subprocess.run``; ``db.cursor().execute`` -> ``db.cursor().execute``."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = dotted(node.value, aliases)
        return f"{base}.{node.attr}" if base else f"?.{node.attr}"
    if isinstance(node, ast.Call):
        base = dotted(node.func, aliases)
        return f"{base}()" if base else None
    return None


@cache
def sinks_for(name: str) -> tuple[Sink, ...]:
    return tuple(s for s in SINKS if fnmatchcase(name, s.pattern))


@cache
def sanitizer_for(name: str) -> frozenset[str] | None:
    for pattern, rules in SANITIZERS.items():
        if fnmatchcase(name, pattern):
            return rules
    return None


def _is_request_source(name: str) -> bool:
    parts = name.split(".")
    return len(parts) >= 2 and parts[-1] in REQUEST_ATTRS and parts[-2].endswith("request")


def _truthy_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and bool(node.value)


# --------------------------------------------------------------------------- #
# Function-level analysis
# --------------------------------------------------------------------------- #

class FunctionAnalysis:
    def __init__(self, project: Project, file: str, aliases: dict[str, str],
                 func: FuncDef | None, body: list[ast.stmt], summary: Summary | None,
                 report: bool, suppressed: set[int]):
        self.project = project
        self.file = file
        self.aliases = aliases
        self.func = func
        self.body = body
        self.summary = summary
        self.report = report
        self.suppressed = suppressed
        self.env: dict[str, Taint] = {}
        self.returns: Taint | None = None
        self.used: set[str] = set()  # summaries consulted, for the worklist

    # -- entry -------------------------------------------------------------

    def run(self) -> None:
        if self.func is not None:
            self._seed_params(self.func)
        self.block(self.body)
        if self.summary is not None and self.returns is not None:
            for label in self.returns.labels:
                if isinstance(label, Param):
                    self.summary.returns_params.add(label.index)
            sources = frozenset(lb for lb in self.returns.labels if isinstance(lb, Source))
            if sources:
                self.summary.returns_source = Taint(sources, self.returns.cleared)

    def _seed_params(self, func: FuncDef) -> None:
        args = [*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs]
        route = self._is_route(func)
        positional = [*func.args.posonlyargs, *func.args.args]
        defaults: dict[str, ast.AST | None] = dict(zip(
            [a.arg for a in positional][::-1], func.args.defaults[::-1], strict=False))
        defaults |= {a.arg: d for a, d in zip(func.args.kwonlyargs, func.args.kw_defaults,
                                                strict=True)}
        for i, a in enumerate(args):
            labels: set[Label] = {Param(i)}
            if route and self._is_input_param(a, defaults.get(a.arg)):
                step = Step(self.file, func.lineno, f"route parameter '{a.arg}' of {func.name}()")
                labels.add(Source(f"HTTP parameter '{a.arg}'", step))
            self.env[a.arg] = Taint(frozenset(labels))

    def _is_route(self, func: FuncDef) -> bool:
        for dec in func.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            if isinstance(target, ast.Attribute) and target.attr in ROUTE_DECORATORS \
                    and isinstance(dec, ast.Call):
                return True
        return False

    def _is_input_param(self, arg: ast.arg, default: ast.AST | None) -> bool:
        if arg.arg in NON_INPUT_PARAM_NAMES:
            return False
        ann = arg.annotation
        ann_name = ann.id if isinstance(ann, ast.Name) else getattr(ann, "attr", None)
        if ann_name in NON_INPUT_PARAM_TYPES:
            return False
        return not (isinstance(default, ast.Call) and dotted(default.func, self.aliases) in
                    ("Depends", "fastapi.Depends"))

    # -- statements --------------------------------------------------------

    def block(self, stmts: list[ast.stmt]) -> None:
        for st in stmts:
            self.stmt(st)

    def _branch(self, *bodies: list[ast.stmt]) -> None:
        start = dict(self.env)
        merged: dict[str, Taint] = {}
        for body in bodies:
            self.env = dict(start)
            self.block(body)
            for k, v in self.env.items():
                merged[k] = v.merge(merged.get(k))
        # a variable clean on every path is clean; tainted on any path is tainted
        self.env = merged

    def stmt(self, st: ast.stmt) -> None:
        match st:
            case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
                return  # analysed separately
            case ast.Assign(targets=targets, value=value):
                t = self.expr(value)
                for tgt in targets:
                    self.assign(tgt, t)
            case ast.AnnAssign(target=target, value=value) if value is not None:
                self.assign(target, self.expr(value))
            case ast.AugAssign(target=target, value=value):
                self.assign(target, union([self.expr(target), self.expr(value)]))
            case ast.Return(value=value) if value is not None:
                self.returns = union([self.returns, self.expr(value)])
            case ast.Expr(value=value):
                self.expr(value)
            case ast.If(test=test, body=body, orelse=orelse):
                self.expr(test)
                self._branch(body, orelse)
            case ast.For(target=target, iter=it, body=body, orelse=orelse) | \
                    ast.AsyncFor(target=target, iter=it, body=body, orelse=orelse):
                self.assign(target, self.expr(it))
                for _ in range(2):  # propagate loop-carried taint
                    self._branch(body, [])
                self.block(orelse)
            case ast.While(test=test, body=body, orelse=orelse):
                self.expr(test)
                for _ in range(2):
                    self._branch(body, [])
                self.block(orelse)
            case ast.With(items=items, body=body) | ast.AsyncWith(items=items, body=body):
                for item in items:
                    t = self.expr(item.context_expr)
                    if item.optional_vars is not None:
                        self.assign(item.optional_vars, t)
                self.block(body)
            case ast.Try(body=body, handlers=handlers, orelse=orelse, finalbody=final) | \
                    ast.TryStar(body=body, handlers=handlers, orelse=orelse, finalbody=final):
                self._branch(body + orelse, *[h.body for h in handlers])
                self.block(final)
            case ast.Match(subject=subject, cases=cases):
                self.expr(subject)
                self._branch(*[c.body for c in cases], [])
            case _:
                for child in ast.iter_child_nodes(st):
                    if isinstance(child, ast.expr):
                        self.expr(child)

    def assign(self, target: ast.AST, t: Taint | None) -> None:
        if isinstance(target, ast.Name):
            if t is None:
                self.env.pop(target.id, None)
            else:
                self.env[target.id] = t
        elif isinstance(target, ast.Tuple | ast.List):
            for elt in target.elts:
                self.assign(elt.value if isinstance(elt, ast.Starred) else elt, t)
        elif isinstance(target, ast.Attribute):
            key = dotted(target, {})
            if key:
                if t is None:
                    self.env.pop(key, None)
                else:
                    self.env[key] = t
        elif isinstance(target, ast.Subscript):
            # d[k] = tainted taints the whole container; never un-taints it
            base = dotted(target.value, {})
            if base and t is not None:
                self.env[base] = t.merge(self.env.get(base))

    # -- expressions -------------------------------------------------------

    def expr(self, node: ast.AST | None) -> Taint | None:
        if node is None:
            return None
        match node:
            case ast.Name(id=name):
                return self.env.get(name)
            case ast.Attribute():
                return self.attribute(node)
            case ast.Call():
                return self.call(node)
            case ast.Constant() | ast.Lambda():
                return None
            case ast.Subscript(value=value, slice=index):
                self.expr(index)  # ALLOWED[user_key] is not attacker-controlled data
                return self.expr(value)
            case ast.Compare():
                for child in (node.left, *node.comparators):
                    self.expr(child)
                return None  # booleans are not useful attacker data
            case ast.NamedExpr(target=target, value=value):
                t = self.expr(value)
                self.assign(target, t)
                return t
            case ast.ListComp() | ast.SetComp() | ast.GeneratorExp() | ast.DictComp():
                for gen in node.generators:
                    self.assign(gen.target, self.expr(gen.iter))
                parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
                return union(self.expr(p) for p in parts)
            case _:
                return union(self.expr(c) for c in ast.iter_child_nodes(node)
                             if isinstance(c, ast.expr))

    def attribute(self, node: ast.Attribute) -> Taint | None:
        name = dotted(node, self.aliases) or ""
        if _is_request_source(name):
            return self._source(f"request data ({name.split('.', name.count('.') - 1)[-1]})", node)
        if name in SOURCE_ATTRS and self.project.local_sources:
            return self._source(SOURCE_ATTRS[name], node)
        raw = dotted(node, {})
        if raw and raw in self.env:
            return self.env[raw]
        return self.expr(node.value)

    def _source(self, desc: str, node: ast.AST) -> Taint:
        step = Step(self.file, node.lineno, f"source: {desc}")
        return Taint(frozenset({Source(desc, step)}))

    def call(self, node: ast.Call) -> Taint | None:
        name = dotted(node.func, self.aliases) or ""
        arg_taints = [self.expr(a.value if isinstance(a, ast.Starred) else a) for a in node.args]
        kw_taints = {k.arg: self.expr(k.value) for k in node.keywords}
        # evaluating the attribute itself also catches request.get_json() style sources
        receiver = self.attribute(node.func) if isinstance(node.func, ast.Attribute) else None

        for sink in sinks_for(name):
            self.check_sink(sink, name, node, arg_taints, kw_taints)

        if name in SOURCE_CALLS and self.project.local_sources:
            return self._source(SOURCE_CALLS[name], node)

        everything = union([receiver, *arg_taints, *kw_taints.values()])
        rules = sanitizer_for(name)
        if rules is not None:
            return everything.clear(rules) if everything else None

        summary = self.project.lookup(node, self.aliases)
        if summary is not None:
            self.used.add(summary.name)
            return self.apply_summary(summary, node, arg_taints, kw_taints)

        # Unknown call: result depends on receiver and arguments
        # (str methods, str(), "".join(), os.path.join, dict.get, ...).
        return everything

    # -- sinks -------------------------------------------------------------

    def check_sink(self, sink: Sink, name: str, node: ast.Call,
                   args: list[Taint | None], kwargs: dict[str | None, Taint | None]) -> None:
        if sink.requires_kwarg and not any(
                k.arg in sink.requires_kwarg and _truthy_const(k.value) for k in node.keywords):
            return
        for k in node.keywords:
            safe = sink.safe_kwarg.get(k.arg or "")
            if safe and (dotted(k.value, self.aliases) or "").split(".")[-1] in safe:
                return
        tainted = [args[i] for i in sink.args if i < len(args)]
        tainted += [kwargs[k] for k in sink.kwargs if k in kwargs]
        t = union(tainted)
        if t is None or t.blocks(sink.rule):
            return
        hit = SinkHit(sink.rule, name, Step(self.file, node.lineno, f"sink: {name}()"),
                      node.col_offset)
        self.record(hit, t, trail=())

    def record(self, hit: SinkHit, t: Taint, trail: tuple[Step, ...]) -> None:
        for label in t.labels:
            if isinstance(label, Param) and self.summary is not None:
                # one entry per sink location keeps the first (shortest) call trail,
                # so recursion cannot grow trails forever and the fixpoint converges
                bucket = self.summary.param_sinks.setdefault(label.index, {})
                bucket.setdefault(hit.location,
                                  SinkHit(hit.rule, hit.sink, hit.step, hit.col, trail + hit.trail))
            elif isinstance(label, Source) and self.report:
                if hit.step.line in self.project.suppressed.get(hit.step.file, ()):
                    continue
                trace = [label.step, *trail, *hit.trail, hit.step]
                self.project.add(Finding(hit.rule, hit.sink, hit.step.file, hit.step.line,
                                         hit.col, label, trace))

    # -- interprocedural ---------------------------------------------------

    def apply_summary(self, s: Summary, node: ast.Call, args: list[Taint | None],
                      kwargs: dict[str | None, Taint | None]) -> Taint | None:
        offset = 1 if s.is_method and isinstance(node.func, ast.Attribute) else 0
        bound: dict[int, Taint | None] = {i + offset: t for i, t in enumerate(args)}
        for k, t in kwargs.items():
            if k in s.params:
                bound[s.params.index(k)] = t
        if offset and isinstance(node.func, ast.Attribute):
            bound[0] = self.expr(node.func.value)

        call_step = Step(self.file, node.lineno, f"call to {s.name}()")
        # snapshot: a recursive call records into the summary it is reading
        for idx, hits in list(s.param_sinks.items()):
            t = bound.get(idx)
            if t is None:
                continue
            for hit in list(hits.values()):
                if not t.blocks(hit.rule):
                    self.record(hit, t, trail=(call_step,))

        ret = union(bound.get(i) for i in s.returns_params)
        return union([ret, s.returns_source])


# --------------------------------------------------------------------------- #
# Project
# --------------------------------------------------------------------------- #

@dataclass
class Module:
    path: str
    tree: ast.Module
    aliases: dict[str, str]


class Project:
    MAX_ITERATIONS = 25

    def __init__(self, local_sources: bool = False) -> None:
        # Local sources (argv, stdin, input()) are trusted by default, as for a CLI
        # tool they are the operator's own input. Enable them for scripts that
        # run with attacker-supplied arguments (CGI, setuid helpers, CI jobs).
        self.local_sources = local_sources
        self.modules: list[Module] = []
        self.summaries: dict[str, Summary] = {}
        self.suppressed: dict[str, set[int]] = {}
        self.findings: dict[tuple, Finding] = {}
        self.results: list[Finding] = []
        self.errors: list[str] = []

    # -- loading -----------------------------------------------------------

    def add_source(self, path: str, text: str) -> None:
        try:
            tree = ast.parse(text, filename=path)
        except SyntaxError as exc:
            self.errors.append(f"{path}:{exc.lineno}: syntax error: {exc.msg}")
            return
        self.modules.append(Module(path, tree, import_aliases(tree)))
        self.suppressed[path] = {
            i for i, line in enumerate(text.splitlines(), 1)
            if "taintflow: ignore" in line or "nosec" in line
        }

    def add_path(self, root: Path, exclude: Iterable[str] = ()) -> None:
        files = [root] if root.is_file() else sorted(root.rglob("*.py"))
        skip = {".venv", "venv", "node_modules", ".git", "site-packages", "__pycache__", *exclude}
        for f in files:
            if skip.intersection(f.parts):
                continue
            try:
                self.add_source(str(f), f.read_text(encoding="utf-8", errors="replace"))
            except OSError as exc:
                self.errors.append(f"{f}: {exc}")

    # -- analysis ----------------------------------------------------------

    def functions(self) -> Iterator[tuple[Module, FuncDef, bool]]:
        for mod in self.modules:
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.ClassDef):
                    for item in node.body:
                        if isinstance(item, FuncDef):
                            yield mod, item, True
            for node in ast.walk(mod.tree):
                if isinstance(node, FuncDef) and not getattr(node, "_tf_method", False):
                    yield mod, node, False

    def _mark_methods(self) -> None:
        for mod in self.modules:
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.ClassDef):
                    for item in node.body:
                        if isinstance(item, FuncDef):
                            item._tf_method = True  # type: ignore[attr-defined]

    def lookup(self, node: ast.Call, aliases: dict[str, str]) -> Summary | None:
        """Resolve calls to project functions: ``f()``, ``self.m()``, ``mod.f()``.

        Calls on arbitrary objects (``request.args.get``) are deliberately not
        resolved by name, so a project function called ``get`` cannot shadow them.
        """
        func = node.func
        if isinstance(func, ast.Name):
            target = aliases.get(func.id, func.id).rsplit(".", 1)[-1]
            s = self.summaries.get(target)
            return s if s is not None and not s.is_method else None
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            base = func.value.id
            s = self.summaries.get(func.attr)
            if s is None:
                return None
            if base in ("self", "cls"):
                return s if s.is_method else None
            if base in aliases and not s.is_method:
                return s  # imported project module: helpers.run_query(...)
        return None

    def analyze(self) -> list[Finding]:
        self._mark_methods()
        funcs = list(self.functions())
        for _, fn, is_method in funcs:
            params = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)]
            self.summaries[fn.name] = Summary(fn.name, params, is_method)

        # 1. summaries to a fixpoint, worklist style: after the first round only
        #    functions that call a summary which just changed are re-analysed.
        uses: dict[int, set[str]] = {}
        pending = funcs
        for _ in range(self.MAX_ITERATIONS):
            changed: set[str] = set()
            for mod, fn, _ in pending:
                summary = self.summaries[fn.name]
                before = summary.signature()
                fa = FunctionAnalysis(self, mod.path, mod.aliases, fn, fn.body, summary,
                                      report=False, suppressed=self.suppressed[mod.path])
                fa.run()
                uses[id(fn)] = fa.used
                if summary.signature() != before:
                    changed.add(fn.name)
            if not changed:
                break
            pending = [f for f in funcs if uses[id(f[1])] & changed]

        # 2. reporting pass
        for mod, fn, _ in funcs:
            FunctionAnalysis(self, mod.path, mod.aliases, fn, fn.body, None, report=True,
                             suppressed=self.suppressed[mod.path]).run()
        for mod in self.modules:
            top = [s for s in mod.tree.body if not isinstance(s, FuncDef | ast.ClassDef)]
            FunctionAnalysis(self, mod.path, mod.aliases, None, top, None, report=True,
                             suppressed=self.suppressed[mod.path]).run()

        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        self.results = sorted(self.findings.values(),
                              key=lambda f: (order[f.meta.severity], f.file, f.line, f.col))
        return self.results

    def add(self, finding: Finding) -> None:
        self.findings.setdefault(finding.key, finding)


def scan(paths: Iterable[str | Path], exclude: Iterable[str] = (),
         local_sources: bool = False) -> Project:
    project = Project(local_sources)
    for p in paths:
        project.add_path(Path(p), exclude)
    project.analyze()
    return project
