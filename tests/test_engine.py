import json
import textwrap
from pathlib import Path

import pytest

from taintflow.cli import main
from taintflow.engine import Project

EXAMPLE = Path(__file__).parent.parent / "examples" / "vulnerable_app"


def scan(*sources: str, local: bool = False) -> list[tuple[str, int]]:
    project = Project(local_sources=local)
    for i, src in enumerate(sources):
        project.add_source(f"m{i}.py", textwrap.dedent(src))
    return [(f.rule, f.line) for f in project.analyze()]


def rules(*sources: str, local: bool = False) -> set[str]:
    return {r for r, _ in scan(*sources, local=local)}


# --------------------------------------------------------------------------- #
# Sources -> sinks
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("sink,rule", [
    ("cur.execute('SELECT ' + x)", "sql-injection"),
    ("os.system('ls ' + x)", "command-injection"),
    ("subprocess.run(x, shell=True)", "command-injection"),
    ("eval(x)", "code-injection"),
    ("pickle.loads(x)", "unsafe-deserialization"),
    ("requests.post(url=x)", "ssrf"),
    ("open(x)", "path-traversal"),
    ("redirect(x)", "open-redirect"),
    ("Markup(x)", "xss"),
    ("render_template_string(x)", "ssti"),
])
def test_each_sink(sink, rule):
    src = f"""
    import os, pickle, subprocess, requests
    from flask import request, redirect, render_template_string
    from markupsafe import Markup
    def view(cur):
        x = request.form['v']
        {sink}
    """
    assert rules(src) == {rule}


@pytest.mark.parametrize("source", [
    "request.args.get('q')", "request.GET['q']", "request.get_json()['q']",
    "request.headers.get('X')", "input()", "sys.argv[1]", "self.request.body",
])
def test_sources(source):
    src = f"""
    import os, sys
    from flask import request
    def view(self):
        x = {source}
        os.system(x)
    """
    assert rules(src, local=True) == {"command-injection"}


@pytest.mark.parametrize("source", ["input()", "sys.argv[1]", "sys.stdin.read()"])
def test_local_sources_are_opt_in(source):
    src = f"""
    import os, sys
    def main():
        os.system({source})
    """
    assert scan(src) == []
    assert rules(src, local=True) == {"command-injection"}


def test_route_parameters_are_sources_but_dependencies_are_not():
    src = """
    import os
    from fastapi import Depends, FastAPI, Request
    app = FastAPI()
    @app.get("/run/{cmd}")
    def run(cmd: str, request: Request, db=Depends(get_db)):
        os.system(cmd)
        os.system(db)
    """
    assert scan(src) == [("command-injection", 7)]


# --------------------------------------------------------------------------- #
# Propagation
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("expr", [
    "f'ls {x}'", "'ls %s' % x", "'ls {}'.format(x)", "' '.join(['ls', x])",
    "x.strip().lower()", "[x][0]", "{'k': x}['k']", "str(x)", "os.path.join('/', x)",
    "(y := x)", "x if True else 'a'",
])
def test_propagation(expr):
    src = f"""
    import os
    from flask import request
    def view():
        x = request.args['q']
        os.system({expr})
    """
    assert rules(src) == {"command-injection"}


def test_reassignment_kills_taint():
    src = """
    import os
    from flask import request
    def view():
        x = request.args['q']
        x = 'safe'
        os.system(x)
    """
    assert scan(src) == []


def test_taint_from_either_branch_survives():
    src = """
    import os
    from flask import request
    def view(flag):
        x = 'safe'
        if flag:
            x = request.args['q']
        else:
            pass
        os.system(x)
    """
    assert rules(src) == {"command-injection"}


def test_loop_and_attribute_flow():
    src = """
    import os
    from flask import request
    class Job:
        def load(self):
            for item in request.json['items']:
                self.cmd = item
            os.system(self.cmd)
    """
    assert rules(src) == {"command-injection"}


def test_index_does_not_taint_lookup_table():
    src = """
    import os
    from flask import request
    COMMANDS = {'up': 'uptime', 'df': 'df -h'}
    def view():
        os.system(COMMANDS[request.args['c']])
    """
    assert scan(src) == []


# --------------------------------------------------------------------------- #
# Sanitizers and safe APIs
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("code,expected", [
    ("os.system(shlex.quote(x))", set()),
    ("open(shlex.quote(x))", {"path-traversal"}),        # wrong sanitizer for this sink
    ("open(os.path.basename(x))", set()),
    ("os.system('kill ' + str(int(x)))", set()),
    ("subprocess.run(['ls', x])", set()),                 # no shell
    ("cur.execute('SELECT ?', (x,))", set()),             # parameterized
    ("yaml.load(x, Loader=yaml.SafeLoader)", set()),
    ("yaml.load(x, Loader=yaml.Loader)", {"unsafe-deserialization"}),
])
def test_sanitizers_are_rule_specific(code, expected):
    src = f"""
    import os, shlex, subprocess, yaml
    from flask import request
    def view(cur):
        x = request.args['q']
        {code}
    """
    assert rules(src) == expected


def test_inline_suppression():
    src = """
    import os
    from flask import request
    def view():
        os.system(request.args['q'])  # taintflow: ignore
    """
    assert scan(src) == []


# --------------------------------------------------------------------------- #
# Interprocedural
# --------------------------------------------------------------------------- #

def test_through_helper_that_returns_its_argument():
    src = """
    import os
    from flask import request
    def build(cmd):
        return 'sh -c ' + cmd
    def view():
        os.system(build(request.args['q']))
    """
    assert scan(src) == [("command-injection", 7)]


def test_helper_returning_source():
    src = """
    import os
    from flask import request
    def param(name):
        return request.args.get(name)
    def view():
        os.system(param('q'))
    """
    assert rules(src) == {"command-injection"}


def test_sink_inside_callee_two_levels_deep():
    src = """
    import os
    from flask import request
    def run(c):
        os.system(c)
    def wrapper(c):
        run(c)
    def view():
        wrapper(request.args['q'])
    def safe_view():
        wrapper('uptime')
    """
    assert scan(src) == [("command-injection", 5)]


def test_cross_module_and_methods():
    helpers = """
    import subprocess
    class Runner:
        def go(self, cmd):
            subprocess.call(cmd, shell=True)
    def query(db, name):
        db.execute("SELECT * FROM t WHERE n='%s'" % name)
    """
    views = """
    from flask import request
    import m0
    class View:
        def post(self):
            self.go(request.form['cmd'])
    def search(db):
        m0.query(db, request.args['name'])
    """
    # self.go resolves to the method; m0.query resolves through the import
    assert rules(helpers, views) == {"command-injection", "sql-injection"}


def test_project_function_named_get_does_not_shadow_dict_get():
    src = """
    import os
    from flask import request
    def get(x):
        return 'constant'
    def view():
        os.system(request.args.get('q'))
    """
    assert rules(src) == {"command-injection"}


def test_recursion_terminates():
    src = """
    import os
    def f(x):
        return g(x)
    def g(x):
        return f(x)
    """
    assert scan(src) == []


def test_recursive_function_with_sink():
    # regression: a self-recursive call used to mutate the summary being iterated
    src = """
    import os
    from flask import request
    def walk(path, depth):
        os.remove(path)
        if depth:
            walk(path + '/x', depth - 1)
    def view():
        walk(request.args['p'], 3)
    """
    assert scan(src) == [("path-traversal", 5)]


def test_syntax_error_is_reported_not_raised():
    project = Project()
    project.add_source("bad.py", "def (:\n")
    assert project.analyze() == [] and "syntax error" in project.errors[0]


# --------------------------------------------------------------------------- #
# CLI and example app
# --------------------------------------------------------------------------- #

def test_example_app_has_expected_findings():
    project = Project()
    project.add_path(EXAMPLE)
    found = {(f.rule, Path(f.file).name) for f in project.analyze()}
    assert found == {
        ("sql-injection", "app.py"), ("command-injection", "app.py"), ("ssti", "app.py"),
        ("ssrf", "app.py"), ("path-traversal", "storage.py"),
        ("unsafe-deserialization", "app.py"), ("open-redirect", "app.py"),
        ("code-injection", "app.py"),
    }
    assert len(project.results) == 9  # pickle + yaml are two deserialization findings


def test_cli(tmp_path, capsys):
    assert main([str(EXAMPLE), "--no-color"]) == 1
    assert "9 finding(s)" in capsys.readouterr().out

    assert main([str(EXAMPLE), "--severity", "critical", "-f", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert {f["severity"] for f in data["findings"]} == {"critical"}

    out = tmp_path / "r.sarif"
    assert main([str(EXAMPLE), "-f", "sarif", "-o", str(out), "--exit-zero"]) == 0
    sarif = json.loads(out.read_text())
    results = sarif["runs"][0]["results"]
    assert len(results) == 9 and all(r["codeFlows"] for r in results)

    assert main([str(EXAMPLE), "--rule", "ssrf", "-f", "json"]) == 1
    assert [f["rule"] for f in json.loads(capsys.readouterr().out)["findings"]] == ["ssrf"]

    assert main(["--list-rules"]) == 0
