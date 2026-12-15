# taintflow

**An interprocedural taint-analysis engine that finds injection vulnerabilities in Python code.**

[![CI](https://github.com/ErenYeager1836/taintflow/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/taintflow/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-orange)
![License](https://img.shields.io/badge/license-MIT-green)

`taintflow` tracks attacker-controlled data from where it enters a program,
such as HTTP request parameters, through variables, string building, function
calls and module boundaries, to dangerous **sinks** like SQL queries, shell
commands and `eval`. It reports the whole path, not just the sink:

```text
HIGH Path traversal (CWE-22, path-traversal)  examples/vulnerable_app/storage.py:12:10
    with open(report_path(name)) as fh:
    ├─ examples/vulnerable_app/app.py:58  source: request data (request.args)
    ├─ examples/vulnerable_app/app.py:59  call to read_report()
    └─ examples/vulnerable_app/storage.py:12  sink: open()
    fix: Normalize with os.path.realpath and check it stays inside the base dir, or use werkzeug.utils.secure_filename().
```

That bug is invisible to a pattern-matching linter. The `open()` call in
`storage.py` looks harmless until you follow the data back across two
functions and a module boundary to a query parameter in `app.py`.

## Highlights

- **Interprocedural and cross-file.** Function summaries are computed to a
  fixpoint with a worklist algorithm, so flows through helpers, methods and
  imported modules are found. Recursion is handled.
- **Flow-sensitive.** Re-assigning a clean value kills taint. Taint from either
  side of an `if`, `try` or `match` survives. Loop-carried flows are tracked.
- **Rule-specific sanitizers.** `shlex.quote()` makes data safe for a shell
  command but *not* for a file path. `os.path.basename()` does the reverse.
  `int()` makes data safe for everything.
- **Understands safe APIs.** Parameterized `cursor.execute(sql, params)`,
  `subprocess.run([...])` without `shell=True`, and `yaml.load(...,
  Loader=SafeLoader)` are not flagged.
- **Framework-aware.** Flask, Django, FastAPI/Starlette, aiohttp and Tornado
  request objects, plus route parameters (`@app.get("/u/{id}")`). FastAPI
  `Depends(...)` parameters are excluded.
- **Built for CI.** SARIF 2.1.0 with full `codeFlows`, so GitHub code scanning
  shows the source-to-sink path. Also a reusable GitHub Action, severity
  filtering, and `# taintflow: ignore` suppressions.
- **Zero dependencies and fast.** Scans pip's 134k-line codebase (406 files)
  in about 8 seconds with no false positives.

## Vulnerability classes

| Rule | CWE | Severity | Example sinks |
|---|---|---|---|
| `sql-injection` | CWE-89 | critical | `cursor.execute`, `executemany`, `Model.objects.raw`, `sqlalchemy.text`, `pandas.read_sql` |
| `command-injection` | CWE-78 | critical | `os.system`, `os.popen`, `subprocess.*(shell=True)`, `asyncio.create_subprocess_shell` |
| `code-injection` | CWE-94 | critical | `eval`, `exec`, `compile` |
| `unsafe-deserialization` | CWE-502 | critical | `pickle.loads`, `yaml.load` (unsafe loader), `marshal`, `dill`, `jsonpickle` |
| `ssti` | CWE-1336 | critical | `render_template_string`, `jinja2.Template`, `Environment.from_string` |
| `ssrf` | CWE-918 | high | `requests.*`, `httpx.*`, `urllib.request.urlopen` |
| `path-traversal` | CWE-22 | high | `open`, `os.remove`, `shutil.*`, `send_file`, `FileResponse` |
| `xss` | CWE-79 | high | `Markup`, `mark_safe`, `HttpResponse`, `HTMLResponse` |
| `open-redirect` | CWE-601 | medium | `redirect`, `HttpResponseRedirect`, `RedirectResponse` |

## Quick start

```bash
pip install git+https://github.com/ErenYeager1836/taintflow
taintflow path/to/project
```

Try it on the bundled, deliberately vulnerable Flask app (9 bugs, plus safe
look-alikes that must not be flagged):

```bash
taintflow examples/vulnerable_app
```

### Options

| Flag | Purpose |
|---|---|
| `-f text\|json\|sarif` | Output format |
| `-o FILE` | Write the report to a file |
| `--severity LEVEL` | Only report findings at or above `low`/`medium`/`high`/`critical` |
| `--rule ID` | Run only the given rules (repeatable) |
| `--exclude DIR` | Skip directories (`.venv`, `node_modules` and similar are skipped by default) |
| `--local-sources` | Also treat `sys.argv`, stdin and `input()` as attacker-controlled |
| `--exit-zero` | Do not fail when findings exist |
| `--list-rules` | Print the rule catalog |

The exit code is `1` when there are findings, `0` when the code is clean, and `2`
when nothing could be parsed.

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  taintflow:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ErenYeager1836/taintflow@main
        with:
          path: src
          severity: medium
```

Findings appear in the repository's **Security → Code scanning** tab with the
full source-to-sink trace.

## How it works

```
 .py files ──► parse + resolve imports ──► summary fixpoint (worklist) ──► reporting pass ──► text / JSON / SARIF
```

1. **Name resolution.** Every call is resolved to a fully-qualified name
   through the file's imports, so `import subprocess as sp; sp.run(...)` and
   `from os import system` match the same rules.
2. **Taint values.** A value carries a set of *labels*: concrete sources
   (with the line they came from) or symbolic `Param(i)` markers. It also
   carries the set of rules its sanitizers have neutralized.
3. **Function summaries.** Each function is analyzed with its parameters
   bound to `Param(i)`. That produces: which parameters flow to the return
   value, which parameters reach which sinks (with the call trail), and whether
   the function returns attacker data by itself.
4. **Fixpoint.** Summaries feed into their callers. Only functions whose
   callees' summaries changed are re-analyzed, until nothing changes.
5. **Reporting.** A final pass binds real sources. When a tainted argument
   meets a parameter that reaches a sink, the finding is reported with the
   complete trace.

### Precision choices

| Situation | Behavior | Why |
|---|---|---|
| Unknown library call `f(tainted)` | result is tainted | Covers `str()`, `.format()`, `os.path.join` and similar without modeling every API |
| `TABLE[tainted_key]` | result is clean | Looking up an allow-list with user input is a safe pattern |
| `cursor.execute(sql, params)` | only `sql` is checked | Bound parameters are the fix, not a bug |
| `sys.argv`, `input()` | not a source by default | For CLI tools that's the operator's own input. Opt in with `--local-sources` |
| Comparisons and `bool` results | clean | A boolean can't carry an injection payload |

## Limitations

- Function summaries are keyed by name, so two project functions with the
  same name share a summary.
- No type inference. Calls on arbitrary objects are not resolved to project
  methods, except through `self.` and imported modules.
- Taint does not flow through globals that are modified at runtime, or
  through class attributes accessed via other instances.
- Path-insensitive. A sanitizer applied in only one branch is treated as unsanitized.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q && ruff check .
```

The test suite has 55 cases covering every sink class, source, propagation
form, sanitizer specificity, interprocedural and cross-module flows,
recursion, suppressions, and the CLI. CI also checks that the example app
yields exactly its 9 known bugs and that taintflow's own source is clean.

## Responsible use

taintflow is a defensive tool for auditing code you own or are authorized to review.

## License

MIT
