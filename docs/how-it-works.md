# How taintflow finds a bug that spans three files

A pattern-matching linter looks at one line at a time. This example shows why that is not enough.

```python
# app.py
@app.route("/download")
def download():
    filename = request.args.get("file")      # (1) attacker-controlled
    return storage.read_report(filename)     # (2) crosses a module boundary

# storage.py
def report_path(name):
    return os.path.join(REPORT_DIR, name)    # (3) looks harmless

def read_report(name):
    with open(report_path(name)) as fh:      # (4) the sink
        return fh.read()
```

Line 4 alone is fine. Line 1 alone is fine. The bug only exists as a path.

## Step 1: summarize each function in isolation

Each function is analyzed with its parameters bound to symbolic markers `Param(0)`, `Param(1)`.
The analysis records three facts:

| Summary field | `report_path` | `read_report` |
|---|---|---|
| parameters that flow to the return value | `{1}` (via `os.path.join`) | none |
| parameters that reach a sink | none | `{0} → open()` |

`read_report(name)` calls `report_path(name)` and passes the result to `open`. Applying the
callee's summary shows that its parameter reaches `open`, even though `read_report`
never touches `os.path.join` itself.

## Step 2: iterate to a fixpoint

Summaries depend on each other, and recursion makes them depend on themselves.
taintflow re-analyzes only the functions that call a function whose summary just changed,
until nothing changes (a worklist). Sink records are deduplicated by location, which
guarantees termination on recursive code. A regression test covers this: an earlier
version crashed on a recursive function because it mutated a set while iterating it.

## Step 3: bind real sources and report

In the reporting pass, `request.args` in `download()` creates a concrete `Source`.
Passing it to `read_report` meets the summary fact "parameter 0 reaches `open`", which
yields a finding with the whole trace:

```
app.py:58      source: request data (request.args)
app.py:59      call to read_report()
storage.py:12  sink: open()
```

## Sanitizers are rule-specific

A value carries the set of rules its sanitizers have neutralized. `shlex.quote(x)` makes `x`
safe for a shell command but not for a file path, and `os.path.basename(x)` does the reverse.
`int(x)` clears everything. A single global "sanitized" flag would hide real bugs.

## Precision decisions

- Looking up `TABLE[user_key]` is **not** tainted; allow-list lookups are a safe pattern.
- Parameterized `cursor.execute(sql, params)` only checks `sql`.
- `sys.argv`/`input()` are not sources by default (a CLI user is the operator); `--local-sources` opts in.
- Calls on arbitrary objects are not resolved by name, so a project function named `get`
  cannot shadow `request.args.get`.

## Performance

Profiling pip's 134k lines showed 60% of the time in `fnmatch` re-matching every sink pattern
for every call. Caching the match per resolved call name halved the runtime, and the
dependency-driven worklist took it from 13.6s to 8.5s.
