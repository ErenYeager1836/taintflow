"""Sources, sinks and sanitizers.

Names are fully-qualified dotted names after import-alias resolution, matched
with :func:`fnmatch.fnmatchcase`, so ``*.execute`` matches ``cur.execute`` and
``sqlite3.connect().cursor().execute``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #

# Attributes of a web framework ``request`` object that carry attacker input
# (Flask, Django, Starlette/FastAPI, aiohttp, Tornado).
REQUEST_ATTRS = frozenset({
    "args", "form", "values", "json", "data", "files", "cookies", "headers",
    "get_json", "get_data", "stream", "view_args",
    "GET", "POST", "COOKIES", "FILES", "META", "body",
    "query_params", "path_params", "query", "match_info", "post",
    "arguments", "body_arguments", "query_arguments",
})

SOURCE_CALLS = {
    "input": "user input (input())",
    "sys.stdin.read": "stdin",
    "sys.stdin.readline": "stdin",
}

SOURCE_ATTRS = {
    "sys.argv": "command-line arguments (sys.argv)",
}

# Decorators whose function parameters are bound from the HTTP request.
ROUTE_DECORATORS = frozenset({
    "route", "get", "post", "put", "patch", "delete", "api_route", "websocket",
})
NON_INPUT_PARAM_TYPES = frozenset({
    "Request", "Response", "Session", "AsyncSession", "BackgroundTasks", "WebSocket",
})
NON_INPUT_PARAM_NAMES = frozenset({"self", "cls", "request", "db", "session"})


# --------------------------------------------------------------------------- #
# Sinks
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    cwe: int
    severity: str  # critical | high | medium | low
    remediation: str


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("sql-injection", "SQL injection", 89, "critical",
         "Use parameterized queries: cursor.execute(sql, params) with placeholders."),
    Rule("command-injection", "OS command injection", 78, "critical",
         "Pass an argument list without shell=True, or quote with shlex.quote()."),
    Rule("code-injection", "Code injection", 94, "critical",
         "Never evaluate user input; use ast.literal_eval or an explicit parser."),
    Rule("unsafe-deserialization", "Deserialization of untrusted data", 502, "critical",
         "Use a data-only format such as JSON, or yaml.safe_load()."),
    Rule("ssti", "Server-side template injection", 1336, "critical",
         "Render fixed templates and pass user data as context variables."),
    Rule("ssrf", "Server-side request forgery", 918, "high",
         "Validate the URL against an allow-list of schemes and hosts."),
    Rule("path-traversal", "Path traversal", 22, "high",
         "Normalize with os.path.realpath and check it stays inside the base dir, "
         "or use werkzeug.utils.secure_filename()."),
    Rule("open-redirect", "Open redirect", 601, "medium",
         "Only redirect to relative paths or an allow-list of hosts."),
    Rule("xss", "Cross-site scripting", 79, "high",
         "Escape output with markupsafe.escape() or render through autoescaping templates."),
]}


@dataclass(frozen=True)
class Sink:
    pattern: str
    rule: str
    args: tuple[int, ...] = (0,)  # positional args that must not be tainted
    kwargs: tuple[str, ...] = ()  # keyword args that must not be tainted
    requires_kwarg: tuple[str, ...] = ()  # only a sink if one of these is truthy
    safe_kwarg: dict = field(default_factory=dict, hash=False, compare=False)


SINKS: list[Sink] = [
    # SQL
    Sink("*.execute", "sql-injection", kwargs=("sql", "query", "statement")),
    Sink("*.executemany", "sql-injection"),
    Sink("*.executescript", "sql-injection"),
    Sink("*.objects.raw", "sql-injection"),
    Sink("*.extra", "sql-injection", args=(), kwargs=("where", "select")),
    Sink("sqlalchemy.text", "sql-injection"),
    Sink("pandas.read_sql*", "sql-injection", kwargs=("sql",)),
    # Commands
    Sink("os.system", "command-injection"),
    Sink("os.popen", "command-injection"),
    Sink("os.exec*", "command-injection", args=(0, 1, 2)),
    Sink("os.spawn*", "command-injection", args=(1, 2, 3)),
    Sink("subprocess.getoutput", "command-injection"),
    Sink("subprocess.getstatusoutput", "command-injection"),
    *(Sink(f"subprocess.{fn}", "command-injection", kwargs=("args",), requires_kwarg=("shell",))
      for fn in ("run", "call", "check_call", "check_output", "Popen")),
    Sink("asyncio.create_subprocess_shell", "command-injection"),
    # Code
    Sink("eval", "code-injection"),
    Sink("exec", "code-injection"),
    Sink("compile", "code-injection"),
    Sink("builtins.eval", "code-injection"),
    Sink("builtins.exec", "code-injection"),
    # Deserialization
    Sink("pickle.loads", "unsafe-deserialization"),
    Sink("pickle.load", "unsafe-deserialization"),
    Sink("_pickle.loads", "unsafe-deserialization"),
    Sink("dill.loads", "unsafe-deserialization"),
    Sink("marshal.loads", "unsafe-deserialization"),
    Sink("shelve.open", "unsafe-deserialization"),
    Sink("jsonpickle.decode", "unsafe-deserialization"),
    Sink("yaml.load", "unsafe-deserialization",
         safe_kwarg={"Loader": ("SafeLoader", "CSafeLoader", "BaseLoader")}),
    Sink("yaml.unsafe_load", "unsafe-deserialization"),
    # Templates
    Sink("flask.render_template_string", "ssti"),
    Sink("jinja2.Template", "ssti"),
    Sink("*.from_string", "ssti"),
    Sink("mako.template.Template", "ssti"),
    # SSRF
    *(Sink(f"requests.{fn}", "ssrf", kwargs=("url",))
      for fn in ("get", "post", "put", "patch", "delete", "head", "options")),
    Sink("requests.request", "ssrf", args=(1,), kwargs=("url",)),
    *(Sink(f"httpx.{fn}", "ssrf", kwargs=("url",))
      for fn in ("get", "post", "put", "patch", "delete", "head", "stream")),
    Sink("urllib.request.urlopen", "ssrf", kwargs=("url",)),
    Sink("urllib.request.Request", "ssrf", kwargs=("url",)),
    Sink("urllib3.*.request", "ssrf", args=(1,), kwargs=("url",)),
    Sink("aiohttp.ClientSession().get", "ssrf"),
    # Paths
    Sink("open", "path-traversal", kwargs=("file",)),
    Sink("io.open", "path-traversal", kwargs=("file",)),
    Sink("os.remove", "path-traversal"),
    Sink("os.unlink", "path-traversal"),
    Sink("os.rmdir", "path-traversal"),
    Sink("shutil.rmtree", "path-traversal"),
    Sink("shutil.copy*", "path-traversal", args=(0, 1)),
    Sink("shutil.move", "path-traversal", args=(0, 1)),
    Sink("flask.send_file", "path-traversal", kwargs=("path_or_file",)),
    Sink("django.http.FileResponse", "path-traversal"),
    Sink("tarfile.open().extractall", "path-traversal", args=(0,), kwargs=("path",)),
    # Redirects
    Sink("flask.redirect", "open-redirect", kwargs=("location",)),
    Sink("django.shortcuts.redirect", "open-redirect", kwargs=("to",)),
    Sink("django.http.HttpResponseRedirect", "open-redirect", kwargs=("redirect_to",)),
    Sink("fastapi.responses.RedirectResponse", "open-redirect", kwargs=("url",)),
    Sink("starlette.responses.RedirectResponse", "open-redirect", kwargs=("url",)),
    # XSS
    Sink("markupsafe.Markup", "xss"),
    Sink("flask.Markup", "xss"),
    Sink("django.utils.safestring.mark_safe", "xss"),
    Sink("django.http.HttpResponse", "xss", kwargs=("content",)),
    Sink("flask.make_response", "xss"),
    Sink("fastapi.responses.HTMLResponse", "xss", kwargs=("content",)),
]


# --------------------------------------------------------------------------- #
# Sanitizers: name -> rules they neutralize ("*" = all)
# --------------------------------------------------------------------------- #

ALL = frozenset({"*"})

SANITIZERS: dict[str, frozenset[str]] = {
    "int": ALL, "float": ALL, "bool": ALL, "len": ALL, "abs": ALL, "round": ALL,
    "uuid.UUID": ALL, "hash": ALL, "ord": ALL,
    "isinstance": ALL, "hashlib.*": ALL,
    "shlex.quote": frozenset({"command-injection"}),
    "pipes.quote": frozenset({"command-injection"}),
    "os.path.basename": frozenset({"path-traversal"}),
    "werkzeug.utils.secure_filename": frozenset({"path-traversal"}),
    "html.escape": frozenset({"xss", "ssti"}),
    "markupsafe.escape": frozenset({"xss", "ssti"}),
    "flask.escape": frozenset({"xss", "ssti"}),
    "django.utils.html.escape": frozenset({"xss", "ssti"}),
    "bleach.clean": frozenset({"xss", "ssti"}),
    "urllib.parse.quote": frozenset({"xss", "path-traversal", "command-injection"}),
    "urllib.parse.quote_plus": frozenset({"xss", "path-traversal", "command-injection"}),
    "ast.literal_eval": frozenset({"code-injection"}),
    "json.dumps": frozenset({"xss"}),
    "url_has_allowed_host_and_scheme": frozenset({"open-redirect"}),
}
