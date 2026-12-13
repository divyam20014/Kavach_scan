"""Python source-to-sink taint analysis on the stdlib `ast` tree.

What it does
  * Sources: HTTP request objects, route-handler parameters (FastAPI/Flask/Django), `input()`,
    `sys.argv`, environment reads, external HTTP responses, queue-task arguments.
  * Propagation: assignments, augmented assignments, f-strings, `+`/`%`/`.format`, containers,
    subscripts/attributes, tuple unpacking, loops, branches (merged), `self.attr` stores.
  * Sanitizers: numeric casts, route/annotation type coercion, per-class sanitizers
    (`shlex.quote`, `secure_filename`, `html.escape`, ...), allow-list guards
    (`if x not in ALLOWED: raise`), and *heuristic* validators (reported with reduced confidence).
  * Interprocedural: every function is summarised (which parameters reach which sink classes,
    which flow to the return value); summaries are iterated to a fixed point so a source in a
    controller reaches a sink in a service several calls away.
  * Evidence: every finding carries the ordered source -> propagation -> call -> sink path.

What it deliberately does not do (see CODEGUARD_LIMITATIONS.md)
  * No type inference. Calls resolve by name (module-level function, `self.method`, imported
    name); when a name is defined more than once the call is *not* resolved rather than guessed.
  * Unknown library calls do not propagate taint unless they are known propagators.
  * No path-sensitivity beyond simple guard patterns; no field-sensitivity beyond `self.x`.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.model import EngineFinding, SourceFile, TraceStep
from app.codeguard.pyparse import parse_python

# --------------------------------------------------------------------------------- catalogue

VULN_CLASSES: dict[str, dict[str, Any]] = {
    "sql_injection": dict(
        rule="CG-PY-SQLI", title="SQL injection", cwe=[89], owasp=["A03:2021-Injection"],
        severity="high", category="injection",
        impact="An attacker can read or modify database contents and may bypass authentication.",
        fix="Use parameterised queries / bound parameters; never build SQL text from request data.",
        example='cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'),
    "command_injection": dict(
        rule="CG-PY-CMDI", title="OS command injection", cwe=[78],
        owasp=["A03:2021-Injection"], severity="high", category="injection",
        impact="An attacker can run arbitrary commands with the privileges of the application.",
        fix="Avoid shells; pass an argument list with shell=False and validate against an allow-list.",
        example='subprocess.run(["ping", "-c", "1", host], shell=False, check=True)'),
    "code_injection": dict(
        rule="CG-PY-CODEI", title="Dynamic code execution of untrusted data", cwe=[94, 95],
        owasp=["A03:2021-Injection"], severity="high", category="injection",
        impact="An attacker can execute arbitrary Python code in the application process.",
        fix="Never eval/exec request data; use ast.literal_eval or a purpose-built parser.",
        example="value = ast.literal_eval(raw)"),
    "path_traversal": dict(
        rule="CG-PY-PATH", title="Path traversal", cwe=[22, 73], owasp=["A01:2021-Broken Access Control"],
        severity="medium", category="file_security",
        impact="An attacker can read or overwrite files outside the intended directory.",
        fix="Normalise with secure_filename/basename and verify the resolved path stays inside the base directory.",
        example="path = (BASE / secure_filename(name)).resolve(); assert path.is_relative_to(BASE)"),
    "ssrf": dict(
        rule="CG-PY-SSRF", title="Server-side request forgery", cwe=[918],
        owasp=["A10:2021-Server-Side Request Forgery"], severity="medium", category="ssrf",
        impact="An attacker can make the server call internal services or cloud metadata endpoints.",
        fix="Allow-list destination hosts, resolve and block private/link-local ranges, disable redirects.",
        example="if urlparse(url).hostname not in ALLOWED_HOSTS: abort(400)"),
    "xss": dict(
        rule="CG-PY-XSS", title="Cross-site scripting", cwe=[79], owasp=["A03:2021-Injection"],
        severity="medium", category="xss",
        impact="An attacker can run script in victims' browsers and act as them.",
        fix="HTML-escape untrusted data (or use auto-escaping templates) before it reaches an HTML response.",
        example="return HTMLResponse(html.escape(name))"),
    "ssti": dict(
        rule="CG-PY-SSTI", title="Server-side template injection", cwe=[1336, 94],
        owasp=["A03:2021-Injection"], severity="high", category="injection",
        impact="An attacker can execute code through the template engine.",
        fix="Render fixed template files and pass user data only as template variables.",
        example='render_template("page.html", name=name)'),
    "deserialization": dict(
        rule="CG-PY-DESER", title="Unsafe deserialization of untrusted data", cwe=[502],
        owasp=["A08:2021-Software and Data Integrity Failures"], severity="high",
        category="deserialization",
        impact="Deserialising attacker-controlled data can lead to arbitrary code execution.",
        fix="Use a data-only format (json) or yaml.safe_load; never unpickle untrusted bytes.",
        example="data = json.loads(payload)"),
    "webview_injection": dict(
        rule="CG-PY-WEBV", title="Untrusted content or URL loaded in a WebView", cwe=[79, 939],
        owasp=["A03:2021-Injection"], severity="high", category="injection",
        impact="A third-party app can make the WebView load an attacker page or script inside the app, and with JavaScript "
               "or file access enabled read the app's local data.",
        fix="Load only URLs whose scheme and exact host are on an allow-list, and keep JavaScript and file access off for "
            "content you do not control.",
        example='if (Uri.parse(url).host == "shop.example.com") webView.loadUrl(url)'),
    "buffer_overflow": dict(
        rule="CG-PY-BOF", title="Unbounded copy of untrusted data into a fixed buffer", cwe=[120, 787],
        owasp=["A03:2021-Injection"], severity="high", category="memory_safety",
        impact="Request or input data longer than the destination buffer overwrites adjacent memory, which usually crashes the process "
               "and can give an attacker control of execution.",
        fix="Use bounded copies sized from the destination (snprintf, strlcpy, std::string, std::copy_n with a checked length) and "
            "validate every length that comes from input before it reaches memcpy or a loop bound.",
        example="snprintf(path, sizeof(path), \"%s\", input);"),
    "format_string": dict(
        rule="CG-PY-FMT", title="Untrusted data used as a format string", cwe=[134],
        owasp=["A03:2021-Injection"], severity="high", category="memory_safety",
        impact="A format string taken from input lets an attacker read stack memory with %x/%s and write to it with %n, which "
               "discloses addresses and secrets and can end in code execution.",
        fix="Pass a constant format string and give the input as an argument: printf(\"%s\", input).",
        example="fprintf(log_file, \"%s\", header_value);"),
    "integer_overflow": dict(
        rule="CG-PY-INTOV", title="Allocation size computed from untrusted numbers without an overflow check", cwe=[190, 680],
        owasp=["A03:2021-Injection"], severity="high", category="memory_safety",
        impact="A sum or product of input-controlled sizes can wrap around to a small value, so the allocation is smaller than the "
               "data later copied into it and the copy overwrites the heap.",
        fix="Check each operand against a limit and the arithmetic against SIZE_MAX before allocating (or use calloc / a checked "
            "multiply such as __builtin_mul_overflow).",
        example="if (n > MAX_ITEMS || __builtin_mul_overflow(n, size, &total)) return -1; buf = malloc(total);"),
    "out_of_bounds": dict(
        rule="CG-PY-OOB", title="Input-controlled length or index into a fixed buffer", cwe=[125, 787],
        owasp=["A03:2021-Injection"], severity="high", category="memory_safety",
        impact="A length or array index that comes from the request reads or writes outside the buffer, disclosing memory or "
               "corrupting it.",
        fix="Compare the length or index with the buffer size before use (and reject, not clamp silently), and size the copy "
            "from the destination, not from the input.",
        example="if (len > sizeof(buf)) return -1; memcpy(buf, data, len);"),
    "prototype_pollution": dict(
        rule="CG-PY-PROTO", title="Prototype pollution through a recursive merge or a nested key assignment", cwe=[1321],
        owasp=["A03:2021-Injection"], severity="high", category="injection",
        impact="Request data merged into an object, or used as the path of a nested assignment, can set properties on "
               "Object.prototype (__proto__, constructor.prototype), which then appear on every object in the process and can change "
               "authorisation decisions, template options or command arguments.",
        fix="Reject the keys __proto__, constructor and prototype before merging, create targets with Object.create(null) or a Map, "
            "and use a merge library version that blocks them (lodash 4.17.21+).",
        example="if (key === '__proto__' || key === 'constructor') continue; target[key] = value;"),
    "regex_dos": dict(
        rule="CG-PY-REDOS", title="Regular expression built from untrusted input", cwe=[1333, 400],
        owasp=["A05:2021-Security Misconfiguration"], severity="medium", category="availability",
        impact="A pattern chosen by the client can contain nested quantifiers that make the backtracking engine run for minutes on a "
               "short string, which ties up a worker and denies service to everyone else.",
        fix="Escape the input before it becomes part of a pattern (re.escape, escapeRegExp, Pattern.quote), or match with a "
            "linear-time engine (RE2) and limit the length of the input.",
        example="const re = new RegExp(escapeRegExp(term), 'i')"),
    "email_injection": dict(
        rule="CG-PY-MAIL", title="Untrusted data in an e-mail header", cwe=[93, 150],
        owasp=["A03:2021-Injection"], severity="medium", category="injection",
        impact="A carriage return and line feed in a recipient, sender or subject starts a new header, so an attacker can add "
               "Bcc recipients, change the sender or inject a body, and use the application to send spam or phishing.",
        fix="Reject or strip CR and LF from every value that becomes a header, validate addresses with a parser, and build messages "
            "with a library that encodes headers.",
        example="subject = subject.replace('\\r', '').replace('\\n', '')"),
    "mass_assignment": dict(
        rule="CG-PY-MASS", title="Mass assignment of request data into a model", cwe=[915],
        owasp=["A01:2021-Broken Access Control"], severity="medium", category="authorization",
        impact="The whole request body is written into a model, so a client can set fields it should not control "
               "(role, admin flag, owner, balance, password hash) by adding them to the request.",
        fix="Copy an explicit list of fields from the request (strong parameters, a DTO or view model, `$request->only()` of "
            "safe fields) and never bind privileged fields from the client.",
        example="User.create(params.require(:user).permit(:name, :email))"),
    "intent_redirection": dict(
        rule="CG-PY-INTENT", title="Intent redirection", cwe=[926, 927],
        owasp=["A01:2021-Broken Access Control"], severity="high", category="injection",
        impact="An Intent supplied by another app is launched with this app's permissions, so a third-party app can start "
               "components that are not exported.",
        fix="Do not launch an Intent taken from extras; rebuild it from validated fields and resolve it before starting.",
        example="startActivity(Intent(this, ProductActivity::class.java).putExtra(\"id\", id))"),
    "open_redirect": dict(
        rule="CG-PY-REDIR", title="Open redirect", cwe=[601], owasp=["A01:2021-Broken Access Control"],
        severity="low", category="redirect",
        impact="Attackers can craft trusted-looking links that send users to malicious sites.",
        fix="Redirect only to relative paths or validated allow-listed hosts.",
        example="if not url_has_allowed_host_and_scheme(next_url, hosts): next_url = '/'"),
    "nosql_injection": dict(
        rule="CG-PY-NOSQLI", title="NoSQL query injection", cwe=[943], owasp=["A03:2021-Injection"],
        severity="high", category="injection",
        impact="Operator injection ($ne, $gt, $where) can bypass filters and authentication.",
        fix="Validate input types (strings only) and build the filter from explicit fields.",
        example='collection.find_one({"user": str(user)})'),
    "ldap_injection": dict(
        rule="CG-PY-LDAPI", title="LDAP injection", cwe=[90], owasp=["A03:2021-Injection"],
        severity="medium", category="injection",
        impact="An attacker can alter LDAP filters to bypass authentication or read directory data.",
        fix="Escape filter values with ldap.filter.escape_filter_chars.",
        example="flt = '(uid=%s)' % escape_filter_chars(user)"),
    "xpath_injection": dict(
        rule="CG-PY-XPATHI", title="XPath injection", cwe=[643], owasp=["A03:2021-Injection"],
        severity="medium", category="injection",
        impact="An attacker can alter XPath queries to read arbitrary document nodes.",
        fix="Use parameterised XPath variables.",
        example='tree.xpath("//u[@name=$n]", n=name)'),
    "xxe": dict(
        rule="CG-PY-XXE", title="XML external entity (XXE) injection", cwe=[611], owasp=["A05:2021-Security Misconfiguration"],
        severity="high", category="injection",
        impact="An attacker-supplied XML document can read local files or reach internal hosts through external entities.",
        fix="Parse untrusted XML with entity expansion and DTD loading disabled (libxmljs: omit noent; libxml2: omit XML_PARSE_NOENT/DTDLOAD).",
        example="libxmljs.parseXml(xml, { noent: false, dtdload: false })"),
    "unsafe_reflection": dict(
        rule="CG-PY-REFL", title="Unsafe reflection with untrusted name", cwe=[470],
        owasp=["A03:2021-Injection"], severity="medium", category="injection",
        impact="Attackers can load or call arbitrary modules/attributes.",
        fix="Map user input to an allow-listed set of callables.",
        example="handler = HANDLERS[name]"),
}


_LOCAL_PATH_START = re.compile(r"/[^/\\%{}]")


def _fixed_local_prefix(expr: ast.AST) -> bool:
    """True when a redirect target starts with a literal local path (`'/app/' + x`, `f'/app/{x}'`, `'/app/%s' % x`):
    whatever the variable part holds, the host stays this site. A bare `'/'` or `'//'` prefix does not count, because
    `'/' + '/evil.com'` is a protocol-relative URL."""
    first: str | None = None
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        node: ast.AST = expr
        while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            node = node.left
        if isinstance(expr.op, ast.Mod):
            node = expr.left
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            first = node.value
    elif isinstance(expr, ast.JoinedStr) and expr.values and isinstance(expr.values[0], ast.Constant):
        first = str(expr.values[0].value)
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format" \
            and isinstance(expr.func.value, ast.Constant) and isinstance(expr.func.value.value, str):
        first = expr.func.value.value
    return first is not None and _LOCAL_PATH_START.match(first) is not None


@dataclass(frozen=True)
class SinkSpec:
    vuln: str
    full: re.Pattern[str] | None  # matched against the import-resolved dotted callee
    methods: frozenset[str]  # matched against the last segment for unresolved receivers
    args: tuple[int, ...] = (0,)
    kwargs: frozenset[str] = frozenset()
    desc: str = ""
    receiver: bool = False  # the tainted value is the receiver (Path(x).read_text())
    receiver_hint: re.Pattern[str] | None = None  # receiver text must match (for ambiguous names)


def _f(p: str) -> re.Pattern[str]:
    return re.compile(p)


SINKS: tuple[SinkSpec, ...] = (
    SinkSpec("sql_injection", None, frozenset({"execute", "executemany", "executescript", "raw",
             "read_sql", "read_sql_query", "read_sql_table"}), (0,), frozenset({"sql", "query"}),
             "SQL execution"),
    SinkSpec("sql_injection", _f(r"sqlalchemy(\.sql)?(\.expression)?\.text|django\.db\.models\.expressions\.RawSQL|RawSQL"),
             frozenset(), (0,), frozenset({"sql"}), "raw SQL fragment"),
    SinkSpec("command_injection", _f(r"os\.(system|popen|popen2|popen3|spawnl|spawnlp|spawnv|spawnvp)"),
             frozenset(), (0, 1), frozenset(), "shell command"),
    SinkSpec("command_injection",
             _f(r"subprocess\.(run|call|check_call|check_output|Popen|getoutput|getstatusoutput)"),
             frozenset(), (0,), frozenset({"args"}), "subprocess"),
    SinkSpec("code_injection", _f(r"eval|exec|compile"), frozenset(), (0,), frozenset(), "dynamic code"),
    SinkSpec("code_injection", _f(r"PIL\.ImageMath\.(eval|unsafe_eval)"), frozenset(), (0,), frozenset(), "Pillow ImageMath expression"),
    SinkSpec("xxe", _f(r"lxml\.etree\.(fromstring|XML|parse)|xml\.(sax|dom\.pulldom|dom\.minidom)\.(parse|parseString)"),
             frozenset(), (0,), frozenset({"source", "text"}), "XML parser"),
    SinkSpec("path_traversal", _f(r"open|io\.open|codecs\.open|os\.(remove|unlink|rmdir|listdir|"
             r"makedirs|mkdir|rename|stat|walk|scandir)|shutil\.(copy|copy2|copyfile|move|rmtree|copytree)|"
             r"flask\.send_file|send_file|flask\.send_from_directory|send_from_directory|"
             r"(fastapi\.responses\.|starlette\.responses\.)?FileResponse"),
             frozenset(), (0, 1), frozenset({"path", "filename", "file"}), "file access"),
    SinkSpec("path_traversal", None, frozenset({"read_text", "read_bytes", "write_text", "write_bytes",
             "open"}), (), frozenset(), "pathlib file access", receiver=True,
             receiver_hint=_f(r"Path\(|\bpath\b|_path\b|\bfile")),
    SinkSpec("ssrf", _f(r"requests\.(get|post|put|patch|delete|head|options|request)|"
             r"httpx\.(get|post|put|patch|delete|head|options|request|stream)|"
             r"urllib\.request\.(urlopen|urlretrieve|Request)|urllib3\.\w+|aiohttp\.request|"
             r"http\.client\.HTTP(S)?Connection"),
             frozenset(), (0, 1), frozenset({"url"}), "outbound HTTP request"),
    SinkSpec("ssrf", None, frozenset({"get", "post", "put", "request", "fetch"}), (0,), frozenset({"url"}),
             "outbound HTTP request", receiver_hint=_f(r"(session|client|http)\b|httpx|aiohttp")),
    SinkSpec("ssti", _f(r"flask\.render_template_string|render_template_string|jinja2\.Template|"
             r"mako\.template\.Template|django\.template\.Template|Template"),
             frozenset({"from_string"}), (0,), frozenset({"source"}), "template compilation"),
    SinkSpec("xss", _f(r"flask\.Markup|markupsafe\.Markup|Markup|django\.utils\.safestring\.mark_safe|mark_safe|"
             r"django\.http\.HttpResponse|HttpResponse|(fastapi|starlette)\.responses\.HTMLResponse|HTMLResponse"),
             frozenset(), (0,), frozenset({"content"}), "HTML response"),
    SinkSpec("deserialization", _f(r"pickle\.loads?|cPickle\.loads?|_pickle\.loads?|marshal\.loads?|"
             r"dill\.loads?|jsonpickle\.decode|yaml\.unsafe_load|yaml\.load(_all)?|shelve\.open|"
             r"pandas\.read_pickle|joblib\.load|torch\.load"),
             frozenset(), (0,), frozenset({"data"}), "deserialization"),
    SinkSpec("regex_dos", _f(r"re\.(compile|match|search|fullmatch|sub|subn|findall|finditer|split)|regex\.(compile|match|search|sub)"),
             frozenset(), (0,), frozenset({"pattern"}), "regular expression built from input"),
    SinkSpec("email_injection", None, frozenset({"sendmail"}), (0, 1, 2), frozenset(), "SMTP envelope or message"),
    SinkSpec("open_redirect", _f(r"flask\.redirect|redirect|django\.shortcuts\.redirect|"
             r"django\.http\.HttpResponseRedirect|HttpResponseRedirect|"
             r"(fastapi|starlette)\.responses\.RedirectResponse|RedirectResponse"),
             frozenset(), (0,), frozenset({"url", "location"}), "redirect"),
    SinkSpec("nosql_injection", None, frozenset({"find", "find_one", "aggregate", "update_one",
             "update_many", "delete_one", "delete_many", "count_documents", "find_one_and_update"}),
             (0,), frozenset({"filter"}), "MongoDB query", receiver_hint=_f(r"coll|\bdb\b|mongo|\bcol\b|\.db\.")),
    SinkSpec("ldap_injection", None, frozenset({"search_s", "search_ext_s", "search_st"}), (2,),
             frozenset({"filterstr"}), "LDAP search"),
    SinkSpec("xpath_injection", _f(r"lxml\.etree\.XPath"), frozenset({"xpath"}), (0,), frozenset(), "XPath query"),
    SinkSpec("unsafe_reflection", _f(r"importlib\.import_module|__import__"), frozenset(), (0,), frozenset(),
             "dynamic import"),
    SinkSpec("unsafe_reflection", _f(r"getattr"), frozenset(), (1,), frozenset(), "dynamic attribute lookup"),
)

UNIVERSAL_SANITIZERS = re.compile(
    r"^(int|float|bool|len|abs|round|uuid\.UUID|UUID|ipaddress\.ip_address|ipaddress\.ip_network|"
    r"datetime\.fromisoformat|decimal\.Decimal|Decimal|ord|chr|hash|id|isinstance|type)$")
CLASS_SANITIZERS: tuple[tuple[re.Pattern[str], frozenset[str]], ...] = (
    (_f(r"re\.escape"), frozenset({"xss", "ssti", "command_injection", "nosql_injection", "ldap_injection", "regex_dos"})),
    (_f(r"(shlex|pipes)\.quote|quote"), frozenset({"command_injection"})),
    (_f(r"(werkzeug\.utils\.)?secure_filename|os\.path\.basename|pathlib\.PurePath\.name|"
        r"django\.utils\.text\.get_valid_filename|get_valid_filename"), frozenset({"path_traversal"})),
    (_f(r"(html|markupsafe|django\.utils\.html|flask)\.escape|escape|bleach\.clean|bleach\.linkify|"
        r"django\.utils\.html\.(conditional_escape|strip_tags)|conditional_escape|strip_tags|"
        r"cgi\.escape|nh3\.clean|html_sanitizer"), frozenset({"xss", "ssti"})),
    (_f(r"urllib\.parse\.quote(_plus)?|quote_plus|urllib\.parse\.urlencode|urlencode"),
     frozenset({"ssrf", "open_redirect", "command_injection", "ldap_injection"})),
    (_f(r"(ldap\.filter\.|ldap3\.utils\.conv\.)?escape_filter_chars|escape_filter_chars"),
     frozenset({"ldap_injection"})),
    (_f(r"json\.dumps|json\.loads"), frozenset({"sql_injection", "command_injection", "path_traversal"})),
    (_f(r"url_has_allowed_host_and_scheme|django\.utils\.http\.url_has_allowed_host_and_scheme|"
        r"is_safe_url|django\.utils\.http\.is_safe_url|safe_join|werkzeug\.security\.safe_join"),
     frozenset({"open_redirect", "path_traversal"})),
)
HEURISTIC_VALIDATOR = re.compile(r"(^|\.|_)(validate|sanitize|sanitise|clean|is_safe|check_url|"
                                 r"verify_url|allowlist|whitelist|normalize_path|safe_path)", re.I)
PROPAGATORS = re.compile(
    r"^(str|bytes|bytearray|repr|format|list|tuple|set|dict|sorted|reversed|bytes\.decode|"
    r"os\.path\.(join|normpath|abspath|realpath|expanduser|dirname|splitext|split)|"
    r"posixpath\.join|urllib\.parse\.(urljoin|unquote|unquote_plus|urlparse|urlsplit|parse_qs)|"
    r"urljoin|unquote|urlparse|pathlib\.(Path|PurePath|PosixPath)|Path|PurePath|"
    r"base64\.\w+|json\.loads|yaml\.safe_load|shlex\.split|"
    r"(fastapi\.)?Query|(fastapi\.)?Path|(fastapi\.)?Body|(fastapi\.)?Form|(fastapi\.)?Header|(fastapi\.)?Cookie)$")
PROPAGATING_METHODS = frozenset({
    "format", "format_map", "join", "strip", "lstrip", "rstrip", "lower", "upper", "title", "replace",
    "decode", "encode", "split", "rsplit", "splitlines", "partition", "rpartition", "casefold",
    "capitalize", "swapcase", "removeprefix", "removesuffix", "zfill", "ljust", "rjust", "center",
    "get", "getlist", "items", "values", "keys", "pop", "setdefault", "copy", "read", "readline",
    "readlines", "json", "text", "get_json", "getvalue", "append", "extend", "update", "expandtabs",
    "dict", "to_dict", "decode_utf8", "resolve", "joinpath", "with_name", "with_suffix", "as_posix", "__str__",
})
TAINTED_REQUEST_ATTRS = frozenset({
    "args", "form", "json", "values", "cookies", "headers", "data", "files", "GET", "POST", "body",
    "COOKIES", "META", "FILES", "query_params", "path_params", "query", "params", "stream", "url",
    "full_path", "path", "query_string", "get_json", "get_data", "host", "referrer", "base_url",
    "content", "text",
})
REQUEST_NAMES = frozenset({"request", "req", "flask_request", "self.request"})
ROUTE_ATTRS = frozenset({"get", "post", "put", "delete", "patch", "route", "api_route", "head",
                         "options", "websocket", "websocket_route"})
ROUTE_OBJECT_ANNOTATIONS = frozenset({
    "Request", "Response", "BackgroundTasks", "Session", "WebSocket", "HTTPConnection", "AsyncSession",
    "SecurityScopes",
})
NUMERIC_ANNOTATIONS = frozenset({"int", "float", "bool", "UUID", "datetime", "date", "time",
                                 "Decimal", "timedelta", "uuid.UUID", "IPv4Address", "IPv6Address"})
TERMINATORS = (ast.Raise, ast.Return, ast.Continue, ast.Break)
MAX_ITER = 4
MAX_TRACE = 14


# ------------------------------------------------------------------------------------ taint

@dataclass(frozen=True)
class Taint:
    kind: str  # http | param | env | external | queue | cli
    origin: str
    steps: tuple[TraceStep, ...]
    sanitized: frozenset[str] = frozenset()
    weak: tuple[str, ...] = ()  # heuristic validators applied
    param: str = ""  # symbolic parameter name for summaries

    def extend(self, step: TraceStep) -> Taint:
        steps = self.steps if len(self.steps) >= MAX_TRACE else (*self.steps, step)
        return Taint(self.kind, self.origin, steps, self.sanitized, self.weak, self.param)

    def sanitize(self, classes: frozenset[str], step: TraceStep) -> Taint:
        return Taint(self.kind, self.origin, (*self.steps, step)[:MAX_TRACE],
                     self.sanitized | classes, self.weak, self.param)

    def weakly(self, name: str, step: TraceStep) -> Taint:
        return Taint(self.kind, self.origin, (*self.steps, step)[:MAX_TRACE], self.sanitized,
                     (*self.weak, name), self.param)


def _merge(taints: list[Taint]) -> Taint | None:
    if not taints:
        return None
    return min(taints, key=lambda t: (len(t.sanitized), len(t.weak), len(t.steps)))


@dataclass
class Hit:
    vuln: str
    sink_desc: str
    path: str
    line: int
    code: str
    taint: Taint
    function: str
    callee_trace: tuple[TraceStep, ...] = ()


@dataclass
class FuncInfo:
    name: str
    qual: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    file: SourceFile
    params: list[str]
    route: bool
    class_name: str = ""
    # summary
    param_sinks: dict[str, list[Hit]] = field(default_factory=dict)
    returns_params: set[str] = field(default_factory=set)
    returns_source: Taint | None = None

    def signature(self) -> tuple[object, ...]:
        return (
            tuple(sorted((p, len(v)) for p, v in self.param_sinks.items())),
            tuple(sorted(self.returns_params)),
            self.returns_source is not None,
        )


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    if isinstance(node, ast.Call):
        return _dotted(node.func) + "()" if _dotted(node.func) else ""
    if isinstance(node, ast.Subscript):
        return _dotted(node.value)
    return ""


def _is_const_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


class FileContext:
    def __init__(self, sf: SourceFile, tree: ast.Module) -> None:
        self.sf = sf
        self.tree = tree
        self.imports: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.imports[(a.asname or a.name).split(".")[0]] = (
                        a.name if a.asname else a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.imports[a.asname or a.name] = f"{node.module}.{a.name}"
        self.lines = sf.text.splitlines()

    def resolve(self, dotted: str) -> str:
        head, _, rest = dotted.partition(".")
        base = self.imports.get(head)
        if base is None:
            return dotted
        return f"{base}.{rest}" if rest else base

    def code(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()[:200]
        return ""


# attributes that are not model fields, or are too generic to say anything about the value read from them
_STORED_IGNORE = frozenset({"id", "pk", "objects", "data", "value", "values", "get", "post", "args", "kwargs", "request", "user",
                            "session", "cookies", "headers", "files", "form", "query", "json", "text", "content", "status", "code"})
_STORED_BASES = re.compile(r"^(?:self|cls|request|req|g|session|flask\.g|flask\.session|args|kwargs|os\.environ|sys|settings|config)$")
_STORED_WRITERS = frozenset({"create", "update", "update_or_create", "get_or_create", "bulk_create", "insert", "insert_one", "update_one",
                             "set", "setdefault"})


class ProjectIndex:
    """All functions across files, for name-based call resolution."""

    def __init__(self) -> None:
        self.by_name: dict[str, list[FuncInfo]] = {}
        self.funcs: list[FuncInfo] = []
        # field name -> (taint, path, line) of a write of request data into `obj.field` / `Model(field=...)`
        self.stored: dict[str, tuple[Taint, str, int]] = {}

    def add(self, fi: FuncInfo) -> None:
        self.funcs.append(fi)
        self.by_name.setdefault(fi.name, []).append(fi)

    def resolve(self, ctx: FileContext, call: ast.Call, current: FuncInfo | None) -> FuncInfo | None:
        func = call.func
        name = ""
        prefer_class = ""
        if isinstance(func, ast.Name):
            name = func.id
            imported = ctx.imports.get(name, "")
            if imported:
                name = imported.rsplit(".", 1)[-1]
        elif isinstance(func, ast.Attribute):
            recv = _dotted(func.value)
            name = func.attr
            if recv in ("self", "cls") and current is not None:
                prefer_class = current.class_name
            elif recv.split(".")[0] in ctx.imports:
                pass  # module.function
            elif recv and not recv.endswith(")"):
                pass  # obj.method: resolved only when the name is unique project-wide
        cands = self.by_name.get(name, [])
        if prefer_class:
            same = [c for c in cands if c.class_name == prefer_class]
            if len(same) == 1:
                return same[0]
        if len(cands) == 1:
            return cands[0]
        return None


# ------------------------------------------------------------------------------- analyzer

class FunctionAnalyzer:
    def __init__(self, fi: FuncInfo, ctx: FileContext, index: ProjectIndex) -> None:
        self.fi = fi
        self.ctx = ctx
        self.index = index
        self.env: dict[str, Taint] = {}
        self.hits: list[Hit] = []
        self.returned: list[Taint] = []

    # ---- helpers
    def step(self, node: ast.AST, kind: str, desc: str) -> TraceStep:
        line = getattr(node, "lineno", 0)
        return TraceStep(self.ctx.sf.path, line, kind, desc, self.ctx.code(line))

    def seed(self) -> None:
        a = self.fi.node.args
        allargs = [*a.posonlyargs, *a.args, *a.kwonlyargs]
        defaults: dict[str, ast.AST] = {}
        pos = [*a.posonlyargs, *a.args]
        for arg, dflt in zip(reversed(pos), reversed(a.defaults), strict=False):
            defaults[arg.arg] = dflt
        for kwarg, kwdflt in zip(a.kwonlyargs, a.kw_defaults, strict=True):
            if kwdflt is not None:
                defaults[kwarg.arg] = kwdflt
        route_path_params = self._route_path_params()
        for arg in allargs:
            name = arg.arg
            if name in ("self", "cls"):
                continue
            ann = _dotted(arg.annotation) if arg.annotation is not None else ""
            ann_tail = ann.split(".")[-1] if ann else ""
            if isinstance(arg.annotation, ast.Subscript):  # Optional[int], list[int] ...
                inner = ast.unparse(arg.annotation)
                ann_tail = re.sub(r"^(Optional|Annotated|List|list|Union)\[", "", inner).split(",")[0].rstrip("]")
                ann_tail = ann_tail.split(".")[-1]
            dflt_node = defaults.get(name)
            dflt_name = _dotted(dflt_node) if dflt_node is not None else ""
            if self.fi.route:
                if dflt_name.endswith(("Depends", "Security")):
                    continue
                if ann_tail in ROUTE_OBJECT_ANNOTATIONS or name in ("request", "response"):
                    continue  # request object: handled through attribute sources
                if name in route_path_params["numeric"] or ann_tail in NUMERIC_ANNOTATIONS:
                    continue
                self.env[name] = Taint(
                    "http", f"route parameter '{name}'",
                    (self.step(self.fi.node, "source", f"route parameter '{name}' is attacker-controlled"),))
            else:
                # generic / celery-style tasks: queue arguments are untrusted, others symbolic
                if ann_tail in NUMERIC_ANNOTATIONS:
                    continue
                if self._is_task():
                    self.env[name] = Taint("queue", f"task argument '{name}'",
                                           (self.step(self.fi.node, "source", f"queue task argument '{name}'"),))
                else:
                    self.env[name] = Taint("param", f"parameter '{name}'", (), param=name)

    def _route_path_params(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {"numeric": set()}
        for dec in self.fi.node.decorator_list:
            if isinstance(dec, ast.Call) and dec.args and _is_const_str(dec.args[0]):
                route = str(getattr(dec.args[0], "value", ""))
                for m in re.finditer(r"<(?:(int|float|uuid):)?(\w+)>", route):
                    if m.group(1):
                        out["numeric"].add(m.group(2))
        return out

    def _is_task(self) -> bool:
        for dec in self.fi.node.decorator_list:
            d = _dotted(dec.func if isinstance(dec, ast.Call) else dec)
            if d.endswith(("task", "shared_task")):
                return True
        return False

    # ---- expression taint
    def taint_of(self, node: ast.AST | None) -> Taint | None:
        if node is None or isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.Name):
            if node.id in self.env:
                return self.env[node.id]
            return None
        if isinstance(node, ast.Attribute):
            d = _dotted(node)
            if d in self.env:
                return self.env[d]
            src = self._request_source(node)
            if src:
                return src
            if d in ("sys.argv",):
                return Taint("cli", "sys.argv", (self.step(node, "source", "command-line argument"),))
            inner = self.taint_of(node.value)
            if inner is None and node.attr in self.index.stored and isinstance(node.ctx, ast.Load):
                w, wpath, wline = self.index.stored[node.attr]
                return Taint("stored", f"stored field '.{node.attr}' (set from {w.origin} at {wpath}:{wline})",
                             (self.step(node, "source", f"field '.{node.attr}' is read back; request data is stored into it at {wpath}:{wline}"),))
            return inner
        if isinstance(node, ast.Subscript):
            d = _dotted(node)
            if d == "os.environ":
                return Taint("env", "os.environ", (self.step(node, "source", "environment variable"),))
            if d == "sys.argv":
                return Taint("cli", "sys.argv", (self.step(node, "source", "command-line argument"),))
            return self.taint_of(node.value)
        if isinstance(node, ast.JoinedStr):
            ts = [self.taint_of(v.value) for v in node.values if isinstance(v, ast.FormattedValue)]
            t = _merge([x for x in ts if x is not None])
            return t.extend(self.step(node, "propagation", "interpolated into an f-string")) if t else None
        if isinstance(node, ast.FormattedValue):
            return self.taint_of(node.value)
        if isinstance(node, ast.BinOp):
            ts = [x for x in (self.taint_of(node.left), self.taint_of(node.right)) if x]
            t = _merge([x for x in ts if x is not None])
            if t and isinstance(node.op, (ast.Add, ast.Mod)):
                return t.extend(self.step(node, "propagation", "concatenated / %-formatted into a string"))
            return t if isinstance(node.op, (ast.Add, ast.Mod)) else None
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return _merge([x for x in (self.taint_of(e) for e in node.elts) if x])
        if isinstance(node, ast.Dict):
            return _merge([x for x in (self.taint_of(v) for v in node.values) if x])
        if isinstance(node, ast.IfExp):
            return _merge([x for x in (self.taint_of(node.body), self.taint_of(node.orelse)) if x])
        if isinstance(node, ast.BoolOp):
            return _merge([x for x in (self.taint_of(v) for v in node.values) if x])
        if isinstance(node, ast.Starred):
            return self.taint_of(node.value)
        if isinstance(node, ast.Await):
            return self.taint_of(node.value)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._comp(node, [node.elt])
        if isinstance(node, ast.DictComp):
            return self._comp(node, [node.key, node.value])
        if isinstance(node, ast.Call):
            return self.call_taint(node)
        if isinstance(node, ast.NamedExpr):
            t = self.taint_of(node.value)
            if t and isinstance(node.target, ast.Name):
                self.env[node.target.id] = t
            return t
        return None

    def _comp(self, node: ast.AST, elts: list[ast.AST]) -> Taint | None:
        saved = dict(self.env)
        for gen in getattr(node, "generators", []):
            t = self.taint_of(gen.iter)
            if t:
                self._bind(gen.target, t)
        out = _merge([x for x in (self.taint_of(e) for e in elts) if x])
        self.env = saved
        return out

    def _request_source(self, node: ast.Attribute) -> Taint | None:
        base: Any = node
        chain: list[str] = []
        while isinstance(base, ast.Attribute):
            chain.append(base.attr)
            base = base.value
        if isinstance(base, ast.Call):  # request.get_json().x
            base = base.func
            while isinstance(base, ast.Attribute):
                chain.append(base.attr)
                base = base.value
        if isinstance(base, ast.Name):
            root = base.id
            if root == "self" and chain and chain[-1] == "request":
                chain = chain[:-1]
                root = "self.request"
            if root in REQUEST_NAMES and chain and chain[-1] in TAINTED_REQUEST_ATTRS:
                return Taint("http", f"{root}.{'.'.join(reversed(chain))}",
                             (self.step(node, "source", f"HTTP input {root}.{'.'.join(reversed(chain))}"),))
        return None

    def call_taint(self, node: ast.Call) -> Taint | None:
        raw = _dotted(node.func)
        resolved = self.ctx.resolve(raw) if raw else ""
        # sources via call
        if resolved in ("input", "builtins.input"):
            return Taint("cli", "input()", (self.step(node, "source", "interactive input()"),))
        if resolved.endswith("get_unverified_header"):  # `kid` / `jku` come from the token's sender
            return Taint("http", "JWT header", (self.step(node, "source", "unverified JWT header"),))
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("namelist", "getnames") and not node.args:
            # archive member names are attacker-chosen, but only dangerous as a path (zip-slip)
            return Taint("external", f"archive member names ({raw})", (self.step(node, "source", "archive member names"),),
                         frozenset(VULN_CLASSES) - {"path_traversal"})
        if resolved in ("os.getenv", "os.environ.get"):
            return Taint("env", resolved, (self.step(node, "source", f"environment read {resolved}()"),))
        if re.fullmatch(r"requests\.(get|post|put|request)|httpx\.(get|post|put|request)|urllib\.request\.urlopen",
                        resolved):
            return Taint("external", resolved, (self.step(node, "source", f"external service response ({resolved})"),))
        # request.get_json(), request.args.get(...)
        if isinstance(node.func, ast.Attribute):
            recv_t = self.taint_of(node.func.value)
            if recv_t and node.func.attr in PROPAGATING_METHODS:
                return recv_t.extend(self.step(node, "propagation", f".{node.func.attr}() keeps the value tainted"))
            if node.func.attr in ("get_json", "get_data") and self._request_source(
                    ast.Attribute(value=node.func.value, attr="json")):
                return Taint("http", "request body", (self.step(node, "source", "HTTP request body"),))
        # sanitizers
        arg_taints = [self.taint_of(a) for a in node.args] + [self.taint_of(k.value) for k in node.keywords]
        any_t = _merge([t for t in arg_taints if t])
        short = raw.split(".")[-1] if raw else ""
        if any_t is not None:
            if UNIVERSAL_SANITIZERS.fullmatch(resolved) or UNIVERSAL_SANITIZERS.fullmatch(raw or ""):
                return None
            for pat, classes in CLASS_SANITIZERS:
                if pat.fullmatch(resolved) or pat.fullmatch(raw or "") or (short and pat.fullmatch(short)):
                    if resolved.endswith("quote") and "shlex" not in resolved and "pipes" not in resolved \
                            and resolved not in ("quote",) and "urllib" not in resolved:
                        continue
                    return any_t.sanitize(classes, self.step(node, "sanitizer", f"{raw}() neutralises {', '.join(sorted(classes))}"))
            if raw and HEURISTIC_VALIDATOR.search(raw) and self.index.resolve(self.ctx, node, self.fi) is None:
                return any_t.weakly(raw, self.step(node, "sanitizer", f"{raw}() looks like a validator (name heuristic only)"))
        # project functions: interprocedural
        callee = self.index.resolve(self.ctx, node, self.fi)
        if callee is not None:
            return self._call_project(node, callee)
        # known propagators
        if any_t is not None and (PROPAGATORS.fullmatch(resolved) or PROPAGATORS.fullmatch(raw or "")):
            return any_t.extend(self.step(node, "propagation", f"{raw}() keeps the value tainted"))
        return None

    # ---- interprocedural
    def _arg_map(self, node: ast.Call, callee: FuncInfo) -> dict[str, ast.AST]:
        params = [p for p in callee.params if p not in ("self", "cls")]
        out: dict[str, ast.AST] = {}
        for p, a in zip(params, node.args, strict=False):
            if not isinstance(a, ast.Starred):
                out[p] = a
        for kw in node.keywords:
            if kw.arg and kw.arg in params:
                out[kw.arg] = kw.value
        return out

    def _call_project(self, node: ast.Call, callee: FuncInfo) -> Taint | None:
        amap = self._arg_map(node, callee)
        result: list[Taint] = []
        call_step = self.step(node, "call", f"passed to {callee.qual}() ({callee.file.path})")
        for pname, expr in amap.items():
            t = self.taint_of(expr)
            if t is None:
                continue
            for hit in callee.param_sinks.get(pname, []):
                if hit.vuln in t.sanitized:
                    continue
                joined = t.extend(call_step)
                combined = Taint(joined.kind, joined.origin, (*joined.steps, *hit.taint.steps[-6:]), joined.sanitized,
                                 (*joined.weak, *hit.taint.weak), joined.param)
                nh = Hit(hit.vuln, hit.sink_desc, hit.path, hit.line, hit.code, combined, hit.function)
                if t.kind == "param" and t.param:
                    self._record_param_hit(t.param, nh)
                else:
                    self.hits.append(nh)
            if pname in callee.returns_params:
                result.append(t.extend(call_step).extend(self.step(node, "propagation",
                              f"{callee.qual}() returns its '{pname}' argument (possibly transformed)")))
        if callee.returns_source is not None:
            rs = callee.returns_source
            result.append(Taint(rs.kind, rs.origin, (*rs.steps, call_step), rs.sanitized, rs.weak))
        return _merge(result)

    def _record_param_hit(self, param: str, hit: Hit) -> None:
        bucket = self.fi.param_sinks.setdefault(param, [])
        if not any(h.vuln == hit.vuln and h.path == hit.path and h.line == hit.line for h in bucket):
            bucket.append(hit)

    # ---- sinks
    def _note_stored_write(self, attr: str, base: str, t: Taint | None, node: ast.AST) -> None:
        """Remember that request data is written into a field called `attr` (`user.profile.image = request...`,
        `Model(path=request...)`), so a later read of that field in another request is a stored source."""
        if t is None or t.kind != "http" or attr in _STORED_IGNORE or _STORED_BASES.match(base) or attr.startswith("_"):
            return
        self.index.stored.setdefault(attr, (t, self.ctx.sf.path, getattr(node, "lineno", 0)))

    def _note_stored_call(self, node: ast.Call, raw: str) -> None:
        last = raw.split(".")[-1]
        if not (last[:1].isupper() or last in _STORED_WRITERS):
            return
        for kw in node.keywords:
            if kw.arg:
                self._note_stored_write(kw.arg, "", self.taint_of(kw.value), node)

    def check_sink(self, node: ast.Call) -> None:
        raw = _dotted(node.func)
        if not raw:
            return
        self._note_stored_call(node, raw)
        resolved = self.ctx.resolve(raw)
        short = raw.split(".")[-1]
        recv_text = raw.rsplit(".", 1)[0] if "." in raw else ""
        recv_src = ast.unparse(node.func.value) if isinstance(node.func, ast.Attribute) else ""
        self._check_mass_assignment(node, raw, short)
        for spec in SINKS:
            matched = False
            if spec.full is not None and (spec.full.fullmatch(resolved) or (
                    "." not in raw and spec.full.fullmatch(raw))):
                matched = True
            if not matched and spec.methods and isinstance(node.func, ast.Attribute) and short in spec.methods:
                if spec.receiver_hint is None or spec.receiver_hint.search(recv_src):
                    matched = True
            if not matched:
                continue
            if spec.receiver_hint is not None and spec.full is not None and not (
                    spec.full.fullmatch(resolved)) and not spec.receiver_hint.search(recv_text):
                continue
            exprs: list[tuple[str, ast.AST]] = []
            if spec.receiver and isinstance(node.func, ast.Attribute):
                exprs.append(("receiver", node.func.value))
            for i in spec.args:
                if i < len(node.args) and not isinstance(node.args[i], ast.Starred):
                    exprs.append((f"argument {i}", node.args[i]))
            for kw in node.keywords:
                if kw.arg in spec.kwargs:
                    exprs.append((f"argument '{kw.arg}'", kw.value))
            if not self._sink_conditions(spec, node, resolved):
                continue
            for label, expr in exprs:
                t = self.taint_of(expr)
                if t is None or spec.vuln in t.sanitized:
                    continue
                if t.kind == "stored" and spec.vuln in ("xss", "ssti"):
                    continue  # templates escape stored values and generic field names are read everywhere: too noisy
                if spec.vuln == "sql_injection" and spec.args == (0,) and self._is_safe_sql_text(expr):
                    continue
                if spec.vuln == "open_redirect" and _fixed_local_prefix(expr):
                    continue
                sink_step = self.step(node, "sink", f"{spec.desc}: {raw}() receives tainted {label}")
                hit = Hit(spec.vuln, spec.desc, self.ctx.sf.path, node.lineno, self.ctx.code(node.lineno),
                          t.extend(sink_step), self.fi.qual)
                if t.kind == "param" and t.param:
                    self._record_param_hit(t.param, hit)
                else:
                    self.hits.append(hit)

    _MASS_WRITERS = frozenset({"create", "update", "get_or_create", "update_or_create", "bulk_create", "update_fields"})

    def _check_mass_assignment(self, node: ast.Call, raw: str, short: str) -> None:
        """`Model.objects.create(**request.data)`, `User(**request.POST.dict())`, `qs.update(**body)`: the client chooses every
        field, including role, is_staff or owner. Only a `**` of a whole request-derived mapping counts (an explicit dict
        or comprehension of chosen keys, and field-by-field keyword arguments, do not)."""
        if not (short in self._MASS_WRITERS or short[:1].isupper()):
            return
        for kw in node.keywords:
            if kw.arg is not None or isinstance(kw.value, (ast.Dict, ast.DictComp)):
                continue
            t = self.taint_of(kw.value)
            if t is None or "mass_assignment" in t.sanitized or t.kind == "stored":
                continue
            sink_step = self.step(node, "sink", f"model write: {raw}() receives the whole request mapping as keyword arguments")
            hit = Hit("mass_assignment", "model write", self.ctx.sf.path, node.lineno, self.ctx.code(node.lineno),
                      t.extend(sink_step), self.fi.qual)
            if t.kind == "param" and t.param:
                self._record_param_hit(t.param, hit)
            else:
                self.hits.append(hit)

    def _is_safe_sql_text(self, expr: ast.AST) -> bool:
        return isinstance(expr, ast.Constant)

    def _sink_conditions(self, spec: SinkSpec, node: ast.Call, resolved: str) -> bool:
        if spec.vuln == "command_injection" and resolved.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    return True
                if kw.arg == "shell" and not isinstance(kw.value, ast.Constant):
                    return True
            return resolved in ("subprocess.getoutput", "subprocess.getstatusoutput")
        if spec.vuln == "deserialization" and resolved.startswith("yaml.load"):
            for kw in node.keywords:
                if kw.arg == "Loader" and re.search(r"Safe|CSafe", ast.unparse(kw.value)):
                    return False
            if len(node.args) > 1 and re.search(r"Safe|CSafe", ast.unparse(node.args[1])):
                return False
        if spec.vuln == "xss" and resolved in ("django.http.HttpResponse", "HttpResponse"):
            for kw in node.keywords:
                if kw.arg == "content_type" and "json" in ast.unparse(kw.value):
                    return False
        if spec.vuln == "ssti" and resolved == "Template" and not self.ctx.imports.get("Template", "").startswith(
                ("jinja2", "mako", "django")):
            return False
        if spec.vuln == "xxe":
            text = self.ctx.sf.text
            if resolved.startswith("lxml."):  # lxml resolves entities by default; a parser configured otherwise is the fix
                return not re.search(r"resolve_entities\s*=\s*False", text)
            # the expat-based parsers refuse external entities until a feature turns them on
            return bool(re.search(r"feature_external_(?:ges|pes)|resolve_entities\s*=\s*True", text))
        if spec.vuln == "unsafe_reflection" and resolved == "getattr" and len(node.args) < 2:
            return False
        if spec.vuln == "path_traversal" and spec.full is not None and resolved in ("open", "builtins.open"):
            # reading a path from an opened mode of write/read is both risky; keep
            return True
        return True

    # ---- statements
    def run(self) -> None:
        self.seed()
        self.block(self.fi.node.body)

    def block(self, stmts: list[ast.stmt]) -> None:
        for st in stmts:
            self.stmt(st)

    def _bind(self, target: ast.AST, t: Taint | None) -> None:
        if isinstance(target, ast.Name):
            if t is None:
                self.env.pop(target.id, None)
            else:
                self.env[target.id] = t.extend(self.step(target, "propagation", f"assigned to '{target.id}'")) \
                    if (not t.steps or t.steps[-1].line != getattr(target, "lineno", -1)) else t
        elif isinstance(target, (ast.Tuple, ast.List)):
            for el in target.elts:
                self._bind(el.value if isinstance(el, ast.Starred) else el, t)
        elif isinstance(target, ast.Attribute):
            self._note_stored_write(target.attr, ast.unparse(target.value), t, target)
            d = _dotted(target)
            if d:
                if t is None:
                    self.env.pop(d, None)
                else:
                    self.env[d] = t
        elif isinstance(target, ast.Subscript):
            d = _dotted(target.value)
            if d and t is not None:
                self.env[d] = t

    def _visit_calls(self, node: ast.AST | None) -> None:
        if node is None:
            return
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                self.check_sink(sub)
                # force interprocedural hit collection for statement-level calls
                callee = self.index.resolve(self.ctx, sub, self.fi)
                if callee is not None:
                    self._call_project(sub, callee)

    def stmt(self, st: ast.stmt) -> None:  # noqa: C901
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # nested definitions are analysed as their own functions
        if isinstance(st, ast.Assign):
            self._visit_calls(st.value)
            t = self.taint_of(st.value)
            for tgt in st.targets:
                self._bind(tgt, t)
        elif isinstance(st, ast.AnnAssign):
            self._visit_calls(st.value)
            if st.value is not None:
                self._bind(st.target, self.taint_of(st.value))
        elif isinstance(st, ast.AugAssign):
            self._visit_calls(st.value)
            t = self.taint_of(st.value)
            cur = self.taint_of(st.target)
            m = _merge([x for x in (t, cur) if x])
            if m is not None:
                self._bind(st.target, m)
        elif isinstance(st, ast.Expr):
            self._visit_calls(st.value)
            if isinstance(st.value, ast.Call):
                self._mutator(st.value)
        elif isinstance(st, ast.Return):
            self._visit_calls(st.value)
            t = self.taint_of(st.value)
            if t is not None:
                self.returned.append(t)
                if self.fi.route:
                    self._route_return(st, t)
        elif isinstance(st, (ast.If,)):
            self._visit_calls(st.test)
            self._guard(st)
            saved = dict(self.env)
            self.block(st.body)
            then_env = self.env
            self.env = dict(saved)
            self.block(st.orelse)
            for k, v in then_env.items():
                if k not in self.env or len(v.sanitized) < len(self.env[k].sanitized):
                    self.env[k] = v
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self._visit_calls(st.iter)
            it = self.taint_of(st.iter)
            for _ in range(2):
                self._bind(st.target, it)
                self.block(st.body)
            self.block(st.orelse)
        elif isinstance(st, ast.While):
            self._visit_calls(st.test)
            for _ in range(2):
                self.block(st.body)
            self.block(st.orelse)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                self._visit_calls(item.context_expr)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, self.taint_of(item.context_expr))
            self.block(st.body)
        elif isinstance(st, ast.Try):
            self.block(st.body)
            for h in st.handlers:
                self.block(h.body)
            self.block(st.orelse)
            self.block(st.finalbody)
        elif isinstance(st, ast.Assert):
            self._guard_assert(st)
        elif isinstance(st, ast.Delete):
            for tgt in st.targets:
                if isinstance(tgt, ast.Name):
                    self.env.pop(tgt.id, None)
        elif isinstance(st, ast.Match):
            for case in st.cases:
                self.block(case.body)
        else:
            for sub in ast.iter_child_nodes(st):
                if isinstance(sub, ast.expr):
                    self._visit_calls(sub)

    def _mutator(self, call: ast.Call) -> None:
        """`items.append(tainted)` / `d.update(tainted)` taint the receiver container."""
        if isinstance(call.func, ast.Attribute) and call.func.attr in ("append", "extend", "update", "add", "insert"):
            recv = _dotted(call.func.value)
            t = _merge([x for x in (self.taint_of(a) for a in call.args) if x])
            if recv and t is not None:
                self.env[recv] = t

    def _route_return(self, st: ast.Return, t: Taint) -> None:
        if "xss" in t.sanitized or t.kind == "param":
            return
        val = st.value
        if isinstance(val, (ast.JoinedStr, ast.BinOp)) and self._has_html_literal(val):
            sink_step = self.step(st, "sink", "route returns an HTML string containing tainted data (default text/html)")
            self.hits.append(Hit("xss", "HTML response body", self.ctx.sf.path, st.lineno,
                                 self.ctx.code(st.lineno), t.extend(sink_step), self.fi.qual))

    @staticmethod
    def _has_html_literal(node: ast.AST) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search(r"<\w+[^>]*>|</\w+>", n.value):
                return True
        return False

    def _guard(self, st: ast.If) -> None:
        """Allow-list / validator guards: `if x not in ALLOWED: raise|return`."""
        test = st.test
        terminates = bool(st.body) and isinstance(st.body[-1], TERMINATORS)
        if not terminates:
            return
        names: list[tuple[str, str]] = []
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn) \
                and isinstance(test.left, ast.Name):
            names.append((test.left.id, "allow-list membership check"))
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Call):
            c = test.operand
            fn = _dotted(c.func)
            if fn.endswith(("isdigit", "isalnum", "isnumeric", "isidentifier", "isalpha")) and isinstance(
                    c.func, ast.Attribute) and isinstance(c.func.value, ast.Name):
                names.append((c.func.value.id, f"{fn}() character-class check"))
            elif re.search(r"fullmatch|match", fn) and c.args:
                for a in c.args:
                    if isinstance(a, ast.Name):
                        names.append((a.id, "regex whole-value check"))
            elif HEURISTIC_VALIDATOR.search(fn) or re.search(r"url_has_allowed_host_and_scheme|is_safe_url", fn):
                for a in c.args[:1]:
                    if isinstance(a, ast.Name) and a.id in self.env:
                        full = re.search(r"url_has_allowed_host_and_scheme|is_safe_url", fn)
                        t = self.env[a.id]
                        step = self.step(st, "sanitizer", f"guard {fn}() rejects invalid values")
                        self.env[a.id] = (t.sanitize(frozenset({"open_redirect", "ssrf", "path_traversal"}), step)
                                          if full else t.weakly(fn, step))
        for name, why in names:
            if name in self.env:
                t = self.env[name]
                allc = frozenset(VULN_CLASSES)
                self.env[name] = t.sanitize(allc, self.step(st, "sanitizer", f"guard: {why} on '{name}' then reject"))

    def _guard_assert(self, st: ast.Assert) -> None:
        test = st.test
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.In) \
                and isinstance(test.left, ast.Name) and test.left.id in self.env:
            t = self.env[test.left.id]
            self.env[test.left.id] = t.sanitize(frozenset(VULN_CLASSES), self.step(st, "sanitizer", "assert allow-list membership"))


# ------------------------------------------------------------------------------ driver

def _collect_functions(ctx: FileContext, index: ProjectIndex) -> None:
    def walk(body: list[ast.stmt], cls: str, prefix: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                walk(node.body, node.name, f"{prefix}{node.name}.")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = node.args
                params = [x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs]]
                fi = FuncInfo(node.name, f"{prefix}{node.name}", node, ctx.sf, params,
                              _is_route(node, params, ctx, cls), cls)
                index.add(fi)
                walk(node.body, cls, f"{prefix}{node.name}.")
    walk(ctx.tree.body, "", "")


def _is_route(node: ast.FunctionDef | ast.AsyncFunctionDef, params: list[str], ctx: FileContext, cls: str) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in ROUTE_ATTRS:
            return True
        d = _dotted(target)
        if d.endswith(("api_view", "action", "csrf_exempt")) and "api_view" in d:
            return True
    if params[:1] == ["request"] and (
            "django" in ctx.sf.text or "rest_framework" in ctx.sf.text) and not node.name.startswith("_"):
        return True
    if cls and len(params) >= 2 and params[:2] == ["self", "request"] and node.name in (
            "get", "post", "put", "patch", "delete", "list", "create", "retrieve", "update", "destroy"):
        return True
    return False


def analyze(files: list[SourceFile], checkpoint: Callable[[], None] = lambda: None) -> tuple[list[EngineFinding], list[str], int]:
    """Return (findings, warnings, files_analyzed)."""
    index = ProjectIndex()
    contexts: list[FileContext] = []
    warnings: list[str] = []
    for sf in files:
        checkpoint()
        try:
            tree = parse_python(sf.text, filename=sf.path)
        except (SyntaxError, ValueError) as exc:
            warnings.append(f"{sf.path}: not parseable as Python ({exc.__class__.__name__}); skipped")
            continue
        except RecursionError:
            warnings.append(f"{sf.path}: nesting too deep to analyse; skipped")
            continue
        ctx = FileContext(sf, tree)
        contexts.append(ctx)
        _collect_functions(ctx, index)
    ctx_by_path = {c.sf.path: c for c in contexts}
    final_hits: list[Hit] = []
    for it in range(MAX_ITER):
        checkpoint()
        before = [f.signature() for f in index.funcs]
        stored_before = set(index.stored)
        final_hits = []
        for fi in index.funcs:
            ctx = ctx_by_path[fi.file.path]
            an = FunctionAnalyzer(fi, ctx, index)
            try:
                an.run()
            except RecursionError:
                warnings.append(f"{fi.file.path}:{fi.qual}: expression nesting too deep; function skipped")
                continue
            final_hits.extend(an.hits)
            for t in an.returned:
                if t.kind == "param" and t.param:
                    fi.returns_params.add(t.param)
                elif fi.returns_source is None:
                    fi.returns_source = t
        if [f.signature() for f in index.funcs] == before and set(index.stored) == stored_before and it > 0:
            break
    findings = [_to_finding(h) for h in _dedupe(final_hits)]
    return findings, warnings, len(contexts)


def _dedupe(hits: list[Hit]) -> list[Hit]:
    best: dict[tuple[str, str, int, str], Hit] = {}
    for h in hits:
        key = (h.vuln, h.path, h.line, h.taint.origin)
        cur = best.get(key)
        if cur is None or len(h.taint.steps) < len(cur.taint.steps):
            best[key] = h
    return list(best.values())


def _to_finding(h: Hit) -> EngineFinding:
    spec = VULN_CLASSES[h.vuln]
    t = h.taint
    files = {s.path for s in t.steps}
    interproc = any(s.kind == "call" for s in t.steps)
    if t.kind == "http" and not t.weak and not interproc:
        conf = "probable"
    elif t.kind in ("http", "queue") and not t.weak:
        conf = "probable" if len(files) <= 2 else "potential"
    elif t.kind in ("env", "cli"):
        conf = "potential"
    else:
        conf = "potential"
    if t.weak:
        conf = "needs_review"
    sev = str(spec["severity"])
    if t.kind in ("env", "cli") and sev in ("high",):
        sev = "medium"
    if t.kind == "external" and sev == "high":
        sev = "medium"
    if t.kind == "stored" and sev in ("high", "critical"):
        sev = "medium"
    stored_note = (" The value was stored from request data earlier and is read back here (second-order flow); "
                   "it is exploitable only if the write path does not validate it." if t.kind == "stored" else "")
    note = f" Heuristic validator(s) seen: {', '.join(t.weak)} (name-based; not proven to sanitise)." if t.weak else ""
    expl = (f"Untrusted data from {t.origin} ({t.kind}) reaches {h.sink_desc} at {h.path}:{h.line} "
            f"without a sanitiser for {h.vuln.replace('_', ' ')}"
            + (f", crossing {len(files)} file(s)." if interproc else ".") + note + stored_note)
    return EngineFinding(
        rule_id=str(spec["rule"]), engine="injection", title=str(spec["title"]),
        message=f"{spec['title']}: {t.origin} flows to {h.sink_desc}.{note}", severity=sev,
        confidence=conf, path=h.path, line=h.line, cwe=list(spec["cwe"]),
        owasp=list(spec["owasp"]), category=str(spec["category"]), code=h.code,
        trace=list(t.steps), remediation=str(spec["fix"]), secure_example=str(spec["example"]),
        impact=str(spec["impact"]), explanation=expl,
        extra={"function": h.function, "source_kind": t.kind, "interprocedural": str(interproc).lower(),
               "vuln_class": h.vuln},
        anchor=f"{h.vuln}|{h.function}|{t.origin}|{h.code}",
    )
