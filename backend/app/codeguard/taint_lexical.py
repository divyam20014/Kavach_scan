"""Source-to-sink analysis for JavaScript/TypeScript, Java, C#, PHP and Go.

This is a *lexical, intraprocedural* analysis: statements are split out of the text, variables are
tracked per function body, and sinks are matched on the statement text. It is deliberately less
precise than the Python AST engine, and every finding it raises carries at most ``potential``
confidence plus an explicit note. There is no call graph, so a source in one function and a sink in
another is *not* connected here (reported in CODEGUARD_LIMITATIONS.md).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from app.codeguard.model import EngineFinding, SourceFile, TraceStep
from app.codeguard.taint_python import VULN_CLASSES

IDENT = r"[A-Za-z_$][\w$]*"


@dataclass(frozen=True)
class LexSink:
    vuln: str
    rx: re.Pattern[str]
    desc: str
    first_arg_only: bool = False  # parameterised-query semantics: only the query text matters
    needs_file: re.Pattern[str] | None = None


def _c(p: str) -> re.Pattern[str]:
    return re.compile(p)


@dataclass(frozen=True)
class LangSpec:
    sources: re.Pattern[str]
    sinks: tuple[LexSink, ...]
    sanitizers: tuple[tuple[re.Pattern[str], frozenset[str]], ...]
    func_start: re.Pattern[str]
    assign: re.Pattern[str]
    param_sources: re.Pattern[str] | None = None  # annotated handler parameters
    comment: str = "//"
    # C/C++: input arrives through an output buffer (`fgets(buf, ...)`, `cin >> x`); each
    # alternative captures the buffer name.
    out_sources: re.Pattern[str] | None = None
    # C/C++: `sprintf(dst, fmt, src)`-style calls copy their later arguments into group 1.
    copy_calls: re.Pattern[str] | None = None
    # Kotlin/Scala: `"... $name"` interpolates a variable without braces.
    interp: bool = False


_NUM = frozenset(VULN_CLASSES)

JS = LangSpec(
    sources=_c(r"\b(req|request|ctx\.request)\.(query|body|params|headers|cookies|files|file|url|originalUrl|hostname)\b"
               r"|\bctx\.(query|params)\b|\bprocess\.argv\b|\bevent\.(body|queryStringParameters|pathParameters)\b"),
    sinks=(
        LexSink("sql_injection", _c(r"\.(query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|queryRaw|run|all|get)\s*\("),
                "SQL execution", True),
        LexSink("command_injection", _c(r"\b(child_process\.)?(exec|execSync)\s*\(|\bspawn(Sync)?\s*\([^)]*shell\s*:\s*true"),
                "shell command", needs_file=_c(r"child_process|shelljs")),
        LexSink("code_injection", _c(r"\beval\s*\(|new\s+Function\s*\(|\bvm\.(runIn\w+|Script)\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"\bfs(\.promises)?\.(readFile|readFileSync|writeFile|writeFileSync|createReadStream|"
                                     r"createWriteStream|unlink|unlinkSync|readdir|readdirSync|appendFile|rm|rmSync|stat)\s*\(|"
                                     r"\bres\.(sendFile|download)\s*\(|\bsendFile\s*\("), "file access"),
        LexSink("ssrf", _c(r"\baxios(\.(get|post|put|delete|request|head|patch))?\s*\(|\bfetch\s*\(|"
                           r"\bhttps?\.(get|request)\s*\(|\bgot(\.\w+)?\s*\(|\brequest(\.\w+)?\s*\(\s*(\{|\w)|\bsuperagent\.\w+\s*\("),
                "outbound HTTP request"),
        LexSink("xss", _c(r"\bres\.(send|write|end)\s*\(|\.innerHTML\s*=|\bdocument\.write\s*\(|dangerouslySetInnerHTML"),
                "HTML response"),
        LexSink("open_redirect", _c(r"\bres\.redirect\s*\(|\bwindow\.location(\.href)?\s*="), "redirect"),
        LexSink("ssti", _c(r"\b(ejs|pug|jade|handlebars|Handlebars|nunjucks|mustache|Mustache)\.(render|compile|renderString)\s*\("),
                "template compilation"),
        LexSink("deserialization", _c(r"\bunserialize\s*\(|yaml\.load\s*\("), "deserialization"),
        LexSink("nosql_injection", _c(r"\.(find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|aggregate|"
                                      r"countDocuments)\s*\(|\$where"), "MongoDB query", True),
    ),
    sanitizers=(
        (_c(r"\b(parseInt|parseFloat|Number|Boolean)\s*\(|\bMath\.(floor|round|trunc)\s*\(|\bBigInt\s*\("), _NUM),
        (_c(r"\b(escapeHtml|escape|DOMPurify\.sanitize|he\.encode|validator\.escape|xss|sanitizeHtml|encodeURIComponent)\s*\("),
         frozenset({"xss", "ssti", "open_redirect"})),
        (_c(r"\bpath\.basename\s*\("), frozenset({"path_traversal"})),
        (_c(r"\bshell-?quote\b|\bshellEscape\b"), frozenset({"command_injection"})),
        (_c(r"\b(mongo-?sanitize|sanitize)\s*\(|\bString\s*\("), frozenset({"nosql_injection"})),
        (_c(r"\bvalidator\.(isInt|isUUID|isNumeric|isAlphanumeric)\s*\(|\bjoi\b|\bzod\b|\.parse\s*\(\s*req"), _NUM),
    ),
    func_start=_c(r"^\s*(export\s+)?(async\s+)?function\b|=>\s*\{\s*$|^\s*(public|private|protected|async|static)?\s*"
                  r"(async\s+)?\w+\s*\([^)]*\)\s*(:\s*[\w<>\[\]|]+\s*)?\{\s*$|\.(get|post|put|delete|patch|use)\s*\("),
    assign=_c(rf"^\s*(?:(?:const|let|var)\s+)?(?:\{{\s*)?({IDENT}(?:\s*,\s*{IDENT})*)(?:\s*\}})?\s*(?::\s*[\w<>\[\]|]+\s*)?=(?!=)\s*(.+)$"),
    param_sources=_c(rf"@(Query|Param|Body|Headers|Req)\s*\(\s*(?:['\"][^'\"]*['\"])?\s*\)\s*(?:readonly\s+)?({IDENT})\s*(?::\s*([\w\[\]<>]+))?"),
)

JAVA = LangSpec(
    sources=_c(r"\b(request|req)\.(getParameter|getParameterValues|getHeader|getCookies|getQueryString|getInputStream|"
               r"getReader|getRequestURI|getRequestURL|getPathInfo|getParameterMap)\s*\(|\bgetPart\s*\("),
    sinks=(
        LexSink("sql_injection", _c(r"\.(execute|executeQuery|executeUpdate|executeLargeUpdate|createQuery|createNativeQuery|"
                                    r"prepareStatement|queryForObject|queryForList|queryForMap|query|update|batchUpdate)\s*\("),
                "SQL execution", True),
        LexSink("command_injection", _c(r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\("), "shell command"),
        LexSink("code_injection", _c(r"ScriptEngine\w*\.eval\s*\(|\.eval\s*\(|GroovyShell\w*\.evaluate\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"new\s+File(InputStream|OutputStream|Reader|Writer)?\s*\(|Paths\.get\s*\(|"
                                     r"Files\.(read\w*|write\w*|newInputStream|newOutputStream|delete\w*|copy|move)\s*\(|"
                                     r"new\s+FileSystemResource\s*\("), "file access"),
        LexSink("ssrf", _c(r"new\s+URL\s*\(|URI\.create\s*\(|restTemplate\.\w+\s*\(|\.uri\s*\(|HttpRequest\.newBuilder\s*\(|"
                           r"new\s+HttpGet\s*\(|new\s+HttpPost\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"getWriter\(\)\.(print|println|write|append)\s*\(|response\.getOutputStream\(\)\.(print|write)\s*\("),
                "HTML response"),
        LexSink("open_redirect", _c(r"sendRedirect\s*\(|new\s+RedirectView\s*\(|\"redirect:\"\s*\+"), "redirect"),
        LexSink("deserialization", _c(r"\.readObject\s*\(|new\s+Yaml\s*\(\s*\)\s*\.load\s*\(|\.fromXML\s*\("), "deserialization"),
        LexSink("ldap_injection", _c(r"\.search\s*\(\s*[^,]+,\s*[^,)]+"), "LDAP search", needs_file=_c(r"javax\.naming\.(directory|ldap)")),
        LexSink("xpath_injection", _c(r"xpath\.(evaluate|compile)\s*\(|\.selectNodes\s*\("), "XPath query"),
    ),
    sanitizers=(
        (_c(r"Integer\.(parseInt|valueOf)\s*\(|Long\.(parseLong|valueOf)\s*\(|Double\.parseDouble\s*\(|UUID\.fromString\s*\(|"
            r"Boolean\.parseBoolean\s*\("), _NUM),
        (_c(r"HtmlUtils\.htmlEscape\s*\(|StringEscapeUtils\.escape\w+\s*\(|ESAPI\.encoder\(\)\.encodeFor\w+\s*\(|"
            r"Encode\.forHtml\w*\s*\(|OWASPSanitizer"), frozenset({"xss"})),
        (_c(r"FilenameUtils\.getName\s*\(|\.getFileName\(\)\.toString\s*\("), frozenset({"path_traversal"})),
        (_c(r"URLEncoder\.encode\s*\("), frozenset({"ssrf", "open_redirect", "command_injection"})),
        (_c(r"ESAPI\.encoder\(\)\.encodeForLDAP|encodeForXPath|Encoder\.encodeForSQL"), frozenset({"ldap_injection", "xpath_injection", "sql_injection"})),
    ),
    func_start=_c(r"^\s*(@\w+(\([^)]*\))?\s*)*(public|private|protected|static|final|synchronized|\s)+[\w<>\[\],.?\s]+\s+\w+\s*\([^)]*\)"
                  r"\s*(throws\s+[\w.,\s]+)?\s*\{\s*$"),
    assign=_c(rf"^\s*(?:final\s+)?(?:[\w<>\[\],.?]+\s+)?({IDENT})\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(rf"@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|QueryParam|PathParam|FormParam)"
                     rf"(?:\([^)]*\))?\s+(?:final\s+)?([\w<>\[\],.?]+)\s+({IDENT})"),
)

CSHARP = LangSpec(
    sources=_c(r"\bRequest\.(Query|Form|Headers|Cookies|QueryString|Params|Path|Body|RouteValues)\b|\bHttpContext\.Request\.\w+|"
               r"\bRequest\[\s*\""),
    sinks=(
        LexSink("sql_injection", _c(r"new\s+(Sql|Npgsql|MySql|Oracle|Sqlite)Command\s*\(|\.(ExecuteSqlRaw|ExecuteSqlCommand|FromSqlRaw|"
                                    r"SqlQuery|ExecuteSqlRawAsync|Query|Execute|ExecuteScalar|QueryFirst\w*)\s*\(|CommandText\s*="),
                "SQL execution", True),
        LexSink("command_injection", _c(r"Process\.Start\s*\(|new\s+ProcessStartInfo\s*\("), "process start"),
        LexSink("code_injection", _c(r"CSharpScript\.(Evaluate|Run)\w*\s*\(|\.CompileAssemblyFromSource\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"File\.(ReadAll\w*|WriteAll\w*|Open\w*|Delete|Copy|Move|Create\w*|AppendAll\w*)\s*\(|"
                                     r"new\s+FileStream\s*\(|\bPhysicalFile\s*\(|Directory\.(Delete|GetFiles|CreateDirectory)\s*\("), "file access"),
        LexSink("ssrf", _c(r"\.(GetAsync|PostAsync|PutAsync|DeleteAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|SendAsync)\s*\(|"
                           r"WebRequest\.Create\s*\(|new\s+Uri\s*\(|\.DownloadString\s*\(|\.DownloadFile\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"\bContent\s*\(|Html\.Raw\s*\(|new\s+HtmlString\s*\(|Response\.Write\s*\("), "HTML response"),
        LexSink("open_redirect", _c(r"\bRedirect(Permanent)?\s*\("), "redirect"),
        LexSink("deserialization", _c(r"\.Deserialize\s*\(|JsonConvert\.DeserializeObject\s*\(\s*[^,)]+,\s*new\s+JsonSerializerSettings"),
                "deserialization"),
        LexSink("xpath_injection", _c(r"\.(SelectNodes|SelectSingleNode)\s*\(|XPathSelectElements?\s*\("), "XPath query"),
        LexSink("ldap_injection", _c(r"\.Filter\s*=|new\s+DirectorySearcher\s*\("), "LDAP search"),
    ),
    sanitizers=(
        (_c(r"\b(int|long|double|decimal|Guid|bool|DateTime)\.(Parse|TryParse)\s*\(|Convert\.To(Int32|Int64|Double|Boolean|Decimal)\s*\(|"
            r"\bGuid\.Parse\s*\("), _NUM),
        (_c(r"HttpUtility\.(HtmlEncode|JavaScriptStringEncode|UrlEncode)\s*\(|WebUtility\.(HtmlEncode|UrlEncode)\s*\(|"
            r"Html\.Encode\s*\(|AntiXssEncoder\.\w+\s*\(|HtmlEncoder\.Default\.Encode\s*\(|\bSanitize\w*\s*\("),
         frozenset({"xss", "open_redirect", "ssrf"})),
        (_c(r"Path\.GetFileName\s*\("), frozenset({"path_traversal"})),
        (_c(r"\bUrl\.IsLocalUrl\s*\(|\bLocalRedirect\s*\("), frozenset({"open_redirect"})),
    ),
    func_start=_c(r"^\s*(public|private|protected|internal|static|async|override|virtual|\s)+[\w<>\[\],.?\s]+\s+\w+\s*\([^)]*\)\s*\{?\s*$"),
    assign=_c(rf"^\s*(?:var\s+|[\w<>\[\],.?]+\s+)?({IDENT})\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(rf"\[(FromQuery|FromBody|FromRoute|FromForm|FromHeader)(?:\([^)]*\))?\]\s*([\w<>\[\],.?]+)\s+({IDENT})"),
)

PHP = LangSpec(
    sources=_c(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$request->(input|get|query|post|all|cookie|header|file)\s*\(|"
               r"\$request->(query|request|cookies|headers)\b|\bRequest::(input|get|query|all)\s*\(|php://input"),
    sinks=(
        LexSink("sql_injection", _c(r"\b(mysqli_query|mysql_query|pg_query|sqlite_query|mssql_query)\s*\(|->(query|exec|prepare|multi_query)\s*\(|"
                                    r"\bDB::(select|statement|raw|unprepared|insert|update|delete)\s*\(|->(whereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw)\s*\(|"
                                    r"\bDB::raw\s*\("), "SQL execution", False),
        LexSink("command_injection", _c(r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`]*\$"), "shell command"),
        LexSink("code_injection", _c(r"\b(eval|assert|create_function)\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"\b(include|require)(_once)?\b|\b(file_get_contents|fopen|readfile|file|unlink|rename|copy|file_put_contents|"
                                     r"move_uploaded_file|scandir|rmdir|mkdir|highlight_file|show_source)\s*\("), "file access"),
        LexSink("ssrf", _c(r"\bcurl_init\s*\(|CURLOPT_URL|\bfsockopen\s*\(|(Http|Guzzle\\Client|\$client)->(get|post|request|send)\s*\(|"
                           r"\bfile_get_contents\s*\(\s*['\"]?\$"), "outbound HTTP request"),
        LexSink("xss", _c(r"\b(echo|print|printf)\b|<\?=|->write\s*\("), "HTML output"),
        LexSink("open_redirect", _c(r"header\s*\(\s*['\"]Location:|\bredirect\s*\(|Redirect::to\s*\("), "redirect"),
        LexSink("deserialization", _c(r"\bunserialize\s*\("), "deserialization"),
        LexSink("ldap_injection", _c(r"\bldap_(search|list|read)\s*\("), "LDAP search"),
        LexSink("xpath_injection", _c(r"->xpath\s*\(|\bxpath_eval\s*\("), "XPath query"),
        LexSink("ssti", _c(r"->createTemplate\s*\(|\bTwig_Environment\b.*->render\s*\(|\bBlade::compileString\s*\("), "template compilation"),
    ),
    sanitizers=(
        (_c(r"\b(intval|floatval|boolval|abs|ctype_digit|is_numeric|\(int\)|\(float\)|\(bool\))\s*\(?|\(int\)\s*\$|\(float\)\s*\$"), _NUM),
        (_c(r"\b(htmlspecialchars|htmlentities|esc_html|esc_attr|e|strip_tags|wp_kses|filter_var)\s*\("), frozenset({"xss", "ssti"})),
        (_c(r"\b(escapeshellarg|escapeshellcmd)\s*\("), frozenset({"command_injection"})),
        (_c(r"\bbasename\s*\(|\brealpath\s*\("), frozenset({"path_traversal"})),
        (_c(r"\b(mysqli_real_escape_string|->real_escape_string|->quote|pg_escape_string|addslashes)\s*\("), frozenset({"sql_injection"})),
        (_c(r"\burlencode\s*\(|\brawurlencode\s*\(|filter_var\([^)]*FILTER_VALIDATE_URL"), frozenset({"ssrf", "open_redirect"})),
    ),
    func_start=_c(r"^\s*(public|private|protected|static|\s)*function\s+\w+\s*\([^)]*\)"),
    assign=_c(r"^\s*(\$[A-Za-z_]\w*)\s*\.?=(?!=)\s*(.+?);?\s*$"),
    comment="//",
)

GO = LangSpec(
    sources=_c(r"\b(r|req|request)\.(FormValue|PostFormValue)\s*\(|\b(r|req|request)\.URL\.(Query\s*\(\)|Path|RawQuery)|"
               r"\b(r|req|request)\.(Header\.Get|Cookie|PostForm|Form|Body)\b|\bmux\.Vars\s*\(|\bchi\.URLParam\s*\(|"
               r"\b(c|ctx)\.(Query|Param|PostForm|DefaultQuery|DefaultPostForm|GetHeader|QueryParam|FormValue|Cookie|"
               r"GetRawData|ShouldBind\w*|BodyParser)\s*\(|\bos\.Args\b"),
    sinks=(
        LexSink("sql_injection", _c(r"\.(Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw|Prepare|PrepareContext)\s*\("),
                "SQL execution", True),
        LexSink("command_injection", _c(r"\bexec\.Command(Context)?\s*\("), "process execution", True),
        LexSink("command_injection", _c(r"\bexec\.Command(Context)?\s*\(\s*(ctx\s*,\s*)?\"(sh|bash|cmd|powershell)(\.exe)?\""),
                "shell command"),
        LexSink("path_traversal", _c(r"\bos\.(Open|OpenFile|ReadFile|WriteFile|Remove|RemoveAll|Create|Mkdir|MkdirAll|Stat|ReadDir)\s*\(|"
                                     r"\bioutil\.(ReadFile|WriteFile|ReadDir)\s*\(|\bhttp\.ServeFile\s*\(|\bc\.(File|FileAttachment)\s*\("),
                "file access"),
        LexSink("ssrf", _c(r"\bhttp\.(Get|Post|Head|PostForm|NewRequest|NewRequestWithContext)\s*\(|"
                           r"\b(client|Client|httpClient)\.(Get|Post|Head)\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"\btemplate\.(HTML|JS|HTMLAttr|URL)\s*\(|\bfmt\.Fprint(f|ln)?\s*\(\s*w\b|\bw\.Write\s*\(|"
                          r"\bio\.WriteString\s*\(\s*w\b"), "HTML response"),
        LexSink("open_redirect", _c(r"\bhttp\.Redirect\s*\(|\bc\.Redirect\s*\("), "redirect"),
        LexSink("ssti", _c(r"\b(template\.New\([^)]*\)|tmpl|t)\.Parse\s*\("), "template compilation",
                needs_file=_c(r"\"(html|text)/template\"")),
    ),
    sanitizers=(
        (_c(r"\bstrconv\.(Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)\s*\(|\buuid\.(Parse|MustParse)\s*\("), _NUM),
        (_c(r"\b(html|template)\.(EscapeString|HTMLEscapeString|JSEscapeString)\s*\(|\burl\.(QueryEscape|PathEscape)\s*\(|"
            r"\bbluemonday\.\w+\(\)\.Sanitize\s*\("), frozenset({"xss", "ssti", "open_redirect", "ssrf"})),
        (_c(r"\bfilepath\.Base\s*\(|\bpath\.Base\s*\("), frozenset({"path_traversal"})),
    ),
    func_start=_c(r"\bfunc\b[^{]*\{\s*$"),
    assign=_c(rf"^\s*(?:var\s+)?({IDENT}(?:\s*,\s*{IDENT})*)\s*:?=(?!=)\s*(.+?);?\s*$"),
)

RUBY = LangSpec(
    sources=_c(r"\bparams\b|\brequest\.(params|query_parameters|request_parameters|headers|env|body|cookies|query_string|"
               r"referer|raw_post|original_url|url|path|fullpath|GET|POST)\b|\bcookies\[|\bARGV\b|\bENV\[\s*['\"]HTTP_"),
    sinks=(
        LexSink("sql_injection", _c(r"\b(find_by_sql|exec_query|select_all|select_value|select_rows|count_by_sql)\b\s*\(?|"
                                    r"\.(where|order|group|having|joins|pluck|update_all|delete_all|execute|from|reorder|"
                                    r"not)\s*\(?"), "SQL execution", True),
        LexSink("command_injection", _c(r"\b(system|exec|spawn|popen|popen3|capture2|capture3|capture2e)\b\s*\(?|%x[\{\(\[]|"
                                       r"`[^`]*#\{|\bOpen3\.\w+|\bIO\.popen\b"), "shell command"),
        LexSink("code_injection", _c(r"\b(eval|instance_eval|class_eval|module_eval)\b\s*\(?|\.constantize\b|"
                                     r"\.(send|public_send|__send__)\s*\(|\bconst_get\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"\b(File|IO|FileUtils|Dir|Pathname)\.(read|open|write|readlines|foreach|binread|delete|rm|"
                                     r"rm_rf|unlink|new|join|exist\?|expand_path|glob)\b\s*\(?|\bsend_file\b\s*\(?|"
                                     r"\bsend_data\b\s*\(?"), "file access"),
        LexSink("ssrf", _c(r"\bNet::HTTP(\.(get|get_response|post|post_form|start|new))?\b\s*\(?|\bURI\.open\b\s*\(?|"
                           r"\b(HTTParty|Faraday|RestClient|Typhoeus|Excon)\.\w+\s*\(?"), "outbound HTTP request"),
        LexSink("xss", _c(r"^(?=.*\.html_safe\b)|\braw\b\s*\(?|\brender\s+html:|\bsafe_concat\b\s*\("), "HTML output"),
        LexSink("open_redirect", _c(r"\bredirect_to\b\s*\(?"), "redirect"),
        LexSink("ssti", _c(r"\brender\s+inline:|\bERB\.new\b\s*\(?"), "template compilation"),
        LexSink("deserialization", _c(r"\b(YAML|Psych)\.(load|unsafe_load|load_file)\b|\bMarshal\.(load|restore)\b|\bOj\.load\b"),
                "deserialization"),
    ),
    sanitizers=(
        (_c(r"\.(to_i|to_f|to_r|to_c)\b|\b(Integer|Float)\s*\("), _NUM),
        (_c(r"\b(html_escape|sanitize|strip_tags|escape_javascript)\s*\(|\bERB::Util\.(h|html_escape)\b|\bCGI\.(escape|escapeHTML)\b|"
            r"\bRack::Utils\.escape_html\b|\bURI\.encode_www_form_component\b|\bh\s*\("),
         frozenset({"xss", "ssti", "open_redirect", "ssrf"})),
        (_c(r"\bFile\.basename\b|\.basename\b"), frozenset({"path_traversal"})),
        (_c(r"\bShellwords\.(escape|shellescape)\b|\.shellescape\b"), frozenset({"command_injection"})),
        (_c(r"\bsanitize_sql\w*\s*\(|\.quote\s*\("), frozenset({"sql_injection"})),
    ),
    func_start=_c(r"^\s*def\s+\w"),
    assign=_c(r"^\s*(@{0,2}[A-Za-z_]\w*)\s*(?:\|\||&&|\+)?=(?![=~>])\s*(.+?)\s*$"),
    comment="#",
)

KOTLIN = LangSpec(
    sources=_c(r"\b(request|req)\.(getParameter|getParameterValues|getHeader|getCookies|getQueryString|getInputStream|getReader|"
               r"getRequestURI|getPathInfo|getParameterMap)\s*\(|\bcall\.(parameters|receive\w*|receiveText|receiveParameters)\b|"
               r"\bcall\.request\.(queryParameters|headers|cookies|uri|path\(\))|\bcall\.receive<"),
    sinks=(
        LexSink("sql_injection", _c(r"(?<!getRuntime\(\))\.(execute|executeQuery|executeUpdate|createQuery|createNativeQuery|"
                                    r"prepareStatement|queryForObject|queryForList|queryForMap|query|update|batchUpdate|exec)\s*\("),
                "SQL execution", True),
        LexSink("command_injection", _c(r"Runtime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\("), "shell command"),
        LexSink("code_injection", _c(r"ScriptEngine\w*\.eval\s*\(|\.eval\s*\(|GroovyShell\w*\.evaluate\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"\bFile(InputStream|OutputStream|Reader|Writer)?\s*\(|Paths\.get\s*\(|"
                                     r"Files\.(read\w*|write\w*|newInputStream|newOutputStream|delete\w*|copy|move)\s*\(|"
                                     r"\bFileSystemResource\s*\("), "file access"),
        LexSink("ssrf", _c(r"\bURL\s*\(|URI\.create\s*\(|restTemplate\.\w+\s*\(|HttpRequest\.newBuilder\s*\(|\.url\s*\(|"
                           r"\bclient\.(get|post|put|delete|request)\s*\(|webClient\.\w+\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"getWriter\(\)\.(print|println|write|append)\s*\(|"
                          r"respondText\s*\([^)]*ContentType\.Text\.Html|\.respondHtml\s*\("), "HTML response"),
        LexSink("open_redirect", _c(r"sendRedirect\s*\(|\bRedirectView\s*\(|respondRedirect\s*\(|\"redirect:\s*(\"\s*\+|\$)"),
                "redirect"),
        LexSink("deserialization", _c(r"\.readObject\s*\(|\bYaml\s*\(\s*\)\s*\.load\s*\(|\.fromXML\s*\("), "deserialization"),
    ),
    sanitizers=(
        (_c(r"\.to(Int|Long|Double|Float|Short|Boolean|Byte)(OrNull)?\s*\(\s*\)|UUID\.fromString\s*\(|"
            r"\.toUInt\s*\(\s*\)"), _NUM),
        (_c(r"HtmlUtils\.htmlEscape\s*\(|StringEscapeUtils\.escape\w+\s*\(|Encode\.forHtml\w*\s*\(|\.escapeHtml\w*\s*\("),
         frozenset({"xss"})),
        (_c(r"FilenameUtils\.getName\s*\(|\)\.name\b|\.getFileName\(\)\.toString\s*\("), frozenset({"path_traversal"})),
        (_c(r"URLEncoder\.encode\s*\(|\.encodeURLParameter\s*\("), frozenset({"ssrf", "open_redirect", "command_injection"})),
    ),
    func_start=_c(r"^\s*(@\w+(\([^)]*\))?\s*)*(?:(?:public|private|protected|internal|override|suspend|inline|open|operator)\s+)*"
                  r"fun\s+(?:<[^>]+>\s*)?(?:[\w.<>?]+\.)?\w+\s*\("),
    assign=_c(rf"^\s*(?:(?:val|var)\s+)?({IDENT})(?:\s*:\s*[\w<>?.,\s]+?)?\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(rf"@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|QueryParam|PathParam|FormParam)"
                     rf"(?:\([^)]*\))?\s+(?:val\s+|var\s+)?({IDENT})\s*:\s*([\w<>?.,]+)"),
    interp=True,
)

RUST = LangSpec(
    sources=_c(r"\b(req|request)\.(query_string|uri|headers|match_info|cookie|cookies|param|path)\s*\(|\b(std::)?env::args\s*\(|"
               r"\bheaders\(\)\.get\s*\("),
    sinks=(
        LexSink("sql_injection", _c(r"(?:\.|::)(execute|query|query_as|query_scalar|query_one|query_row|query_map|execute_batch|"
                                    r"prepare|sql_query|raw_sql)\s*\("), "SQL execution", True),
        LexSink("command_injection", _c(r"\bCommand::new\s*\("), "process spawn"),
        LexSink("command_injection", _c(r"\.(arg|args)\s*\("), "process argument", needs_file=_c(r"\bCommand::new\b")),
        LexSink("path_traversal", _c(r"\bFile::(open|create)\s*\(|\bfs::(read|read_to_string|write|remove_file|remove_dir_all|copy|rename|"
                                     r"create_dir_all|metadata)\s*\(|\bNamedFile::open\w*\s*\("), "file access"),
        LexSink("ssrf", _c(r"\breqwest::(get|blocking::get)\s*\(|\b(client|http_client)\.(get|post|put|delete|request)\s*\(|"
                           r"\bureq::(get|post|put|delete)\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"\bHtml\s*\(|text/html"), "HTML response"),
        LexSink("open_redirect", _c(r"\bRedirect::(to|temporary|permanent|see_other)\s*\(|header::LOCATION|\"Location\""),
                "redirect"),
    ),
    sanitizers=(
        (_c(r"\.parse::<\s*(i|u)(8|16|32|64|128|size)\s*>\s*\(|\.parse::<\s*f(32|64)\s*>\s*\(|\.parse::<\s*bool\s*>\s*\(|"
            r"Uuid::parse_str\s*\("), _NUM),
        (_c(r"html_escape::\w+\s*\(|ammonia::clean\s*\(|askama::filters::escape|\bescape_html\s*\("), frozenset({"xss"})),
        (_c(r"\.file_name\s*\(\s*\)|sanitize_filename::\w+\s*\("), frozenset({"path_traversal"})),
        (_c(r"urlencoding::encode\s*\(|utf8_percent_encode\s*\("), frozenset({"ssrf", "open_redirect", "command_injection"})),
    ),
    func_start=_c(r"^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+\w+"),
    assign=_c(rf"^\s*(?:let\s+(?:mut\s+)?)?({IDENT})(?:\s*:\s*[\w<>&:,\s'\[\]]+?)?\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(rf"\b({IDENT})\s*:\s*((?:web::|extract::)?(?:Query|Path|Json|Form|Multipart|RawQuery|Bytes)\b[^,)]*)|"
                     rf"\b(?:Query|Path|Json|Form)\(\s*(?:mut\s+)?({IDENT})\s*\)\s*:\s*([\w:]+<[^,)]*)"),
)

CPP = LangSpec(
    sources=_c(r"\bargv\s*\[|\bgetenv\s*\(|\bgetopt\w*\s*\(|\bFCGX_GetParam\s*\(|\bmg_get_(var|header)\w*\s*\(|"
               r"\bcgiGetValue\w*\s*\(|\bcgi_param\s*\("),
    sinks=(
        LexSink("command_injection", _c(r"(?<![.>\w])(system|popen|_popen|execl|execlp|execle|execv|execvp|execvpe|WinExec|"
                                        r"ShellExecute\w*|CreateProcess\w*)\s*\("), "shell command"),
        LexSink("sql_injection", _c(r"(?<![.>\w])(sqlite3_exec|sqlite3_prepare\w*|mysql_query|mysql_real_query|PQexec|SQLExecDirect\w*)\s*\(|"
                                    r"(?:\.|->)(execute|executeQuery|executeUpdate)\s*\("), "SQL execution"),
        LexSink("path_traversal", _c(r"(?<![.>\w])(fopen|freopen|open|openat|remove|unlink|rename|opendir|mkdir|rmdir|chdir|"
                                     r"stat|lstat|readlink|chmod|chown|truncate)\s*\(|\b(?:ifstream|ofstream|fstream)\s+\w+\s*\(|"
                                     r"\w\.open\s*\(|std::filesystem::\w+\s*\("), "file access"),
        LexSink("ssrf", _c(r"\bcurl_easy_setopt\s*\([^;]*CURLOPT_URL|(?<![.>\w])(gethostbyname|getaddrinfo)\s*\("),
                "outbound network request"),
        LexSink("code_injection", _c(r"(?<![.>\w])(dlopen|LoadLibrary\w*)\s*\("), "dynamic library load"),
    ),
    sanitizers=(
        (_c(r"(?<![.>\w])(atoi|atol|atoll|strtol|strtoul|strtoll|strtoull|strtod|strtof)\s*\(|\bstd::(stoi|stol|stoll|stoul|stoull|stod|stof)\s*\("),
         _NUM),
        (_c(r"(?<![.>\w])basename\s*\(|\.filename\s*\(\s*\)"), frozenset({"path_traversal"})),
        (_c(r"\bcurl_easy_escape\s*\("), frozenset({"ssrf", "command_injection"})),
    ),
    func_start=_c(r"^(?!\s*(?:if|for|while|switch|else|return|do|case|typedef|struct|class|enum|namespace|using|catch)\b)"
                  r"[ \t]*[A-Za-z_][\w:<>,~*&\s]*?[\s*&]+[A-Za-z_~][\w:~]*\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{?\s*$"),
    assign=_c(rf"^\s*(?:[\w:<>,]+[\s*&]+)*({IDENT})(?:\[[^\]]*\])?\s*\+?=(?!=)\s*(.+?);?\s*$"),
    out_sources=_c(rf"\b(?:std::)?getline\s*\(\s*(?:std::)?cin\s*,\s*({IDENT})|\b(?:std::)?cin\s*>>\s*({IDENT})|"
                   rf"\b(?:fgets|gets|getline|fread)\s*\(\s*&?({IDENT})|"
                   rf"\b(?:recv|recvfrom|read|pread)\s*\(\s*[\w.>-]+\s*,\s*(?:\(\w+\s*\*\)\s*)?&?({IDENT})|"
                   rf"\bscanf\s*\(\s*\"[^\"]*\"\s*,\s*&?({IDENT})"),
    copy_calls=_c(rf"\b(?:sprintf|snprintf|strcpy|strncpy|strcat|strncat|stpcpy|memcpy)\s*\(\s*&?({IDENT})\s*,(.*)\)"),
)

_SWIFT_NUM = (r"\b(?:U?Int(?:8|16|32|64)?|Double|Float|Float80|CGFloat|Bool|UUID|Decimal)\s*\(|"
              r"\bas:\s*(?:U?Int(?:8|16|32|64)?|Double|Float|Bool|UUID)\.self|\.(?:intValue|doubleValue|boolValue|floatValue)\b")

SWIFT = LangSpec(
    sources=_c(r"\b(req|request)\.(query|content|parameters|headers|cookies|body|url|uri|queryParameters|postParams)\b|"
               r"\bCommandLine\.arguments\b|\bProcessInfo\.processInfo\.(environment|arguments)\b|"
               r"\bgetenv\s*\("),
    sinks=(
        LexSink("sql_injection", _c(r"\.(execute|query|prepare|run|executeQuery|scalar|exec)\s*\(|"
                                    r"(?<![.\w])sqlite3_(exec|prepare\w*)\s*\("), "SQL execution", True),
        LexSink("sql_injection", _c(r"\\\(unsafeRaw:"), "unescaped SQL interpolation"),
        LexSink("command_injection", _c(r"(?<![.\w])(system|popen|posix_spawn\w*|execv\w*)\s*\(|"
                                        r"\bProcess\.(run|launchedProcess)\s*\("), "shell command"),
        LexSink("command_injection", _c(r"\.(launchPath|executableURL|arguments)\s*="), "process invocation",
                needs_file=_c(r"\bProcess\s*\(|\bNSTask\b")),
        LexSink("code_injection", _c(r"\bNSExpression\s*\(\s*format|\bNSPredicate\s*\(\s*format|\.evaluateJavaScript\s*\(|"
                                     r"(?<![.\w])dlopen\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"\bFileManager\.default\.(contents|createFile|removeItem|copyItem|moveItem|"
                                     r"contentsOfDirectory|createDirectory|attributesOfItem|fileExists)\s*\(|"
                                     r"\bURL\s*\(\s*fileURLWithPath|\bString\s*\(\s*contentsOfFile|"
                                     r"\bFileHandle\s*\(\s*for\w+AtPath|\bstreamFile\s*\(|\.fileio\.\w+\s*\("), "file access"),
        LexSink("ssrf", _c(r"\bURL\s*\(\s*string|\bURLRequest\s*\(\s*url|\bclient\.(get|post|put|delete|send)\s*\(|"
                           r"\bAF\.(request|download)\s*\(|\.dataTask\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"\bHTML\s*\(|text/html|\bHTMLResponse\b|\.contentType\s*=\s*\.html|:\s*\.html\b"), "HTML response"),
        LexSink("open_redirect", _c(r"\.redirect\s*\(|\bredirect\s*\(|\.location\s*[:=]|\"Location\""), "redirect"),
        LexSink("deserialization", _c(r"\bNSKeyedUnarchiver\.(unarchiveObject|unarchiveTopLevelObjectWithData)\w*\s*\("),
                "deserialization"),
    ),
    sanitizers=(
        (_c(_SWIFT_NUM), _NUM),
        (_c(r"\.htmlEscaped\b|\.escapingHTML\b|\.escapeHTML\b|\bhtmlEscape\s*\("), frozenset({"xss"})),
        (_c(r"\.lastPathComponent\b"), frozenset({"path_traversal"})),
        (_c(r"\.addingPercentEncoding\s*\("), frozenset({"ssrf", "open_redirect", "command_injection"})),
    ),
    func_start=_c(r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|fileprivate|internal|open|override|static|class|"
                  r"final|mutating|nonisolated)\s+)*func\s+\w+"),
    assign=_c(rf"^\s*(?:(?:guard|if)\s+)?(?:(?:let|var)\s+)?({IDENT})(?:\s*:\s*[\w<>?.,\[\]\s]+?)?\s*=(?!=)\s*(.+?);?\s*$"),
)

SCALA = LangSpec(
    sources=_c(r"\b(request|req)\.(getQueryString|queryString|body|headers|cookies|getParameter|getHeader|queryParams|params|"
               r"uri|path)\b|\bparams\s*(?:\(|\.get\b)|\bmultiParams\s*\(|\b(?:parameters?|formFields?)\s*\(|"
               r"\bentity\s*\(\s*as\["),
    sinks=(
        LexSink("sql_injection", _c(r"\bSQL\s*\(|\.(executeQuery|executeUpdate|execute|prepareStatement|prepareCall|"
                                    r"executeBatch)\s*\(|\bFragment\.const\w*\s*\(|\bsql\.raw\s*\(|\.plainSql\b"),
                "SQL execution", True),
        LexSink("sql_injection", _c(r"\bsqlu?\"[^\"]*#\$"), "unescaped Slick interpolation"),
        LexSink("command_injection", _c(r"\bProcess\s*\(|\bProcessBuilder\s*\(|Runtime\.getRuntime\(\)\.exec\s*\("),
                "shell command"),
        LexSink("command_injection", _c(r"^\s*(?=.*\.(?:!!|!|lazyLines|lineStream)(?![=\w]))"), "shell command",
                needs_file=_c(r"sys\.process|scala\.sys\.process")),
        LexSink("code_injection", _c(r"\.eval\s*\(|\btoolbox\.\w+\s*\(|GroovyShell\w*\.evaluate\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"\bnew\s+File(Input|Output)?(Stream|Reader|Writer)?\s*\(|\bPaths\.get\s*\(|"
                                     r"\bFiles\.(read\w*|write\w*|newInputStream|newOutputStream|delete\w*|copy|move)\s*\(|"
                                     r"\bSource\.fromFile\s*\(|\b(getFromFile|getFromDirectory|getFromResource)\s*\(|"
                                     r"\.sendFile\s*\(|\bos\.(read|write|remove)\b"), "file access"),
        LexSink("ssrf", _c(r"\bnew\s+URL\s*\(|\bURI\.create\s*\(|\bSource\.fromURL\s*\(|\b(ws|wsClient|client)\.url\s*\(|"
                           r"\bHttpRequest\s*\(|\buri\s*\(|\brequests\.(get|post|put|delete)\s*\(|\bscalaj\.http"),
                "outbound HTTP request"),
        LexSink("xss", _c(r"\bHtml\s*\(|text/html|\bHtmlFormat\b"), "HTML response"),
        LexSink("xss", _c(r"^\s*(?=.*\.as\(\s*HTML\s*\))"), "HTML response"),
        LexSink("open_redirect", _c(r"\bRedirect\s*\(|\bredirect\s*\(|\.redirect\s*\(|\bLocation\s*\("), "redirect"),
        LexSink("deserialization", _c(r"\bnew\s+ObjectInputStream\s*\(|\.readObject\s*\(|\.fromXML\s*\(|"
                                      r"\bYaml\s*\(\s*\)\s*\.load\s*\("), "deserialization"),
    ),
    sanitizers=(
        (_c(r"\.to(Int|Long|Double|Float|Short|Boolean|Byte)(Option)?\b|UUID\.fromString\s*\("), _NUM),
        (_c(r"StringEscapeUtils\.escape\w+\s*\(|\bescapeHtml\w*\s*\(|HtmlEscape\.\w+\s*\(|Utility\.escape\s*\("),
         frozenset({"xss"})),
        (_c(r"FilenameUtils\.getName\s*\(|\.getFileName\b|\.getName\b"), frozenset({"path_traversal"})),
        (_c(r"URLEncoder\.encode\s*\("), frozenset({"ssrf", "open_redirect", "command_injection"})),
    ),
    func_start=_c(r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:override|private|protected|final|implicit|lazy|inline|public)\s+)*"
                  r"def\s+\w+"),
    assign=_c(rf"^\s*(?:(?:lazy\s+)?(?:val|var)\s+)?({IDENT})(?:\s*:\s*[\w\[\],.? ]+?)?\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(rf"\b({IDENT})\s*:\s*((?:Option\[)?String\]?|Seq\[String\])"),
    interp=True,
)

OBJC = LangSpec(
    sources=_c(r"\bargv\s*\[|\bgetenv\s*\(|\[\s*\[\s*NSProcessInfo\s+processInfo\s*\]\s*(arguments|environment)\b|"
               r"\[\s*\[?\s*(request|req)\s+(URL|query|body|HTTPBody|allHTTPHeaderFields|valueForHTTPHeaderField:)|"
               r"\b(request|req)\.(query|arguments|URL|HTTPBody|headers|path)\b|"
               r"\[\s*\[UIPasteboard\s+generalPasteboard\s*\]\s+string\s*\]|\bqueryItems\b"),
    sinks=(
        LexSink("command_injection", _c(r"(?<![.>\w])(system|popen|execv\w*|posix_spawn\w*)\s*\(|"
                                        r"\bsetLaunchPath:|\bsetArguments:|\blaunchedTaskWithLaunchPath:|\bsetExecutableURL:"),
                "shell command"),
        LexSink("sql_injection", _c(r"(?<![.>\w])(sqlite3_exec|sqlite3_prepare\w*)\s*\(|\bexecute(Query|Update|Statements)\w*:"),
                "SQL execution"),
        LexSink("path_traversal", _c(r"\b(fileExistsAtPath|contentsAtPath|createFileAtPath|removeItemAtPath|copyItemAtPath|"
                                     r"moveItemAtPath|contentsOfDirectoryAtPath|fileHandleFor\w+AtPath|"
                                     r"stringWithContentsOfFile|dataWithContentsOfFile|fileURLWithPath|"
                                     r"createDirectoryAtPath):|(?<![.>\w])(fopen|open|unlink|remove)\s*\("), "file access"),
        LexSink("ssrf", _c(r"\b(URLWithString|requestWithURL|dataTaskWithURL|downloadTaskWithURL|"
                           r"stringWithContentsOfURL|dataWithContentsOfURL):|(?<![.>\w])(gethostbyname|getaddrinfo)\s*\("),
                "outbound network request"),
        LexSink("code_injection", _c(r"\b(evaluateJavaScript|stringByEvaluatingJavaScriptFromString|predicateWithFormat|"
                                     r"expressionWithFormat):|(?<![.>\w])dlopen\s*\("), "dynamic code"),
        LexSink("xss", _c(r"\bloadHTMLString:"), "HTML response"),
        LexSink("open_redirect", _c(r"\b(openURL|openURL:options|openURL:options:completionHandler):"), "redirect"),
        LexSink("deserialization", _c(r"\b(unarchiveObjectWithData|unarchiveObjectWithFile):"), "deserialization"),
    ),
    sanitizers=(
        (_c(r"\b(intValue|integerValue|doubleValue|floatValue|boolValue|longLongValue|unsignedIntegerValue)\b|"
            r"(?<![.>\w])(atoi|atol|strtol|strtoul)\s*\("), _NUM),
        (_c(r"\blastPathComponent\b"), frozenset({"path_traversal"})),
        (_c(r"\bstringByAddingPercentEncodingWithAllowedCharacters:|\bstringByAddingPercentEscapesUsingEncoding:"),
         frozenset({"ssrf", "open_redirect", "command_injection"})),
    ),
    func_start=_c(r"^\s*[-+]\s*\([^)]*\)\s*\w+"),
    assign=_c(rf"^\s*(?:(?:const\s+)?[A-Za-z_]\w*(?:\s*<[^>]*>)?\s*\*+\s*|[A-Za-z_]\w*\s+)?({IDENT})\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(r"\(\s*(?:NSString|NSURL|NSDictionary|NSData|NSArray)\s*\*\s*\)\s*(\w+)"),
)

SPECS: dict[str, LangSpec] = {
    "objective-c": OBJC, "scala": SCALA, "swift": SWIFT, "c": CPP, "c++": CPP, "go": GO, "ruby": RUBY, "kotlin": KOTLIN, "rust": RUST, "javascript": JS, "typescript": JS, "java": JAVA, "csharp": CSHARP, "php": PHP,
}
INT_TYPES = re.compile(r"\b(int|long|short|double|float|decimal|bool|boolean|Integer|Long|Guid|UUID|number|Number|boolean|"
                       r"Int|Boolean|Double|Float|Short|[iu](?:8|16|32|64|128|size)|f32|f64)\b")
CONTROL = re.compile(r"^\s*(if|for|while|switch|catch|else|return|try|do|using|lock|foreach)\b")


def _var_regex(var: str, interp: bool = False) -> re.Pattern[str]:
    """Match `var` as a whole identifier; with `interp`, also as `$var` string interpolation."""
    esc = re.escape(var)
    if var.startswith("$"):
        return re.compile(esc + r"(?!\w)")
    if interp:
        return re.compile(r"(?<![\w$.])\$?" + esc + r"(?![\w$])")
    return re.compile(r"(?<![\w$.])" + esc + r"(?![\w$])")


def _statements(lines: list[str]) -> list[tuple[int, str]]:
    """Join continuation lines until parentheses balance (max 8 lines)."""
    out: list[tuple[int, str]] = []
    i = 0
    n = len(lines)
    while i < n:
        text = lines[i]
        depth = text.count("(") - text.count(")") + text.count("[") - text.count("]")
        j = i
        while depth > 0 and j + 1 < n and j - i < 8 and not text.rstrip().endswith(("{", ";", "}")):
            j += 1
            text += " " + lines[j].strip()
            depth = text.count("(") + text.count("[") - text.count(")") - text.count("]")
        out.append((i + 1, text))
        i = j + 1
    return out


def _first_arg(text: str, start: int) -> tuple[str, str]:
    """(first_argument_text, all_arguments_text) of the call whose '(' is at/after `start`."""
    k = text.find("(", start)
    if k < 0:
        return text[start:], text[start:]
    depth = 0
    first_end = None
    for pos in range(k, len(text)):
        ch = text[pos]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return text[k + 1:first_end if first_end else pos], text[k + 1:pos]
        elif ch == "," and depth == 1 and first_end is None:
            first_end = pos
    return text[k + 1:first_end if first_end else len(text)], text[k + 1:]


def analyze(files: list[SourceFile], checkpoint: Callable[[], None] = lambda: None) -> list[EngineFinding]:
    out: list[EngineFinding] = []
    for sf in files:
        spec = SPECS.get(sf.language)
        if spec is None:
            continue
        checkpoint()
        out.extend(_analyze_file(sf, spec))
    return out


@dataclass
class _Var:
    origin: str
    line: int
    sanitized: frozenset[str]
    code: str


def _analyze_file(sf: SourceFile, spec: LangSpec) -> list[EngineFinding]:
    findings: list[EngineFinding] = []
    lines = sf.text.splitlines()
    env: dict[str, _Var] = {}
    pending_annotations = ""
    seen: set[tuple[str, int]] = set()
    comment_re = re.compile(r"^\s*(//|#|\*|/\*)")
    for lineno, stmt in _statements(lines):
        raw = stmt.strip()
        if not raw or comment_re.match(raw) or len(raw) > 4000:
            continue
        # function boundary: reset taint, seed handler parameters
        is_func = spec.func_start.search(stmt) and not CONTROL.match(stmt)
        if is_func:
            env = {}
            if spec.param_sources is not None:
                _seed_params(spec, sf, lineno, pending_annotations + " " + stmt, env)
            pending_annotations = ""
        if raw.startswith(("@", "[")) and not raw.startswith("[]"):
            pending_annotations += " " + raw
        elif not is_func and raw:
            pending_annotations = "" if not raw.startswith(("@", "[")) else pending_annotations

        # does the statement carry taint?
        src_m = spec.sources.search(stmt)
        tainted_here = _tainted_vars(stmt, env, spec.interp)
        rhs_taint: _Var | None = None
        if src_m:
            rhs_taint = _Var(src_m.group(0), lineno, frozenset(), raw)
        elif tainted_here:
            rhs_taint = min(tainted_here.values(), key=lambda v: len(v.sanitized))
        # sinks (checked before assignment so `x = sink(x)` still reports)
        if rhs_taint is not None or src_m:
            for sk in spec.sinks:
                if sk.needs_file is not None and not sk.needs_file.search(sf.text):
                    continue
                for m in sk.rx.finditer(stmt):
                    if stmt[m.end() - 1:m.end()] == "(":
                        first, allargs = _first_arg(stmt, m.end() - 1)
                    else:  # keyword/operator sinks (echo, include, innerHTML =): the rest of the statement
                        first = allargs = stmt[m.end():]
                    hay = first if sk.first_arg_only else allargs
                    if sk.vuln == "path_traversal" and sf.language == "php" and re.match(r"\s*(include|require)", stmt[m.start():]):
                        hay = stmt[m.end():]
                    t = _taint_in(hay, spec, env)
                    if t is None or sk.vuln in t.sanitized:
                        continue
                    if _is_safe_use(sk, sf, stmt, hay):
                        continue
                    if (sk.vuln, lineno) in seen:
                        continue
                    seen.add((sk.vuln, lineno))
                    findings.append(_finding(sf, sk, t, lineno, raw))
        if spec.out_sources is not None:
            for om in spec.out_sources.finditer(stmt):
                buf = next((g for g in om.groups() if g), None)
                if buf:
                    env[buf] = _Var(f"{om.group(0)[:40].strip()} (external input)", lineno, frozenset(), raw)
        if spec.copy_calls is not None:
            for cm in spec.copy_calls.finditer(stmt):
                ct = _taint_in(cm.group(2), spec, env)
                if ct is not None:
                    env[cm.group(1)] = _Var(ct.origin, ct.line or lineno, ct.sanitized, raw)
        # assignment propagation
        am = spec.assign.match(stmt)
        if am is not None and not is_func:
            lhs_names = [n.strip() for n in am.group(1).split(",") if n.strip() not in ("_", "err")]
            rhs = am.group(2)
            t = _taint_in(rhs, spec, env)
            if t is not None:
                san = _sanitizer_classes(rhs, spec)
                if san:
                    t = _Var(t.origin, t.line, t.sanitized | san, t.code)
                for n in lhs_names:
                    env[n] = _Var(t.origin, t.line, t.sanitized, raw if not t.code else t.code)
            else:
                for n in lhs_names:
                    env.pop(n, None)
    return findings


def _seed_params(spec: LangSpec, sf: SourceFile, lineno: int, text: str, env: dict[str, _Var]) -> None:
    assert spec.param_sources is not None
    for m in spec.param_sources.finditer(text):
        groups = m.groups()
        if sf.language == "objective-c":
            if not re.search(r"(?i)request|openURL|handle|route|query|param|receive", text):  # entry points only
                return
            env[groups[0]] = _Var(f"method parameter '{groups[0]}'", lineno, frozenset(), text.strip()[:200])
            continue
        if sf.language == "scala":
            if not re.search(r"\bAction\b", text):  # Play route parameters; other defs are helpers
                return
            env[groups[0]] = _Var(f"route parameter '{groups[0]}' ({groups[1]})", lineno, frozenset(), text.strip()[:200])
            continue
        if sf.language == "rust":
            name, typ = groups[0] or groups[2], groups[1] or groups[3]
            if INT_TYPES.search(typ or ""):
                continue
            kind = re.sub(r"^(?:web::|extract::)", "", typ).split("<")[0]
            env[name] = _Var(f"handler parameter '{name}' ({kind})", lineno, frozenset(), text.strip()[:200])
            continue
        if sf.language in ("javascript", "typescript"):
            name, typ = groups[1], groups[2] or ""
        elif sf.language == "kotlin":
            name, typ = groups[1], groups[2]
        elif sf.language == "java":
            typ, name = groups[1], groups[2]
        else:
            typ, name = groups[1], groups[2]
        if INT_TYPES.search(typ or ""):
            continue
        env[name] = _Var(f"handler parameter '{name}' ({groups[0]})", lineno, frozenset(), text.strip()[:200])
    if sf.language in ("csharp",) and re.search(r"\[Http(Get|Post|Put|Delete|Patch)", text):
        sig = re.search(r"\(([^)]*)\)", text.split("]")[-1])
        if sig:
            for p in sig.group(1).split(","):
                parts = p.strip().split()
                if len(parts) >= 2 and not INT_TYPES.search(parts[-2]) and not p.strip().startswith("["):
                    env.setdefault(parts[-1], _Var(f"action parameter '{parts[-1]}'", lineno, frozenset(), text.strip()[:200]))


_STRING_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"')
_INTERPOLATION = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_]\w*")


def _strip_literal_text(text: str) -> str:
    """Blank plain text inside string literals, keeping `$name` / `${expr}` interpolations.

    A word such as `id` in `"... WHERE id = $n"` is not a use of the variable `id`.
    """
    return _STRING_LITERAL.sub(lambda m: '"' + " ".join(_INTERPOLATION.findall(m.group(0))) + '"', text)


def _tainted_vars(stmt: str, env: dict[str, _Var], interp: bool = False) -> dict[str, _Var]:
    hay = _strip_literal_text(stmt) if interp else stmt
    return {v: t for v, t in env.items() if _var_regex(v, interp).search(hay)}


def _sanitizer_classes(text: str, spec: LangSpec) -> frozenset[str]:
    out: frozenset[str] = frozenset()
    for rx, classes in spec.sanitizers:
        if rx.search(text):
            out |= classes
    return out


def _taint_in(text: str, spec: LangSpec, env: dict[str, _Var]) -> _Var | None:
    """Taint of an expression: a source or tainted variable, minus classes sanitised in-expression."""
    found: list[_Var] = []
    m = spec.sources.search(text)
    if m:
        found.append(_Var(m.group(0), 0, frozenset(), text.strip()))
    var_hay = _strip_literal_text(text) if spec.interp else text
    for v, t in env.items():
        if _var_regex(v, spec.interp).search(var_hay):
            found.append(t)
    if not found:
        return None
    t = min(found, key=lambda x: len(x.sanitized))
    san = _sanitizer_classes(text, spec)
    if san:
        t = _Var(t.origin, t.line, t.sanitized | san, t.code)
    return t


def _is_safe_use(sk: LexSink, sf: SourceFile, stmt: str, hay: str) -> bool:
    """Context exemptions that prevent obvious false positives."""
    if sk.vuln == "sql_injection":
        # first argument is a pure literal (placeholders) -> parameterised
        h = hay.strip()
        if (re.fullmatch(r"(['\"`])(?:(?!\1).)*\1", h) and "${" not in h and "#{" not in h
                and not (sf.language == "kotlin" and re.search(r"\$[A-Za-z_]", h))
                and not (sf.language == "swift" and "\\(" in h)):
            return True
        if sf.language == "ruby" and re.match(r"\s*\w+:\s", h):  # hash conditions are parameterised
            return True
    if sk.vuln == "open_redirect" and sf.language == "ruby" and re.search(r"only_path:\s*true", stmt):
        return True
    if sk.vuln == "xss" and sf.language in ("javascript", "typescript") and "res.send" in stmt:
        # JSON/object responses are not HTML
        if re.search(r"res\.send\(\s*\{|res\.json|\.status\(\d+\)\.json", stmt):
            return True
        if not re.search(r"<\w+|html|innerHTML|\+\s*\w|`[^`]*\$\{", stmt):
            return True
    return False


def _finding(sf: SourceFile, sk: LexSink, t: _Var, lineno: int, code: str) -> EngineFinding:
    spec = VULN_CLASSES[sk.vuln]
    steps = [TraceStep(sf.path, t.line or lineno, "source", f"untrusted input: {t.origin}", t.code[:200])]
    if t.line and t.line != lineno:
        steps.append(TraceStep(sf.path, lineno, "propagation", "value flows through local variables in this function"))
    steps.append(TraceStep(sf.path, lineno, "sink", f"{sk.desc} receives the tainted value", code[:200]))
    return EngineFinding(
        rule_id=str(spec["rule"]).replace("-PY-", "-LX-"), engine="injection", title=str(spec["title"]),
        message=f"{spec['title']}: {t.origin} reaches {sk.desc} (lexical, intraprocedural analysis).",
        severity=str(spec["severity"]) if str(spec["severity"]) != "high" else "medium",
        confidence="potential", path=sf.path, line=lineno, cwe=list(spec["cwe"]),
        owasp=list(spec["owasp"]), category=str(spec["category"]), code=code[:200], trace=steps,
        remediation=str(spec["fix"]), secure_example=str(spec["example"]), impact=str(spec["impact"]),
        explanation=(f"{t.origin} is read at {sf.path}:{t.line or lineno} and used by {sk.desc} at line {lineno} with no "
                     f"sanitiser for {sk.vuln.replace('_', ' ')} recognised in between. This language uses lexical analysis "
                     "(no AST/call graph): treat as a lead to verify."),
        extra={"vuln_class": sk.vuln, "source_kind": "http", "interprocedural": "false", "analysis": "lexical",
               "function": ""},
        anchor=f"{sk.vuln}|{t.origin}|{code.strip()[:120]}",
    )
