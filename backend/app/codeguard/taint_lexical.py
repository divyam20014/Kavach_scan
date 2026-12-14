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
from dataclasses import dataclass, field, replace

from app.codeguard import taint_angular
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
    receiver: bool = False  # the tainted value is what the match is called ON (`x.constantize`), so read the text before it
    always: bool = False  # the call is the flaw whatever it is given (`gets`, `scanf("%s")`): no taint needed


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
    # JavaScript: text inside a '...' or "..." literal is never a use of a variable (`querySelector('form[route]')`
    # does not read a variable named `route`); backtick templates are left alone.
    plain_strings: bool = False
    # Archive entry names (`entry.getName()`): attacker-controlled, but only a path-traversal source (zip-slip).
    archive: re.Pattern[str] | None = None
    # Second-order flows (Java/C#): reads of model fields that some other code filled from request data. Set only on
    # the second pass of `analyze`, with `stored_info` mapping the lower-cased field name to its origin text.
    stored: re.Pattern[str] | None = field(default=None, compare=False)
    stored_info: dict[str, str] | None = field(default=None, compare=False)
    # vulnerability classes a stored value is NOT treated as reaching: SQL-style sinks for Java/C#, everything but XSS for JS/TS
    stored_safe: frozenset[str] = field(default=frozenset({"xss", "ssti"}), compare=False)
    browser: bool = False  # JavaScript that runs in a page: DOM sources and sinks instead of request handlers


# a number parsed from input is still attacker-chosen when it becomes a size or an index
_NUM = frozenset(VULN_CLASSES) - {"integer_overflow", "out_of_bounds"}
# an archive entry name is only dangerous as a path (zip-slip); every other class is treated as already handled
_ARCHIVE_SAFE = _NUM - {"path_traversal"}

JS = LangSpec(
    sources=_c(r"\b(req|request|ctx\.request)\.(query|body|params|headers|cookies|files|file|url|originalUrl|hostname)\b|"
               # the header of a token the caller sent (kid, jku, x5u ...) before it is verified
               r"\b(?:header|jwtHeader|protectedHeader|decodedHeader|decoded\.header|jwt\.header)(?:\.|\[\s*['\"])(?:kid|jku|x5u|x5c|jwk)\b"
               r"|\bctx\.(query|params)\b|\bprocess\.argv\b|\bevent\.(body|queryStringParameters|pathParameters)\b"),
    sinks=(
        # sqlite-style `db.get/all/run(sql)` only on receivers named like a database: `Map.get(key)` is not SQL
        LexSink("sql_injection", _c(r"(?<!Promise)\.(query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|queryRaw)\s*(?:<[^<>()]*(?:<[^<>()]*>[^<>()]*)*>)?\(|"
                                    r"\b(?:db|database|sqlite\d*|conn|connection|pool|knex|stmt|statement)\.(?:run|all|get)\s*\("),
                "SQL execution", True),
        LexSink("command_injection", _c(r"\b(child_process\.)?(exec|execSync)\s*\(|\bspawn(Sync)?\s*\([^)]*shell\s*:\s*true"),
                "shell command", needs_file=_c(r"child_process|shelljs")),
        # the executable itself (`spawn(exec, args)`) comes from the request: any program can be started
        LexSink("command_injection", _c(r"\b(?:child_process\.)?(?:spawn|spawnSync|execFile|execFileSync)\s*\("),
                "process launch", True, needs_file=_c(r"child_process")),
        LexSink("code_injection", _c(r"\beval\s*\(|new\s+Function\s*\(|\bvm\.(runIn\w+|Script)\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"\bfs(\.promises)?\.(readFile|readFileSync|writeFile|writeFileSync|createReadStream|"
                                     r"createWriteStream|unlink|unlinkSync|readdir|readdirSync|appendFile|rm|rmSync|stat)\s*\(|"
                                     r"\bres\.(sendFile|download)\s*\(|\bsendFile\s*\("), "file access", True),  # the path, not the data
        LexSink("ssrf", _c(r"\baxios(\.(get|post|put|delete|request|head|patch))?\s*\(|\bfetch\s*\(|"
                           r"\bhttps?\.(get|request)\s*\(|\.(?:loadJSON|loadPlain|loadText|fetchJSON|fetchJson|fetchText|downloadFile)\s*\(|\bgot(\.\w+)?\s*\(|\brequest(\.\w+)?\s*\(\s*(\{|\w)|\bsuperagent\.\w+\s*\(|\bneedle(\.\w+)?\s*\(|\bundici\.(request|fetch)\s*\("),
                "outbound HTTP request"),
        LexSink("xss", _c(r"\bres\.(send|write|end)\s*\(|\.innerHTML\s*=|\bdocument\.write\s*\(|dangerouslySetInnerHTML"),
                "HTML response"),
        LexSink("open_redirect", _c(r"\bres\.redirect\s*\(|\bwindow\.location(\.href)?\s*="), "redirect"),
        # NestJS: a handler decorated with @Redirect() sends the client to the `url` it returns
        LexSink("open_redirect", _c(r"\breturn\s+(?=\{\s*url\b)"), "redirect", needs_file=_c(r"@Redirect\s*\(")),
        # recursive merges and nested keys that can reach Object.prototype
        LexSink("prototype_pollution", _c(r"\b(?:_|lodash|R|\$)\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\s*\(|"
                                          r"\b(?:deepMerge|deepmerge|mergeDeep|deepExtend|defaultsDeep|deepAssign|mergeRecursive|merge|extend)\s*\(|"
                                          r"\$\.extend\s*\(\s*true"), "recursive merge"),
        LexSink("prototype_pollution", _c(r"(?=[A-Za-z_$][\w$.]*(?:\[[^\]\n]+\]){2,}\s*=(?!=))"), "nested key assignment"),
        # a pattern assembled from input
        LexSink("regex_dos", _c(r"\bnew\s+RegExp\s*\(|(?<![\w.])RegExp\s*\(|\.(?:match|matchAll)\s*\("), "regular expression built from input", True),
        # header fields written into a raw message
        LexSink("email_injection", _c(r"(?i:\b(?:subject|from|to|cc|bcc|reply-to|sender)\s*:\s*(?:\$\{|[\"'`]\s*\+))"), "mail header"),
        LexSink("email_injection", _c(r"\.sendMail\s*\(\s*\{[^}]*?\b(?:to|from|cc|bcc|replyTo|subject)\s*:"), "mail envelope or subject",
                needs_file=_c(r"nodemailer|sendMail")),
        LexSink("ssti", _c(r"\b(ejs|pug|jade|handlebars|Handlebars|nunjucks|mustache|Mustache)\.(render|compile|renderString)\s*\(|"
                           r"\b(?:doT|dot|dotT)\.(?:template|compile)\s*\("),
                "template compilation"),
        LexSink("deserialization", _c(r"\bunserialize\s*\(|yaml\.load\s*\("), "deserialization"),
        LexSink("xpath_injection", _c(r"\bxpath\.(?:select\d*|evaluate|parse)\s*\(|\bxpath\.useNamespaces\s*\([^)]*\)\s*\("),
                "XPath query", needs_file=_c(r"\bxpath\b")),
        LexSink("nosql_injection", _c(r"\.(find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|aggregate|"
                                      r"countDocuments)\s*\(|\$where|"
                                      r"\b(?:db\.\w+|\w*[Cc]ollection)\.(?:update|remove|findAndModify)\s*\("), "MongoDB query", True),
        # libxml with entity expansion enabled somewhere in the file (`noent: true`, XML_PARSE_NOENT)
        LexSink("xxe", _c(r"\b(?:libxmljs2?\.)?parseXml(?:String)?\s*\(|\bXmlDocument\.fromString\s*\("), "XML parsing with external entities",
                needs_file=_c(r"noent\s*:\s*true|XML_PARSE_NOENT")),
        LexSink("mass_assignment", _c(r"\b(?!(?:Math|JSON|Object|Array|Promise|Number|String|Date|URL|Error|Map|Set|Buffer|Symbol)\b)[A-Z]\w*\.(?:create|insertMany|insertOne|updateOne|updateMany|update|findByIdAndUpdate|findOneAndUpdate|replaceOne|bulkCreate|upsert|build|save)\s*\(|"
                                       r"\bnew\s+(?!(?:Date|URL|Error|RegExp|Map|Set|Promise|Buffer|Function|Array|Object|String|Number|Proxy|Headers|Response|Request)\b)[A-Z]\w*\s*\(|"
                                       r"\bObject\.assign\s*\(|\b(?:user|doc|record|entity|model|item|account|profile)\w*\.(?:set|update)\s*\("), "model write"),
    ),
    sanitizers=(
        (_c(r"\b(parseInt|parseFloat|Number|Boolean)\s*\(|\bMath\.(floor|round|trunc)\s*\(|\bBigInt\s*\("), _NUM),
        (_c(r"\b(escapeHtml|escape|DOMPurify\.sanitize|he\.encode|validator\.escape|xss|sanitizeHtml|encodeURIComponent)\s*\("),
         frozenset({"xss", "ssti", "open_redirect"})),
        (_c(r"\bpath\.basename\s*\("), frozenset({"path_traversal"})),
        (_c(r"\bshell-?quote\b|\bshellEscape\b"), frozenset({"command_injection"})),
        (_c(r"\bescapeRegExp\s*\(|\bescapeStringRegexp\s*\(|\bescape-string-regexp\b|\bRegExp\.escape\s*\("), frozenset({"regex_dos"})),
        (_c(r"\.replace(?:All)?\(\s*/[^/\n]*\\[rn][^/\n]*/[gimsuy]*\s*,\s*['\"`]|\.split\(\s*/[^/\n]*\\n[^/\n]*/\s*\)\s*\[\s*0\s*\]|"
            r"\bvalidator\.isEmail\s*\(|\bisEmail\s*\("), frozenset({"email_injection"})),
        (_c(r"\bObject\.create\s*\(\s*null\s*\)|\bnew\s+Map\s*\(|\bObject\.freeze\s*\(\s*Object\.prototype"), frozenset({"prototype_pollution"})),
        (_c(r"\b(mongo-?sanitize|sanitize)\s*\(|\bString\s*\("), frozenset({"nosql_injection"})),
        (_c(r"\bvalidator\.(isInt|isUUID|isNumeric|isAlphanumeric)\s*\(|\bjoi\b|\bzod\b|\.parse\s*\(\s*req"), _NUM),
    ),
    func_start=_c(r"^\s*(export\s+)?(async\s+)?function\b|=>\s*\{\s*$|=\s*(async\s+)?function\b[^{]*\{\s*$|^\s*(public|private|protected|async|static)?\s*"
                  r"(async\s+)?\w+\s*\((?:[^()]|\([^()]*\))*\)\s*(:\s*[\w<>\[\]|,. ]+\s*)?\{\s*$|\.(get|post|put|delete|patch|use)\s*\(\s*['\"`]"),
    assign=_c(rf"^\s*(?:(?:const|let|var)\s+)?(?:[\{{\[]\s*)?((?:\.\.\.)?{IDENT}(?:\s*,\s*(?:\.\.\.)?{IDENT})*)(?:\s*[\}}\]])?\s*(?::\s*[\w<>\[\]|,.?\s]+?\s*)?=(?!=)\s*(.+)$"),
    param_sources=_c(rf"@(Query|Param|Body|Headers|Req)\s*\(\s*(?:['\"][^'\"]*['\"])?\s*\)\s*(?:readonly\s+)?({IDENT})\s*(?::\s*([\w\[\]<>]+))?"),
    plain_strings=True,
)

JAVA = LangSpec(
    sources=_c(r"\b(request|req)\.(getParameter|getParameterValues|getHeader|getCookies|getQueryString|getInputStream|"
               r"getReader|getRequestURI|getRequestURL|getPathInfo|getParameterMap)\s*\(|\bgetPart\s*\("
               # JWT header values the token's sender chooses: `header.get("kid")`, `getHeaderClaim("jku")`
               r"|\bheader\.get\(\s*\"(?:kid|jku|x5u)\"\s*\)|\.getHeaderClaim\(\s*\"(?:kid|jku|x5u)\"\s*\)|"
               r"\.getHeaderParam\(\s*\"(?:kid|jku|x5u)\"\s*\)|\.getKeyId\s*\(\s*\)"
               # Android: data another app puts into the Intent that starts a component
               r"|\b(?:intent|getIntent\(\))\??\.(?:get(?:String|Int|Long|Boolean|Bundle|CharSequence|Parcelable|Serializable|StringArrayList)?Extras?|"
               r"getData|getDataString|extras|data|dataString)\b"),
    archive=_c(r"\b\w*(?:[eE]ntry|ze)\.getName\s*\(\s*\)"),
    sinks=(
        LexSink("sql_injection", _c(r"(?<!super)(?<!this)(?<!ontentResolver)(?<!ontentResolver\(\))(?<![Ee]xecutor)(?<![Pp]ool)(?<![Ss]cheduler)\.(execute|executeQuery|executeUpdate|executeLargeUpdate|createQuery|"
                                    r"createNativeQuery|prepareStatement|queryForObject|queryForList|queryForMap|query|update|"
                                    r"batchUpdate|rawQuery|execSQL|rawQueryWithFactory|compileStatement)\s*\("),
                "SQL execution", True),
        LexSink("command_injection", _c(r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\("), "shell command"),
        LexSink("code_injection", _c(r"\.parseExpression\s*\(|ScriptEngine\w*\.eval\s*\(|\.eval\s*\(|(?:GroovyShell\w*(?:\(\s*\))?|\w*[sS]hell)\.(?:evaluate|parse)\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"new\s+File(InputStream|OutputStream|Reader|Writer)?\s*\(|Paths\.get\s*\(|"
                                     r"Files\.(read\w*|write\w*|newInputStream|newOutputStream|delete\w*|copy|move)\s*\(|"
                                     r"new\s+FileSystemResource\s*\(|[cC]ontentResolver(?:\(\))?\.open\w+\s*\("), "file access"),
        LexSink("ssrf", _c(r"new\s+URL\s*\(|URI\.create\s*\(|restTemplate\.\w+\s*\(|\.uri\s*\(|\.(?:getForObject|getForEntity|postForObject|postForEntity|postForLocation)\s*\(|HttpRequest\.newBuilder\s*\(|"
                           r"new\s+HttpGet\s*\(|new\s+HttpPost\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"getWriter\(\)\.(print|println|write|append)\s*\(|response\.getOutputStream\(\)\.(print|write)\s*\("),
                "HTML response"),
        # a Spring handler that returns a String body: the browser renders it as HTML unless the mapping says otherwise
        LexSink("xss", _c(r"\breturn\s+(?:new\s+ResponseEntity\s*(?:<[^>]*>)?\s*\(|ResponseEntity\s*\.\s*(?:ok|accepted)\s*\()|"
                          r"\breturn\b[^;]*?\.body\s*\("), "HTML response body", True,
                _c(r"@\w*Controller\b|@ResponseBody")),
        # `return s;` in a mapped handler that answers with the String itself (`@RestController` / `@ResponseBody`)
        LexSink("xss", _c(r"\breturn\s+(?=[^;]*\w)"), "HTML response body (plain return)", True,
                _c(r"@RestController\b|@ResponseBody")),
        LexSink("open_redirect", _c(r"sendRedirect\s*\(|new\s+RedirectView\s*\(|\"redirect:\"\s*\+"), "redirect"),
        LexSink("open_redirect", _c(r"\bnew\s+ResponseEntity\s*(?:<[^>]*>)?\s*\((?=[^;]*HttpStatus\.(?:FOUND|SEE_OTHER|MOVED_\w+|TEMPORARY_REDIRECT|PERMANENT_REDIRECT))|"
                                     r"\.location\s*\(\s*(?:URI\.create|new\s+URI)\s*\(|\bsetLocation\s*\("), "redirect response"),
        LexSink("regex_dos", _c(r"\bPattern\.compile\s*\("), "regular expression built from input", True),
        LexSink("email_injection", _c(r"\.(?:setSubject|addHeader|setHeader|setFrom|setReplyTo|addFrom|setSender|addRecipient|setRecipient|"
                                      r"setRecipients|addTo|addCc|addBcc)\s*\("), "mail header",
                needs_file=_c(r"javax\.mail|jakarta\.mail")),
        LexSink("deserialization", _c(r"\.readObject\s*\(|new\s+Yaml\s*\(\s*\)\s*\.load\s*\(|\.fromXML\s*\("), "deserialization"),
        # `Yaml yaml = new Yaml(); yaml.load(text)` (SnakeYAML builds whatever class the document names, unless a SafeConstructor is used)
        LexSink("deserialization", _c(r"\b\w*[yY]aml\w*\s*\.\s*(?:load|loadAll|loadAs)\s*\("), "SnakeYAML load",
                needs_file=_c(r"org\.yaml\.snakeyaml")),
        # `headers.add("Location", url)` / `response.setHeader("Location", url)`; the `HttpHeaders.LOCATION` form is left to the
        # `new ResponseEntity(headers, HttpStatus.FOUND)` sink above, which also honours a fixed relative-path prefix
        LexSink("open_redirect", _c(r"\.(?:add|set|setHeader|addHeader|header)\s*\(\s*\"Location\"\s*,"), "Location header"),
        # `in = new ObjectInputStream(new ByteArrayInputStream(decoded)); in.readObject()`: the stream carries the taint
        LexSink("deserialization", _c(r"\.readObject\s*\(\s*\)|\.readUnshared\s*\(\s*\)"), "deserialization of a stream built from request data",
                receiver=True, needs_file=_c(r"\bObjectInputStream\b")),
        # Jackson builds whatever class the JSON names when the mapper has default typing switched on
        LexSink("deserialization", _c(r"\b[A-Za-z_]\w*\s*\.\s*readValue\s*\("), "Jackson polymorphic deserialization", True,
                _c(r"(?:activate|enable)DefaultTyping\s*\(|JsonTypeInfo\.Id\.(?:MINIMAL_)?CLASS")),
        LexSink("webview_injection", _c(r"\.(?:loadUrl|loadData|loadDataWithBaseURL|evaluateJavascript)\s*\("), "WebView load",
                needs_file=_c(r"android\.webkit|WebView")),
        LexSink("intent_redirection", _c(r"\b(?:startActivity|startActivityForResult|startService|startForegroundService|sendBroadcast|"
                                         r"bindService)\s*\("), "component launch", needs_file=_c(r"android\.")),
        LexSink("ldap_injection", _c(r"\.search\s*\("), "LDAP search", needs_file=_c(r"javax\.naming\.(directory|ldap)|com\.unboundid\.ldap|org\.springframework\.ldap|org\.apache\.directory")),
        LexSink("xpath_injection", _c(r"xpath\.(evaluate|compile)\s*\(|\.selectNodes\s*\("), "XPath query"),
        LexSink("xxe", _c(r"\.unmarshal\s*\(|\.createXML(?:Stream|Event)Reader\s*\(|\.newDocumentBuilder\s*\(\s*\)\s*\.parse\s*\(|"
                          r"\b(?:builder|db|documentBuilder|saxParser|xmlReader)\.parse\s*\("), "XML parser",
                needs_file=_c(r"DocumentBuilderFactory|XMLInputFactory|SAXParserFactory|JAXBContext|XMLReaderFactory")),
        LexSink("mass_assignment", _c(r"(?i:\w*(?:repo|repository|dao|service|manager|store|session|entityManager|em))\.(?:save|saveAndFlush|saveAll|persist|merge|update|insert)\s*\("),
                "entity persist"),
    ),
    sanitizers=(
        (_c(r"\bPattern\.quote\s*\(|\bMatcher\.quoteReplacement\s*\("), frozenset({"regex_dos"})),
        (_c(r"\.replaceAll\(\s*\"\[?\\\\r\\\\n|InternetAddress\.parse\s*\(|\bisValid\s*\("), frozenset({"email_injection"})),
        (_c(r"Integer\.(parseInt|valueOf)\s*\(|Long\.(parseLong|valueOf)\s*\(|Double\.parseDouble\s*\(|UUID\.fromString\s*\(|"
            r"Boolean\.parseBoolean\s*\("), _NUM),
        (_c(r"HtmlUtils\.htmlEscape\s*\(|StringEscapeUtils\.escape\w+\s*\(|ESAPI\.encoder\(\)\.encodeFor\w+\s*\(|"
            r"Encode\.forHtml\w*\s*\(|OWASPSanitizer"), frozenset({"xss"})),
        (_c(r"FilenameUtils\.getName\s*\(|\.getFileName\(\)\.toString\s*\("), frozenset({"path_traversal"})),
        (_c(r"URLEncoder\.encode\s*\("), frozenset({"ssrf", "open_redirect", "command_injection"})),
        (_c(r"ESAPI\.encoder\(\)\.encodeForLDAP|encodeForXPath|Encoder\.encodeForSQL"), frozenset({"ldap_injection", "xpath_injection", "sql_injection"})),
        (_c(r"\bFilter\.encodeValue\s*\(|\bLdapEncoder\.(?:filterEncode|nameEncode)\s*\(|\bescapeLDAPSearchFilter\s*\("), frozenset({"ldap_injection"})),
    ),
    func_start=_c(r"^\s*(@\w+(\([^)]*\))?\s*)*(public|private|protected|static|final|synchronized|@\w+(?:\([^)]*\))?|\s)+[\w<>\[\],.?\s]+\s+\w+\s*\((?:[^()]|\([^()]*\))*\)"
                  r"\s*(throws\s+[\w.,\s]+)?\s*\{\s*$"),
    assign=_c(rf"^\s*(?:final\s+)?(?:[\w<>\[\],.?]+\s+)?({IDENT})\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(rf"@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|QueryParam|PathParam|FormParam)"
                     rf"(?:\([^)]*\))?\s+(?:final\s+)?([\w.\[\]?]+(?:<[\w\s,.?\[\]<>]*>)?(?:\[\])?)\s+({IDENT})"),
    plain_strings=True,  # Java string literals have no interpolation: a word inside one is not a variable
)

CSHARP = LangSpec(
    sources=_c(r"\bRequest\.(Query|Form|Headers|Cookies|QueryString|Params|Path|Body|RouteValues)\b|\bHttpContext\.Request\.\w+|"
               r"\bRequest\[\s*\"|"
               # ASP.NET WebForms server controls named by their usual prefix: txtUser.Text, ddlItems.SelectedItem.Value
               r"\b(?:txt|tb|ddl|lst|hdn|hf|cbo|rbl|chk)[A-Z]\w*\.(?:Text|Value|SelectedValue|SelectedItem\.(?:Value|Text))\b"),
    archive=_c(r"\b\w*(?:[eE]ntry|ze)\.FullName\b"),
    sinks=(
        LexSink("sql_injection", _c(r"new\s+\w*(?:Sql|Npgsql|MySql|Oracle|SQLite|Sqlite|OleDb|Odbc|SqlCe)\w*(?:Command|DataAdapter)\s*\(|"
                                    r"\bMySqlHelper\.Execute\w*\s*\(|\.(ExecuteSqlRaw|ExecuteSqlCommand|FromSqlRaw|"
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
        LexSink("regex_dos", _c(r"\bnew\s+Regex\s*\(|\bRegex\.(?:IsMatch|Match|Matches|Replace|Split)\s*\("),
                "regular expression built from input", True),
        LexSink("deserialization", _c(r"\.Deserialize\s*\(|JsonConvert\.DeserializeObject\s*\(\s*[^,)]+,\s*new\s+JsonSerializerSettings"),
                "deserialization"),
        LexSink("xpath_injection", _c(r"\.(SelectNodes|SelectSingleNode)\s*\(|XPathSelectElements?\s*\("), "XPath query"),
        LexSink("ldap_injection", _c(r"\.Filter\s*=|new\s+DirectorySearcher\s*\("), "LDAP search"),
        LexSink("mass_assignment", _c(r"(?i:(?:context|db|repo|repository|service|dal|dbset|users|set)\w*)(?:\.\w+)*\.(?:Add|AddAsync|Update|UpdateAsync|Attach|Create|CreateAsync|Insert|InsertOne|Save|SaveAsync)\s*\(|"
                                       r"\bTryUpdateModel(?:Async)?\s*\("), "entity persist"),
    ),
    sanitizers=(
        (_c(r"\bRegex\.Escape\s*\("), frozenset({"regex_dos"})),
        (_c(r"\b(int|long|double|decimal|Guid|bool|DateTime)\.(Parse|TryParse)\s*\(|Convert\.To(Int32|Int64|Double|Boolean|Decimal)\s*\(|"
            r"\bGuid\.Parse\s*\("), _NUM),
        (_c(r"HttpUtility\.(HtmlEncode|JavaScriptStringEncode|UrlEncode)\s*\(|WebUtility\.(HtmlEncode|UrlEncode)\s*\(|"
            r"Html\.Encode\s*\(|AntiXssEncoder\.\w+\s*\(|HtmlEncoder\.Default\.Encode\s*\(|\bSanitize\w*\s*\("),
         frozenset({"xss", "open_redirect", "ssrf"})),
        (_c(r"Path\.GetFileName\s*\("), frozenset({"path_traversal"})),
        (_c(r"\bUrl\.IsLocalUrl\s*\(|\bLocalRedirect\s*\("), frozenset({"open_redirect"})),
    ),
    func_start=_c(r"^\s*(public|private|protected|internal|static|async|override|virtual|\s)+[\w<>\[\],.?\s]+\s+\w+\s*\((?:[^()]|\([^()]*\))*\)\s*\{?\s*$"),
    assign=_c(rf"^\s*(?:var\s+|[\w<>\[\],.?]+\s+)?({IDENT})\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(rf"\[(FromQuery|FromBody|FromRoute|FromForm|FromHeader)(?:\([^)]*\))?\]\s*([\w<>\[\],.?]+)\s+({IDENT})"),
)

PHP = LangSpec(
    sources=_c(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$request->(input|get|query|post|all|cookie|header|file)\s*\(|"
               r"\$request->(query|request|cookies|headers)\b|\bRequest::(input|get|query|all)\s*\(|php://input"),
    sinks=(
        LexSink("sql_injection", _c(r"\b(mysqli_query|mysqli_multi_query|mysqli_real_query|mysql_query|pg_query|sqlite_query|mssql_query)\s*\(|->(query|exec|prepare|multi_query|real_query)\s*\(|"
                                    r"\bDB::(select|statement|raw|unprepared|insert|update|delete)\s*\(|->(whereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw)\s*\(|"
                                    r"\bDB::raw\s*\("), "SQL execution", False),
        LexSink("command_injection", _c(r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`]*\$"), "shell command"),
        LexSink("code_injection", _c(r"\b(eval|assert|create_function)\s*\("), "dynamic code"),
        # (only the first argument of these names a path: `file_put_contents(LOG_FILE, $tainted)` writes tainted content)
        LexSink("path_traversal", _c(r"\b(include|require)(_once)?\b|\b(file_get_contents|fopen|readfile|file|unlink|file_put_contents|"
                                     r"scandir|rmdir|mkdir|highlight_file|show_source)\s*\("), "file access", True),
        LexSink("path_traversal", _c(r"\b(rename|copy|move_uploaded_file)\s*\("), "file access"),
        LexSink("ssrf", _c(r"\bcurl_init\s*\(|CURLOPT_URL|\bfsockopen\s*\(|(Http|Guzzle\\Client|\$client)->(get|post|request|send)\s*\(|"
                           r"\bfile_get_contents\s*\(\s*['\"]?\$"), "outbound HTTP request"),
        LexSink("xss", _c(r"\b(echo|print|printf)\b|<\?=|->write\s*\("), "HTML output"),
        LexSink("open_redirect", _c(r"(?i:header\s*\(\s*['\"]location\s*:)|\bredirect\s*\(|Redirect::to\s*\("), "redirect"),
        LexSink("regex_dos", _c(r"(?<![\w>$:])preg_(?:match|match_all|replace|replace_callback|split|grep)\s*\("),
                "regular expression built from input", True),
        LexSink("email_injection", _c(r"(?<![\w>$:])(?:mail|mb_send_mail)\s*\("), "mail function"),
        # `$html .= '<pre>Hello ' . $_GET['name'] . '</pre>'`: markup built from request data into a variable that is printed later
        LexSink("xss", _c(r"^\s*\$\w+(?:\[[^\]]*\])?\s*\.?=\s*(?=['\"]|\$[\w\[\]'\"]+\s*\.)(?=[^;]*['\"][^'\"]*<[A-Za-z/])"), "HTML built into an output variable"),
        LexSink("deserialization", _c(r"\bunserialize\s*\("), "deserialization"),
        LexSink("ldap_injection", _c(r"\bldap_(search|list|read)\s*\("), "LDAP search"),
        LexSink("xpath_injection", _c(r"->xpath\s*\(|\bxpath_eval\s*\("), "XPath query"),
        LexSink("ssti", _c(r"->createTemplate\s*\(|\bTwig_Environment\b.*->render\s*\(|\bBlade::compileString\s*\("), "template compilation"),
        LexSink("mass_assignment", _c(r"::(?:create|forceCreate|insert|firstOrCreate|updateOrCreate|firstOrNew|make)\s*\(|"
                                       r"->(?:fill|forceFill|update|create|forceCreate|updateOrCreate)\s*\("), "model write"),
    ),
    sanitizers=(
        (_c(r"\bpreg_quote\s*\("), frozenset({"regex_dos"})),
        # a digest is hex text and base64 has no markup or quote characters
        (_c(r"\b(?:md5|sha1|crc32|bin2hex|hash|hash_hmac|password_hash|crypt)\s*\("), _NUM),
        (_c(r"\bbase64_encode\s*\("), frozenset({"xss", "ssti", "sql_injection"})),
        (_c(r"\bfilter_var\s*\([^)]*FILTER_VALIDATE_EMAIL|\bstr_replace\s*\(\s*\[\s*['\"]\\\\r['\"]|\bpreg_replace\s*\(\s*['\"]/\[?\\\\r"),
         frozenset({"email_injection"})),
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
        LexSink("xss", _c(r"\btemplate\.(HTML|JS|HTMLAttr|URL)\s*\(|\bfmt\.Fprint(f|ln)?\s*\(\s*(?:w|rw|wr|writer|resp|res)\b|"
                          r"\b(?:w|rw|wr|writer|resp)\.Write\s*\(|\bio\.WriteString\s*\(\s*(?:w|rw|wr|writer|resp)\b"),
                "HTML response"),
        LexSink("ldap_injection", _c(r"\bldap\.NewSearchRequest\s*\(|\.Search\s*\(\s*&?ldap\.SearchRequest"), "LDAP search",
                needs_file=_c(r"go-ldap|ldap\.")),
        LexSink("open_redirect", _c(r"\bhttp\.Redirect\s*\(|\bc\.Redirect\s*\("), "redirect"),
        LexSink("ssti", _c(r"\b(template\.New\([^)]*\)|tmpl|t)\.Parse\s*\("), "template compilation",
                needs_file=_c(r"\"(html|text)/template\"")),
    ),
    sanitizers=(
        (_c(r"\bstrconv\.(Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)\s*\(|\buuid\.(Parse|MustParse)\s*\("), _NUM),
        (_c(r"\b(html|template)\.(EscapeString|HTMLEscapeString|JSEscapeString)\s*\(|\burl\.(QueryEscape|PathEscape)\s*\(|"
            r"\bbluemonday\.\w+\(\)\.Sanitize\s*\("), frozenset({"xss", "ssti", "open_redirect", "ssrf"})),
        (_c(r"\bfilepath\.Base\s*\(|\bpath\.Base\s*\("), frozenset({"path_traversal"})),
        (_c(r"\bldap\.EscapeFilter\s*\(|\bgoldap\.EscapeFilter\s*\("), frozenset({"ldap_injection"})),
    ),
    func_start=_c(r"\bfunc\b(?:[^{]|\{\})*\{\s*$"),  # `_ interface{}` / `struct{}` in the signature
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
        LexSink("code_injection", _c(r"\b(eval|instance_eval|class_eval|module_eval)\b\s*\(?|"
                                     r"\.(send|public_send|__send__)\s*\(|\bconst_get\s*\("), "dynamic code"),
        LexSink("code_injection", _c(r"\.(?:safe_)?constantize\b"), "dynamic code", receiver=True),
        LexSink("path_traversal", _c(r"\b(File|IO|FileUtils|Dir|Pathname)\.(read|open|write|readlines|foreach|binread|delete|rm|"
                                     r"rm_rf|unlink|new|join|exist\?|expand_path|glob)\b\s*\(?|\bsend_file\b\s*\(?|"
                                     r"\bsend_data\b\s*\(?"), "file access"),
        LexSink("ssrf", _c(r"\bNet::HTTP(\.(get|get_response|post|post_form|start|new))?\b\s*\(?|\bURI\.open\b\s*\(?|"
                           r"\b(HTTParty|Faraday|RestClient|Typhoeus|Excon)\.\w+\s*\(?"), "outbound HTTP request"),
        LexSink("xss", _c(r"^(?=.*\.html_safe\b)|\braw\b\s*\(?|\brender\s+html:|\bsafe_concat\b\s*\("), "HTML output"),
        LexSink("open_redirect", _c(r"\bredirect_to\b\s*\(?"), "redirect"),
        LexSink("regex_dos", _c(r"\bRegexp\.new\s*\(|\bRegexp\.union\s*\("), "regular expression built from input", True),
        LexSink("ssti", _c(r"\brender\s+inline:|\bERB\.new\b\s*\(?"), "template compilation"),
        LexSink("deserialization", _c(r"\b(YAML|Psych)\.(load|unsafe_load|load_file)\b|\bMarshal\.(load|restore)\b|\bOj\.load\b"),
                "deserialization"),
        LexSink("mass_assignment", _c(r"\.permit!"), "unrestricted permit!", receiver=True),
        LexSink("mass_assignment", _c(r"\b(?!(?:Net|URI|File|Hash|Array|Set|Struct|OpenStruct|Pathname|Time|Date|Logger|Mutex|Thread|Regexp|String|Integer)\b)[A-Z]\w*(?:::\w+)*\.(?:new|create!?|update!?|update_attributes!?|insert_all!?|find_or_create_by!?|first_or_create!?)\s*\(?|"
                                       r"\.(?:update!?|update_attributes!?|assign_attributes|attributes\s*=)\s*\(?"), "model write"),
    ),
    sanitizers=(
        (_c(r"\bRegexp\.(?:escape|quote)\s*\("), frozenset({"regex_dos"})),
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
               r"\bcall\.request\.(queryParameters|headers?|cookies|uri|path\(\))|\bcall\.receive<"
               # Android: data another app puts into the Intent that starts a component
               r"|\b(?:intent|getIntent\(\))\??\.(?:get(?:String|Int|Long|Boolean|Bundle|CharSequence|Parcelable|Serializable|StringArrayList)?Extras?|"
               r"getData|getDataString|extras|data|dataString)\b"),
    sinks=(
        LexSink("sql_injection", _c(r"(?<!getRuntime\(\))(?<!contentResolver)\.(execute|executeQuery|executeUpdate|createQuery|createNativeQuery|"
                                    r"prepareStatement|queryForObject|queryForList|queryForMap|query|update|batchUpdate|exec|rawQuery|"
                                    r"execSQL|rawQueryWithFactory|compileStatement)\s*\("),
                "SQL execution", True),
        LexSink("sql_injection", _c(r"(?<![.\w])(?:exec|execute)\s*\("), "SQL execution (Exposed)", True,
                needs_file=_c(r"org\.jetbrains\.exposed|exposed\.sql")),
        LexSink("command_injection", _c(r"Runtime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\("), "shell command"),
        LexSink("code_injection", _c(r"\.parseExpression\s*\(|ScriptEngine\w*\.eval\s*\(|\.eval\s*\(|(?:GroovyShell\w*(?:\(\s*\))?|\w*[sS]hell)\.(?:evaluate|parse)\s*\("), "dynamic code"),
        LexSink("path_traversal", _c(r"\bFile(InputStream|OutputStream|Reader|Writer)?\s*\(|Paths\.get\s*\(|"
                                     r"Files\.(read\w*|write\w*|newInputStream|newOutputStream|delete\w*|copy|move)\s*\(|"
                                     r"\bFileSystemResource\s*\(|[cC]ontentResolver(?:\(\))?\.open\w+\s*\("), "file access"),
        LexSink("ssrf", _c(r"\bURL\s*\(|URI\.create\s*\(|restTemplate\.\w+\s*\(|HttpRequest\.newBuilder\s*\(|\.url\s*\(|"
                           r"\bclient\.(get|post|put|delete|request)\s*\(|webClient\.\w+\s*\(|\.uri\s*\(|"
                           r"\.(?:getForObject|getForEntity|postForObject|postForEntity|postForLocation|exchange)\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"getWriter\(\)\.(print|println|write|append)\s*\(|"
                          r"respondText\s*\((?=[^\n]*ContentType\.Text\.Html)|\.respondHtml\s*\("), "HTML response"),
        LexSink("open_redirect", _c(r"sendRedirect\s*\(|\bRedirectView\s*\(|respondRedirect\s*\(|\"redirect:\s*(\"\s*\+|\$)"),
                "redirect"),
        LexSink("deserialization", _c(r"\.readObject\s*\(|\bObjectInputStream\s*\(|\bYaml\s*\(\s*\)\s*\.load\s*\(|\.fromXML\s*\("), "deserialization"),
        LexSink("deserialization", _c(r"\b\w*[yY]aml\w*\s*\.\s*(?:load|loadAll|loadAs)\s*\("), "SnakeYAML load",
                needs_file=_c(r"org\.yaml\.snakeyaml")),
        LexSink("open_redirect", _c(r"\.(?:add|set|setHeader|addHeader|header)\s*\(\s*(?:\"Location\"|HttpHeaders\.LOCATION)\s*,"), "Location header"),
        # a Spring handler that answers with a String body (see the Java sinks): the browser renders it as HTML unless the mapping says otherwise
        LexSink("xss", _c(r"\breturn\s+(?:ResponseEntity\s*(?:<[^>]*>)?\s*\(|ResponseEntity\s*\.\s*(?:ok|accepted)\s*\()|\breturn\b[^\n]*?\.body\s*\("),
                "HTML response body", True, _c(r"@\w*Controller\b|@ResponseBody")),
        LexSink("xss", _c(r"\breturn\s+(?=[^\n]*\w)"), "HTML response body (plain return)", True, _c(r"@RestController\b|@ResponseBody")),
        LexSink("xxe", _c(r"\.unmarshal\s*\(|\.createXML(?:Stream|Event)Reader\s*\(|\.newDocumentBuilder\s*\(\s*\)\s*\.parse\s*\(|"
                          r"\b(?:builder|db|documentBuilder|saxParser|xmlReader)\.parse\s*\("), "XML parser",
                needs_file=_c(r"DocumentBuilderFactory|XMLInputFactory|SAXParserFactory|JAXBContext|XMLReaderFactory")),
        LexSink("webview_injection", _c(r"\.(?:loadUrl|loadData|loadDataWithBaseURL|evaluateJavascript)\s*\("), "WebView load",
                needs_file=_c(r"android\.webkit|WebView")),
        LexSink("intent_redirection", _c(r"\b(?:startActivity|startActivityForResult|startService|startForegroundService|sendBroadcast|"
                                         r"bindService)\s*\("), "component launch", needs_file=_c(r"android\.")),
        LexSink("mass_assignment", _c(r"(?i:\w*(?:repo|repository|dao|service|manager|store|session|entityManager|em))\.(?:save|saveAndFlush|saveAll|persist|merge|update|insert)\s*\("),
                "entity persist"),
        # Spring Data: any receiver (`accounts.save(account)`) once the file is a Spring/JPA one
        LexSink("mass_assignment", _c(r"\b\w+\.(?:save|saveAndFlush|saveAll)\s*\("), "entity persist",
                needs_file=_c(r"org\.springframework\.data|jakarta\.persistence|javax\.persistence|JpaRepository|CrudRepository|@RestController|@Controller")),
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
               r"\bheaders\(\)\.get\s*\(|\b(?:std::)?fs::read_to_string\s*\(\s*\"|"
               # iron: `req.url.path()`, `req.url.query()`, `req.url.to_string()`, `req.get_ref::<UrlEncodedQuery>()`
               r"\b(?:req|request)\.url\.(?:path|query|to_string|as_ref|into_string|fragment)\s*\(|"
               r"\b(?:req|request)\.(?:get_ref|get_mut)\s*::\s*<[^>]*(?:UrlEncoded|Params|Router)[^>]*>\s*\("),
    sinks=(
        LexSink("sql_injection", _c(r"(?:\.|::)(execute|query|query_as|query_scalar|query_one|query_row|query_map|execute_batch|"
                                    r"prepare|sql_query|raw_sql)\s*\("), "SQL execution", True),
        LexSink("sql_injection", _c(r"(?<![\w.:])(?:sql_query|query|query_as|query_scalar)\s*(?:::<[^>]*>)?\s*\("), "SQL execution", True,
                needs_file=_c(r"\bsqlx\b|\bdiesel\b")),
        LexSink("xpath_injection", _c(r"\bfactory\.build\s*\(|\bxpath::(?:evaluate|compile|select)\s*\("), "XPath query",
                True, needs_file=_c(r"\bsxd_xpath\b|\bxpath\b|\bskyscraper\b")),
        LexSink("command_injection", _c(r"\bCommand::new\s*\("), "process spawn"),
        LexSink("command_injection", _c(r"\.(arg|args)\s*\("), "process argument", needs_file=_c(r"\bCommand::new\b")),
        LexSink("path_traversal", _c(r"\bFile::(open|create)\s*\(|\bfs::(read|read_to_string|write|remove_file|remove_dir_all|copy|rename|"
                                     r"create_dir_all|metadata)\s*\(|\bNamedFile::open\w*\s*\("), "file access"),
        LexSink("ssrf", _c(r"\breqwest::(get|blocking::get)\s*\(|\b(client|http_client)\.(get|post|put|delete|request)\s*\(|"
                           r"\bureq::(get|post|put|delete)\s*\(|\bClient::new\s*\(\s*\)\s*\.(?:get|post|put|delete|patch|head|request)\s*\(|"
                           r"\b(?:isahc|surf|attohttpc|minreq)::(?:get|post|put|delete|head)\s*\("), "outbound HTTP request"),
        LexSink("xss", _c(r"\bHtml\s*\(|text/html|\bformat!\s*\(\s*r?#*\"[^\"]*<(?:h\d|p|div|span|a|b|i|script|body|html|li|td)\b[^\"]*\{|"
                          r"\bResponse::with\s*\(\s*\(\s*(?:iron::)?status::Ok\s*,|\bHttpResponse::Ok\(\)[^;]*\.content_type\(\s*\"text/html"),
                "HTML response"),
        LexSink("open_redirect", _c(r"\bRedirect::(to|temporary|permanent|see_other)\s*\(|header::LOCATION|\"Location\""),
                "redirect"),
    ),
    sanitizers=(
        (_c(r"\.parse::<\s*(i|u)(8|16|32|64|128|size)\s*>\s*\(|\.parse::<\s*f(32|64)\s*>\s*\(|\.parse::<\s*bool\s*>\s*\(|"
            r"Uuid::parse_str\s*\("), _NUM),
        # a function named like a validator or sanitiser hands back a checked value (`let lang = validate_language(&raw)`)
        (_c(r"(?<![\w.])(?:validate|sanitize|sanitise|normalize_path|safe_)\w*\s*\("),
         frozenset({"xss", "path_traversal", "open_redirect", "ssrf", "command_injection", "sql_injection", "ssti"})),
        (_c(r"html_escape::\w+\s*\(|ammonia::clean\s*\(|(?<![\w.:])clean\s*\(|askama::filters::escape|\bescape_html\s*\("), frozenset({"xss"})),
        (_c(r"\.file_name\s*\(\s*\)|sanitize_filename::\w+\s*\("), frozenset({"path_traversal"})),
        (_c(r"urlencoding::encode\s*\(|utf8_percent_encode\s*\("), frozenset({"ssrf", "open_redirect", "command_injection"})),
    ),
    func_start=_c(r"^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+\w+"),
    # a socket read fills a buffer with whatever the peer sent: `stream.read(&mut buffer)`
    out_sources=_c(rf"\b(?:stream|socket|sock|conn|connection|client|tcp\w*|reader)\.(?:read|read_to_string|read_to_end|read_line|read_exact)\s*\(\s*&mut\s+({IDENT})"),
    assign=_c(rf"^\s*(?:let\s+(?:mut\s+)?)?({IDENT})(?:\s*:\s*[\w<>&:,\s'\[\]]+?)?\s*=(?!=)\s*(.+?);?\s*$"),
    param_sources=_c(rf"\b({IDENT})\s*:\s*((?:web::|extract::)?(?:Query|Path|Json|Form|Multipart|RawQuery|Bytes)\b[^,)]*)|"
                     rf"\b(?:Query|Path|Json|Form)\(\s*(?:mut\s+)?({IDENT})\s*\)\s*:\s*([\w:]+<[^,)]*)"),
)

CPP = LangSpec(
    sources=_c(r"\bargv\s*\[|\bgetenv\s*\(|\bgetopt\w*\s*\(|\bFCGX_GetParam\s*\(|\bmg_get_(var|header)\w*\s*\(|"
               r"\bcgiGetValue\w*\s*\(|\bcgi_param\s*\(|\bmg_http_get_(?:var|header)\s*\(|"
               r"\b(?:req|request|hm|msg)(?:\.|->)(?:header|get_header_value|get_param_value|query|body|raw|clean_path|path|uri|params)\b"),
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
        LexSink("buffer_overflow", _c(r"(?<![.>\w])gets\s*\(|(?<![.>\w])(?:f|s)?scanf\s*\([^;]*\"[^\"]*%(?:\[[^\]]*\]|s)"), "read into a buffer with no width", always=True),
        # unbounded copies: the destination size plays no part, whatever the source holds
        LexSink("buffer_overflow", _c(r"(?<![.>\w])(?:strcpy|stpcpy|strcat|wcscpy|wcscat|sprintf|vsprintf)\s*\("), "unbounded copy"),
        # bounded by a length that comes from the input
        LexSink("out_of_bounds", _c(r"(?<![.>\w:])(?:std::)?(memcpy|memmove|strncpy|strncat|memset|recv|recvfrom|read|pread|fread|fgets)\s*\("),
                "copy or read with an input-controlled length"),
        # an index that comes from the input
        LexSink("out_of_bounds", _c(r"(?<![\w.>\]\)])(?!(?:return|case|else|new|delete|sizeof|typeof)\b)[A-Za-z_]\w*(?:(?:\.|->)\w+)*\s*\["),
                "array index from input"),
        # a size computed from input
        LexSink("integer_overflow", _c(r"(?<![.>\w:])(?:std::)?(malloc|alloca|valloc|realloc|g_malloc|xmalloc)\s*\(|\bnew\s+[\w:<>]+\s*\["),
                "allocation size"),
        # a format string that is not a literal
        LexSink("format_string", _c(r"(?<![.>\w:])(?:std::)?(printf|vprintf|wprintf|fprintf|vfprintf|fwprintf|dprintf|sprintf|vsprintf|snprintf|vsnprintf|syslog|err|errx|warn|warnx)\s*\("),
                "format string"),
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
                   rf"\bscanf\s*\(\s*\"[^\"]*\"\s*,\s*&?({IDENT})|"
                   # archive entry names written into a caller's buffer (miniz, minizip): the zip-slip source
                   rf"\bmz_zip_reader_get_filename\s*\(\s*[^,]+,\s*[^,]+,\s*&?({IDENT})|"
                   rf"\bunzGetCurrentFileInfo\w*\s*\(\s*[^,]+,\s*[^,]+,\s*&?({IDENT})"),
    copy_calls=_c(rf"\b(?:sprintf|snprintf|strcpy|strncpy|strcat|strncat|stpcpy|memcpy)\s*\(\s*&?({IDENT})\s*,(.*)\)"),
    # entry names handed back by the archive libraries (libarchive, kuba--/zip, libzip, miniz stat records): only a path-traversal source
    archive=_c(r"\b(?:archive_entry_pathname(?:_utf8)?|zip_entry_name|zip_get_name|zip_entry_get_name)\s*\(|\b\w*(?:stat|info|entry)\w*\.(?:m_filename|filename|name)\b"),
    # a handler that receives the parsed request: `void handle(const HttpRequest& req, ...)`, `httplib::Request`, `mg_http_message *hm`
    param_sources=_c(rf"(?:const\s+)?(?:struct\s+)?(?:\w+::)*(\w*(?:Request|Req|http_message)\w*)\s*[&*]+\s*({IDENT})\b|"
                     # the raw request text handed down as a string: `const std::string& request`
                     rf"(?:const\s+)?(?:std::)?(?:string|string_view|char)\s*[&*]+\s*((?:raw_|http_)?request(?:_line|_data|_text|_str)?|req_buf(?:fer)?)\b"),
)

_SWIFT_NUM = (r"\b(?:U?Int(?:8|16|32|64)?|Double|Float|Float80|CGFloat|Bool|UUID|Decimal)\s*\(|"
              r"\bas:\s*(?:U?Int(?:8|16|32|64)?|Double|Float|Bool|UUID)\.self|\.(?:intValue|doubleValue|boolValue|floatValue)\b")

SWIFT = LangSpec(
    sources=_c(r"\b(req|request)\.(query|content|parameters|headers|cookies|body|url|uri|queryParameters|postParams)\b|"
               r"\bCommandLine\.arguments\b|\bProcessInfo\.processInfo\.(environment|arguments)\b|"
               r"\bgetenv\s*\(|"
               # iOS: data another app or a web page hands over through a link, a user activity or the pasteboard
               r"\bURLComponents\b[^\n]*\.queryItems\b|\.webpageURL\b|\bURLContexts\b|\bUIPasteboard\.general\.(?:string|strings)\b|"
               r"\bnotification\.userInfo\b|\bopenURLContexts\b"),
    sinks=(
        LexSink("sql_injection", _c(r"\.(execute|query|prepare|run|executeQuery|scalar|exec)\s*\(|"
                                    r"(?<![.\w])sqlite3_(exec|prepare\w*)\s*\("), "SQL execution", True),
        LexSink("sql_injection", _c(r"\\\((?:unsafeRaw|raw):"), "unescaped SQL interpolation"),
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
        LexSink("xss", _c(r"\bHTML\s*\(|text/html|\bHTMLResponse\b|\.contentType\s*=\s*\.html|:\s*\.html\b|\.loadHTMLString\s*\("), "HTML response"),
        LexSink("open_redirect", _c(r"\.redirect\s*\(|\bredirect\s*\(|\.location\s*[:=]|\"Location\"|"
                                    r"UIApplication\.shared\.open\s*\("), "redirect"),
        LexSink("deserialization", _c(r"\bNSKeyedUnarchiver\.(unarchiveObject|unarchiveTopLevelObjectWithData)\w*\s*\("),
                "deserialization"),
        # an HTML string in a response body (Vapor): the file also sets an HTML content type
        LexSink("xss", _c(r"\bbody\s*:\s*(?:\.init|Response\.Body)\s*\(\s*string\s*:"), "HTML response body",
                needs_file=_c(r"contentType\s*=\s*\.html|text/html")),
        # Fluent: the object decoded from the request is the object saved
        LexSink("mass_assignment", _c(r"\.(?:save|create|update)\s*\(\s*on\s*:"), "model write", receiver=True),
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
    param_sources=_c(r"(?!)"),  # URL-handler parameters are read in _seed_params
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
        LexSink("sql_injection", _c(r"\bRawSqlBuilder\.parse\s*\(|\b(?:sqlQuery|createSqlQuery|createNativeQuery|createQuery)\s*\("),
                "raw SQL", True),
        LexSink("xpath_injection", _c(r"\bXPath\.(?:select\w*)\s*\(|\bxpath\.(?:evaluate|compile)\s*\("), "XPath query", True),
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

_BROWSER_SOURCES = (
    r"\b(?:window\.|document\.|top\.|self\.)?location\.(?:hash|search|href|pathname)\b|\bdocument\.(?:URL|documentURI|referrer|cookie|baseURI)\b|"
    r"\bwindow\.name\b|\bnew\s+URLSearchParams\s*\(|\b(?:localStorage|sessionStorage)\.getItem\s*\(|\b(?:localStorage|sessionStorage)\[|"
    r"\b(?:snapshot\.)?(?:queryParams|params|fragment)(?:\[\s*['\"]|\.[A-Za-z_$])|\b(?:queryParamMap|paramMap)\.get\s*\(|\buseSearchParams\s*\(|"
    r"\buseParams\s*\(|\bsearchParams\.get\s*\(|\b(?:event|evt|ev)\.data\b|\bnew\s+URL\s*\(\s*(?:window\.|document\.)?location|"
    r"\bhistory\.state\b"
)
BROWSER_JS = replace(
    JS,
    sources=_c(_BROWSER_SOURCES),
    sinks=(
        LexSink("xss", _c(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|\.srcdoc\s*=(?!=)"), "innerHTML / outerHTML assignment"),
        LexSink("xss", _c(r"\.insertAdjacentHTML\s*\(|\bdocument\.(?:write|writeln)\s*\(|\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:|"
                          r"\.(?:html|append|prepend|after|before|replaceWith)\s*\(\s*(?:['\"`]\s*<|\w)|\$\s*\(\s*['\"`]?\s*<|"
                          r"\.setAttribute\s*\(\s*['\"](?:on\w+|srcdoc)['\"]\s*,"),
                "HTML sink"),
        LexSink("xss", _c(r"\.(?:href|src|action|formAction)\s*=(?!=)"), "URL attribute (javascript: scheme)"),
        # Angular's sanitiser is switched off for a value that is not a constant: whatever reaches it is rendered as markup
        LexSink("xss", _c(r"\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\(\s*(?![\"'`][^\"'`$]*[\"'`]\s*\))"),
                "Angular sanitiser bypass", always=True),
        LexSink("code_injection", _c(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|\bsetTimeout\s*\(\s*[\"'`]|\bsetInterval\s*\(\s*[\"'`]"), "dynamic code"),
        LexSink("open_redirect", _c(r"\b(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=(?!=)|\blocation\.(?:assign|replace)\s*\(|\bwindow\.open\s*\("),
                "navigation"),
    ),
    sanitizers=(
        (_c(r"\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitize|xss|escapeHtml|escapeHTML|_\.escape|he\.encode|DomSanitizer\.sanitize|"
            r"\.sanitize)\s*\(|\bencodeURIComponent\s*\(|\bencodeURI\s*\("), frozenset({"xss", "ssti", "open_redirect"})),
        (_c(r"\b(?:parseInt|parseFloat|Number|Boolean)\s*\(|\bMath\.(?:floor|round|trunc)\s*\(|\bBigInt\s*\(|\bUUID\b"), _NUM),
        (_c(r"\.(?:startsWith|includes|test)\s*\([^)]*\)\s*\?|\b(?:allowed|allowList|allowlist|whitelist|safeHosts?|ALLOWED\w*)\w*\.(?:includes|has|indexOf)\s*\("),
         frozenset({"open_redirect"})),
    ),
    param_sources=None,
    # no Express-style `.get('/path'` route heads: `searchParams.get('q')` is a read, not a handler
    func_start=re.compile(JS.func_start.pattern.replace(r"|\.(get|post|put|delete|patch|use)\s*\(\s*['\"`]", "")),
    browser=True,
)

_BROWSER_PATH = re.compile(r"(?i)(?:^|/)(?:frontend|client|public|static|web|browser|www|webapp|ui|resources/js|assets/js|src/app)/|"
                           r"\.component\.[jt]s$|\.(?:tsx|jsx)$|(?:^|/)(?:main|index)\.(?:js|ts)$")
_SERVER_MARK = re.compile(r"\brequire\(\s*['\"](?:express|koa|fastify|hapi|restify|http|https|fs|child_process|net)['\"]\s*\)|"
                          r"\bfrom\s+['\"](?:express|koa|fastify|@nestjs/[\w-]+|http|https|fs|child_process|node:\w+)['\"]|@(?:Controller|Injectable|Module)\s*\(|"
                          r"\bapp\.(?:get|post|put|delete|use)\s*\(|\bprocess\.(?:argv|env)\b|\bres\.(?:send|json|render|redirect)\s*\(")
_BROWSER_MARK = re.compile(r"\b(?:document|window)\.(?:location|document|addEventListener|getElementById|querySelector)\b|\bdocument\.(?:getElementById|querySelector\w*|"
                           r"createElement|write|body|cookie|URL|referrer)\b|\b(?:localStorage|sessionStorage)\.|dangerouslySetInnerHTML|@Component\s*\(|"
                           r"\buse(?:State|Effect|Ref|Params|SearchParams|Location|Navigate)\s*\(|\bReactDOM\b|\bnew\s+URLSearchParams\b|\blocation\.(?:hash|search|href)\b")


_FRONTEND_IMPORT = re.compile(r"""\bfrom\s+['"](?:@angular/[\w/-]+|react|react-dom(?:/[\w-]+)?|react-router(?:-dom)?|vue|@vue/[\w-]+|svelte|preact|solid-js|lit|@ionic/[\w-]+)['"]|"""
                              r"""\brequire\(\s*['"](?:react|react-dom)['"]\s*\)""")


def _is_browser(sf: SourceFile) -> bool:
    """JavaScript or TypeScript that runs in a page. A file that talks to Express/Nest/Node modules is server code whatever its
    folder is called; otherwise a front-end folder, a component or JSX file, or DOM calls make it browser code."""
    if sf.language not in ("javascript", "typescript"):
        return False
    if _FRONTEND_IMPORT.search(sf.text):
        return True  # Angular, React, Vue and friends only run in a page, `@Injectable` services included
    if _SERVER_MARK.search(sf.text):
        return False
    return bool(_BROWSER_MARK.search(sf.text)) and (_BROWSER_PATH.search(sf.path) is not None or sf.path.endswith((".tsx", ".jsx")))


def _spec_for(sf: SourceFile) -> LangSpec | None:
    spec = SPECS.get(sf.language)
    if spec is not None and _is_browser(sf):
        return BROWSER_JS
    return spec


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


_CONT_END = re.compile(r"(?:[^=!<>+]=|[^+]\+|[^.]\.|&&|\|\|)$")
_CONT_START = re.compile(r"(?:\+(?![+=])|&&|\|\||\.(?=[A-Za-z_])|throws\s)")


def _continues(text: str, nxt: str) -> bool:
    """True when `text` cannot be a whole statement: it ends with a binary operator, `=` or `.`, or the next line begins
    with `+`, `&&`, `||` or `.name` (a wrapped concatenation or method chain)."""
    t = text.rstrip()
    n = nxt.strip()
    if not t or not n or t.endswith(("{", ";", "}")) or t.lstrip().startswith(("//", "#", "*", "/*")):
        return False
    return bool(_CONT_END.search(t) or _CONT_START.match(n))


_OBJECT_OPEN = re.compile(r"^\s*(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=]+)?=\s*\{\s*$")
_DESTRUCTURE_OPEN = re.compile(r"^\s*(?:const|let|var)\s*[{\[]\s*$")


_JSX_OPEN = re.compile(r"^\s*<[A-Z][\w.]*(?:\s|$)")


def _jsx_closed(text: str) -> bool:
    """The opening tag in `text` has reached its closing `>` (outside braces, quotes and `=>`)."""
    depth, quote = 0, ""
    for i, ch in enumerate(text):
        if quote:
            if ch == quote and text[i - 1] != "\\":
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif ch == ">" and depth == 0 and text[i - 1:i] != "=":
            return True
    return False


def _jsx_elements(stmt: str) -> list[tuple[str, dict[str, str]]]:
    """Components opened in a statement with the expression of every `attr={expr}` (string attributes are constants)."""
    out: list[tuple[str, dict[str, str]]] = []
    for m in re.finditer(r"(?<![\w$)\]])<([A-Z][\w.]*)(?=[\s/>])", stmt):
        i, depth, quote, attrs, cur = m.end(), 0, "", {}, ""
        key = ""
        while i < len(stmt):
            ch = stmt[i]
            if quote:
                if ch == quote and stmt[i - 1] != "\\":
                    quote = ""
                if depth:
                    cur += ch
            elif ch in "\"'`":
                quote = ch
                if depth:
                    cur += ch
            elif ch == "{":
                if depth == 0:
                    km = re.search(r"([A-Za-z_][\w-]*)\s*=\s*$", stmt[m.end():i])
                    key = km.group(1) if km else ""
                    cur = ""
                else:
                    cur += ch
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    if key:
                        attrs[key] = cur.strip()
                    key, cur = "", ""
                else:
                    cur += ch
            elif ch == ">" and depth == 0 and stmt[i - 1:i] != "=":
                break
            elif depth:
                cur += ch
            i += 1
        out.append((m.group(1).split(".")[0], attrs))
    return out


def _destructured_props(param: str) -> list[str]:
    """`{ html, tagName: tag, ...rest }: Props` -> [html, tag, rest]: the names a component body can use."""
    open_i = param.index("{")
    depth, end = 0, len(param)
    for i in range(open_i, len(param)):
        depth += {"{": 1, "}": -1}.get(param[i], 0)
        if depth == 0:
            end = i
            break
    names = []
    for item in _split_top(param[open_i + 1:end]):
        item = item.strip().removeprefix("...")
        if ":" in item:
            item = item.split(":", 1)[1]
        nm = re.match(r"\s*([A-Za-z_$][\w$]*)", item.split("=")[0])
        if nm:
            names.append(nm.group(1))
    return names


def _statements(lines: list[str]) -> list[tuple[int, str]]:
    """Join continuation lines until parentheses balance and no operator is left dangling (max 8 lines)."""
    out: list[tuple[int, str]] = []
    i = 0
    n = len(lines)
    while i < n:
        text = lines[i]
        depth = text.count("(") - text.count(")") + text.count("[") - text.count("]")
        j = i
        if _DESTRUCTURE_OPEN.match(text):  # `const {\n  userId,\n  threshold\n} = req.query;` is one statement
            for k in range(i + 1, min(n, i + 24)):
                text += " " + lines[k].strip()
                if re.match(r"\s*[}\]]\s*(?::[^=]+)?=", lines[k]):
                    j = k
                    break
            else:
                text = lines[i]
        if _OBJECT_OPEN.match(text):  # a plain data object (`const doc = {\n memo,\n at: new Date()\n};`) is one statement
            for k in range(i + 1, min(n, i + 30)):
                piece = lines[k].strip()
                if "=>" in piece or "function" in piece or "{" in piece:
                    break
                text += " " + piece
                if piece.startswith("}"):
                    j = k
                    break
            else:
                text = lines[i]
            if j == i:
                text = lines[i]
        if _JSX_OPEN.match(text) and not _jsx_closed(text):  # `<Comp\n  a={x}\n  b="y"\n/>` is one statement
            for k in range(i + 1, min(n, i + 14)):
                text += " " + lines[k].strip()
                if _jsx_closed(text):
                    j = k
                    break
            else:
                text = lines[i]
        if text.count("`") % 2 == 1:  # a template literal that spans lines is one statement
            for k in range(i + 1, min(n, i + 40)):
                text += " " + lines[k].strip()
                if lines[k].count("`") % 2 == 1:
                    j = k
                    break
            else:
                text = lines[i]
        while j + 1 < n and j - i < 8 and (
                (depth > 0 and not text.rstrip().endswith(("{", ";", "}"))) or (depth <= 0 and _continues(text, lines[j + 1]))):
            j += 1
            text += " " + lines[j].strip()
            depth = text.count("(") + text.count("[") - text.count(")") - text.count("]")
        one = _ONE_LINE_METHOD.match(text) if j == i else None
        if one is not None and not CONTROL.match(text) and "->" not in one.group("head") and "=>" not in one.group("head"):
            # `public Object get(@RequestParam String v) { return service.get(v); }`: the body is statements of its own
            out.extend(((i + 1, one.group("head")), (i + 1, one.group("body")), (i + 1, "}")))
        else:
            out.append((i + 1, text))
        i = j + 1
    return out


#: A method declared and closed on one line: the head has no `=`/`;`/braces, the body has no braces.
_ONE_LINE_METHOD = re.compile(r"^(?P<head>[^;{}=]*\)\s*(?:throws\s+[\w.,\s]+)?\s*\{)\s*(?P<body>[^{}]*;)\s*\}\s*$")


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
    writes: dict[str, dict[str, tuple[str, int]]] = {}
    js_idx = _JsStored()
    blade_idx = _BladeIdx()
    inter = _Inter(_build_summaries(files, checkpoint), {f.path: f.text for f in files})
    helpers = _source_helpers(files)
    ng_seeds = _angular_seeds(files, checkpoint)
    for sf in files:
        spec = _spec_for(sf)
        if spec is None:
            continue
        checkpoint()
        if helpers.get(sf.language):
            spec = replace(spec, sources=re.compile(spec.sources.pattern + "|" + _helper_rx(helpers[sf.language]).pattern))
        out.extend(_analyze_file(sf, spec, inter=inter if inter.summaries else None,
                                 writes=writes.setdefault(sf.language, {}) if sf.language in _STORED_LANGS else None,
                                 js_stored=js_idx if sf.language in _JS_LANGS and not spec.browser else None,
                                 blade=blade_idx if sf.language == "php" else None,
                                 ng=_NgClass(dict(ng_seeds.get(sf.path, {}))) if spec.browser and sf.language == "typescript" else None))
    out.extend(_blade_pass(files, blade_idx))
    js_fields = js_idx.fields(writes.get("javascript", {}), writes.get("typescript", {}))
    for lang in _JS_LANGS:
        writes[lang] = js_fields
    for lang, wr in writes.items():
        if wr:
            out.extend(_stored_pass(files, SPECS[lang], lang, wr, checkpoint))
    if js_fields:
        out.extend(_template_stored(files, js_fields))
    # A sink already reported from a source in the same function is not repeated as a call-chain
    # finding, and one callee sink reached from several call sites is reported once.
    out = [f for f in out if not (f.extra.get("vuln_class") in _C_MEMORY_CLASSES and re.search(r"(?i)(?:^|/)[^/]*fuzz[^/]*(?:/|$)", f.path))]
    direct = {(f.extra["vuln_class"], f.path, f.line) for f in out if f.extra.get("interprocedural") != "true"}
    seen: set[tuple[str, str, int]] = set()
    unique: list[EngineFinding] = []
    for f in out:
        key = (f.extra["vuln_class"], f.path, f.line)
        if f.extra.get("interprocedural") == "true":
            if key in direct or key in seen:
                continue
            seen.add(key)
        unique.append(f)
    # Two sinks that read the same on different lines (`return jdbc.queryForList(sql);` in two methods) would share a
    # fingerprint and be merged into one finding: the second and later ones get their order as part of the anchor.
    ordinal: dict[tuple[str, str, str], int] = {}
    for f in sorted(unique, key=lambda g: (g.path, g.line)):
        okey = (f.rule_id, f.path, f.anchor or f.code.strip())
        ordinal[okey] = ordinal.get(okey, 0) + 1
        if ordinal[okey] > 1:
            f.anchor = f"{f.anchor or f.code.strip()}#{ordinal[okey]}"
    return unique


_NG_ROUNDS = 5


def _angular_seeds(files: list[SourceFile], checkpoint: Callable[[], None]) -> dict[str, dict[str, _Var]]:
    """`this.x` taint per Angular class file. A property a component fills from request data (`this.q = params.q`)
    is tainted in all of its methods; an `@Input()` is tainted when a parent template binds such a property to it
    (`<app-child [q]="q">`); a value a component stores in an injected service (`this.shared.q = params.q`, or
    `this.shared.setQuery(params.q)` for a setter that stores its argument) is tainted wherever the same service is
    injected (`this.shared.q`). Iterated until nothing new is found, so a value can pass through several components."""
    comps = taint_angular.components(files)
    known = taint_angular.injectables(files)
    by_path = {f.path: f for f in files}
    users: dict[str, dict[str, str]] = {}  # file -> {injected property: service class}
    for f in files:
        if f.language == "typescript" and known and not f.path.endswith((".spec.ts", ".d.ts")):
            inj = taint_angular.injected(f.text, known)
            if inj:
                users[f.path] = inj
    if not comps and not users:
        return {}
    by_selector = {c.selector: c for c in comps if re.fullmatch(r"[a-z][\w]*-[\w-]*", c.selector)}
    service_of_file = {path: cls for cls, path in known.items()}
    shared: dict[tuple[str, str], _Var] = {}
    seeds: dict[str, dict[str, _Var]] = {c.path: {} for c in comps}
    for path in users:
        seeds.setdefault(path, {})
    dirty = set(seeds)
    for _ in range(_NG_ROUNDS):
        changed: set[str] = set()
        for path in sorted(dirty):
            checkpoint()
            sf = by_path[path]
            spec = _spec_for(sf)
            if spec is None or not spec.browser:
                continue
            ng = _NgClass(dict(seeds[path]), services=users.get(path, {}))
            _analyze_file(sf, spec, ng=ng)
            for key, var in ng.props.items():
                if key not in seeds[path]:
                    seeds[path][key] = var
                    changed.add(path)
                parts = key.removeprefix("this.").split(".")
                if len(parts) == 2 and parts[0] in ng.services:
                    shared.setdefault((ng.services[parts[0]], parts[1]), var)
                elif len(parts) == 1 and path in service_of_file:
                    shared.setdefault((service_of_file[path], parts[0]), var)
            for prop_name, method, var in ng.calls:
                cls = ng.services[prop_name]
                svc_file = by_path.get(known[cls])
                field_name = taint_angular.setter_property(svc_file.text, method) if svc_file is not None else None
                if field_name:
                    shared.setdefault((cls, field_name), var)
        dirty = set()
        for path, inj in users.items():
            for (cls, field_name), var in shared.items():
                for prop_name, svc in inj.items():
                    key = f"this.{prop_name}.{field_name}"
                    if svc == cls and key not in seeds[path]:
                        seeds[path][key] = _Var(f"service property '{field_name}' of {cls} ({var.origin})", 0, var.sanitized, var.code)
                        dirty.add(path)
        for c in comps:
            tainted = {k.removeprefix("this."): v for k, v in seeds[c.path].items()}
            for b in c.bindings:
                child = by_selector.get(b.child)
                prop = child.inputs.get(b.input) if child is not None else None
                if child is None or prop is None or f"this.{prop}" in seeds[child.path]:
                    continue
                src = next((tainted[n] for n in sorted(taint_angular.expr_names(b.expr)) if n in tainted), None)
                if src is None:
                    continue
                seeds[child.path][f"this.{prop}"] = _Var(
                    f"@Input '{prop}' of <{b.child}>, bound as [{b.input}]=\"{b.expr}\" at {b.path}:{b.line} ({src.origin})",
                    0, src.sanitized, src.code)
                dirty.add(child.path)
        dirty |= changed
        if not dirty:
            break
    return {p: s for p, s in seeds.items() if s}


_JS_LANGS = ("javascript", "typescript")
_STORED_LANGS = frozenset({"java", "csharp", *_JS_LANGS})
# fields that are not model data or are too generic to say anything about the value read back from them
_STORED_IGNORE = frozenset({
    "id", "name", "value", "values", "data", "key", "type", "status", "code", "message", "text", "content", "body", "attribute",
    "header", "headers", "cookie", "parameter", "string", "int", "long", "object", "date", "timestamp", "boolean", "double", "float",
    "bytes", "null", "url", "path", "title", "description", "enabled", "visible", "checked", "selected", "selectedindex", "count",
    "size", "length", "error", "result", "page", "model", "view", "request", "response", "session", "user", "username", "role",
    # UI-control and binding properties
    "datasource", "imageurl", "navigateurl", "tooltip", "cssclass", "innerhtml", "innertext", "commandtext", "connectionstring"})
_TEST_FILE = re.compile(r"(?:^|/)(?:tests?|spec|__tests__)/|Tests?\.(?:java|cs)$")
# receivers that are not entities: HTTP plumbing, JDBC statements, UI controls, builders
_STORED_RECEIVER = re.compile(
    r"^(?:response|resp|res|request|req|session|httpsession|ps|pstmt|stmt|statement|cmd|command|headers|builder|model|"
    r"mav|modelandview|viewdata|viewbag|tempdata|cookies?|this|super|base|context|httpcontext|result)$|"
    r"^(?:txt|lbl|ddl|lst|hdn|hf|btn|chk|rbl|cbo|tb|pnl|lnk|img|gv|dv|rpt)[A-Z]", re.I)
_JAVA_SETTER = re.compile(r"\b([A-Za-z_]\w*(?:\(\))?)\.set([A-Z]\w*)\s*\(")
_CS_MEMBER_WRITE = re.compile(r"\b([A-Za-z_][\w.]*)\.([A-Z]\w*)\s*=(?!=)\s*([^;]+);")
_CS_INITIALIZER = re.compile(r"\bnew\s+[\w<>.]+\s*(?:\([^)]*\))?\s*\{([^{}]*)\}")


def _note_writes(stmt: str, lang: str, spec: LangSpec, env: dict[str, _Var], path: str, lineno: int,
                 writes: dict[str, tuple[str, int]]) -> None:
    """Record entity fields this statement fills from request data: `c.setText(x)`, `c.Text = x`, `new C { Text = x }`."""
    if lang in _JS_LANGS:
        return

    def tainted(expr: str) -> bool:
        t = _taint_in(expr, spec, env)
        return t is not None and not t.origin.startswith(("stored field", "archive entry")) and not (_NUM - {"xss", "ssti"}) <= t.sanitized

    def note(field_name: str) -> None:
        key = field_name.lower()
        if key not in _STORED_IGNORE and not key.startswith("_"):
            writes.setdefault(key, (path, lineno))

    if lang == "java":
        for m in _JAVA_SETTER.finditer(stmt):
            first, allargs = _first_arg(stmt, m.end() - 1)
            if first == allargs and not _STORED_RECEIVER.match(m.group(1)) and tainted(first):
                note(m.group(2))
    else:
        for m in _CS_MEMBER_WRITE.finditer(stmt):
            if not _STORED_RECEIVER.match(m.group(1).split(".")[-1]) and tainted(m.group(3)):
                note(m.group(2))
        for im in _CS_INITIALIZER.finditer(stmt):
            for part in im.group(1).split(","):
                pm = re.match(r"\s*([A-Z]\w*)\s*=(?!=)\s*(.+)$", part.strip(), re.S)
                if pm and tainted(pm.group(2)):
                    note(pm.group(1))


class _JsStored:
    """Fields a JS/TS program persists from request data. A write is recorded directly when the stored value is tainted in
    the function that persists it (`col.insert({ memo: req.body.memo })`), or through the parameters of a data-access
    function (`this.insert = (memo, cb) => { col.insert({ memo }) }`) when some call to that function passes request data."""

    def __init__(self) -> None:
        self.direct: dict[str, tuple[str, int]] = {}
        self.by_function: dict[str, list[tuple[str, str, int]]] = {}
        self.tainted_calls: set[str] = set()

    def fields(self, *direct: dict[str, tuple[str, int]]) -> dict[str, tuple[str, int]]:
        out: dict[str, tuple[str, int]] = {}
        for d in direct:
            for k, v in d.items():
                out.setdefault(k, v)
        for fn, items in self.by_function.items():
            if fn in self.tainted_calls:
                for field_name, path, line in items:
                    out.setdefault(field_name, (path, line))
        return out


_JS_PERSIST = re.compile(r"\.(?:insert|insertOne|insertMany|create|save|updateOne|updateMany|update|findOneAndUpdate|"
                         r"findByIdAndUpdate|bulkCreate|upsert|replaceOne|findOrCreate)\s*\(")
_JS_OBJ = re.compile(r"\{([^{}]*)\}")
_JS_DECL_OBJ = re.compile(r"^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*\{")
_JS_MEMBER_WRITE = re.compile(r"^\s*([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*=(?!=)\s*([^;]+);?\s*$")
_JS_CALL = re.compile(r"(?<![@\w$])([A-Za-z_$][\w$]*)\s*\(")
_JS_CALL_NOISE = frozenset({"if", "for", "while", "switch", "catch", "function", "return", "require", "async", "await", "typeof"})


def _js_entries(body: str) -> list[tuple[str, str]]:
    """`memo, timestamp: new Date(), body: text` -> [(memo, memo), (timestamp, new Date()), (body, text)]."""
    out: list[tuple[str, str]] = []
    for part in _split_top(body):
        part = part.strip()
        if not part or part.startswith("..."):
            continue
        m = re.match(r"""^(?:['"`]?([A-Za-z_$][\w$]*)['"`]?)\s*:\s*(.+)$""", part, re.S)
        if m:
            out.append((m.group(1), m.group(2).strip()))
        elif re.fullmatch(r"[A-Za-z_$][\w$]*", part):
            out.append((part, part))
    return out


def _js_note_writes(stmt: str, spec: LangSpec, env: dict[str, _Var], path: str, lineno: int, idx: _JsStored,
                    func: str, params: list[str], objs: dict[str, list[tuple[str, str]]],
                    direct: dict[str, tuple[str, int]]) -> None:
    def note(entries: list[tuple[str, str]]) -> None:
        for fld, expr in entries:
            key = fld.lower()
            if key in _STORED_IGNORE or key.startswith("_"):
                continue
            t = _taint_in(expr, spec, env)
            if t is not None and "xss" in (t.sanitized | _sanitizer_classes(expr, spec)):
                continue  # escaped or sanitised on the way in: what is stored is not markup
            if t is not None and not t.origin.startswith(("stored field", "archive entry")) and not (_NUM - {"xss", "ssti"}) <= t.sanitized:
                direct.setdefault(key, (path, lineno))
            elif func and re.fullmatch(r"[A-Za-z_$][\w$]*", expr) and expr in params:
                idx.by_function.setdefault(func, []).append((key, path, lineno))

    persists = _JS_PERSIST.search(stmt)
    decl = _JS_DECL_OBJ.match(stmt)
    if persists:
        for om in _JS_OBJ.finditer(stmt):
            note(_js_entries(om.group(1)))
        for name, entries in objs.items():
            if re.search(rf"(?<![\w$.]){re.escape(name)}\b", stmt):
                note(entries)
    elif decl:
        dm = _JS_OBJ.search(stmt)
        if dm:
            objs[decl.group(1)] = _js_entries(dm.group(1))
    else:
        mw = _JS_MEMBER_WRITE.match(stmt)
        if mw and not _STORED_RECEIVER.match(mw.group(1)):
            objs.setdefault(mw.group(1), []).append((mw.group(2), mw.group(3)))
    for m in _JS_CALL.finditer(stmt):
        if m.group(1) in _JS_CALL_NOISE:
            continue
        _, allargs = _first_arg(stmt, m.end() - 1)
        t = _taint_in(allargs, spec, env)
        if t is not None and not t.origin.startswith(("stored field", "archive entry")):
            idx.tainted_calls.add(m.group(1))


_TPL_UNESCAPED = (
    re.compile(r"<%-\s*(?P<e>[^%]*?)\s*%>"),                      # EJS
    re.compile(r"\{\{\{\s*(?P<e>.*?)\s*\}\}\}"),                    # Handlebars / Mustache
    re.compile(r"\{\{\s*(?P<e>[^}]*?\|\s*(?:safe|raw|unescape)\b[^}]*?)\s*\}\}"),  # Swig / Nunjucks / Twig filters
    re.compile(r"\{\{\s*(?P<e>(?:marked|markdown|md|renderMarkdown)\s*\([^}]*?)\s*\}\}"),  # Markdown helpers emit HTML
    re.compile(r"(?:^|\s)!=\s*(?P<e>.+)$"),                          # Pug
    re.compile(r"!\{\s*(?P<e>[^}]*?)\s*\}"),                          # Pug interpolation
)


_TPL_ESCAPED = re.compile(r"(?i)sanitiz|purify|escape|\bxss\s*\(|\bclean\s*\(|\|\s*(?:e|escape|force_escape|striptags)\b")


def _template_stored(files: list[SourceFile], fields: dict[str, tuple[str, int]]) -> list[EngineFinding]:
    """Unescaped output of a stored field in a server-side template: `<%- doc.memo %>`, `{{{ doc.memo }}}`,
    `{{ marked(doc.memo) }}`, `{{ doc.memo | safe }}`."""
    names = "|".join(re.escape(n) for n in sorted(fields))
    read = re.compile(rf"\.((?i:{names}))\b(?!\s*\()")
    sk = LexSink("xss", re.compile("(?!)"), "unescaped template output")
    out: list[EngineFinding] = []
    for sf in files:
        if sf.language != "template" or sf.path.endswith(".component.html"):  # (Angular escapes by default)
            continue
        for lineno, line in enumerate(sf.text.splitlines(), 1):
            for rx in _TPL_UNESCAPED:
                hit = next((rm for m in rx.finditer(line) if (rm := read.search(m.group("e")))
                            and not _TPL_ESCAPED.search(m.group("e"))), None)
                if hit is None:
                    continue
                p, ln = fields[hit.group(1).lower()]
                v = _Var(f"stored field '{hit.group(1)}' (filled from request data at {p}:{ln})", lineno,
                         frozenset({"xss", "ssti"}), line.strip())
                out.append(_finding(sf, sk, v, lineno, line.strip()))
                break
    return out


class _BladeIdx:
    """What PHP controllers hand to Blade views, and which model attributes they fill from the request."""

    def __init__(self) -> None:
        self.views: dict[str, dict[str, tuple[str, int, _Var]]] = {}  # view name -> variable -> (controller file, line, taint)
        self.fields: dict[str, tuple[str, int]] = {}  # lower-cased attribute -> where the request fills it


_PHP_VIEW = re.compile(r"(?<![\w$>:])(?:view|View::make)\s*\(")
_PHP_WITH = re.compile(r"->\s*with\s*\(")
_PHP_STORE = re.compile(r"(?:\b[A-Z]\w*::(?:create|forceCreate|updateOrCreate|firstOrCreate|insert)|->(?:update|fill|forceFill|create))\s*\(")


def _php_array_pairs(expr: str) -> list[tuple[str, str]]:
    """`['a' => $x, 'b' => $y->z]` -> [(a, $x), (b, $y->z)]."""
    inner = expr.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1]
    elif inner.lower().startswith("array(") and inner.endswith(")"):
        inner = inner[6:-1]
    out: list[tuple[str, str]] = []
    for part in _split_top(inner):
        km = re.match(r"""\s*['"]([\w-]+)['"]\s*=>\s*(.+)$""", part, re.S)
        if km:
            out.append((km.group(1), km.group(2).strip()))
    return out


def _php_note_blade(stmt: str, spec: LangSpec, env: dict[str, _Var], path: str, lineno: int, idx: _BladeIdx) -> None:
    def tainted(expr: str) -> _Var | None:
        v = _taint_in(expr, spec, env)
        return v if v is not None and "xss" not in v.sanitized and not v.origin.startswith("stored field") else None

    for vm in _PHP_VIEW.finditer(stmt):
        args = _split_top(_first_arg(stmt, vm.end() - 1)[1])
        nm = re.fullmatch(r"""\s*['"]([\w.\-/]+)['"]\s*""", args[0]) if args else None
        if nm is None:
            continue
        name = nm.group(1)
        vars_: list[tuple[str, str]] = []
        if len(args) > 1:
            if args[1].strip().startswith("compact"):
                vars_ = [(n, f"${n}") for n in re.findall(r"""['"](\w+)['"]""", args[1])]
            else:
                vars_ = _php_array_pairs(args[1])
        tail = stmt[vm.end():]
        for wm in _PHP_WITH.finditer(tail):
            wargs = _split_top(_first_arg(tail, wm.end() - 1)[1])
            if len(wargs) >= 2 and (k := re.fullmatch(r"""\s*['"](\w+)['"]\s*""", wargs[0])):
                vars_.append((k.group(1), wargs[1]))
            elif wargs:
                vars_.extend(_php_array_pairs(wargs[0]))
        for var, expr in vars_:
            tv = tainted(expr)
            if tv is not None:
                idx.views.setdefault(name, {}).setdefault(var, (path, lineno, tv))
    for sm in _PHP_STORE.finditer(stmt):
        args_text = _first_arg(stmt, sm.end() - 1)[1]
        for key in re.findall(r"""->only\s*\(\s*\[([^\]]*)\]""", args_text):
            for fld in re.findall(r"""['"](\w+)['"]""", key):
                if tainted("$request->only") is not None or "$request" in args_text or "request(" in args_text:
                    idx.fields.setdefault(fld.lower(), (path, lineno))
        for fld, expr in _php_array_pairs(args_text):
            if tainted(expr) is not None:
                idx.fields.setdefault(fld.lower(), (path, lineno))
    am = re.match(r"\s*\$\w+->(\w+)\s*=(?!=)\s*(.+?);?\s*$", stmt)
    if am and tainted(am.group(2)) is not None and am.group(1) not in ("password",):
        idx.fields.setdefault(am.group(1).lower(), (path, lineno))


_BLADE_RAW = re.compile(r"\{!!\s*(.+?)\s*!!\}|<\?=\s*(.+?)\s*\?>")
_BLADE_ESCAPED = re.compile(r"\{\{\s*(.+?)\s*\}\}")
_BLADE_REQUEST = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\b|\$request->|\brequest\s*\(|\bRequest::(?:input|get|query)\b|\bold\s*\(|\bInput::get\b")
_BLADE_DANGEROUS_ATTR = re.compile(r"""(?i)\bon\w+\s*=\s*(?:"[^"]*|'[^']*)$|\b(?:href|src|action|formaction|srcdoc)\s*=\s*["']\s*$""")


def _blade_pass(files: list[SourceFile], idx: _BladeIdx) -> list[EngineFinding]:
    """Blade views: raw output (`{!! !!}`, `<?= ?>`) of a value a controller passed in, of an attribute the request fills, or of the
    request itself; and escaped output (`{{ }}`) where escaping is not enough (an event handler or the start of a URL attribute)."""
    sk = LexSink("xss", re.compile("(?!)"), "unescaped Blade output")
    out: list[EngineFinding] = []
    for sf in files:
        if sf.language != "php" or not sf.path.endswith(".blade.php"):
            continue
        vm = re.search(r"(?:^|/)views/(.+)\.blade\.php$", sf.path)
        inputs = idx.views.get(vm.group(1).replace("/", ".") if vm else "", {})
        for lineno, line in enumerate(sf.text.splitlines(), 1):
            candidates: list[tuple[str, str, bool]] = []  # (expression, kind, raw)
            for m in _BLADE_RAW.finditer(line):
                candidates.append((m.group(1) or m.group(2), "raw", True))
            for m in _BLADE_ESCAPED.finditer(line):
                before = line[:m.start()]
                if _BLADE_DANGEROUS_ATTR.search(before):
                    candidates.append((m.group(1), "escaped output inside an event handler or URL attribute", False))
            for expr, _kind, raw in candidates:
                if re.search(r"\be\s*\(|\bhtmlspecialchars\s*\(|\bstrip_tags\s*\(|\bjson_encode\s*\(|Purifier|\bclean\s*\(", expr):
                    continue
                v = None
                if _BLADE_REQUEST.search(expr):
                    v = _Var(f"request input in the view ({expr[:40]})", lineno, frozenset(), line.strip())
                else:
                    for name in re.findall(r"\$(\w+)", expr):
                        if name in inputs:
                            cpath, cline, tv = inputs[name]
                            v = _Var(f"{tv.origin} (passed to this view as ${name} at {cpath}:{cline})", cline, frozenset(), tv.code)
                            break
                    if v is None and raw:
                        for fld in re.findall(r"->(\w+)", expr):
                            if fld.lower() in idx.fields:
                                fpath, fline = idx.fields[fld.lower()]
                                v = _Var(f"stored field '{fld}' (filled from request data at {fpath}:{fline})", fline, frozenset(), "")
                                break
                if v is not None:
                    f = _finding(sf, sk, v, lineno, line.strip())
                    f.extra["source_kind"] = "stored" if v.origin.startswith("stored field") else "http"
                    out.append(f)
    return out


def _stored_pass(files: list[SourceFile], spec: LangSpec, lang: str, writes: dict[str, tuple[str, int]],
                 checkpoint: Callable[[], None]) -> list[EngineFinding]:
    """Second pass: reads of the recorded fields are sources, reported as second-order (`stored`) findings."""
    names = sorted(writes)
    alt = "|".join(re.escape(n) for n in names)
    rx = re.compile(rf"\.(?:get|is)((?i:{alt}))\s*\(\s*\)") if lang == "java" else \
        re.compile(rf"\.((?i:{alt}))\b(?!\s*(?:=(?!=)|\())")
    info = {n: f"stored field '{n}' (filled from request data at {p}:{ln})" for n, (p, ln) in writes.items()}
    safe = frozenset(VULN_CLASSES) - {"xss"} if lang in _JS_LANGS else spec.stored_safe
    sspec = replace(spec, stored=rx, stored_info=info, stored_safe=safe)
    out: list[EngineFinding] = []
    for sf in files:
        if sf.language != lang or not rx.search(sf.text):
            continue
        checkpoint()
        out.extend(f for f in _analyze_file(sf, sspec) if f.extra.get("source_kind") == "stored")
    return out


def _stored_var(spec: LangSpec, m: re.Match[str], lineno: int, code: str) -> _Var:
    info = spec.stored_info or {}
    return _Var(info.get(m.group(1).lower(), f"stored field '{m.group(1)}'"), lineno, spec.stored_safe, code)


@dataclass
class _Var:
    origin: str
    line: int
    sanitized: frozenset[str]
    code: str
    part: bool = False  # one piece of a destructured value (`const { a, b } = req.body`), not the whole object


_ARCHIVE_DECL = re.compile(r"\b(?:Zip|Jar|TarArchive|ZipArchive|Archive|Tar|SevenZArchive)Entry\s+(\w+)")


def _with_archive_vars(spec: LangSpec, text: str) -> LangSpec:
    """Extend the archive-entry pattern with the variables this file declares as entries (`ZipEntry e` -> `e.getName()`)."""
    if spec.archive is None:
        return spec
    names = sorted(set(_ARCHIVE_DECL.findall(text)))
    if not names:
        return spec
    alt = "|".join(re.escape(n) for n in names)
    member = r"getName\s*\(\s*\)" if "getName" in spec.archive.pattern else r"FullName\b"
    return replace(spec, archive=re.compile(spec.archive.pattern + rf"|\b(?:{alt})\.{member}"))


_LOCAL_CLOSURE_ANY = re.compile(r"^\s+(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\((?:[^()]|\([^()]*\))*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?\s*=>")
_LOCAL_CLOSURE = re.compile(r"^\s+(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\(\s*\)|[A-Za-z_$][\w$]*)\s*=>")


def _analyze_file(sf: SourceFile, spec: LangSpec, seed_params: tuple[str, ...] = (),
                  inter: _Inter | None = None, writes: dict[str, tuple[str, int]] | None = None,
                  file_text: str | None = None, js_stored: _JsStored | None = None, pad: int | None = None,
                  blade: _BladeIdx | None = None, ng: _NgClass | None = None) -> list[EngineFinding]:
    """Intraprocedural pass over one file.

    `seed_params` marks the first function's parameters tainted (used to build call summaries);
    `inter` resolves calls to summarised functions and reports the sinks their parameters reach.
    """
    findings: list[EngineFinding] = []
    lines = sf.text.splitlines()
    env: dict[str, _Var] = {}
    cur_func: str = ""
    cur_params: list[str] = []
    c_bounds: set[str] = set()  # C/C++: names compared against a limit earlier in the function
    arith_vars: set[str] = set()  # C/C++: tainted variables holding an unchecked sum or product
    match_taint: _Var | None = None  # Scala: the tainted scrutinee of the `match` whose cases are being read
    js_objs: dict[str, list[tuple[str, str]]] = {}
    spec = _with_archive_vars(spec, sf.text)
    guarded: dict[str, str] = {}  # `typeof req.body.id` checked as a string -> alias standing for that value
    pending_annotations = ""
    seen: set[tuple[str, int]] = set()
    html_ret = True  # Java: the current method returns a String body (not an object that is serialised)
    html_plain = False  # Java: ... and it is a mapped handler whose String is the body itself
    rest_class = sf.language in ("java", "kotlin") and re.search(r"@RestController\b", sf.text) is not None
    comment_re = re.compile(r"^\s*(//|#(?!\[)|\*|\/\*)")
    # a call-summary body is padded with blank lines so line numbers stay absolute: do not split the padding again
    if pad is None:
        pad = next((k for k, ln in enumerate(lines) if ln.strip()), 0)
    for lineno, stmt in ((n + pad, st) for n, st in _statements(lines[pad:])):
        raw = stmt.strip()
        if not raw or comment_re.match(raw) or len(raw) > 4000:
            continue
        # function boundary: reset taint, seed handler parameters
        is_func = bool(spec.func_start.search(stmt)) and (not CONTROL.match(stmt) or (sf.language == "go" and _GO_CLOSURE.match(stmt) is not None))
        js = sf.language in ("javascript", "typescript")
        if is_func and js and _is_callback(stmt):
            # `.then((rows) => {` / `.forEach(function (x) {`: a closure passed to a call still sees the enclosing
            # function's variables, so taint is kept; the statement itself may hold a sink (`.find(q).then(...)`)
            is_func = False
        go_local = False
        if is_func and sf.language == "go" and env:
            go_lit = _GO_LITERAL.match(stmt)
            if go_lit and not _GO_HANDLER_PARAM.search(go_lit.group(2)):
                # `fn(in, func(s string) {` / `go func() {` / `defer func() {`: an inline closure sees the enclosing function's
                # variables; its string-like parameters carry the taint of the other arguments of the call it is passed to
                go_local = True
                carried = next(iter(_tainted_vars(go_lit.group(1), env).values()), None)
                if carried is not None:
                    for gp in _GO_STRINGY_PARAM.finditer(go_lit.group(2)):
                        env[gp.group(1) or gp.group(2)] = carried
        if is_func and go_local:
            pass
        elif is_func:
            if not (js and env and (_LOCAL_CLOSURE.match(stmt) or (spec.browser and _LOCAL_CLOSURE_ANY.match(stmt)))):  # a local `const f = () => {` still sees the enclosing scope
                env = dict(ng.seeds) if ng is not None else {}
            guarded = {}
            c_bounds = set()
            arith_vars = set()
            if sf.language == "kotlin":
                html_ret = re.search(r"\bfun\s+\w+\s*\(.*\)\s*:\s*(?:ResponseEntity\s*<\s*String\s*>|String)\s*[{=]", stmt) is not None
                ann = pending_annotations
                html_plain = html_ret and re.search(r"\)\s*:\s*String\s*[{=]", stmt) is not None \
                    and not re.search(r"produces\s*=\s*[^)]*(?:TEXT_PLAIN|JSON|text/plain|application/json)", ann, re.I) \
                    and re.search(r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|@\w*RequestMapping\b", ann) is not None \
                    and (rest_class or re.search(r"@ResponseBody\b", ann) is not None)
            elif sf.language == "java":
                html_ret = _STRING_RETURN.search(stmt) is not None
                ann = pending_annotations
                html_plain = html_ret and re.search(r"(?<![\w<])String\s+\w+\s*\(", stmt) is not None \
                    and not re.search(r"produces\s*=\s*[^)]*(?:TEXT_PLAIN|JSON|text/plain|application/json)", ann, re.I) \
                    and re.search(r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|@\w*RequestMapping\b", ann) is not None \
                    and (rest_class or re.search(r"@ResponseBody\b", ann) is not None)
            if js_stored is not None and not _LOCAL_CLOSURE.match(stmt):
                fd = _parse_funcdef(stmt, sf.language)
                cur_func, cur_params = (fd[0], fd[1]) if fd else ("", [])
                js_objs = {}
            if spec.param_sources is not None:
                _seed_params(spec, sf, lineno, pending_annotations + " " + stmt, env, stmt)
            for pname in seed_params:
                env[pname] = _Var(f"parameter '{pname}'", lineno, frozenset(), raw)
            pending_annotations = ""
        if spec.browser and ".subscribe(" in stmt:
            _seed_route_subscribe(stmt, lineno, raw, env)
        if js and ("=>" in stmt or "function" in stmt):  # also `return ({ params }: Request, res) => {` in a factory
            _seed_destructured_request(stmt, lineno, raw, env)
        if raw.startswith(("@", "[", "#[")) and not raw.startswith("[]"):
            pending_annotations += " " + raw
        elif not is_func and raw:
            pending_annotations = "" if not raw.startswith(("@", "[", "#[")) else pending_annotations
        if sf.language == "rust" and "|" in stmt and "warp::" in sf.text:
            _seed_closure_params(stmt, lineno, raw, env)

        if sf.language in ("c", "c++") and re.match(r"\s*(?:\}\s*else\s+)?if\b", stmt):
            if re.search(r"(?:>=|<=|(?<![-<>])>(?!>)|(?<!<)<(?!<))", stmt):  # a comparison: every name in the condition counts as checked
                c_bounds.update(tok.rstrip("-") for tok in re.findall(r"[A-Za-z_][\w.>-]*", stmt) if tok != "if")
        if sf.language == "rust":
            _apply_rust_guards(stmt, env)
        if sf.language in ("javascript", "typescript"):
            stmt = _apply_type_guards(stmt, lineno, raw, env, guarded)
        elif sf.language == "php":
            _apply_php_guards(stmt, env)
        elif sf.language in ("java", "kotlin"):
            _apply_allowlist_guard(stmt, lines, lineno, env)
        # does the statement carry taint?
        src_m = spec.sources.search(stmt)
        arch_m = spec.archive.search(stmt) if spec.archive is not None and not src_m else None
        tainted_here = _tainted_vars(stmt, env, spec.interp, spec.plain_strings)
        rhs_taint: _Var | None = None
        if src_m:
            rhs_taint = _Var(src_m.group(0), lineno, frozenset(), raw)
        elif arch_m:
            rhs_taint = _Var(f"archive entry name {arch_m.group(0)}", lineno, _ARCHIVE_SAFE, raw)
        elif spec.stored is not None and (st_m := spec.stored.search(stmt)):
            rhs_taint = _Var(_stored_var(spec, st_m, lineno, raw).origin, lineno, spec.stored_safe, raw)
        elif tainted_here:
            rhs_taint = min(tainted_here.values(), key=lambda v: len(v.sanitized))
        if writes is not None and rhs_taint is not None and not is_func and not _TEST_FILE.search(sf.path):
            _note_writes(stmt, sf.language, spec, env, sf.path, lineno, writes)
        if blade is not None and not is_func and not _TEST_FILE.search(sf.path):
            _php_note_blade(stmt, spec, env, sf.path, lineno, blade)
        if js_stored is not None and writes is not None and not is_func and not _TEST_FILE.search(sf.path):
            _js_note_writes(stmt, spec, env, sf.path, lineno, js_stored, cur_func, cur_params, js_objs, writes)
        for sk in spec.sinks:
            if sk.always and (am2 := sk.rx.search(stmt)) and (sk.vuln, lineno) not in seen:
                seen.add((sk.vuln, lineno))
                findings.append(_finding(sf, sk, _Var(f"{am2.group(0).strip()[:40]}... ({sk.desc})", lineno, frozenset(), raw), lineno, raw))
        # sinks (checked before assignment so `x = sink(x)` still reports)
        if rhs_taint is not None or src_m:
            for sk in spec.sinks:
                if sk.needs_file is not None and not sk.needs_file.search(file_text if file_text is not None else sf.text):
                    continue
                for m in sk.rx.finditer(stmt):
                    if stmt[m.end() - 1:m.end()] == "(":
                        first, allargs = _first_arg(stmt, m.end() - 1)
                    else:  # keyword/operator sinks (echo, include, innerHTML =): the rest of the statement
                        first = allargs = stmt[m.end():]
                    hay = first if sk.first_arg_only else allargs
                    if sk.receiver:
                        hay = re.sub(r"^\s*[\w@.\[\]:]+\s*=\s*", "", stmt[:m.start()]) + " " + hay
                    if sk.vuln == "path_traversal" and sf.language == "php" and re.match(r"\s*(include|require)", stmt[m.start():]):
                        hay = stmt[m.end():]
                    t = _taint_in(hay, spec, env)
                    if t is None or sk.vuln in t.sanitized:
                        continue
                    if sk.desc == "HTML response body" and not html_ret:
                        continue
                    if sk.desc == "HTML response body (plain return)" and not html_plain:
                        continue
                    if _is_safe_use(sk, sf, stmt, hay, file_text, lineno):
                        continue
                    if sk.vuln == "mass_assignment" and not _mass_whole(sf, hay, env):
                        continue
                    if sk.vuln == "prototype_pollution" and sk.desc == "recursive merge" \
                            and re.search(r"\.(?:set|setWith)\s*\(", stmt[m.start():m.end() + 1]):
                        sargs = _split_top(_first_arg(stmt, m.end() - 1)[1])
                        pv = _taint_in(sargs[1], spec, env) if len(sargs) > 1 else None
                        if pv is None or "prototype_pollution" in pv.sanitized:
                            continue  # only the path can carry __proto__; a tainted value is stored, not walked
                        t = pv
                    if sk.vuln == "prototype_pollution" and sk.desc == "nested key assignment":
                        t = _js_nested_key_taint(stmt, spec, env)
                        if t is None:
                            continue
                    if sk.vuln in ("out_of_bounds", "integer_overflow", "format_string"):
                        if is_func:
                            continue  # a definition or prototype, not a call
                        t = _c_arg_reaches(sk, stmt, m, spec, env, c_bounds, arith_vars)
                        if t is None:
                            continue
                        if sk.vuln != "format_string" and t.origin.startswith("parameter '"):
                            continue  # a length passed in by the caller is the caller's to check; sizes in library code are not requests
                    if (sk.vuln, lineno) in seen:
                        continue
                    seen.add((sk.vuln, lineno))
                    fnd = _finding(sf, sk, t, lineno, raw)
                    if len(seed_params) > 1:  # a call summary: every parameter that reaches this sink, not only the first found
                        fnd.extra["params"] = ",".join(sp for sp in seed_params if sp in env and sk.vuln not in env[sp].sanitized
                                                       and _taint_in(hay, spec, {sp: env[sp]}) is not None)
                    findings.append(fnd)
        if sf.language == "scala":
            if is_func:
                match_taint = None
            elif re.search(r"\bmatch\s*\{\s*$", stmt):
                match_taint = rhs_taint
            elif match_taint is not None and (cm2 := re.match(r"\s*case\s+(?:\w+\(\s*)?(?:(\w+)\s*(?::[^,)=]+)?)", stmt)) \
                    and cm2.group(1) and cm2.group(1) not in ("_", "None", "Nil") and cm2.group(1)[0].islower():
                env[cm2.group(1)] = _Var(match_taint.origin, match_taint.line or lineno, match_taint.sanitized, raw)
        if inter is not None and not is_func and (rhs_taint is not None or src_m):
            findings.extend(inter.call_findings(sf, spec, lineno, stmt, env, raw))
            if spec.browser:
                findings.extend(inter.component_findings(sf, spec, lineno, stmt, env, raw))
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
        # `for (const entry of tainted)`: the loop variable carries the collection's taint
        fm = _FOR_OF.search(stmt) if sf.language in ("javascript", "typescript") else None
        if fm is not None:
            ft = _taint_in(fm.group(2), spec, env)
            for n in re.findall(IDENT, fm.group(1)):
                if ft is not None:
                    env[n] = _Var(ft.origin, ft.line, ft.sanitized, ft.code or raw)
                else:
                    env.pop(n, None)
        if sf.language in _JVM_NET and not is_func:
            _note_container_taint(stmt, lineno, raw, spec, env, sf.text)
        if sf.language == "php" and "parse_str" in stmt and (ps := _PHP_PARSE_STR.search(stmt)):
            pt = _taint_in(ps.group(1), spec, env)  # `parse_str($_SERVER['QUERY_STRING'], $query)` fills `$query`
            if pt is not None:
                env[ps.group(2)] = _Var(pt.origin, lineno, pt.sanitized, raw)
        if spec.browser and sf.language == "typescript" and not is_func and (pm := _THIS_PROP.match(stmt)):
            if "." not in pm.group(1) or (ng is not None and pm.group(1).split(".")[0] in ng.services):
                _note_this_prop(pm.group(1), pm.group(2), spec, env, ng, lineno, raw, lines)
        if ng is not None and ng.services and not is_func and (sm := _THIS_SERVICE_CALL.match(stmt)) and sm.group(1) in ng.services:
            st = _taint_in(_first_arg("(" + sm.group(3), 0)[0], spec, env)
            if st is not None:
                ng.calls.append((sm.group(1), sm.group(2), _Var(st.origin, st.line or lineno, st.sanitized, st.code or raw)))
        # assignment propagation
        am = spec.assign.match(_go_init(stmt) if sf.language == "go" else stmt)
        if am is not None and not is_func:
            if _ALLOWLIST_PICK.match(re.sub(r"\s*(?://|#).*$", "", am.group(2)).strip().rstrip(";")):
                env.pop(am.group(1).strip(), None)  # `if (x == "/a" || x == "/b") x else "/a"`: only literals can come out
                am = None
        if am is not None and not is_func:
            if sf.language in ("c", "c++"):
                if _taint_in(am.group(2), spec, env) is not None and _unchecked_arith(am.group(2)):
                    arith_vars.add(am.group(1).strip())
                else:
                    arith_vars.discard(am.group(1).strip())
            lhs_names = [n.strip().removeprefix("...") for n in am.group(1).split(",") if n.strip() not in ("_", "err")]
            rhs = am.group(2)
            t = _taint_in(rhs, spec, env)
            if t is not None:
                san = _sanitizer_classes(rhs, spec)
                if sf.language in _JS_LANGS and _fixed_url_prefix(rhs, spec, env):
                    san = san | {"open_redirect"}
                if san:
                    t = _Var(t.origin, t.line, t.sanitized | san, t.code)
                destructured = (len(lhs_names) > 1 or t.part or not _whole_expr(sf.language, rhs)
                                or re.match(r"\s*(?:(?:const|let|var)\s+)?[\{\[]|\s*(?:list|\[)", stmt) is not None)
                for n in lhs_names:
                    env[n] = _Var(t.origin, t.line, t.sanitized, raw if not t.code else t.code, destructured)
            elif not _under_branch(lines, lineno):
                for n in lhs_names:
                    env.pop(n, None)
    return findings


@dataclass
class _NgClass:
    """Angular: `this.x` values every method of a component starts with, and the ones the file's methods assign."""
    seeds: dict[str, _Var] = field(default_factory=dict)
    props: dict[str, _Var] = field(default_factory=dict)
    services: dict[str, str] = field(default_factory=dict)  # injected property -> service class
    calls: list[tuple[str, str, _Var]] = field(default_factory=list)  # (service property, method, tainted first argument)


_TEMPLATE_HEAD = re.compile(r"^\s*`(?P<lit>[^`$]*)(?:\$\{(?P<expr>[^}]*)\})?")


def _fixed_url_prefix(rhs: str, spec: LangSpec, env: dict[str, _Var]) -> bool:
    """A template literal that starts with text or an untainted `${base}`: request data after it lands in the path or
    query of a fixed host, which is not an open redirect."""
    m = _TEMPLATE_HEAD.match(rhs)
    if m is None:
        return False
    if m.group("lit").strip():
        return True
    expr = m.group("expr")
    return bool(expr) and _taint_in(expr, spec, env) is None


_STRING_RETURN = re.compile(r"(?:ResponseEntity\s*<\s*String\s*>|(?<![\w<])String)\s+[A-Za-z_]\w*\s*\(")
_JVM_NET = ("java", "kotlin", "csharp")
_FOR_EACH = re.compile(r"^\s*for\s*\(\s*(?:final\s+)?(?:[\w<>\[\],.?]+(?:\s*<[^()]*?>)?\s+)+?(" + IDENT + r")\s*:\s*(.+?)\)\s*\{?\s*$")
_CONTAINER_ADD = re.compile(r"(?<![\w.])([A-Za-z_]\w*)(?:\s*\.\s*get\w*\s*\([^()]*\))*\s*\.\s*(?:append|add|addAll|put|putAll|insert|offer|push|write)\s*\(")


def _note_container_taint(stmt: str, lineno: int, raw: str, spec: LangSpec, env: dict[str, _Var], text: str = "") -> None:
    """`for (Entry e : params.entrySet())` makes `e` carry the collection's taint, and `sb.append(tainted)` or
    `list.add(tainted)` makes the builder or collection carry the value's taint."""
    fm = _FOR_EACH.match(stmt)
    if fm is not None:
        ft = _taint_in(fm.group(2), spec, env)
        if ft is not None:
            env[fm.group(1)] = _Var(ft.origin, ft.line or lineno, ft.sanitized, ft.code or raw)
        return
    for m in _CONTAINER_ADD.finditer(stmt):
        pos = m.end() - 1
        while pos >= 0:  # `sql.append("a").append(x).append("b")`: every call of the chain adds to the same builder
            at = _taint_in(_first_arg(stmt, pos)[1], spec, env)
            if at is not None and m.group(1) not in ("this", "super"):
                san = at.sanitized
                bm = re.search(r"(?:^|[,\s(])(\w+)(?:\.toString\(\))?\s*\)?\s*$", _first_arg(stmt, pos)[1])
                decl = list(re.finditer(rf"\b{re.escape(bm.group(1))}\s*=\s*new\s+String(?:Builder|Buffer)\s*\(([^;]*)", "\n".join(text.splitlines()[:lineno]))) if bm and text else []
                if decl and re.match(r"\s*\"(?:/(?!/)|[\w.-]+/)", decl[-1].group(1)):
                    san = san | {"open_redirect"}  # a builder that starts with a fixed relative path stays on this site
                env[m.group(1)] = _Var(at.origin, at.line or lineno, san, at.code or raw)
                break
            end = _matching_paren(stmt, pos)
            nxt = _CHAIN_ADD.match(stmt, end + 1) if end >= 0 else None
            pos = nxt.end() - 1 if nxt else -1


_CHAIN_ADD = re.compile(r"\s*\.\s*(?:append|add|addAll|put|putAll|insert|offer|push|write)\s*\(")
_PHP_PARSE_STR = re.compile(r"\b(?:mb_)?parse_str\s*\(\s*(.+?)\s*,\s*(\$[A-Za-z_]\w*)\s*\)")
_THIS_PROP = re.compile(r"^\s*this\.([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*=(?!=)\s*(.+?);?\s*$", re.S)
_THIS_SERVICE_CALL = re.compile(r"^\s*this\.([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\((.*)\)\s*;?\s*$", re.S)


def _note_this_prop(name: str, rhs: str, spec: LangSpec, env: dict[str, _Var], ng: _NgClass | None, lineno: int,
                    raw: str, lines: list[str]) -> None:
    """`this.query = params.q`: the property holds request data for the rest of the method and, via `ng`, for the
    component's other methods and the child components its template binds it to."""
    key = f"this.{name}"
    t = _taint_in(rhs, spec, env)
    if t is None:
        if not _under_branch(lines, lineno):
            env.pop(key, None)
        return
    san = _sanitizer_classes(rhs, spec)
    if _fixed_url_prefix(rhs, spec, env):
        san = san | {"open_redirect"}
    v = _Var(t.origin, t.line or lineno, t.sanitized | san, t.code or raw)
    env[key] = v
    if ng is not None:
        ng.props[key] = v


_TYPE_GUARD = re.compile(r"\btypeof\s+([\w$]+(?:\.[\w$]+)*)\s*(?:!==|!=|===|==)\s*['\"]string['\"]")


_PHP_GUARD = re.compile(r"\b(?:is_numeric|ctype_digit|ctype_alnum|is_int|is_float)\s*\(\s*\$(\w+)|"
                        r"\bfilter_var\s*\(\s*\$(\w+)\s*,\s*FILTER_VALIDATE_(?:INT|FLOAT|BOOLEAN|IP|EMAIL)\b")


_RUST_GUARD = re.compile(r"\bif\s+!\s*[\w:]*(?:valid|safe|allowed|sanitiz|check|verify|permitted)\w*\s*\(\s*&?\*?(\w+)\s*[,)]", re.I)


def _apply_rust_guards(stmt: str, env: dict[str, _Var]) -> None:
    """`if !path_is_valid(&name) { return Err(..) }`: a value that must pass a validator before it is used no longer
    carries path, redirect or request-target injection. Not flow-aware: the validator's body is not read."""
    for m in _RUST_GUARD.finditer(stmt):
        v = env.get(m.group(1))
        if v is not None:
            env[m.group(1)] = _Var(v.origin, v.line, v.sanitized | {"path_traversal", "open_redirect", "ssrf"}, v.code)


_C_LEN_ARGS = {"memcpy": (2,), "memmove": (2,), "memset": (2,), "strncpy": (2,), "strncat": (2,), "recv": (2,),
               "recvfrom": (2,), "read": (2,), "pread": (2,), "fread": (1, 2), "fgets": (1,)}
_C_FMT_ARG = {"printf": 0, "vprintf": 0, "wprintf": 0, "warn": 0, "warnx": 0, "syslog": 1, "err": 1, "errx": 1, "fprintf": 1,
              "vfprintf": 1, "fwprintf": 1, "dprintf": 1, "sprintf": 1, "vsprintf": 1, "snprintf": 2, "vsnprintf": 2}
_C_ALLOC_ARG = {"malloc": 0, "alloca": 0, "valloc": 0, "realloc": 1, "g_malloc": 0, "xmalloc": 0}
_C_CONST_SIZE = re.compile(r"\s*(?:\(\w+\)\s*)?(?:sizeof\b.*|\d+[uUlL]*|[A-Z][A-Z0-9_]+)\s*$")
_C_CLAMP = re.compile(r"\bsizeof\b|\bmin\s*\(|\bMIN\s*\(|\bstd::min\b|\bclamp\s*\(")
_C_NAME = re.compile(r"[A-Za-z_][\w.>-]*")


_C_MEMORY_CLASSES = frozenset({"buffer_overflow", "out_of_bounds", "integer_overflow", "format_string"})


_ALLOWLIST_PICK = re.compile(
    r"""(?:if\s*\(\s*|\(?\s*)(\w+)\s*(?:===?|==)\s*["'][^"']*["'](?:\s*\|\|\s*\1\s*(?:===?|==)\s*["'][^"']*["'])*\s*\)?\s*"""
    r"""(?:\?\s*\1\s*:\s*|\1\s+else\s+)["'][^"']*["']$""")


def _unchecked_arith(expr: str) -> bool:
    """A product, or a sum of two operands that are not literals: the arithmetic a 32-bit size can wrap in."""
    e = re.sub(r"sizeof\s*\([^()]*(?:\([^()]*\)[^()]*)*\)", "SZ", expr)
    e = re.sub(r"\((?:unsigned|signed|u?int\w*|size_t|long|short|char)[\s\w*]*\)", "", e)
    if re.search(r"[\w)\]]\s*\*\s*[\w(]", e):
        return True
    return bool(re.search(r"[A-Za-z_]\w*(?:\([^()]*\))?\s*\+\s*[A-Za-z_]\w*", e))


def _c_arg_reaches(sk: LexSink, stmt: str, m: re.Match[str], spec: LangSpec, env: dict[str, _Var], c_bounds: set[str],
                   arith_vars: set[str]) -> _Var | None:
    """For the C/C++ sinks that depend on one argument: the taint of that argument when it is input-controlled and neither
    bounded nor constant, else None."""
    def bounded(expr: str) -> bool:
        return bool(c_bounds) and any(tok in c_bounds for tok in _C_NAME.findall(expr))

    if sk.vuln == "format_string":
        args = _split_top(_first_arg(stmt, m.end() - 1)[1])
        idx = _C_FMT_ARG.get(m.group(1), 0)
        if len(args) <= idx:
            return None
        fmt = args[idx].strip()
        if re.match(r"""(?:L|u8|u|U)?["']|R["(]""", fmt) or re.search(r"\bgettext|\b_\(", fmt):
            return None
        return _taint_in(fmt, spec, env)
    if sk.vuln == "integer_overflow":
        if m.group(0).lstrip().startswith("new") or "[" in m.group(0):
            size = stmt[m.end():].split("]")[0]
        else:
            args = _split_top(_first_arg(stmt, m.end() - 1)[1])
            idx = _C_ALLOC_ARG.get(m.group(1), 0)
            size = args[idx] if len(args) > idx else ""
        if not size.strip() or _C_CONST_SIZE.match(size) or _C_CLAMP.search(size) or bounded(size):
            return None
        tv = _taint_in(size, spec, env)
        if tv is None:
            return None
        return tv if _unchecked_arith(size) or any(n in arith_vars for n in _C_NAME.findall(size)) else None
    # out_of_bounds: an array index, or a length argument
    if m.group(0).rstrip().endswith("["):
        if re.match(r"\s*(?:(?:const|static|unsigned|signed|struct|volatile)\s+)*[\w:<>*&]+\s+[\w*&]+\s*\[", stmt) \
                or re.match(r"\s*(?:for|while|if|switch)\b", stmt):
            return None  # a declaration, or a loop header whose bound is the loop's business
        if len(re.findall(r'(?<!\\)"', stmt[:m.start()])) % 2 == 1:
            return None  # the bracket is inside a string literal
        depth, i = 1, m.end()
        while i < len(stmt) and depth:
            depth += {"[": 1, "]": -1}.get(stmt[i], 0)
            i += 1
        index = stmt[m.end(): i - 1]
        if re.match(r"\s*(?:argv|envp|environ)\b", stmt[m.start():]):
            return None
        tv = _taint_in(index, spec, env)
        # only a number derived from input: a string key into a map is not an offset
        return tv if tv is not None and _NUM <= tv.sanitized and not bounded(index) and not _C_CONST_SIZE.match(index) else None
    args = _split_top(_first_arg(stmt, m.end() - 1)[1])
    for pos in _C_LEN_ARGS.get(m.group(1), (2,)):
        if len(args) > pos:
            n = args[pos]
            if _C_CONST_SIZE.match(n) or _C_CLAMP.search(n) or bounded(n):
                continue
            tv = _taint_in(n, spec, env)
            if tv is not None:
                return tv
    return None


def _js_nested_key_taint(stmt: str, spec: LangSpec, env: dict[str, _Var]) -> _Var | None:
    """`target[a][b] = v` where `a` or `b` comes from the request: `a` can be `__proto__` and `b` then lands on every object."""
    m = re.match(r"\s*(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$.]*((?:\[[^\]\n]+\]){2,})\s*=(?!=)", stmt)
    if m is None:
        return None
    for key in re.findall(r"\[([^\]\n]+)\]", m.group(1))[:2]:
        if re.fullmatch(r"\s*(?:\d+|['\"][^'\"]*['\"])\s*", key):
            continue  # a literal index or key
        tv = _taint_in(key, spec, env)
        if tv is not None:
            return tv
    return None


_JAVA_ALLOWLIST = re.compile(r"^\s*(?:\}\s*else\s*)?if\s*\(\s*!\s*[\w.()\s,\"]+?\.contains\(\s*(\w+)\s*\)\s*\)")


def _apply_allowlist_guard(stmt: str, lines: list[str], lineno: int, env: dict[str, _Var]) -> None:
    """`if (!allowed.contains(cmd)) { throw ... }`: a value that has to be one of a fixed list cannot carry a payload past
    the guard (it is only counted when the next statements leave the method)."""
    m = _JAVA_ALLOWLIST.match(stmt)
    v = env.get(m.group(1)) if m else None
    if v is None or not re.search(r"\b(?:throw|return|sendError|abort)\b", " ".join(lines[lineno - 1:lineno + 3])):
        return
    env[m.group(1) if m else ""] = _Var(v.origin, v.line, v.sanitized | _NUM, v.code)


def _apply_php_guards(stmt: str, env: dict[str, _Var]) -> None:
    """`if (is_numeric($octet[0]) && ...)`: a value that must be numeric (or an IP, e-mail, integer) cannot carry an injection
    payload, so the variable stops being tainted from here on. Not flow-aware: the `else` branch is treated the same."""
    if not re.match(r"\s*(?:\}\s*else\s*)?(?:if|elseif|while)\b", stmt):
        return
    for m in _PHP_GUARD.finditer(stmt):
        name = "$" + (m.group(1) or m.group(2))
        v = env.get(name)
        if v is not None:
            env[name] = _Var(v.origin, v.line, v.sanitized | _NUM, v.code)


def _apply_type_guards(stmt: str, lineno: int, raw: str, env: dict[str, _Var], guarded: dict[str, str]) -> str:
    """`if (typeof req.body.id !== 'string') return` (or the positive form) rules out an operator object such as
    `{ $ne: 1 }`, so the value no longer injects into a NoSQL filter; it stays tainted for every other class. The guarded
    expression is swapped for an alias variable that carries exactly that sanitisation."""
    if "__proto__" in stmt or "hasOwn" in stmt:  # `if (key === '__proto__' || key === 'constructor') continue`
        for gm in re.finditer(r"([A-Za-z_$][\w$.]*)\s*(?:===?|!==?)\s*['\"]__proto__['\"]|['\"]__proto__['\"]\s*(?:===?|!==?)\s*([A-Za-z_$][\w$.]*)|"
                              r"([A-Za-z_$][\w$.]*)\.(?:includes|startsWith)\(\s*['\"]__proto__|"
                              r"hasOwn(?:Property)?(?:\.call)?\(\s*(?:[\w$.]+\s*,\s*)?([A-Za-z_$][\w$.]*)\s*\)", stmt):
            name = next(g for g in gm.groups() if g)
            if name in env:
                v = env[name]
                env[name] = _Var(v.origin, v.line, v.sanitized | {"prototype_pollution"}, v.code)
    for m in _TYPE_GUARD.finditer(stmt):
        expr = m.group(1)
        if expr in env:
            v = env[expr]
            env[expr] = _Var(v.origin, v.line, v.sanitized | {"nosql_injection"}, v.code)
        elif "." in expr and expr not in guarded:
            guarded[expr] = f"__guarded{len(guarded)}"
    if "typeof" in stmt:
        return stmt
    for expr, alias in guarded.items():
        if expr in stmt:
            stmt = re.sub(rf"(?<![\w$.]){re.escape(expr)}(?![\w$])", alias, stmt)
            env[alias] = _Var(expr, lineno, frozenset({"nosql_injection"}), raw)
    return stmt


_GO_INIT = re.compile(r"^\s*(?:\}\s*else\s+)?(?:if|switch)\s+(.+?:=.+?);")


def _go_init(stmt: str) -> str:
    """`if v, ok := r.Form["x"]; ok {` assigns like the plain statement `v, ok := r.Form["x"]`."""
    m = _GO_INIT.match(stmt)
    return m.group(1) if m else stmt


_BRANCH_HEAD = re.compile(r"(?:\}\s*)?(?:else\b|if\b|for\b|foreach\b|while\b|case\b|default\b)")


def _under_branch(lines: list[str], lineno: int) -> bool:
    """True when the statement at `lineno` sits directly under an if/else/loop/case head (`if (x == null) x = "d";`):
    it runs only on some paths, so it does not make the variable safe for the code after it."""
    k = lineno - 2
    while k >= 0 and not lines[k].strip():
        k -= 1
    return k >= 0 and _BRANCH_HEAD.match(lines[k].strip()) is not None


_REQ_KEYS = frozenset({"query", "body", "params", "headers", "cookies", "files", "file", "url", "originalUrl", "hostname"})
# `({ params, body: b }: Request, res)`: an object pattern as the first parameter of a request handler
_DESTRUCTURED_PARAM = re.compile(rf"\(\s*\{{([^{{}}]*)\}}\s*(?::\s*([\w.<>]+)[^,)]*)?\s*(?:,\s*({IDENT}))?")
_FOR_OF = re.compile(rf"\bfor\s*\(\s*(?:const|let|var)\s+(\{{[^}}]*\}}|\[[^\]]*\]|{IDENT})\s+of\s+(.+)\)")


_ROUTE_REGISTRATION = re.compile(r"\b[\w$]+\.(?:get|post|put|delete|patch|all|use|route|options|head)\s*\(\s*['\"`]")


def _is_callback(stmt: str) -> bool:
    """Is the function this statement opens an argument of a call (`x.then((r) => {`), not a definition?"""
    m = re.search(r"=>\s*\{\s*$|\bfunction\b", stmt)
    if m is None or _ROUTE_REGISTRATION.search(stmt):  # an inline route handler is a new function: no taint carries over
        return False
    head = stmt[:m.start()]
    if "=>" in head:  # `() => async (req, res) => {`: curried definition
        return False
    depth = 0
    opened_call = False
    for i, ch in enumerate(head):
        if ch == "(":
            # a call's parenthesis follows an identifier or `)`; a parameter list follows `=`, `return`, `async` or start
            before = head[:i].rstrip()
            if depth == 0 and re.search(r"[\w$\)\]]$", before) and not re.search(r"\b(async|return|function|\w+\s*=)$", before):
                opened_call = True
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                opened_call = False
    return depth > 0 and opened_call


_CLOSURE_PARAM = re.compile(r"\|\s*(?:mut\s+)?(\w+)\s*:\s*(String|&str|&String|HashMap<[^|]*>|Option<String>|[\w:]*Query\w*)\s*\|")


_ROUTE_SUBSCRIBE = re.compile(r"\.(?:queryParams|params|queryParamMap|paramMap|fragment|data)\.subscribe\s*\(\s*(?:\(\s*)?(\w+)")


def _seed_route_subscribe(stmt: str, lineno: int, raw: str, env: dict[str, _Var]) -> None:
    """Angular: `this.route.queryParams.subscribe(params => ...)` hands the query string to the callback."""
    for m in _ROUTE_SUBSCRIBE.finditer(stmt):
        env[m.group(1)] = _Var(f"route parameter '{m.group(1)}'", lineno, frozenset(), raw[:200])


def _seed_closure_params(stmt: str, lineno: int, raw: str, env: dict[str, _Var]) -> None:
    """warp: `warp::path::param().then(|name: String| ...)` hands the extracted request value to the closure."""
    if "warp::" not in stmt and not re.match(r"\s*\.(?:then|map|and_then|and)\s*\(", stmt):
        return
    for m in _CLOSURE_PARAM.finditer(stmt):
        env[m.group(1)] = _Var(f"route parameter '{m.group(1)}'", lineno, frozenset(), raw[:200])


def _seed_destructured_request(stmt: str, lineno: int, raw: str, env: dict[str, _Var]) -> None:
    """Express-style handlers that destructure the request (`({ params }: Request, res) => ... params.file`): the request
    fields named in the pattern are sources. Requires a Request type or a following res/response/reply/next parameter."""
    for m in _DESTRUCTURED_PARAM.finditer(stmt):
        typ, nxt = m.group(2) or "", m.group(3) or ""
        if "Request" not in typ and nxt not in ("res", "response", "reply", "next"):
            continue
        for piece in m.group(1).split(","):
            key, _, alias = piece.partition(":")
            key, alias = key.split("=")[0].strip(), alias.split("=")[0].strip()
            if key in _REQ_KEYS:
                name = alias if re.fullmatch(IDENT, alias) else key
                env[name] = _Var(f"req.{key} (destructured)", lineno, frozenset(), raw)


_SPRING_MAPPING = re.compile(r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b")
_STRING_PARAM = re.compile(r"^(?:final\s+)?(?:String|CharSequence|String\s*\[\]|String\s*\.\.\.|(?:List|Set|Collection)\s*<\s*String\s*>|Map\s*<\s*String\s*,\s*String\s*>)\s+(\w+)$")
_KT_STRING_PARAM = re.compile(r"^(?:vararg\s+)?(\w+)\s*:\s*(?:String|CharSequence|(?:List|Set|Collection)<String>|Map<String,\s*String>)\??(?:\s*=.*)?$")


def _split_params(sig: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in sig:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _seed_unannotated_params(lang: str, stmt: str, lineno: int, env: dict[str, _Var]) -> None:
    """Spring binds a handler parameter that carries no annotation from the request's query string or form (`String id`,
    `Map<String, String> all`): a String-like one is request data."""
    sig = re.search(r"\b\w+\s*\((.*)\)\s*(?:throws[\w\s,.]+)?\{?\s*$", stmt, re.S)
    if sig is None:
        return
    for p in _split_params(sig.group(1)):
        if p.startswith("@") or re.match(r"^(?:final\s+)?@", p):
            continue
        m = (_STRING_PARAM if lang == "java" else _KT_STRING_PARAM).match(p)
        if m:
            env.setdefault(m.group(1), _Var(f"request parameter '{m.group(1)}' (bound by name)", lineno, frozenset(), stmt.strip()[:200]))


def _seed_params(spec: LangSpec, sf: SourceFile, lineno: int, text: str, env: dict[str, _Var], stmt: str = "") -> None:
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
        if sf.language in ("c", "c++"):
            name, kind = (groups[1], groups[0]) if groups[1] else (groups[2], "raw request")
            env[name] = _Var(f"request parameter '{name}' ({kind})", lineno, frozenset(), text.strip()[:200])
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
    if sf.language in ("java", "kotlin") and _SPRING_MAPPING.search(text):
        _seed_unannotated_params(sf.language, stmt, lineno, env)
    if sf.language in ("csharp",) and re.search(r"\[Http(Get|Post|Put|Delete|Patch)", text):
        sig = re.search(r"\(([^)]*)\)", text.split("]")[-1])
        if sig:
            for p in sig.group(1).split(","):
                parts = p.strip().split()
                if len(parts) >= 2 and not INT_TYPES.search(parts[-2]) and not p.strip().startswith("["):
                    env.setdefault(parts[-1], _Var(f"action parameter '{parts[-1]}'", lineno, frozenset(), text.strip()[:200]))
    if sf.language == "swift":  # `func application(_ app: UIApplication, open url: URL, ...)`: the link is the caller's data
        um = re.search(r"\bfunc\s+application\s*\([^)]*?\bopen\s+(\w+)\s*:\s*URL\b|\bfunc\s+\w*[hH]andle\w*URL\w*\s*\([^)]*?(\w+)\s*:\s*URL\b", text)
        if um:
            nm = um.group(1) or um.group(2)
            env[nm] = _Var(f"URL handler parameter '{nm}'", lineno, frozenset(), text.strip()[:200])
    if sf.language == "rust":  # Rocket: `#[get("/<name>?<q>")] fn f(name: String, q: Option<String>)`
        route = re.search(r"#\[\s*(?:get|post|put|delete|patch|head|options|route)\s*\(([^\]]*)\)\s*\]", text)
        sig = re.search(r"\bfn\s+\w+\s*\(([^)]*)\)", text)
        if route and sig:
            wanted = set(re.findall(r"<\s*(\w+)(?:\.\.)?\s*>", route.group(1)))
            for part in _split_top(sig.group(1)):
                pm = re.match(r"\s*(?:mut\s+)?(\w+)\s*:\s*(.+)$", part, re.S)
                if pm and pm.group(1) in wanted and not INT_TYPES.search(pm.group(2)):
                    env[pm.group(1)] = _Var(f"route parameter '{pm.group(1)}'", lineno, frozenset(), text.strip()[:200])


_STRING_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"')
_INTERPOLATION = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_]\w*")


def _strip_literal_text(text: str) -> str:
    """Blank plain text inside string literals, keeping `$name` / `${expr}` interpolations.

    A word such as `id` in `"... WHERE id = $n"` is not a use of the variable `id`.
    """
    return _STRING_LITERAL.sub(lambda m: '"' + " ".join(_INTERPOLATION.findall(m.group(0))) + '"', text)


_PLAIN_QUOTED = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


def _blank_plain_strings(text: str) -> str:
    """Empty the contents of '...' and "..." literals. A line holding a backtick template is left as it is (an
    apostrophe inside template text would otherwise pair with a later quote)."""
    if "`" in text or ("'" not in text and '"' not in text):
        return text
    return _PLAIN_QUOTED.sub(lambda m: m.group(0)[0] * 2, text)


def _tainted_vars(stmt: str, env: dict[str, _Var], interp: bool = False, plain: bool = False) -> dict[str, _Var]:
    hay = _strip_literal_text(stmt) if interp else _blank_plain_strings(stmt) if plain else stmt
    return {v: t for v, t in env.items() if _var_regex(v, interp).search(hay)}


def _ternary(text: str) -> tuple[str, str] | None:
    """The two branches of a top-level `cond ? a : b` (not `?.`, `??` or a `?` inside brackets or strings)."""
    depth, quote, q = 0, "", -1
    for i, ch in enumerate(text):
        if quote:
            if ch == quote and text[i - 1:i] != "\\":
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and ch == "?" and q < 0 and text[i + 1:i + 2] not in (".", "?", ":", ">") and text[i - 1:i] in (" ", "\t", ")", "]"):
            # (a `?` right after a name is Ruby's `empty?` or Swift/Kotlin optional syntax, not an operator)
            q = i
        elif depth == 0 and ch == ":" and q >= 0:
            return text[q + 1:i], text[i + 1:]
    return None


def _sanitizer_classes(text: str, spec: LangSpec) -> frozenset[str]:
    # `c ? Number(x) : trunc(x)` sanitises only what both branches sanitise
    branches = _ternary(text) if "?" in text else None
    if branches is not None:
        return _sanitizer_classes(branches[0], spec) & _sanitizer_classes(branches[1], spec)
    out: frozenset[str] = frozenset()
    for rx, classes in spec.sanitizers:
        if rx.search(text):
            out |= classes
    return out


_LEN_CALL = re.compile(r"\b(?:len|cap)\s*\((?:[^()]|\([^()]*(?:\([^()]*\)[^()]*)*\))*\)")


def _taint_in(text: str, spec: LangSpec, env: dict[str, _Var]) -> _Var | None:
    """Taint of an expression: a source or tainted variable, minus classes sanitised in-expression."""
    if "?" in text and (br := _ternary(text)) is not None:  # `cond ? A : B` carries what A and B carry, not the condition
        ta, tb = _taint_in(br[0], spec, env), _taint_in(br[1], spec, env)
        if ta is None or tb is None:
            return ta or tb
        return _Var(ta.origin, ta.line, ta.sanitized & tb.sanitized, ta.code, ta.part)  # sanitised only if both branches are
    found: list[_Var] = []
    if "len(" in text or "cap(" in text:
        text = _LEN_CALL.sub("0", text)  # a length is a number, whatever it measured
    m = spec.sources.search(text)
    if m:
        found.append(_Var(m.group(0), 0, frozenset(), text.strip()))
    elif spec.archive is not None and (am := spec.archive.search(text)):
        found.append(_Var(f"archive entry name {am.group(0)}", 0, _ARCHIVE_SAFE, text.strip()))
    elif spec.stored is not None and (sm := spec.stored.search(text)):
        found.append(_stored_var(spec, sm, 0, text.strip()))
    var_hay = _strip_literal_text(text) if spec.interp else _blank_plain_strings(text) if spec.plain_strings else text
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


_XXE_HARDENING = re.compile(
    r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|IS_SUPPORTING_EXTERNAL_ENTITIES\W+(?:Boolean\.)?FALSE|"
    r"IS_SUPPORTING_EXTERNAL_ENTITIES\W+false|SUPPORT_DTD\W+(?:Boolean\.)?(?:FALSE|false)|ACCESS_EXTERNAL_(?:DTD|STYLESHEET|SCHEMA)|"
    r"external-general-entities\W+false|setExpandEntityReferences\(\s*false")


_XXE_CREATES = re.compile(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|"
                          r"JAXBContext|SAXTransformerFactory)\s*\.\s*newInstance\s*\(|\bXMLReaderFactory\s*\.\s*createXMLReader\s*\(")


def _enclosing_method(text: str, stmt: str, lineno: int | None = None) -> str:
    """The Java method (member-level declaration to its closing brace) that holds `stmt`; the whole text if it cannot be found."""
    all_lines = text.splitlines()
    if lineno is not None and 0 < lineno <= len(all_lines):
        lines = all_lines[:lineno]  # the statement's own line: the same statement text may recur in a sibling method
    else:
        probe = re.sub(r"\s+", r"\\s*", re.escape(re.sub(r"\s+", " ", stmt.strip())[:50]).replace("\\ ", " "))
        m = re.search(probe, text)
        if m is None:
            return text
        lines = text[:m.start()].splitlines()
    start = len(lines)
    indent = ""
    for k in range(len(lines) - 1, -1, -1):
        dm = re.match(r"(\s{0,8})(?:public|private|protected|static|final|synchronized|abstract)\b[^;=]*\(", lines[k])
        if dm:
            start, indent = k, dm.group(1)
            break
    else:
        return text
    for k in range(start + 1, len(all_lines)):
        if all_lines[k].startswith(indent + "}") and not all_lines[k].startswith(indent + " "):
            return "\n".join(all_lines[start:k + 1])
    return "\n".join(all_lines[start:])


def _xxe_hardened(text: str) -> bool:
    """A Java file that turns external entities off unconditionally. A hardening line sitting directly under an `if`
    (a lesson that only secures the parser when a flag is set) is not counted."""
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if not _XXE_HARDENING.search(ln):
            continue
        prev = next((x for x in reversed(lines[:i]) if x.strip() and not _XXE_HARDENING.search(x)
                     and not x.strip().startswith("//")), "")
        if not re.match(r"\s*(?:if|else|\}\s*else)\b", prev):
            return True
    return False


_MASS_WHOLE: dict[str, re.Pattern[str]] = {
    "ruby": re.compile(r"\bparams\b(?!\s*\[\s*[:'\"]?\w*id['\"]?\s*\]|\s*\[\s*[:'\"]?\w+['\"]?\s*\]\s*\[|\s*\.(?:fetch|dig|slice|permit)\b)"),
    "php": re.compile(r"\$request->(?:all|input|post)\s*\(\s*\)|\$request->request\b|\$_(?:POST|REQUEST)\b(?!\s*\[)|"
                      r"\bInput::all\s*\(|\brequest\(\)->all\s*\(|\bRequest::all\s*\("),
    "javascript": re.compile(r"\b(?:req|request|ctx\.request)\.body\b(?!\s*[.\[])"),
}
_MASS_WHOLE["typescript"] = _MASS_WHOLE["javascript"]
_MASS_RESTRICTED = re.compile(r"\.(?:permit|slice|pick|only|validated|safe)\s*\(|\b(?:_\.)?pick\s*\(|\bBind\s*\(")
_MASS_DTO = re.compile(r"(?:Dto|DTO|ViewModel|Request|Command|Payload|Form|Input|Params|Query|Filter|Criteria|Search|Model)$")
_MASS_SCALAR = re.compile(r"^(?:string|String|int|Integer|long|Long|bool|boolean|Boolean|double|Double|float|Float|Guid|UUID|Date|DateTime|"
                          r"byte|char|var|object|Object|List|IList|Collection|Set|Map|IEnumerable|T)\b")


def _whole_expr(lang: str, rhs: str) -> bool:
    """The right-hand side is the whole request object (`params[:user]`, `$request->all()`, `req.body`) and nothing derived from
    it. Languages without a whole-object pattern answer True: the flag only matters where `_MASS_WHOLE` is used."""
    rx = _MASS_WHOLE.get(lang)
    if rx is None:
        return True
    m = rx.match(rhs.strip().rstrip(";"))
    return m is not None and re.fullmatch(r"(?:\s*\[[^\]]*\]|\s*\.require\([^)]*\)|\s*\(\s*\))*", rhs.strip().rstrip(";")[m.end():]) is not None


def _bare_use(name: str, hay: str, lang: str) -> bool:
    """`name` appears as a whole value (`save(user)`, `update(data)`), not as `user.name`, `data[:x]` or `$d['x']`."""
    return re.search(r"(?<![\w$.>:])" + re.escape(name) + r"(?![\w$.\[]|->|\s*:(?!:))", hay) is not None


def _mass_whole(sf: SourceFile, hay: str, env: dict[str, _Var]) -> bool:
    """Does the whole request object (not one field of it) reach the model write? Dynamic languages: `params[:user]`,
    `$request->all()`, `req.body` directly or through a variable that was assigned it. Typed languages: a bound object
    parameter (not a string, number or DTO/view-model type) passed bare to the save call."""
    lang = sf.language
    rx = _MASS_WHOLE.get(lang)
    if rx is not None:
        if lang == "ruby":
            hay = re.sub(r"(?:\w+:|=>)\s*params\b", "", hay)  # `name: params[:name]` is one field, not the whole hash
        if _MASS_RESTRICTED.search(hay):
            return False
        if rx.search(hay):
            return True
        for v, ev in env.items():
            code = ev.code or ""
            am = re.match(r"\s*(?:(?:const|let|var|final)\s+)?[@\w$]+\s*=(?![=>~])\s*(.*)", code)
            rhs = (am.group(1) if am else code).strip().rstrip(";")
            # the variable was assigned the whole object (`attrs = params[:user]`, `$data = $request->all()`), not one of its fields
            if (not ev.part and _bare_use(v, hay, lang) and rhs and rx.match(rhs) and not _MASS_RESTRICTED.search(code)
                    and not re.match(r"\s*(?:const|let|var)\s*[\{\[]", code)):
                return True
        return False
    if lang == "swift":  # Vapor: `let user = try req.content.decode(User.self)` then `user.save(on: db)`
        for v, ev in env.items():
            dm = re.search(r"\.(?:content|query)\.decode\(\s*([A-Z]\w*)\.self", ev.code or "")
            if dm and _bare_use(v, hay, lang) and not _MASS_DTO.search(dm.group(1)):
                return True
        return False
    if lang in ("java", "kotlin", "csharp"):
        first = hay.split(",")[0].strip(" )\t")
        m = re.fullmatch(r"(?:this\.)?(" + IDENT + r")", first)
        t = env.get(m.group(1)) if m else None
        if t is None or not re.search(r"RequestBody|ModelAttribute|FromBody|FromForm|action parameter|call\.receive", t.origin):
            return False
        if "[Bind(" in (t.code or ""):
            return False
        tm = re.search(r"([\w.]+(?:<[^>()]*>)?)\??\s+" + re.escape(m.group(1)) + r"\b" if m else "", t.code or "")
        if lang == "kotlin" and m and (tm is None or tm.group(1) in ("val", "var")):
            tm = re.search(r"\b" + re.escape(m.group(1)) + r"\s*:\s*([\w.]+(?:<[^>()]*>)?)", t.code or "") \
                or re.search(r"receive<\s*([\w.]+)", t.code or "")
        if tm is None:
            return False
        typ = tm.group(1)
        base = typ.split("<")[0].split(".")[-1]
        return not (_MASS_SCALAR.match(base) or _MASS_DTO.search(base) or not base[:1].isupper())
    return False


def _is_safe_use(sk: LexSink, sf: SourceFile, stmt: str, hay: str, file_text: str | None = None, lineno: int | None = None) -> bool:
    """Context exemptions that prevent obvious false positives."""
    if sk.vuln == "sql_injection":
        # first argument is a pure literal (placeholders) -> parameterised
        h = hay.strip()
        if (re.fullmatch(r"(['\"`])(?:(?!\1).)*\1", h) and "${" not in h and "#{" not in h
                and not (sf.language == "kotlin" and re.search(r"\$[A-Za-z_]", h))
                and not (sf.language == "swift" and "\\(" in h)
                and not (sf.language == "php" and h.startswith('"') and re.search(r"\$[A-Za-z_{]", h))):  # "... $id" interpolates
            return True
        if sf.language == "ruby" and re.match(r"\s*\w+:\s", h):  # hash conditions are parameterised
            return True
    if sk.vuln == "path_traversal" and sf.language in ("java", "kotlin") and hay.strip() \
            and re.search(re.escape(hay.strip()) + r"\s*\)\s*\.\s*(?:name\b|getName\s*\(\s*\))", stmt):
        return True  # `File(x).name` is the last path component: the parent directory is not reachable through it
    if sk.vuln == "sql_injection" and sf.language in ("java", "kotlin", "csharp"):
        # `signature.update(bytes)`, `digest.update(...)`, `mac.update(...)`: a crypto/checksum object, not a JDBC call
        rm = re.search(r"\b(\w+)\s*\.\s*update\s*\(", stmt)
        if rm and re.search(rf"\b(?:Signature|MessageDigest|Mac|Cipher|CRC32|Adler32|Checksum)\s+{re.escape(rm.group(1))}\b", sf.text):
            return True
    if sk.vuln in ("path_traversal", "ssrf") and sf.language == "php" and re.fullmatch(r"\s*['\"]php://(?:input|stdin)['\"]\s*", hay):
        return True  # reading the request body is not a file path chosen by the client
    if sk.vuln == "xxe" and sf.language in ("java", "kotlin", "scala"):
        whole = file_text if file_text is not None else sf.text
        body = _enclosing_method(whole, stmt, lineno)
        # a method that builds its own parser is judged by its own hardening; one that is handed a parser by its caller by the file's
        if _xxe_hardened(body if _XXE_CREATES.search(body) else whole):
            return True
    if sk.desc == "HTML response body" and re.search(r"HttpStatus\.(?:FOUND|SEE_OTHER|MOVED_\w+|TEMPORARY_REDIRECT|PERMANENT_REDIRECT)\b", stmt):
        return True  # a redirect carries no body: the open-redirect sink judges it
    if sk.desc == "SnakeYAML load" and re.search(r"SafeConstructor|new\s+Yaml\s*\(\s*new\s+SafeConstructor|safeLoad", file_text if file_text is not None else sf.text):
        return True
    if sk.desc == "Jackson polymorphic deserialization":
        rm = re.search(r"\b([A-Za-z_]\w*)\s*\.\s*readValue\s*\(", stmt)
        mapper = rm.group(1) if rm else ""
        whole = file_text if file_text is not None else sf.text
        # a mapper created plainly and never given default typing binds JSON to the class it is asked for
        if mapper and re.search(rf"\b{re.escape(mapper)}\s*=\s*new\s+(?:ObjectMapper|JsonMapper)\s*\(\s*\)\s*;", whole) \
                and not re.search(rf"\b{re.escape(mapper)}\s*\.\s*(?:activate|enable)DefaultTyping", whole):
            return True
    if sk.desc.startswith("HTML response body") and re.match(
            r"\s*(?:Map\.(?:of|entry|ofEntries)|List\.of|Set\.of|Collections\.\w+|Arrays\.asList|new\s+(?!String\b|StringBuilder\b|StringBuffer\b)[A-Z]\w*)", hay):
        return True  # an object or collection body is serialised as JSON, not rendered as markup
    if sk.vuln == "open_redirect" and sf.language in ("java", "kotlin", "csharp") and re.match(r'\s*"(?:/(?!/)|[\w.-]+/)', hay):
        return True  # `"/app/picture?id=" + name`: a fixed relative path stays on this site, whatever follows it
    if sk.vuln == "open_redirect" and sf.language == "ruby" and re.search(r"only_path:\s*true", stmt):
        return True
    if sk.vuln == "deserialization" and sf.language in ("javascript", "typescript") \
            and re.match(r"\s*(?:await\s+)?(?:fs(?:\.promises)?\.)?readFile(?:Sync)?\s*\(", hay):
        return True  # `yaml.load(fs.readFileSync(path))` loads file content; a tainted path is the path-traversal sink's concern
    if sk.vuln == "sql_injection" and sf.language == "kotlin":
        if re.search(r"\b(?:md|digest|mac|hasher|messageDigest|crc\w*)\s*\.\s*update\s*\(", stmt):
            return True  # a message digest is fed bytes, not SQL
        if re.search(r"\b\w*(?:Service|Repository|Repo|Dao|DAO|Store|Manager)\s*\.\s*\w+\s*\(\s*[A-Za-z_][\w.]*\s*[,)]", stmt) \
                and not re.search(r"[\"`]", hay.split(",")[0]):
            return True  # `articleService.update(id, dto)`: the application's own method, whose body is the interprocedural pass's concern
    if sk.vuln == "xss" and sf.language == "rust" and re.match(r"\s*let\b", stmt) and "format!" in stmt \
            and not re.search(r"\bHtml\s*\(|Response::with|HttpResponse|text/html", stmt):
        return True  # `let page = format!("<h1>{}", x);` only builds text: the response that sends it is the sink
    if sk.vuln == "nosql_injection" and sf.language in ("javascript", "typescript"):
        # `this.usersService.findOne(id)` calls the application's own service; what that service does with the value is
        # the interprocedural pass's business, not a database call
        if re.search(r"\b\w*Service\s*\.\s*(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|aggregate|"
                     r"countDocuments)\s*\(", stmt):
            return True
        # `Model.findOne({ where: ... })` is Sequelize/TypeORM (operators are symbols, not strings); `arr.find(x => ...)`
        # is an array search
        if re.match(r"\s*\{\s*where\s*:", hay) or re.match(r"\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|\s*function\b", hay):
            return True
    if sk.vuln == "code_injection" and re.search(r"\bvm\.(runIn\w+|Script)\s*\(\s*(['\"`])", stmt):
        # vm with literal code: tainted data in the sandbox is only code when that literal evaluates it
        code = re.search(r"\bvm\.(?:runIn\w+|Script)\s*\(\s*(['\"`])((?:(?!\1).)*)\1", stmt)
        if code is not None and "${" not in code.group(2) and not re.search(r"\b(eval|safeEval|Function|runInThisContext)\s*\(", code.group(2)):
            return True
    if sk.vuln == "xss" and sf.language in ("javascript", "typescript") and "res.send" in stmt:
        # JSON/object responses are not HTML
        if re.search(r"res\.send\(\s*\{|res\.json|\.status\(\d+\)\.json", stmt):
            return True
        if not re.search(r"<\w+|html|innerHTML|\+\s*\w|`[^`]*\$\{", stmt):
            return True
    return False


# ---------------------------------------------------------------- call-chain interprocedural summaries
# A function whose name is defined exactly once (per language) gets a summary: which sinks each of
# its parameters reaches inside its own body. A call that passes a tainted value for such a
# parameter is reported at the callee's sink with the call in the trace. Calls are resolved by name
# only, ambiguous names are left unresolved, and chains longer than one call are not followed.

_FUNC_KEYWORD = re.compile(r"\b(?:fun|func|def|fn|function)\s+(?:\([^)]*\)\s*)?(?:[\w<>?.]+\.)?(\w+)\s*(?:<[^>]*>)?\s*\(")
_RUBY_BARE_DEF = re.compile(r"^\s*def\s+(?:self\.)?(\w+[?!=]?)(?:\s+([^#]*?))?\s*(?:#.*)?$")
_CLIKE_NAME = re.compile(r"(?<![@\w.])(\w+)\s*\(")
_NOT_FUNC_NAMES = frozenset({"if", "for", "while", "switch", "catch", "return", "sizeof", "new", "synchronized",
                             "using", "lock", "foreach", "else", "do", "typeof"})
_SKIP_PARAMS = frozenset({"self", "this", "cls", "_"})
MAX_SUMMARY_LINES = 400
MAX_CALL_DEPTH = 4  # call levels followed (summary rounds); the call site in the caller adds none


@dataclass(frozen=True)
class _SinkReach:
    vuln: str
    path: str
    line: int
    desc: str
    code: str
    hops: tuple[TraceStep, ...] = ()  # steps between the callee's parameter and the sink


@dataclass
class _FuncSummary:
    name: str
    path: str
    line: int
    params: tuple[str, ...]
    reach: dict[str, list[_SinkReach]]


def _matching_paren(text: str, start: int) -> int:
    """Index of the `)` that closes the `(` at `start`, or -1."""
    depth = 0
    for i in range(start, len(text)):
        depth += (text[i] == "(") - (text[i] == ")")
        if depth == 0:
            return i
    return -1


def _split_top(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur))
    return parts


def _param_name(piece: str, language: str) -> str | None:
    p = re.sub(r"\s*=.*$", "", piece.strip(), flags=re.S)
    p = re.sub(r"\[[^\]]*\]", "", p)  # C# attributes, array dimensions
    if not p:
        return None
    if language == "go":
        m = re.match(r"\s*(?:\.\.\.)?([A-Za-z_]\w*)", p)
        return m.group(1) if m else None
    if language == "php":
        m = re.search(r"\$([A-Za-z_]\w*)", p)
        return "$" + m.group(1) if m else None
    if re.search(r"(?<!:):(?!:)", p):  # `name: Type` (Kotlin, Swift, Scala, Rust), not a C++ scope `std::string`
        m = re.search(r"([A-Za-z_]\w*)\s*\??\s*:(?!:)", p)
        return m.group(1) if m else None
    toks = re.findall(r"[A-Za-z_]\w*", p)
    return toks[-1] if toks else None


_METHOD_DEF = re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:(?:public|private|protected|static|async|override|readonly|abstract)\s+)*"
                         r"(?:(?:get|set)\s+)?\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>()]*>)?\s*\(")
_NOT_METHOD = frozenset({"if", "for", "while", "switch", "catch", "return", "function", "else", "do", "with", "new", "typeof", "await",
                         "super", "delete", "void", "throw", "yield", "import", "require"})


def parse_js_method(stmt: str) -> tuple[str, list[str]] | None:
    """A class or object-literal method (`async getAllUsers(@Query('x') x?: string): Promise<T> {`): name and parameters."""
    if not stmt.rstrip().endswith("{"):
        return None
    m = _METHOD_DEF.match(stmt)
    if not m or m.group(1) in _NOT_METHOD:
        return None
    depth, start, end = 0, m.end() - 1, -1
    for i in range(start, len(stmt)):
        if stmt[i] == "(":
            depth += 1
        elif stmt[i] == ")":
            depth -= 1
            if depth == 0:
                end = i
                break
    if end < 0:
        return None
    rest = stmt[end + 1:].strip()
    if rest and not re.match(r"^(?::[^=;]*)?\{$", rest):
        return None  # `foo(bar) && baz {`, a call followed by a block, is not a definition
    names = [_param_name(p, "typescript") for p in _split_top(stmt[start + 1:end])]
    return m.group(1), [n for n in names if n and n not in ("this", "_")]


_JS_ASSIGNED_FN = re.compile(
    r"^\s*(?:(?:export\s+)?(?:const|let|var)\s+|this\.|(?:module\.)?exports\.|[A-Za-z_$][\w$]*\.prototype\.)([A-Za-z_$][\w$]*)"
    r"\s*(?::[^=]+)?=\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?\(")


def _parse_funcdef(stmt: str, language: str) -> tuple[str, list[str]] | None:
    head = re.sub(r"@\w+(?:\([^)]*\))?\s*", "", stmt)
    m = _FUNC_KEYWORD.search(head)
    if m is None and language in ("java", "csharp", "c", "c++"):
        m = next((cm for cm in _CLIKE_NAME.finditer(head) if cm.group(1) not in _NOT_FUNC_NAMES), None)
    if m is None and language == "ruby":
        # `def show` / `def self.find name, opts = {}`: a Ruby method may have no parentheses at all
        rm = _RUBY_BARE_DEF.match(head)
        if rm is None:
            return None
        names = [_param_name(p.split("=")[0].strip(), language) for p in _split_top(rm.group(2) or "")]
        return rm.group(1), [n for n in names if n and n not in _SKIP_PARAMS]
    if m is None and language in ("javascript", "typescript"):
        # `this.getBy = (userId, threshold, cb) => {`, `exports.x = function (a) {`, `const f = async (a, b) => {`
        m = _JS_ASSIGNED_FN.match(head)
        if m is None:
            return parse_js_method(head)
    if m is None:
        return None
    start = m.end() - 1
    depth = 0
    end = -1
    for i in range(start, len(head)):
        if head[i] == "(":
            depth += 1
        elif head[i] == ")":
            depth -= 1
            if depth == 0:
                end = i
                break
    if end < 0:
        return None
    parts = _split_top(head[start + 1:end])
    if language in ("javascript", "typescript") and m.group(1)[:1].isupper() and len(parts) == 1 and parts[0].lstrip().startswith("{"):
        return m.group(1), _destructured_props(parts[0])  # a React component: its props are the parameters
    names = [_param_name(p, language) for p in parts]
    if language == "go":  # `func(_ interface{}, payload string)`: the blank still takes the first argument's place
        names = [f"_{i}" if n == "_" else n for i, n in enumerate(names)]
    return m.group(1), [n for n in names if n and n not in _SKIP_PARAMS]


_RETURN = re.compile(r"^\s*return\s+(.+?);?\s*$")


_SCALA_VALUE_RETURN = re.compile(r"\)\s*:\s*(?:Option\[(?:String|List\[String\]|Seq\[String\]|Array\[String\])\]|String|List\[String\]|Seq\[String\]|Array\[String\])\s*=")


def _source_helpers(files: list[SourceFile]) -> dict[str, set[str]]:
    """Functions that hand request data back to their caller (`func getInput(r) string { return r.URL.Query().Get("x") }`):
    a call to one is itself a source. Only names defined once in a language count, so `get` or `value` never qualify
    through a different definition; a return that passes through a sanitiser for every class does not count."""
    comment_re = re.compile(r"^\s*(//|#|\*|/\*)")
    defs: dict[tuple[str, str], list[tuple[LangSpec, list[tuple[int, str]], str]]] = {}
    for sf in files:
        spec = _spec_for(sf)
        if spec is None or sf.language == "objective-c":
            continue
        stmts = [(ln, st) for ln, st in _statements(sf.text.splitlines())
                 if st.strip() and not comment_re.match(st.strip())]
        heads = [k for k, (_, st) in enumerate(stmts) if spec.func_start.search(st) and not CONTROL.match(st)]
        for n, k in enumerate(heads):
            parsed = _parse_funcdef(stmts[k][1], sf.language)
            if parsed is None or len(parsed[0]) < 4:
                continue
            end = heads[n + 1] if n + 1 < len(heads) else len(stmts)
            if end - k <= 60:
                defs.setdefault((sf.language, parsed[0]), []).append((spec, stmts[k + 1:end], stmts[k][1]))
    found: dict[str, set[str]] = {}
    for _ in range(3):  # a helper that returns another helper's result is found on the next round
        grew = False
        for (lang, name), ds in defs.items():
            if len(ds) != 1 or name in found.get(lang, set()):
                continue
            spec, body, head = ds[0]
            sources = spec.sources
            if found.get(lang):
                sources = re.compile(sources.pattern + "|" + _helper_rx(found[lang]).pattern)
            assigned = {m.group(1) for _, st in body if (m := re.match(rf"\s*(?:(?:var|const|let|val)\s+)?({IDENT})(?:\s*:\s*[\w<>\[\]|?. ]+?)?\s*:?=(?!=)\s*(.+)", st))
                        and sources.search(m.group(2))}
            if lang == "scala" and _SCALA_VALUE_RETURN.search(head) and any(sources.search(st) for _, st in body) \
                    and not any(re.match(r"\s*(?:Ok|BadRequest|Redirect|Action)\b", st) for _, st in body):
                found.setdefault(lang, set()).add(name)  # the last expression is the value: a helper that reads the request
                grew = True
                continue
            for _, st in body:
                rm = _RETURN.match(st)
                if rm is None:
                    continue
                expr = rm.group(1)
                if (sources.search(expr) or (re.fullmatch(IDENT, expr.strip()) and expr.strip() in assigned)) \
                        and _sanitizer_classes(expr, spec) != _NUM:
                    found.setdefault(lang, set()).add(name)
                    grew = True
                    break
        if not grew:
            break
    return found


def _helper_rx(names: set[str]) -> re.Pattern[str]:
    return re.compile(r"\b(?:" + "|".join(re.escape(n) for n in sorted(names)) + r")\s*\(")


_GO_LITERAL = re.compile(r"^(?!\s*func\b)(?!\s*(?:return|[A-Za-z_]\w*\s*:)\s*func\b)(.*?)\bfunc\s*\(([^()]*)\)", re.S)
_GO_HANDLER_PARAM = re.compile(r"\*?\bhttp\.(?:Request|ResponseWriter)\b|\*\s*\w+\.(?:Context|Ctx|Request)\b|\bgin\.Context\b|\becho\.Context\b|\bfasthttp\.")
_GO_STRINGY_PARAM = re.compile(r"\b([A-Za-z_]\w*)\s+(?:\[\])?(?:string|byte|any|interface\{\})\b|\b([A-Za-z_]\w*)\s+\.\.\.string\b")
_GO_CLOSURE = re.compile(r"^\s*(?:(return)\s+|([A-Za-z_]\w*)\s*:\s*)func\s*\(")


def _go_closure_def(stmt: str, enclosing: str, lineno: int) -> tuple[str, list[str]] | None:
    """A Go closure that is returned (`return func(safety Safety, payload string, ...) (...) {`) or stored in a field
    (`VulnerableFnWrapper: func(_ interface{}, payload string) (...) {`) gets a summary of its own, named
    `<function or field>#<line>`, so a dispatcher that calls the field can reach what the closure does."""
    m = _GO_CLOSURE.match(stmt)
    if m is None:
        return None
    base = enclosing if m.group(1) else m.group(2)
    if not base:
        return None
    parsed = _parse_funcdef(re.sub(r"\bfunc\s*\(", "func __closure(", stmt, count=1), "go")
    return (f"{base}#{lineno}", parsed[1]) if parsed else None


def _build_summaries(files: list[SourceFile], checkpoint: Callable[[], None] = lambda: None
                     ) -> dict[tuple[str, ...], _FuncSummary]:
    comment_re = re.compile(r"^\s*(//|#|\*|/\*)")
    defs: dict[tuple[str, str], list[tuple[SourceFile, LangSpec, list[str], int, int, list[str]]]] = {}
    for sf in files:
        spec = _spec_for(sf)
        if spec is None or sf.language == "objective-c":  # selector syntax has no positional parameter list
            continue
        lines = sf.text.splitlines()
        starts = [(ln, st) for ln, st in _statements(lines)
                  if st.strip() and not comment_re.match(st.strip())
                  and spec.func_start.search(st) and (not CONTROL.match(st) or (sf.language == "go" and _GO_CLOSURE.match(st) is not None))
                  and not (sf.language in ("javascript", "typescript") and (_LOCAL_CLOSURE.match(st) or _is_callback(st)))]  # stays inside its parent
        cur_named = ""
        for k, (lineno, stmt) in enumerate(starts):
            parsed = _parse_funcdef(stmt, sf.language)
            if parsed is None and sf.language == "go":
                parsed = _go_closure_def(stmt, cur_named, lineno)
            elif parsed is not None:
                cur_named = parsed[0]
            if parsed is None:
                continue
            name, params = parsed
            end = starts[k + 1][0] - 1 if k + 1 < len(starts) else len(lines)
            if params and end - lineno <= MAX_SUMMARY_LINES:
                defs.setdefault((sf.language, name), []).append((sf, spec, lines, lineno, end, params))
    # A name defined once is resolved everywhere. A name defined more than once is resolved only inside a file that
    # defines it exactly once (a file-local helper such as `verify`), under the key (language, name, path).
    unique: dict[tuple[str, ...], tuple[SourceFile, LangSpec, list[str], int, int, list[str]]] = {}
    for dkey, v in defs.items():
        if len(v) == 1:
            unique[dkey] = v[0]
            continue
        per_file: dict[str, list[tuple[SourceFile, LangSpec, list[str], int, int, list[str]]]] = {}
        for d in v:
            per_file.setdefault(d[0].path, []).append(d)
        for path, ds in per_file.items():
            if len(ds) == 1:
                unique[(*dkey, path)] = ds[0]
                continue
            by_arity: dict[int, list[tuple[SourceFile, LangSpec, list[str], int, int, list[str]]]] = {}
            for d in ds:  # overloads: each parameter count that is defined once is addressable by it
                by_arity.setdefault(len(d[5]), []).append(d)
            for arity, group in by_arity.items():
                if len(group) == 1:
                    unique[(*dkey, path, str(arity))] = group[0]
    out: dict[tuple[str, ...], _FuncSummary] = {}
    # Round 1 sees only sinks inside each body; every further round also resolves calls with the
    # previous round's summaries, so a chain of N calls needs N rounds. Stop when nothing changes.
    texts = {sf.path: sf.text for sf in files}
    # A function's summary depends on the summaries of the names its body mentions. From the second round on, only a
    # function that mentions a name whose summary changed in the previous round is analysed again; the others keep
    # their result. (Go resolves calls through variables, maps and fields as well, so Go is always analysed again.)
    words = {ukey: frozenset(re.findall(r"[A-Za-z_$][\w$]*", "\n".join(u[2][u[3] - 1:u[4]]))) for ukey, u in unique.items()}
    changed: set[str] | None = None
    for _round in range(MAX_CALL_DEPTH):
        inter = _Inter(out, texts) if out else None
        nxt: dict[tuple[str, ...], _FuncSummary] = {}
        for ukey, (sf, spec, lines, lineno, end, params) in unique.items():
            language, name = ukey[0], ukey[1]
            checkpoint()
            if changed is not None and language != "go" and not (words[ukey] & changed):
                if ukey in out:
                    nxt[ukey] = out[ukey]
                continue
            body = "\n".join([""] * (lineno - 1) + lines[lineno - 1:end])
            synth = SourceFile(sf.path, language, body, len(body))
            reach: dict[str, dict[tuple[str, str, int], _SinkReach]] = {}
            for f in _analyze_file(synth, spec, seed_params=tuple(params), inter=inter, file_text=sf.text, pad=lineno - 1):
                pm = re.match(r"untrusted input: parameter '([^']+)'", f.trace[0].description)
                if pm is None or pm.group(1) not in params:
                    continue
                sink = f.trace[-1]
                key = (str(f.extra["vuln_class"]), f.path, f.line)
                for pname in dict.fromkeys([pm.group(1), *[x for x in str(f.extra.get("params", "")).split(",") if x in params]]):
                    reach.setdefault(pname, {}).setdefault(key, _SinkReach(
                        key[0], f.path, f.line, sink.description.split(" receives")[0], f.code, tuple(f.trace[1:-1])))
            if reach:
                nxt[ukey] = _FuncSummary(
                    name, sf.path, lineno, tuple(params), {p: list(v.values()) for p, v in reach.items()})
        unchanged = (
            {k: sum(len(v) for v in x.reach.values()) for k, x in nxt.items()}
            == {k: sum(len(v) for v in x.reach.values()) for k, x in out.items()}
        )
        changed = {k[1] for k in {*nxt, *out} if nxt.get(k) != out.get(k)}
        out = nxt
        if unchanged:
            break
    return out


_GO_FUNC_ALIAS = re.compile(r"(?m)^\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*([A-Za-z_]\w*)\s*$")
_GO_MAP_LITERAL = re.compile(r"(?:^|\n)\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*map\[[^\]]+\][\w.*\[\]()]*(?:func\([^)]*\)[^{\n]*)?\{")
_GO_MAP_ENTRY = re.compile(r'(?:"[^"]*"|\w+)\s*:\s*(?:&?\w+\{\}\s*\.\s*)?([A-Za-z_]\w*)\s*[,}\n]')
_GO_SLICE_LITERAL = re.compile(r"(?:^|\n)\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*\[\d*\][\w.*\[\]()]*(?:func\([^)]*\)[^{\n]*)?\{")
_GO_SLICE_ENTRY = re.compile(r"(?:^|[,{\n])\s*(?:&?\w+\{\}\s*\.\s*)?([A-Za-z_]\w*)\s*(?=[,}\n])")
_GO_RANGE = re.compile(r"\bfor\s+(?:[A-Za-z_]\w*\s*,\s*)?([A-Za-z_]\w*)\s*:=\s*range\s+([A-Za-z_]\w*)\s*\{")
_GO_INTERFACE = re.compile(r"\binterface\s*\{([^{}]*)\}")
_GO_MAP_CALL = re.compile(r"(?<![\w$.])([A-Za-z_]\w*)\s*\[[^\]]*\]\s*\(")
_GO_FIELD_CALL = re.compile(r"[\w\])]\s*\.\s*([A-Za-z_]\w*)\s*\(")
_GO_FIELD_ASSIGN = re.compile(r"\.\s*([A-Za-z_]\w*)\s*(?:,\s*[\w.]+\s*)?:?=\s*(?:[\w.]*\.)?([A-Za-z_]\w*)\s*\(")
_GO_FIELD_FUNC = re.compile(r"(?m)(?:^|[{,])\s*([A-Za-z_]\w*)\s*:\s*(?:&?[A-Za-z_]\w*\{\}\s*\.\s*)?([A-Za-z_]\w*)\s*(?=[,}\n])")


class _Inter:
    def __init__(self, summaries: dict[tuple[str, ...], _FuncSummary], texts: dict[str, str] | None = None) -> None:
        self.summaries = summaries
        self._texts = texts or {}
        self._supers_cache: dict[str, frozenset[str]] = {}
        self._visible_cache: dict[tuple[str, str], bool] = {}
        # (language, name, file stem) -> [(parameter count or None, summary)], for calls through a typed receiver
        self._by_type: dict[tuple[str, str, str], list[tuple[int | None, _FuncSummary]]] = {}
        for key, summ in summaries.items():
            if len(key) >= 3:
                stem = key[2].rsplit("/", 1)[-1].rsplit(".", 1)[0]
                self._by_type.setdefault((key[0], key[1], stem), []).append((int(key[3]) if len(key) == 4 else None, summ))
        self._go_fields: dict[str, list[_FuncSummary]] | None = None
        self._go_values: dict[str, list[_FuncSummary]] | None = None
        self._go_iface: frozenset[str] | None = None
        self._go_callers_idx: dict[str, tuple[list[str], dict[str, list[list[str]]]]] | None = None

    def _go_function_values(self) -> dict[str, list[_FuncSummary]]:
        """Go functions held in variables or maps: `h := execHandler` (then `h(in)`) and
        `var handlers = map[string]Handler{"exec": execHandler}` (then `handlers[name](in)`), keyed by the variable."""
        if self._go_values is not None:
            return self._go_values
        out: dict[str, list[_FuncSummary]] = {}
        for path, text in ((p, t) for p, t in self._texts.items() if p.endswith(".go")):
            def lookup(fn: str, _path: str = path) -> _FuncSummary | None:
                return self.summaries.get(("go", fn)) or self.summaries.get(("go", fn, _path))
            for am in _GO_FUNC_ALIAS.finditer(text):
                found = lookup(am.group(2))
                if found is not None and found not in out.setdefault(am.group(1), []):
                    out[am.group(1)].append(found)
            for mm in _GO_MAP_LITERAL.finditer(text):
                depth, end = 0, len(text)
                for i in range(mm.end() - 1, len(text)):
                    depth += (text[i] == "{") - (text[i] == "}")
                    if depth == 0:
                        end = i
                        break
                for em in _GO_MAP_ENTRY.finditer(text[mm.end():end + 1]):
                    found = lookup(em.group(1))
                    if found is not None and found not in out.setdefault(mm.group(1), []):
                        out[mm.group(1)].append(found)
            for sm in _GO_SLICE_LITERAL.finditer(text):
                depth, end = 0, len(text)
                for i in range(sm.end() - 1, len(text)):
                    depth += (text[i] == "{") - (text[i] == "}")
                    if depth == 0:
                        end = i
                        break
                for em in _GO_SLICE_ENTRY.finditer(text[sm.end():end + 1]):
                    found = lookup(em.group(1))
                    if found is not None and found not in out.setdefault(sm.group(1), []):
                        out[sm.group(1)].append(found)
            for rm in _GO_RANGE.finditer(text):  # `for _, h := range handlers { h(in) }`: the loop variable is one of them
                for found in out.get(rm.group(2), []):
                    if found not in out.setdefault(rm.group(1), []):
                        out[rm.group(1)].append(found)
        self._go_values = out
        return out

    def _go_interface_methods(self) -> frozenset[str]:
        """Method names declared by some Go interface of the project."""
        if self._go_iface is None:
            names: set[str] = set()
            for p, t in self._texts.items():
                if p.endswith(".go"):
                    for im in _GO_INTERFACE.finditer(t):
                        names.update(re.findall(r"(?m)^\s*([A-Za-z_]\w*)\s*\(", im.group(1)))
            self._go_iface = frozenset(names)
        return self._go_iface

    def _go_handler_fields(self) -> dict[str, list[_FuncSummary]]:
        """Go: functions stored in a struct field or map (`{Name: "exec", Handler: execHandler}`) and called through
        that field elsewhere (`s.Handler(mode, in, p)`), the way a generic dispatcher runs them. Field name -> the
        summaries of the functions registered under it, kept only for fields that are called somewhere."""
        if self._go_fields is not None:
            return self._go_fields
        go_texts = {p: t for p, t in self._texts.items() if p.endswith(".go")}
        called = {m.group(1) for t in go_texts.values() for m in _GO_FIELD_CALL.finditer(t)}
        out: dict[str, list[_FuncSummary]] = {}
        closures: dict[str, list[_FuncSummary]] = {}
        for key, summ in self.summaries.items():
            if key[0] == "go" and "#" in key[1]:
                closures.setdefault(key[1].split("#")[0], []).append(summ)
        for base, summs in closures.items():
            for summ in summs:
                head = (go_texts.get(summ.path, "").splitlines() or [""])[max(summ.line - 1, 0):summ.line]
                if base in called and head and re.match(rf"\s*{re.escape(base)}\s*:\s*func\b", head[0]):
                    out.setdefault(base, []).append(summ)  # an inline closure in a table
        if closures:
            for text in go_texts.values():
                for am in _GO_FIELD_ASSIGN.finditer(text):
                    if am.group(1) in called and am.group(2) in closures:
                        for summ in closures[am.group(2)]:
                            if summ not in out.setdefault(am.group(1), []):
                                out[am.group(1)].append(summ)  # `s.Handler, err = GenericHandler(s)`: the closure it returns
        for path, text in go_texts.items():
            for m in _GO_FIELD_FUNC.finditer(text):
                field, fn = m.group(1), m.group(2)
                if field not in called:
                    continue
                found = self.summaries.get(("go", fn)) or self.summaries.get(("go", fn, path))
                if found is not None and found not in out.setdefault(field, []):
                    out[field].append(found)
        self._go_fields = out
        return out

    def _visible(self, sf: SourceFile, summ: _FuncSummary) -> bool:
        """A callee in another file is only resolved when it is plausibly the one being called:
        same directory, or the caller's file imports/includes a module of that name. Without this,
        a global such as `fetch(...)` resolves to any unrelated project's `function fetch(url)`."""
        if summ.path == sf.path:
            return True
        key = (sf.path, summ.path)
        if key not in self._visible_cache:
            stem = summ.path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
            same_dir = summ.path.rsplit("/", 1)[0:-1] == sf.path.rsplit("/", 1)[0:-1]
            imported = bool(stem) and re.search(
                rf"(?:import|require|include|using|use|from|load)\b[^\n]*\b{re.escape(stem)}\b", sf.text) is not None
            self._visible_cache[key] = same_dir or imported
        return self._visible_cache[key]

    @staticmethod
    def _receiver_type(sf: SourceFile, before: str) -> str:
        """Class name of the receiver in `recv.name(` (Java/C#/Kotlin): `super` is the parent class, `this` the class
        itself, anything else the declared type of that field or variable."""
        rm = re.search(r"([A-Za-z_]\w*)\s*\.\s*$", before)
        if rm is None:
            return ""
        recv = rm.group(1)
        if recv == "super":
            pm = re.search(r"\bclass\s+\w+(?:<[^>]*>)?\s+extends\s+([A-Z]\w*)", sf.text)
            return pm.group(1) if pm else ""
        if recv == "this":
            return sf.path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        tm = re.search(rf"\b([A-Z]\w*)(?:<[^>]*>)?\s+{re.escape(recv)}\b\s*[;=,)]", sf.text)
        return tm.group(1) if tm else ""

    def _supers(self, path: str) -> frozenset[str]:
        """Names a file's classes extend or implement (`class A : IRepo, Base`, `implements X`)."""
        if path not in self._supers_cache:
            text = self._texts.get(path, "")
            names: set[str] = set()
            for m in re.finditer(r"\b(?:class|struct|record)\s+\w+(?:<[^<>]*>)?\s*(?::|\bextends\b|\bimplements\b)\s*([^{;]+)", text):
                names.update(re.findall(r"[A-Za-z_]\w*", re.sub(r"<[^<>]*>", "", m.group(1))))
            self._supers_cache[path] = frozenset(names)
        return self._supers_cache[path]

    def _implementations(self, sf: SourceFile, before: str, name: str, nargs: int) -> list[_FuncSummary]:
        """A call through a receiver declared as an interface or base class defined in several files: every
        implementing file's summary of that method (`IDbProvider du; du.Login(x)` -> MySqlDbProvider.Login, ...)."""
        typ = self._receiver_type(sf, before)
        if not typ:
            return []
        out: list[_FuncSummary] = []
        for key, summ in self.summaries.items():
            if key[:2] != (sf.language, name) or len(key) < 3:
                continue
            if len(key) == 4 and int(key[3]) != nargs:
                continue
            if typ in self._supers(summ.path):
                out.append(summ)
        return out

    def _resolve(self, sf: SourceFile, before: str, name: str, nargs: int) -> _FuncSummary | None:
        lang = sf.language
        if lang in ("java", "csharp", "kotlin") and not self.summaries.get((lang, name)):
            # `HttpClientUtils.fetch(url)` / `repo.find(x)`: the receiver names the class, which beats a same-named method
            # in the calling file (a handler `fetch` that calls the helper `fetch` is not calling itself)
            rm = re.search(r"([A-Za-z_]\w*)\s*\.\s*$", before)
            if rm is not None and rm.group(1) != "this":
                typ = rm.group(1) if rm.group(1)[:1].isupper() and (lang, name, rm.group(1)) in self._by_type else self._receiver_type(sf, before)
                cands = self._by_type.get((lang, name, typ), []) if typ else []
                typed = [c for _, c in cands if _ == nargs] or [c for _, c in cands if _ is None]
                if len(typed) == 1:
                    return typed[0] if self._visible(sf, typed[0]) else None
        lang = sf.language
        summ = self.summaries.get((lang, name)) or self.summaries.get((lang, name, sf.path)) \
            or self.summaries.get((lang, name, sf.path, str(nargs)))
        if summ is not None:
            return summ if self._visible(sf, summ) else None
        if lang in ("java", "csharp", "kotlin"):
            typ = self._receiver_type(sf, before)
            cands = self._by_type.get((lang, name, typ), []) if typ else []
            exact = [c for _, c in cands if _ == nargs] or [c for _, c in cands if _ is None]
            if len(exact) == 1:
                return exact[0]
        if lang in ("javascript", "typescript"):
            return self._by_injected_service(sf, before, name, nargs)
        return None

    def _by_injected_service(self, sf: SourceFile, before: str, name: str, nargs: int) -> _FuncSummary | None:
        """`this.productsService.searchByName(x)` when several classes define `searchByName`: the receiver names the
        class (by its field or its declared type), and the class lives in `products.service.ts`."""
        rm = re.search(r"([A-Za-z_$][\w$]*)\s*\.\s*$", before)
        if rm is None:
            return None
        recv = rm.group(1)
        wanted = {recv.lower()}
        tm = re.search(rf"\b{re.escape(recv)}\s*[?!]?\s*:\s*([A-Z][\w$]*)", sf.text)
        if tm:
            wanted.add(tm.group(1).lower())
        found = []
        for key, summ in self.summaries.items():
            if key[:2] != (sf.language, name) or len(key) < 3:
                continue
            if len(key) == 4 and int(key[3]) != nargs:
                continue
            stem = re.sub(r"[.\-_]", "", summ.path.rsplit("/", 1)[-1].rsplit(".", 1)[0]).lower()
            if stem in wanted:
                found.append(summ)
        return found[0] if len(found) == 1 else None

    def component_findings(self, sf: SourceFile, spec: LangSpec, lineno: int, stmt: str,
                           env: dict[str, _Var], raw: str) -> list[EngineFinding]:
        """`<Contact mapTitle={mapTitle} />`: a tainted attribute is a tainted argument of the component function, and a
        component whose prop reaches a DOM sink is that sink for every caller."""
        out: list[EngineFinding] = []
        for comp, attrs in _jsx_elements(stmt):
            summ = self._resolve(sf, "", comp, 1)
            if summ is None or not attrs:
                continue
            for attr, expr in attrs.items():
                t = _taint_in(expr, spec, env)
                if t is None:
                    continue
                for pname in summ.params:
                    for r in summ.reach.get(pname, ()):
                        if pname not in (attr, "props") or (pname == "props" and not re.search(rf"\b{re.escape(attr)}\b", r.code)):
                            continue
                        if r.vuln not in t.sanitized:
                            out.append(_finding_inter(sf, summ, attr, r, t, lineno, raw))
        return out

    def _go_callers(self) -> dict[str, tuple[list[str], dict[str, list[list[str]]]]]:
        """Go functions (defined once) that call one of their own parameters: name -> (parameters, {parameter: the argument
        lists it is called with}). `func apply(h Handler, in string) { return h(in) }` gives ({h, in}, {h: [[in]]})."""
        if self._go_callers_idx is not None:
            return self._go_callers_idx
        seen: dict[str, int] = {}
        found: dict[str, tuple[list[str], dict[str, list[list[str]]]]] = {}
        head_rx = re.compile(r"(?m)^func\s+([A-Za-z_]\w*)\s*\(")
        for text in (x for p, x in self._texts.items() if p.endswith(".go")):
            heads = list(head_rx.finditer(text))
            for k, hm in enumerate(heads):
                seen[hm.group(1)] = seen.get(hm.group(1), 0) + 1
                close = _matching_paren(text, hm.end() - 1)
                if close < 0:
                    continue
                params = [n for n in (_param_name(p, "go") for p in _split_top(text[hm.end():close])) if n]
                body = text[close:heads[k + 1].start() if k + 1 < len(heads) else len(text)]
                calls: dict[str, list[list[str]]] = {}
                for pn in params:
                    for cm in re.finditer(rf"(?<![\w.]){re.escape(pn)}\s*\(", body):
                        calls.setdefault(pn, []).append([a.strip() for a in _split_top(_first_arg(body, cm.end() - 1)[1])])
                if calls:
                    found[hm.group(1)] = (params, calls)
        self._go_callers_idx = {n: v for n, v in found.items() if seen.get(n) == 1}
        return self._go_callers_idx

    def _go_callback_findings(self, sf: SourceFile, spec: LangSpec, lineno: int, raw: str, name: str,
                              args: list[str], env: dict[str, _Var]) -> list[EngineFinding]:
        """`apply(runShell, in)` where `func apply(h Handler, in string) { h(in) }`: the callee calls its function-typed
        parameter with some of its own parameters, so the tainted argument reaches what the passed function does with it."""
        info = self._go_callers().get(name)
        if info is None:
            return []
        params, calls = info
        out: list[EngineFinding] = []
        for j, arg in enumerate(args):
            fn = re.fullmatch(r"\s*(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*", arg)
            if fn is None or j >= len(params) or params[j] not in calls:
                continue
            passed = self.summaries.get(("go", fn.group(1))) or self.summaries.get(("go", fn.group(1), sf.path))
            if passed is None:
                continue
            for inner in calls[params[j]]:
                for k, ia in enumerate(inner):
                    if ia not in params or k >= len(passed.params) or params.index(ia) >= len(args):
                        continue
                    t = _taint_in(args[params.index(ia)], spec, env)
                    if t is None:
                        continue
                    out.extend(_finding_inter(sf, passed, passed.params[k], r, t, lineno, raw)
                               for r in passed.reach.get(passed.params[k], ()) if r.vuln not in t.sanitized)
        return out

    def call_findings(self, sf: SourceFile, spec: LangSpec, lineno: int, stmt: str,
                      env: dict[str, _Var], raw: str) -> list[EngineFinding]:
        out: list[EngineFinding] = []
        for mm in (_GO_MAP_CALL.finditer(stmt) if sf.language == "go" else ()):
            _, margs = _first_arg(stmt, mm.end() - 1)
            for summ in self._go_function_values().get(mm.group(1), []):
                for i, arg in enumerate(_split_top(margs)):
                    if i >= len(summ.params):
                        break
                    t = _taint_in(arg, spec, env)
                    if t is not None:
                        out.extend(_finding_inter(sf, summ, summ.params[i], r, t, lineno, raw)
                                   for r in summ.reach.get(summ.params[i], ()) if r.vuln not in t.sanitized)
        for m in re.finditer(r"(?<![@\w$])([A-Za-z_]\w*)\s*\(", stmt):
            _, allargs = _first_arg(stmt, m.end() - 1)
            args = _split_top(allargs)
            one = self._resolve(sf, stmt[:m.start()], m.group(1), len(args))
            targets = [one] if one is not None else (
                self._implementations(sf, stmt[:m.start()], m.group(1), len(args)) if sf.language in ("java", "csharp", "kotlin") else [])
            if sf.language == "go" and one is None:
                if re.search(r"[\w\])]\s*\.\s*$", stmt[:m.start()]):
                    targets = targets + self._go_handler_fields().get(m.group(1), [])
                    if m.group(1) in self._go_interface_methods():  # `r.Run(in)` on an interface: every implementation
                        targets = targets + [x for k, x in self.summaries.items() if k[0] == "go" and k[1] == m.group(1)
                                             and len(x.params) == len(args) and x not in targets]
                else:
                    targets = targets + self._go_function_values().get(m.group(1), [])
            if sf.language == "go" and args:
                out.extend(self._go_callback_findings(sf, spec, lineno, raw, m.group(1), args, env))
            for summ in targets:
                for i, arg in enumerate(args):
                    named = re.match(r"\s*([A-Za-z_]\w*)\s*[:=](?![=:])", arg)
                    if named and named.group(1) in summ.params:
                        pname, expr = named.group(1), arg[named.end():]
                    elif i < len(summ.params):
                        pname, expr = summ.params[i], arg
                    else:
                        continue
                    t = _taint_in(expr, spec, env)
                    if t is None:
                        continue
                    for r in summ.reach.get(pname, ()):
                        if r.vuln not in t.sanitized:
                            out.append(_finding_inter(sf, summ, pname, r, t, lineno, raw))
        return out


_CLI_ORIGIN = re.compile(r"\bargv\b|\bARGV\b|\bos\.Args\b|\benv::args\b|\bCommandLine\.arguments\b|\bNSProcessInfo\b|"
                         r"\bProcessInfo\b|\bprocess\.env\b|\bfs::read_to_string\b")
_CLI_NOTE = (" The value comes from the command line, the process environment or a file, which the operator controls: this is only "
             "exploitable where an attacker can influence how the program is invoked (setuid tools, wrapper scripts, "
             "CI jobs), so it is reported as low severity.")


_STORED_NOTE = (" The value was stored from request data earlier and is read back here (second-order flow, matched by field "
                "name); it is exploitable only if the write path does not validate it.")


def _source_kind(origin: str) -> str:
    if origin.startswith("stored field"):
        return "stored"
    return "cli" if _CLI_ORIGIN.search(origin) else "http"


# The class texts in taint_python.VULN_CLASSES are written for Python. Lexical findings in other languages get the JS/TS
# wording below or, for the classes whose text names a Python API, language-neutral wording and no example.
_JS_FIX: dict[str, tuple[str, str]] = {
    "sql_injection": ("Use parameterised queries / bound parameters; never build SQL text from request data.",
                      "db.query('SELECT * FROM users WHERE id = ?', [userId])"),
    "command_injection": ("Avoid shells; use execFile/spawn with an argument array (no shell: true) and validate arguments against an allow-list.",
                          "execFile('ping', ['-c', '1', host])"),
    "code_injection": ("Never eval, Function or vm request data; parse it with JSON.parse or a purpose-built parser.",
                       "const value = JSON.parse(raw)"),
    "path_traversal": ("Resolve the path and verify it stays inside the base directory; use path.basename for file names.",
                       "const p = path.resolve(BASE, path.basename(name)); if (!p.startsWith(BASE + path.sep)) throw new Error('bad path')"),
    "ssrf": ("Allow-list destination hosts, resolve and block private/link-local ranges, disable redirects.",
             "if (!ALLOWED_HOSTS.includes(new URL(url).hostname)) return res.sendStatus(400)"),
    "xss": ("HTML-escape untrusted data (or use auto-escaping templates) before it reaches an HTML response.",
            "res.send(escapeHtml(name))"),
    "ssti": ("Render fixed template files and pass user data only as template variables.", "res.render('page', { name })"),
    "deserialization": ("Use a data-only format (JSON) instead of deserialising untrusted input into objects.",
                        "const data = JSON.parse(payload)"),
    "open_redirect": ("Redirect only to relative paths or validated allow-listed hosts.",
                      "if (!isAllowedHost(next)) next = '/'"),
    "mass_assignment": ("Pick the fields you accept (`const { name, email } = req.body`) instead of passing req.body to the model.",
                        "User.create({ name, email })"),
    "nosql_injection": ("Validate input types (strings only) and build the filter from explicit fields.",
                        "collection.findOne({ user: String(user) })"),
}
_NEUTRAL_FIX: dict[str, str] = {
    "command_injection": "Avoid shells; pass an argument list to the process API and validate arguments against an allow-list.",
    "code_injection": "Never evaluate request data as code; parse it with a purpose-built parser.",
    "path_traversal": "Normalise the file name and verify the resolved path stays inside the base directory.",
    "deserialization": "Use a data-only format (JSON) instead of deserialising untrusted input into objects.",
    "mass_assignment": "Copy an explicit list of fields from the request (strong parameters, a DTO/view model, an `only()` of safe "
                       "fields) instead of binding the whole body into a model.",
    "ldap_injection": "Escape filter values with the platform's LDAP filter-escaping function.",
}


def _fix_text(vuln: str, language: str) -> tuple[str, str]:
    spec = VULN_CLASSES[vuln]
    if language in ("javascript", "typescript"):
        return _JS_FIX.get(vuln, (str(spec["fix"]), ""))
    return _NEUTRAL_FIX.get(vuln, str(spec["fix"])), ""


def _severity(spec: dict[str, object], kind: str) -> str:
    if kind == "cli":
        return "low"
    return str(spec["severity"]) if str(spec["severity"]) != "high" else "medium"


def _finding_inter(sf: SourceFile, summ: _FuncSummary, pname: str, r: _SinkReach, t: _Var, lineno: int,
                   raw: str) -> EngineFinding:
    spec = VULN_CLASSES[r.vuln]
    steps = [TraceStep(sf.path, t.line or lineno, "source", f"untrusted input: {t.origin}", t.code[:200])]
    if t.line and t.line != lineno:
        steps.append(TraceStep(sf.path, lineno, "propagation", "value flows through local variables in this function"))
    steps.append(TraceStep(sf.path, lineno, "call", f"tainted value is passed to {summ.name}() as parameter '{pname}'",
                           raw[:200]))
    steps.extend(r.hops)
    steps.append(TraceStep(r.path, r.line, "sink", f"{r.desc} receives the tainted parameter '{pname}'", r.code[:200]))
    return EngineFinding(
        rule_id=str(spec["rule"]).replace("-PY-", "-LX-"), engine="injection", title=str(spec["title"]),
        message=(f"{spec['title']}: {t.origin} is passed to {summ.name}() and its parameter '{pname}' reaches {r.desc} "
                 "(lexical, call-chain interprocedural analysis)."),
        severity=_severity(spec, _source_kind(t.origin)),
        confidence="potential", path=r.path, line=r.line, cwe=list(spec["cwe"]),
        owasp=list(spec["owasp"]), category=str(spec["category"]), code=r.code[:200], trace=steps,
        remediation=_fix_text(r.vuln, sf.language)[0], secure_example=_fix_text(r.vuln, sf.language)[1], impact=str(spec["impact"]),
        explanation=(f"{t.origin} is read at {sf.path}:{t.line or lineno} and passed to {summ.name}() at line {lineno}; "
                     f"inside {summ.name}() ({summ.path}:{summ.line}) parameter '{pname}' reaches {r.desc} at line "
                     f"{r.line} with no sanitiser for {r.vuln.replace('_', ' ')} recognised on either side. Calls are "
                     f"resolved by name (unique definitions only) and at most {MAX_CALL_DEPTH} call levels are followed: "
                     "treat as a lead to verify." + (_CLI_NOTE if _source_kind(t.origin) == "cli" else "")),
        extra={"vuln_class": r.vuln, "source_kind": _source_kind(t.origin), "interprocedural": "true", "analysis": "lexical",
               "function": summ.name},
        anchor=f"{r.vuln}|inter|{summ.name}|{pname}|{r.code.strip()[:120]}",
    )


def _finding(sf: SourceFile, sk: LexSink, t: _Var, lineno: int, code: str) -> EngineFinding:
    spec = VULN_CLASSES[sk.vuln]
    steps = [TraceStep(sf.path, t.line or lineno, "source", f"untrusted input: {t.origin}", t.code[:200])]
    if t.line and t.line != lineno:
        steps.append(TraceStep(sf.path, lineno, "propagation", "value flows through local variables in this function"))
    steps.append(TraceStep(sf.path, lineno, "sink", f"{sk.desc} receives the tainted value", code[:200]))
    return EngineFinding(
        rule_id=str(spec["rule"]).replace("-PY-", "-LX-"), engine="injection", title=str(spec["title"]),
        message=f"{spec['title']}: {t.origin} reaches {sk.desc} (lexical, intraprocedural analysis).",
        severity=_severity(spec, _source_kind(t.origin)),
        confidence="potential", path=sf.path, line=lineno, cwe=list(spec["cwe"]),
        owasp=list(spec["owasp"]), category=str(spec["category"]), code=code[:200], trace=steps,
        remediation=_fix_text(sk.vuln, sf.language)[0], secure_example=_fix_text(sk.vuln, sf.language)[1], impact=str(spec["impact"]),
        explanation=(f"{t.origin} is read at {sf.path}:{t.line or lineno} and used by {sk.desc} at line {lineno} with no "
                     f"sanitiser for {sk.vuln.replace('_', ' ')} recognised in between. This language uses lexical analysis "
                     "(no AST/call graph): treat as a lead to verify." + (_CLI_NOTE if _source_kind(t.origin) == "cli" else "")
                     + (_STORED_NOTE if _source_kind(t.origin) == "stored" else "")),
        extra={"vuln_class": sk.vuln, "source_kind": _source_kind(t.origin), "interprocedural": "false", "analysis": "lexical",
               "function": ""},
        anchor=f"{sk.vuln}|{t.origin}|{code.strip()[:120]}",
    )
