"""Normalised application security graph.

Entities: repository, file, function, class, route, middleware, database, table, external_service,
dependency, secret, sensitive_data, vulnerability. Relationships: contains, calls, imports, uses, exposes,
authenticates, authorizes, reads, writes, sends_data_to, depends_on, contains_vulnerability.

Every edge carries a ``strength`` (confirmed | potential) and the evidence location it came from, so the
graph can be used by reachability, attack-path and reporting code without re-deriving anything. Secret nodes
hold the rule id and location only (never the value).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.intel.dataflow import Flow
from app.codeguard.intel.reach import Resolved, Root
from app.codeguard.intel.symbols import Symbols
from app.codeguard.model import Endpoint, EngineFinding, SourceFile

NODE_TYPES = ("repository", "file", "function", "class", "route", "middleware", "database", "table", "external_service",
              "dependency", "secret", "sensitive_data", "vulnerability")
EDGE_TYPES = ("contains", "calls", "imports", "uses", "exposes", "authenticates", "authorizes", "reads", "writes",
              "sends_data_to", "depends_on", "contains_vulnerability")
MAX_NODES = 8_000
MAX_EDGES = 20_000

# ---- resource detection (regex over function bodies; evidence is the matching line) --------------------
_SQL = re.compile(r"""\b(?P<op>SELECT|INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE|DELETE\s+FROM|REPLACE\s+INTO)\b(?P<rest>[^;"'`]{0,200})""", re.I)
_SQL_TABLE = {
    "SELECT": re.compile(r"\bFROM\s+[`\"\[]?(\w+)", re.I), "INSERT": re.compile(r"\bINTO\s+[`\"\[]?(\w+)", re.I),
    "UPDATE": re.compile(r"^\s*[`\"\[]?(\w+)", re.I), "DELETE": re.compile(r"\bFROM\s+[`\"\[]?(\w+)", re.I),
    "REPLACE": re.compile(r"\bINTO\s+[`\"\[]?(\w+)", re.I),
}
_ORM = re.compile(r"\b(?:(?P<m1>[A-Z]\w+)\.(?:objects|query|find(?:One|By\w*|All)?|findAll|findOne|where|get|filter|select|create|"
                  r"insert|update|delete|destroy|save|count|aggregate|upsert)\b|(?:session|db\.session|db|conn|manager|repository|repo)"
                  r"\.(?:query|get|execute|add|delete|merge)\(\s*(?P<m2>[A-Z]\w+))")
_READ_VERB = re.compile(r"\.(?:objects|query|find\w*|where|get|filter|select|count|aggregate)\b|\bquery\(", re.I)
_WRITE_VERB = re.compile(r"\.(?:create|insert\w*|update\w*|delete\w*|destroy|save|upsert|add|merge|remove|bulk_\w+)\b", re.I)
_DB_TECH = (
    ("sqlite", re.compile(r"\bsqlite3?\b", re.I)), ("postgresql", re.compile(r"\bpsycopg2?|\bpg\b|asyncpg|postgres", re.I)),
    ("mysql", re.compile(r"\bmysql|mariadb|pymysql", re.I)), ("mongodb", re.compile(r"\bmongo(?:ose|client|db)?\b|pymongo", re.I)),
    ("sqlalchemy", re.compile(r"\bsqlalchemy\b|\bdb\.session\b")), ("django-orm", re.compile(r"\bdjango\.db\b|\.objects\.")),
    ("jdbc", re.compile(r"\bjava\.sql\b|\bJdbcTemplate\b|\bEntityManager\b|\bJpaRepository\b")), ("redis", re.compile(r"\bredis\b", re.I)),
    ("sequelize", re.compile(r"\bsequelize\b", re.I)), ("prisma", re.compile(r"\bprisma\b", re.I)), ("entity-framework", re.compile(r"\bDbContext\b|EntityFramework")),
    ("eloquent", re.compile(r"\bEloquent\b|\bIlluminate\\Database")), ("gorm", re.compile(r"\bgorm\b")), ("activerecord", re.compile(r"ActiveRecord")),
)
_HTTP_OUT = re.compile(r"\b(?:requests|httpx|aiohttp|urllib\.request|urlopen|fetch|axios|got|superagent|http\.(?:Get|Post|NewRequest)|HttpClient|"
                       r"RestTemplate|WebClient|curl_exec|file_get_contents|Net::HTTP|Faraday|reqwest|URLSession|OkHttp|Unirest)\b[^\n]{0,200}")
_URL_LIT = re.compile(r"""["'`](https?://[A-Za-z0-9.\-_:\[\]@]+)""")
_SDK = (
    ("aws", re.compile(r"\bboto3\b|\bAWS\.\w+|aws-sdk|\bS3Client\b|\bAmazonS3\b")), ("stripe", re.compile(r"\bstripe\b", re.I)),
    ("twilio", re.compile(r"\btwilio\b", re.I)), ("sendgrid", re.compile(r"\bsendgrid\b", re.I)), ("smtp", re.compile(r"\bsmtplib\b|\bnodemailer\b|JavaMailSender|\bSmtpClient\b")),
    ("kafka", re.compile(r"\bkafka\b", re.I)), ("rabbitmq", re.compile(r"\bpika\b|\bamqp\b|rabbitmq", re.I)), ("gcp", re.compile(r"google\.cloud|\bgcloud\b|@google-cloud")),
    ("azure", re.compile(r"\bazure\.\w+|@azure/")), ("firebase", re.compile(r"\bfirebase\b", re.I)), ("slack", re.compile(r"\bslack_sdk\b|@slack/|hooks\.slack\.com")),
)
# One pass per line instead of one per SDK: a line matches the union exactly when it matches some SDK pattern.
_SDK_ANY = re.compile("|".join(f"(?i:{rx.pattern})" if rx.flags & re.I else f"(?:{rx.pattern})" for _, rx in _SDK))


@dataclass
class Node:
    id: str
    type: str
    label: str
    props: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GEdge:
    src: str
    dst: str
    type: str
    strength: str = "confirmed"
    evidence: str = ""


@dataclass
class AppGraph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], GEdge] = field(default_factory=dict)
    truncated: bool = False

    def node(self, nid: str, ntype: str, label: str, **props: Any) -> Node:
        n = self.nodes.get(nid)
        if n is None:
            if len(self.nodes) >= MAX_NODES:
                self.truncated = True
                return Node(nid, ntype, label, props)
            n = Node(nid, ntype, label[:160], props)
            self.nodes[nid] = n
        return n

    def edge(self, src: str, dst: str, etype: str, strength: str = "confirmed", evidence: str = "") -> None:
        if src not in self.nodes or dst not in self.nodes:
            return
        key = (src, dst, etype)
        cur = self.edges.get(key)
        if cur is not None and (cur.strength == "confirmed" or strength == "potential"):
            return
        if len(self.edges) >= MAX_EDGES:
            self.truncated = True
            return
        self.edges[key] = GEdge(src, dst, etype, strength, evidence[:200])

    def out(self, nid: str, *types: str) -> list[GEdge]:
        return [e for e in self.edges.values() if e.src == nid and (not types or e.type in types)]

    def counts(self) -> dict[str, Any]:
        nt: dict[str, int] = {}
        for n in self.nodes.values():
            nt[n.type] = nt.get(n.type, 0) + 1
        et: dict[str, int] = {}
        for e in self.edges.values():
            et[e.type] = et.get(e.type, 0) + 1
        return {"nodes": len(self.nodes), "edges": len(self.edges), "node_types": nt, "edge_types": et, "truncated": self.truncated}

    def as_dict(self) -> dict[str, Any]:
        return {"schema": "codeguard.app-security-graph/1", "node_types": list(NODE_TYPES), "edge_types": list(EDGE_TYPES),
                "counts": self.counts(),
                "nodes": [{"id": n.id, "type": n.type, "label": n.label, "props": n.props} for n in self.nodes.values()],
                "edges": [{"source": e.src, "target": e.dst, "type": e.type, "strength": e.strength, "evidence": e.evidence}
                          for e in self.edges.values()]}


def nid(kind: str, *parts: str) -> str:
    raw = "|".join(parts)
    return f"{kind}:{raw}" if len(raw) < 90 else f"{kind}:{hashlib.sha1(raw.encode()).hexdigest()[:16]}"  # noqa: S324 - id, not security


def fid_node(fid: str) -> str:
    return nid("function", fid)


def route_node(ep: Endpoint) -> str:
    return nid("route", ep.method, ep.path, ep.file, str(ep.line))


def vuln_node(f: EngineFinding) -> str:
    return f"vulnerability:{f.fingerprint[:16]}"


def _body(lines: list[str], start: int, end: int) -> list[tuple[int, str]]:
    return [(i, lines[i - 1]) for i in range(max(1, start), min(len(lines), end) + 1)]


def build_graph(repo_name: str, files: list[SourceFile], sym: Symbols, res: Resolved, roots: list[Root],
                endpoints: list[Endpoint], findings: list[EngineFinding], flows: list[Flow],
                dependencies: list[dict[str, str]] | None = None) -> AppGraph:
    g = AppGraph()
    repo_id = nid("repository", repo_name or "repository")
    g.node(repo_id, "repository", repo_name or "repository")
    by_path = {f.path: f for f in files}
    seen_files: set[str] = set()

    def file_node(path: str) -> str:
        fid = nid("file", path)
        if path not in seen_files:
            seen_files.add(path)
            g.node(fid, "file", path, language=by_path[path].language if path in by_path else "")
            g.edge(repo_id, fid, "contains")
        return fid

    for fn in sym.funcs.values():
        file_node(fn.path)
        g.node(fid_node(fn.fid), "function", fn.qual, path=fn.path, line=fn.start, language=fn.language)
        g.edge(nid("file", fn.path), fid_node(fn.fid), "contains")
    for path, classes in sym.classes.items():
        for c in dict.fromkeys(classes):
            file_node(path)
            g.node(nid("class", path, c), "class", c, path=path)
            g.edge(nid("file", path), nid("class", path, c), "contains")
    for fn in sym.funcs.values():
        if fn.cls:
            cid = nid("class", fn.path, fn.cls)
            if cid in g.nodes:
                g.edge(cid, fid_node(fn.fid), "contains")
    # calls
    for e in res.edges:
        if e.src.startswith("<module>:"):
            src = file_node(e.src.split(":", 1)[1])
        else:
            src = fid_node(e.src)
        g.edge(src, fid_node(e.dst), "calls", e.strength, f"line {e.line}" + (f" ({e.note})" if e.note else ""))
    # imports (Python module imports and lexical import lines resolved to analysed files)
    stems: dict[str, list[str]] = {}
    for p in by_path:
        stems.setdefault(p.rsplit("/", 1)[-1].rsplit(".", 1)[0], []).append(p)
    for path, entries in sym.imports.items():
        for alias, target in entries.items():
            text = target if alias.startswith("line") else target.split(":")[0].lstrip(".")
            cands: list[str] = []
            if alias.startswith("line"):
                for m in re.finditer(r"""["'<]([^"'>]+)["'>]""", text):
                    cands += stems.get(m.group(1).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].rsplit(".", 1)[0], [])
            else:
                mod = text.replace(".", "/")
                cands = [p for p in by_path if p.rsplit(".", 1)[0].endswith(mod) or p.rsplit(".", 1)[0].endswith(mod + "/__init__")] if mod else []
            for c in cands[:3]:
                if c != path:
                    file_node(path), file_node(c)
                    g.edge(nid("file", path), nid("file", c), "imports", "confirmed" if len(cands) == 1 else "potential", f"{path} imports {c}")
    # routes, middleware (authentication / authorization evidence)
    ep_fid = {r.entry: r.fid for r in roots}
    for ep in endpoints:
        rid = route_node(ep)
        g.node(rid, "route", f"{ep.method} {ep.path}", method=ep.method, path=ep.path, file=ep.file, line=ep.line,
               framework=ep.framework, auth=ep.auth, authz=ep.authz, handler=ep.handler)
        file_node(ep.file)
        g.edge(repo_id, rid, "exposes", "confirmed", f"{ep.file}:{ep.line}")
        if ep in ep_fid:
            g.edge(rid, fid_node(ep_fid[ep]), "calls", "confirmed", "route handler")
        if ep.auth == "required":
            for ev in [e.strip() for e in ep.auth_evidence.split(";") if e.strip()][:3]:
                mid = nid("middleware", "authn", ev)
                g.node(mid, "middleware", ev[:80], kind="authentication")
                g.edge(mid, rid, "authenticates", "confirmed", ev)
        if ep.authz in ("role-check", "ownership-check"):
            mid = nid("middleware", "authz", ep.authz, ep.file, ep.handler)
            g.node(mid, "middleware", f"{ep.authz} in {ep.handler}"[:80], kind="authorization")
            g.edge(mid, rid, "authorizes", "confirmed", ep.authz)
    # resources per function
    tech_seen: set[str] = set()
    ext_seen: set[str] = set()
    lines_of: dict[str, list[str]] = {}  # split each file once, not once per function
    for fn in sym.funcs.values():
        sf = by_path.get(fn.path)
        if sf is None:
            continue
        fnode = fid_node(fn.fid)
        first_in_file = fn.path not in lines_of
        lines = lines_of.setdefault(fn.path, sf.text.splitlines())
        for ln, text in _body(lines, fn.start, fn.end):
            sql_m = _SQL.search(text)
            if sql_m:
                op = sql_m.group("op").split()[0].upper()
                tm = _SQL_TABLE.get(op) or _SQL_TABLE["SELECT"]
                t = tm.search(sql_m.group("rest") or "")
                if t and t.group(1).lower() not in ("select", "set", "values", "where"):
                    table = t.group(1)
                    tid = nid("table", table.lower())
                    g.node(tid, "table", table)
                    g.edge(fnode, tid, "reads" if op == "SELECT" else "writes", "confirmed", f"{fn.path}:{ln} {op}")
            om = _ORM.search(text)
            if om and not _SQL.search(text):
                model = om.group("m1") or om.group("m2")
                if model and model not in ("String", "Object", "Math", "Date", "Array", "JSON", "Promise", "Number", "Boolean", "Optional", "List", "Map"):
                    tid = nid("table", model.lower())
                    g.node(tid, "table", model, kind="model")
                    g.edge(fnode, tid, "writes" if _WRITE_VERB.search(text) else "reads", "potential", f"{fn.path}:{ln} ORM call")
            hm = _HTTP_OUT.search(text)
            if hm:
                um = _URL_LIT.search(text)
                host = um.group(1).split("://")[1] if um else "(computed URL)"
                sid = nid("external_service", host)
                g.node(sid, "external_service", host, kind="http", dynamic=not um)
                g.edge(fnode, sid, "uses", "confirmed" if um else "potential", f"{fn.path}:{ln} outbound HTTP")
                ext_seen.add(sid)
            for name, rx in _SDK if _SDK_ANY.search(text) else ():
                if rx.search(text):
                    sid = nid("external_service", name)
                    g.node(sid, "external_service", name, kind="sdk")
                    g.edge(fnode, sid, "uses", "confirmed", f"{fn.path}:{ln}")
                    ext_seen.add(sid)
        # database technologies depend on the file, not the function: search each file's text once
        for tech, rx in _DB_TECH if first_in_file else ():
            if tech in tech_seen:
                continue
            if rx.search(sf.text):
                tech_seen.add(tech)
                g.node(nid("database", tech), "database", tech)
    for tid_ in [n for n in g.nodes.values() if n.type == "table"]:
        # attach tables to a technology when exactly one is present
        if len(tech_seen) == 1:
            g.edge(nid("database", next(iter(tech_seen))), tid_.id, "contains")
    # vulnerabilities
    for f in findings:
        vid = vuln_node(f)
        g.node(vid, "vulnerability", f.title[:100], rule_id=f.rule_id, severity=f.severity, confidence=f.confidence, engine=f.engine,
               path=f.path, line=f.line, fingerprint=f.fingerprint)
        owner = sym.enclosing(f.path, f.line) if f.line else None
        if owner is not None:
            g.edge(fid_node(owner.fid), vid, "contains_vulnerability", "confirmed", f"{f.path}:{f.line}")
        elif f.path:
            file_node(f.path)
            g.edge(nid("file", f.path), vid, "contains_vulnerability", "confirmed", f"{f.path}:{f.line}")
        if f.engine == "secrets" or f.engine == "git_history":
            sid = nid("secret", f.fingerprint[:16])
            g.node(sid, "secret", f"{f.rule_id} secret ({f.path})", rule_id=f.rule_id, path=f.path, line=f.line)  # location only, never the value
            g.edge(sid, vid, "contains_vulnerability", "confirmed", "detected secret")
            if f.path:
                g.edge(file_node(f.path) if f.path in by_path else nid("file", f.path), sid, "contains", "confirmed")
        if f.engine == "dependencies":
            dn = nid("dependency", f.extra.get("package", ""), f.extra.get("version", ""))
            g.node(dn, "dependency", f"{f.extra.get('package', '?')}@{f.extra.get('version', '?')}", ecosystem=f.extra.get("ecosystem", ""))
            g.edge(repo_id, dn, "depends_on", "confirmed", f.path)
            g.edge(dn, vid, "contains_vulnerability", "confirmed", f.rule_id)
    for d in dependencies or []:
        dn = nid("dependency", d.get("name", ""), d.get("version", ""))
        g.node(dn, "dependency", f"{d.get('name')}@{d.get('version')}", ecosystem=d.get("ecosystem", ""))
        g.edge(repo_id, dn, "depends_on", "confirmed", d.get("source", ""))
    # sensitive data flows
    for fl in flows:
        did = nid("sensitive_data", fl.category)
        g.node(did, "sensitive_data", fl.label, category=fl.category, sensitivity=fl.sensitivity)
        owner_fid = next((fid for fid in sym.by_file.get(fl.path, []) if sym.funcs[fid].qual == fl.function), None)
        src = fid_node(owner_fid) if owner_fid else nid("file", fl.path)
        if src not in g.nodes:
            file_node(fl.path)
            src = nid("file", fl.path)
        g.edge(src, did, "reads", "confirmed", f"{fl.path}:{fl.source_line} identifier '{fl.name}'")
        if fl.sink_kind == "http":
            sid = nid("external_service", fl.host or "(computed URL)")
            g.node(sid, "external_service", fl.host or "(computed URL)", kind="http")
            g.edge(did, sid, "sends_data_to", "confirmed" if fl.host else "potential", f"{fl.path}:{fl.sink_line}")
        elif fl.sink_kind == "database":
            g.edge(src, did, "writes", "confirmed", f"{fl.path}:{fl.sink_line}")
        elif fl.sink_kind in ("log", "file", "browser_storage"):
            g.edge(src, did, "writes", "confirmed", f"{fl.sink_kind} at {fl.path}:{fl.sink_line}")
        if fl.fingerprint:
            vid = f"vulnerability:{fl.fingerprint[:16]}"
            if vid in g.nodes:
                g.edge(did, vid, "contains_vulnerability", "confirmed", fl.rule_id)
    return g
