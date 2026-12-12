"""Python taint engine: positive (must flag) and negative (must not flag) cases."""

from __future__ import annotations

import textwrap

import pytest

from app.codeguard.model import SourceFile
from app.codeguard.taint_python import analyze


def run(*sources: str):
    files = [
        SourceFile(f"m{i}.py", "python", textwrap.dedent(s), len(s)) for i, s in enumerate(sources)
    ]
    findings, warnings, _ = analyze(files)
    return findings, warnings


def classes(findings):
    return sorted(f.extra["vuln_class"] for f in findings)


POSITIVE = {
    "sqli_fstring_flask": ("sql_injection", """
        from flask import Flask, request
        import sqlite3
        app = Flask(__name__)
        @app.route("/u")
        def u():
            uid = request.args.get("id")
            cur = sqlite3.connect("x").cursor()
            cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    """),
    "sqli_concat_fastapi": ("sql_injection", """
        from fastapi import FastAPI
        app = FastAPI()
        @app.get("/items")
        def items(name: str, db=None):
            q = "SELECT * FROM items WHERE name = '" + name + "'"
            db.execute(q)
    """),
    "cmdi_shell_true": ("command_injection", """
        import subprocess
        from flask import request, Flask
        app = Flask(__name__)
        @app.post("/ping")
        def ping():
            host = request.form["host"]
            subprocess.run("ping -c1 " + host, shell=True)
    """),
    "cmdi_os_system": ("command_injection", """
        import os
        from flask import request
        def h():
            os.system("ls " + request.args["d"])
    """),
    "eval_request": ("code_injection", """
        from flask import request
        def h():
            return eval(request.args.get("expr"))
    """),
    "path_open": ("path_traversal", """
        from fastapi import FastAPI
        app = FastAPI()
        @app.get("/f")
        def f(name: str):
            return open("/data/" + name).read()
    """),
    "ssrf_requests": ("ssrf", """
        import requests
        from flask import request
        def h():
            url = request.args.get("url")
            return requests.get(url).text
    """),
    "pickle_body": ("deserialization", """
        import pickle
        from flask import request
        def h():
            return pickle.loads(request.data)
    """),
    "yaml_unsafe": ("deserialization", """
        import yaml
        from flask import request
        def h():
            return yaml.load(request.data)
    """),
    "redirect_open": ("open_redirect", """
        from flask import redirect, request
        def h():
            return redirect(request.args.get("next"))
    """),
    "ssti": ("ssti", """
        from flask import render_template_string, request
        def h():
            return render_template_string("Hello " + request.args["n"])
    """),
    "django_xss": ("xss", """
        from django.http import HttpResponse
        def view(request):
            return HttpResponse("<b>" + request.GET["q"] + "</b>")
    """),
    "tuple_and_reassign": ("sql_injection", """
        from flask import request
        def h(cur):
            a, b = request.args["a"], 1
            q = "select " + a
            q2 = q
            cur.execute(q2)
    """),
    "interproc_service": ("sql_injection", """
        from flask import request
        from m1 import find_user
        def controller():
            return find_user(request.args["name"])
    """, """
        def find_user(name):
            return run_query("select * from u where n = '%s'" % name)
        def run_query(sql):
            conn.execute(sql)
    """),
    "return_flow": ("command_injection", """
        import os
        from flask import request
        def build(x):
            return "echo " + x
        def h():
            os.system(build(request.args["x"]))
    """),
    "nosql": ("nosql_injection", """
        from flask import request
        def h(collection):
            return collection.find_one(request.json)
    """),
}

NEGATIVE = {
    "sqli_parameterised": """
        from flask import Flask, request
        def u(cur):
            uid = request.args.get("id")
            cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
    """,
    "sqli_int_cast": """
        from flask import request
        def u(cur):
            uid = int(request.args.get("id"))
            cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    """,
    "fastapi_int_param": """
        from fastapi import FastAPI
        app = FastAPI()
        @app.get("/i")
        def i(item_id: int, db=None):
            db.execute(f"select * from t where id = {item_id}")
    """,
    "flask_int_converter": """
        from flask import Flask
        app = Flask(__name__)
        @app.route("/i/<int:item_id>")
        def i(item_id, cur=None):
            cur.execute("select * from t where id = " + str(item_id))
    """,
    "cmd_list_no_shell": """
        import subprocess
        from flask import request
        def h():
            subprocess.run(["ping", "-c1", request.args["h"]], check=True)
    """,
    "cmd_shlex_quote": """
        import os, shlex
        from flask import request
        def h():
            os.system("ls " + shlex.quote(request.args["d"]))
    """,
    "path_secure_filename": """
        from werkzeug.utils import secure_filename
        from flask import request
        def h():
            name = secure_filename(request.args["n"])
            return open("/data/" + name).read()
    """,
    "allowlist_guard": """
        import os
        from flask import request
        ALLOWED = {"a", "b"}
        def h():
            cmd = request.args["c"]
            if cmd not in ALLOWED:
                raise ValueError("no")
            os.system("run " + cmd)
    """,
    "yaml_safe": """
        import yaml
        from flask import request
        def h():
            return yaml.safe_load(request.data)
    """,
    "yaml_safeloader": """
        import yaml
        from flask import request
        def h():
            return yaml.load(request.data, Loader=yaml.SafeLoader)
    """,
    "xss_escaped": """
        import html
        from django.http import HttpResponse
        def view(request):
            return HttpResponse("<b>" + html.escape(request.GET["q"]) + "</b>")
    """,
    "constant_query": """
        def h(cur):
            cur.execute("SELECT 1")
    """,
    "env_constant_not_http": """
        import os
        def h():
            os.system("ls /tmp")
    """,
    "interproc_sanitised": """
        import os, shlex
        from flask import request
        def run(cmd):
            os.system("tool " + cmd)
        def h():
            run(shlex.quote(request.args["x"]))
    """,
    "ambiguous_callee_not_guessed": """
        import os
        from flask import request
        def run(cmd):
            os.system(cmd)
        def h():
            run(request.args["x"])
    """,
    "ssrf_literal": """
        import requests
        def h():
            return requests.get("https://api.example.com/x").text
    """,
}


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_positive(name: str) -> None:
    expected, *srcs = POSITIVE[name]
    findings, warnings = run(*srcs)
    assert not warnings
    assert expected in classes(findings), (name, classes(findings))
    f = next(x for x in findings if x.extra["vuln_class"] == expected)
    assert f.trace and f.trace[0].kind == "source" or f.extra["source_kind"] != "http"
    assert f.trace[-1].kind == "sink"
    assert f.confidence in {"probable", "potential", "needs_review"}  # never "confirmed"


@pytest.mark.parametrize("name", sorted(NEGATIVE))
def test_negative(name: str) -> None:
    src = NEGATIVE[name]
    if name == "ambiguous_callee_not_guessed":
        # `run` defined twice across files -> call is not resolved, so no guessed path
        findings, _ = run(src, "def run(cmd):\n    pass\n")
    else:
        findings, _ = run(src)
    assert findings == [], [(f.rule_id, f.line, f.code) for f in findings]


def test_interprocedural_trace_spans_files_and_ends_at_sink() -> None:
    _, *srcs = POSITIVE["interproc_service"]
    findings, _ = run(*srcs)
    f = next(x for x in findings if x.extra["vuln_class"] == "sql_injection")
    kinds = [s.kind for s in f.trace]
    assert kinds[0] == "source" and kinds[-1] == "sink" and "call" in kinds
    assert {s.path for s in f.trace} == {"m0.py", "m1.py"}
    assert f.extra["interprocedural"] == "true"


def test_unparseable_file_is_reported_not_silent() -> None:
    findings, warnings = run("def broken(:\n")
    assert findings == [] and any("not parseable" in w for w in warnings)


def test_fingerprint_is_stable_across_line_shifts() -> None:
    src = textwrap.dedent(POSITIVE["sqli_fstring_flask"][1])
    a, _ = run(src)
    b, _ = run("\n\n# comment\n" + src)
    assert a[0].fingerprint == b[0].fingerprint and a[0].line != b[0].line


def test_pillow_imagemath_eval_and_xml_parsers_with_entities_are_sinks() -> None:
    code_pos = """
        from flask import request
        from PIL import ImageMath
        def f():
            expr = request.form["expr"]
            return ImageMath.eval(expr)
    """
    assert classes(run(code_pos)[0]) == ["code_injection"]
    lxml_pos = "from flask import request\nfrom lxml import etree\ndef f():\n    return etree.fromstring(request.data)\n"
    assert classes(run(lxml_pos)[0]) == ["xxe"]
    lxml_neg = ("from flask import request\nfrom lxml import etree\ndef f():\n"
                "    p = etree.XMLParser(resolve_entities=False)\n    return etree.fromstring(request.data, p)\n")
    assert classes(run(lxml_neg)[0]) == []
    sax_pos = ("from flask import request\nfrom xml.sax import make_parser\nfrom xml.sax.handler import feature_external_ges\n"
               "from xml.dom.pulldom import parseString\ndef f():\n    p = make_parser()\n    p.setFeature(feature_external_ges, True)\n"
               "    return parseString(request.data.decode(), parser=p)\n")
    assert classes(run(sax_pos)[0]) == ["xxe"]
    sax_default = ("from flask import request\nfrom xml.dom.pulldom import parseString\ndef f():\n"
                   "    return parseString(request.data.decode())\n")
    assert classes(run(sax_default)[0]) == []


def test_redirect_to_a_fixed_local_path_is_not_an_open_redirect() -> None:
    def flows(target: str) -> list[str]:
        return classes(run(f"from django.shortcuts import redirect\ndef v(request, pid):\n    return redirect({target})\n")[0])

    for safe in ("'/app/' + pid", "f'/app/{pid}/'", "'/app/%s/' % pid", "'/app/{}'.format(pid)"):
        assert flows(safe) == [], safe
    for unsafe in ("'/' + pid", "pid", "'//' + pid", "f'/{pid}'", "'http://x/' + pid"):
        assert flows(unsafe) == ["open_redirect"], unsafe


def test_stored_values_are_a_source_only_when_request_data_is_written_to_that_field() -> None:
    writer = """
        from django.shortcuts import redirect
        def save_profile(request, user):
            user.profile.avatar_url = request.POST.get("avatar_url")
            user.profile.save()
        def show(request):
            user = User.objects.get(pk=1)
            target = user.profile.avatar_url
            return redirect(target)
    """
    findings, _ = run(writer)
    assert classes(findings) == ["open_redirect"]
    assert findings[0].extra["source_kind"] == "stored" and findings[0].confidence == "potential"
    assert "stored" in findings[0].explanation

    # the field is never written from request data: nothing to report
    assert classes(run("""
        from django.shortcuts import redirect
        def show(request):
            user = User.objects.get(pk=1)
            return redirect(user.profile.avatar_url)
    """)[0]) == []
    # model constructors and create() count as writes
    ctor = """
        import os
        from django.http import HttpResponse
        def upload(request):
            Doc.objects.create(path=request.GET.get("p"))
        def read(request):
            doc = Doc.objects.get(pk=1)
            return open(doc.path).read()
    """
    assert classes(run(ctor)[0]) == ["path_traversal"]
    # `self.x = request value` is object state, not a stored field; stored values are never XSS/SSTI leads
    assert classes(run("""
        from flask import request
        class V:
            def put(self):
                self.label = request.args.get("label")
            def get(self):
                row = Row.objects.get(pk=1)
                return open(row.label)
    """)[0]) == []
    assert classes(run("""
        from django.http import HttpResponse
        def save(request, user):
            user.bio = request.POST.get("bio")
        def show(request):
            user = User.objects.get(pk=1)
            return HttpResponse(user.bio)
    """)[0]) == []


def test_archive_member_names_are_a_path_source_and_jwt_header_is_a_source() -> None:
    from app.codeguard.model import SourceFile
    from app.codeguard.taint_python import analyze

    code = """import zipfile, os, jwt

def unzip(path, db):
    dest = "/srv/out"
    zf = zipfile.ZipFile(path)
    for name in zf.namelist():
        out = open(os.path.join(dest, name), "wb")
        db.execute("DELETE FROM t WHERE n = '" + name + "'")

def key(token, db):
    kid = jwt.get_unverified_header(token)["kid"]
    db.execute("SELECT k FROM keys WHERE id = '" + kid + "'")
"""
    got = sorted((f.extra["vuln_class"], f.line) for f in analyze([SourceFile("a.py", "python", code, len(code))])[0])
    assert got == [("path_traversal", 7), ("sql_injection", 12)], got


def test_mass_assignment_from_request_mapping() -> None:
    findings, _ = run("""
        from rest_framework.views import APIView
        class V(APIView):
            def post(self, request):
                User.objects.create(**request.data)
                User(**request.POST.dict())
                User.objects.create(name=request.data["name"])
                User.objects.create(**{"name": request.data["name"]})
                User.objects.filter(id=1).update(**request.data)
    """)
    assert [f.line for f in findings if f.extra["vuln_class"] == "mass_assignment"] == [5, 6, 9]


def test_python2_file_is_analysed() -> None:
    findings, warnings = run("""
        import os
        from flask import request
        def view():
            print "running"
            os.system("ls " + request.args["d"])
    """)
    assert "command_injection" in classes(findings) and not warnings
