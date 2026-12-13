"""Browser-side taint: DOM sources (location, URL parameters, postMessage, storage) into DOM sinks."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.codeguard.inventory import build_inventory
from app.codeguard.model import SourceFile
from app.codeguard.taint_lexical import _is_browser, analyze


def _scan(tmp_path: Path, rel: str, code: str) -> set[tuple[str, int]]:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(code, encoding="utf-8")
    return {(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)}


@pytest.mark.parametrize(("code", "expect"), [
    ("const q = location.hash.slice(1);\ndocument.getElementById('out').innerHTML = q;\n", {("xss", 2)}),
    ("const p = new URLSearchParams(window.location.search);\nconst t = p.get('t');\ndocument.write('<h1>' + t + '</h1>');\n", {("xss", 3)}),
    ("window.addEventListener('message', (event) => {\n  el.innerHTML = event.data;\n});\n", {("xss", 2)}),
    ("const next = new URL(window.location.href).searchParams.get('next');\nwindow.location.href = next;\n", {("open_redirect", 2)}),
    ("const code = localStorage.getItem('cb');\neval(code);\n", {("code_injection", 2)}),
    ("const u = document.referrer;\nconst a = document.createElement('a');\na.href = u;\n", {("xss", 3)}),
], ids=["hash-innerhtml", "urlsearchparams-write", "postmessage", "redirect", "storage-eval", "href-from-referrer"])
def test_dom_flows_are_reported(tmp_path: Path, code: str, expect: set[tuple[str, int]]) -> None:
    assert expect <= _scan(tmp_path, "public/app.js", code)


@pytest.mark.parametrize("code", [
    "const q = location.hash.slice(1);\ndocument.getElementById('out').textContent = q;\n",
    "const q = location.hash.slice(1);\ndocument.getElementById('out').innerHTML = DOMPurify.sanitize(q);\n",
    "const q = location.search;\nlocation.href = encodeURIComponent(q);\n",
    "document.getElementById('out').innerHTML = '<b>static</b>';\n",
    "const p = new URLSearchParams(location.search);\nconst page = parseInt(p.get('page'), 10);\nel.innerHTML = '<i>' + page + '</i>';\n",
], ids=["textcontent", "dompurify", "encoded", "constant", "number"])
def test_sanitised_or_constant_values_are_quiet(tmp_path: Path, code: str) -> None:
    assert not {c for c, _ in _scan(tmp_path, "public/app.js", code)} & {"xss", "open_redirect", "code_injection"}


def test_angular_route_parameters_and_sanitiser_bypass(tmp_path: Path) -> None:
    code = ("import { Component } from '@angular/core'\nimport { DomSanitizer } from '@angular/platform-browser'\n"
            "@Component({ selector: 'app-s', template: '' })\nexport class S {\n  constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {}\n"
            "  show () {\n    const q = this.route.snapshot.queryParams.q\n    this.value = this.sanitizer.bypassSecurityTrustHtml(q)\n"
            "    this.fixed = this.sanitizer.bypassSecurityTrustHtml('<b>ok</b>')\n  }\n}\n")
    got = _scan(tmp_path, "frontend/src/app/s.component.ts", code)
    assert ("xss", 8) in got and ("xss", 9) not in got


def test_react_search_params_helper_reaches_a_script_source(tmp_path: Path) -> None:
    code = ("import { useEffect } from 'react';\nconst fromUrl = (): string | null => {\n  const { searchParams } = new URL(window.location.href);\n"
            "  const v = searchParams.get('v');\n  return v;\n};\nexport const Page = () => {\n  const src = fromUrl();\n"
            "  const open = (a: number, b: number) => {\n    const s = document.createElement('script');\n    s.src = src;\n  };\n  return null;\n};\n")
    assert ("xss", 11) in _scan(tmp_path, "client/src/Page.tsx", code)


def test_files_are_classified_by_what_they_import_and_call() -> None:
    def sf(path: str, text: str) -> SourceFile:
        return SourceFile(path, "typescript", text, len(text))

    assert _is_browser(sf("a.tsx", "import React from 'react';\nel.innerHTML = location.hash;\n"))
    assert _is_browser(sf("frontend/src/app/x.service.ts", "import { Injectable } from '@angular/core';\n@Injectable()\nclass X {}\n"))
    assert not _is_browser(sf("src/users.controller.ts", "import { Controller } from '@nestjs/common';\n@Controller('u')\nclass U {}\n"))
    assert not _is_browser(sf("routes/a.js", "const express = require('express');\napp.get('/x', (req, res) => { res.send(location.hash); });\n"))


COMPONENT = ("import React from 'react';\nexport const Banner = ({ html, label }: { html: string; label: string }) => {\n"
             "  React.useEffect(() => {\n    document.getElementById('b')!.innerHTML = html;\n    document.title = label;\n  }, []);\n  return null;\n};\n")
PAGE = ("import React from 'react';\nimport { Banner } from './Banner';\nexport const Page = () => {\n"
        "  const title = new URLSearchParams(window.location.search).get('t');\n  const safe = 'static text';\n  return (\n    <main>\n"
        "      <Banner html={title} label={safe} />\n      <Banner html={safe} label={title} />\n"
        "      <Banner\n        html={DOMPurify.sanitize(title)}\n        label=\"x\"\n      />\n    </main>\n  );\n};\n")


def test_tainted_prop_reaching_a_sink_in_another_component(tmp_path: Path) -> None:
    (tmp_path / "client").mkdir()
    (tmp_path / "client" / "Banner.tsx").write_text(COMPONENT, encoding="utf-8")
    (tmp_path / "client" / "Page.tsx").write_text(PAGE, encoding="utf-8")
    found = [(f.path, f.line, f.extra["vuln_class"]) for f in analyze(build_inventory(tmp_path).files)]
    assert ("client/Banner.tsx", 4, "xss") in found
    chain = [f for f in analyze(build_inventory(tmp_path).files) if f.extra.get("interprocedural") == "true"]
    assert [f.line for f in chain] == [4]  # only the call that passes the tainted value as `html`; label and the sanitised call are fine


def test_props_object_member_and_multiline_jsx_tag(tmp_path: Path) -> None:
    (tmp_path / "client").mkdir()
    (tmp_path / "client" / "Frame.tsx").write_text(
        "export const Frame = (props: { src: string; title: string }) => {\n  const el = document.createElement('div');\n"
        "  el.innerHTML = `<iframe src=\"${props.src}\"></iframe>`;\n  return null;\n};\n", encoding="utf-8")
    (tmp_path / "client" / "Home.tsx").write_text(
        "import { Frame } from './Frame';\nexport const Home = () => {\n  const v = new URL(window.location.href).searchParams.get('v');\n"
        "  return (\n    <Frame\n      title=\"fixed\"\n      src={v}\n    />\n  );\n};\n", encoding="utf-8")
    got = {(f.path, f.line) for f in analyze(build_inventory(tmp_path).files) if f.extra.get("interprocedural") == "true"}
    assert got == {("client/Frame.tsx", 3)}


def test_word_inside_a_string_literal_is_not_a_use_of_a_variable(tmp_path: Path) -> None:
    # WebGoat login.js: `querySelector('form[data-keep-route]')` contains the word `route`, which is also the tainted
    # variable's name; that made `form` tainted and `form.action = action.href` a DOM-XSS lead.
    code = ("const route = parse(window.location.hash);\nconst form = document.querySelector('form[data-keep-route]');\n"
            "const action = new URL(form.action);\naction.hash = route.hash;\nform.action = action.href;\n")
    assert _scan(tmp_path, "static/js/login.js", code) == set()


def test_variable_in_a_template_literal_is_still_a_use(tmp_path: Path) -> None:
    code = "const v = new URL(window.location.href).searchParams.get('v');\nconst a = document.querySelector('a');\na.href = `/x?${v}`;\n"
    assert ("xss", 3) in _scan(tmp_path, "static/js/a.js", code)
