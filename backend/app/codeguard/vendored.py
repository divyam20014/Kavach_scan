"""Name and version of third-party JavaScript libraries copied into the repository (`static/js/jquery-1.12.4.min.js`).

A library copied into a static folder has no manifest entry, so the dependency engine never sees it, and the code engines skip
it on purpose (see `inventory.looks_bundled`). Its banner or version constant is enough to match it against the operator's
imported advisory catalog as an npm package. Only explicit version strings are used: a library without one is not reported,
and a version is never guessed."""

from __future__ import annotations

import re
from dataclasses import dataclass

HEAD_BYTES = 6_000
_V = r"v?(\d+\.\d+\.\d+(?:-[\w.]+)?)"


@dataclass(frozen=True)
class VendoredLib:
    name: str  # npm package name, lower case
    version: str
    path: str


# (npm name, banner pattern searched in the first HEAD_BYTES, pattern searched in the whole file for a version constant)
_BANNERS: tuple[tuple[str, re.Pattern[str]], ...] = tuple((n, re.compile(p)) for n, p in (
    ("jquery-ui", rf"(?i)jQuery UI(?: - |\s+){_V}"),
    ("jquery", rf"(?i)jQuery(?: JavaScript Library)? {_V}"),
    ("bootstrap", rf"(?i)Bootstrap(?:\.js)?(?: - )? {_V}"),
    ("angular", rf"(?i)AngularJS {_V}"),
    ("lodash", rf"(?i)\blodash(?:\.js)?(?:\.min\.js)? {_V}"),
    ("underscore", rf"(?i)Underscore\.js {_V}"),
    ("backbone", rf"(?i)Backbone\.js {_V}"),
    ("handlebars", rf"(?i)handlebars(?:\.js)? {_V}"),
    ("moment", r"(?i)//! version\s*:\s*(\d+\.\d+\.\d+)"),
    ("prototype", rf"(?i)Prototype JavaScript framework, version {_V}"),
    ("highcharts", rf"(?i)Highcharts JS {_V}"),
    ("chart.js", rf"(?i)Chart\.js {_V}"),
    ("datatables", rf"(?i)DataTables {_V}"),
    ("select2", rf"(?i)Select2 {_V}"),
    ("fullcalendar", rf"(?i)FullCalendar(?: Core)? {_V}"),
    ("d3", rf"(?i)d3js\.org {_V}"),
    ("vue", rf"(?i)Vue\.js {_V}"),
    ("socket.io-client", rf"(?i)Socket\.IO {_V}"),
    ("popper.js", rf"(?i)Popper\.js {_V}"),
    ("codemirror", rf"(?i)CodeMirror {_V}"),
    ("leaflet", rf"(?i)Leaflet {_V}"),
    ("swagger-ui", rf"(?i)swagger-ui(?:-dist|-bundle)?(?: |@|/){_V}"),
    ("ckeditor", rf"(?i)CKEditor {_V}"),
    ("dompurify", rf"(?i)DOMPurify {_V}"),
    ("sweetalert2", rf"(?i)sweetalert2 v{_V}"),
))
_CONSTANTS: tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...] = tuple((n, re.compile(g), re.compile(c)) for n, g, c in (
    ("jquery", r"jquery", r"\.fn\.jquery\s*=\s*[\"'](\d+\.\d+\.\d+)[\"']"),
    ("tinymce", r"(?i)tinymce", r"majorVersion\s*[:=]\s*[\"'](\d+)[\"']\s*,\s*minorVersion\s*[:=]\s*[\"']([\d.]+)[\"']"),
    ("ckeditor", r"CKEDITOR", r"CKEDITOR\.version\s*=\s*[\"'](\d+\.\d+(?:\.\d+)?)[\"']|\bversion\s*:\s*[\"'](\d+\.\d+\.\d+)[\"'],\s*revision"),
    ("lodash", r"lodash\.com", r"\bvar VERSION = [\"'](\d+\.\d+\.\d+)[\"']"),
    ("moment", r"moment", r"\bmoment\.version\s*=\s*[\"'](\d+\.\d+\.\d+)[\"']"),
    ("angular", r"(?i)angular", r"full\s*:\s*[\"'](\d+\.\d+\.\d+)[\"']"),
))
_FILENAME = re.compile(
    r"(?i)(?P<name>jquery-ui|jquery|bootstrap|angular|lodash|moment|handlebars|backbone|underscore|select2|"
    r"popper|chart|d3|vue|socket\.io)[-.@_]v?(?P<version>\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js$")
_FILE_NAMES = {"jquery-ui": "jquery-ui", "popper": "popper.js", "chart": "chart.js", "socket.io": "socket.io-client"}


def _clean(version: str) -> str:
    return version.strip().rstrip(".-")


def detect(path: str, text: str) -> VendoredLib | None:
    """The one library this file is (a bundle that concatenates several is reported as the first its banner names)."""
    head = text[:HEAD_BYTES]
    for name, rx in _BANNERS:
        m = rx.search(head)
        if m and re.search(r"\d", m.group(1)):
            return VendoredLib(name, _clean(m.group(1)), path)
    for name, guard, const in _CONSTANTS:
        if not guard.search(head) and not guard.search(path):
            continue
        m = const.search(text)
        if m:
            parts = [g for g in m.groups() if g]
            if name == "tinymce" and len(parts) == 2:
                return VendoredLib(name, f"{parts[0]}.{parts[1]}", path)
            if parts:
                return VendoredLib(name, _clean(parts[0]), path)
    fm = _FILENAME.search(path.rsplit("/", 1)[-1])
    if fm:
        key = fm.group("name").lower()
        return VendoredLib(_FILE_NAMES.get(key, key), fm.group("version"), path)
    return None
