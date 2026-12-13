"""Angular: request data held in a component property reaches the component's other methods and, through
`<app-child [input]="prop">`, the child's `@Input()`."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

PARENT_TS = """import { Component, OnInit } from '@angular/core'
import { ActivatedRoute } from '@angular/router'

@Component({
  selector: 'app-search-page',
  templateUrl: './search-page.component.html'
})
export class SearchPageComponent implements OnInit {
  public term: string = ''
  public count: number = 0
  constructor (private readonly route: ActivatedRoute) {}

  ngOnInit () {
    this.route.queryParams.subscribe((params) => {
      this.term = params.q
      this.count = 3
    })
  }
}
"""

PARENT_HTML = """<div>
  <app-result-box [heading]="term" [total]="count" label="static"></app-result-box>
</div>
"""

CHILD_TS = """import { Component, Input, ElementRef } from '@angular/core'

@Component({
  selector: 'app-result-box',
  template: '<div #box></div>'
})
export class ResultBoxComponent {
  @Input() heading: string
  @Input() total: number
  @Input('label') caption = ''

  constructor (private readonly el: ElementRef) {}

  render () {
    this.el.nativeElement.innerHTML = '<h2>' + this.heading + '</h2>'
  }

  count () {
    this.el.nativeElement.innerHTML = this.total
  }

  title () {
    this.el.nativeElement.innerHTML = this.caption
  }
}
"""


def _scan(tmp_path: Path, files: dict[str, str]) -> list[tuple[str, str, int, str]]:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return [(f.extra["vuln_class"], f.path, f.line, f.message) for f in analyze(build_inventory(tmp_path).files)]


def test_bound_input_reaches_child_sink(tmp_path: Path) -> None:
    found = _scan(tmp_path, {
        "src/app/search-page/search-page.component.ts": PARENT_TS,
        "src/app/search-page/search-page.component.html": PARENT_HTML,
        "src/app/result-box/result-box.component.ts": CHILD_TS,
    })
    child = [(v, ln, m) for v, p, ln, m in found if p.endswith("result-box.component.ts")]
    assert [(v, ln) for v, ln, _ in child] == [("xss", 15)]
    assert "@Input 'heading'" in child[0][2] and "search-page.component.html:2" in child[0][2]


def test_unbound_or_non_text_inputs_are_quiet(tmp_path: Path) -> None:
    found = _scan(tmp_path, {
        "src/app/search-page/search-page.component.ts": PARENT_TS,
        "src/app/search-page/search-page.component.html": PARENT_HTML.replace('[heading]="term"', 'heading="x"'),
        "src/app/result-box/result-box.component.ts": CHILD_TS,
    })
    assert [x for x in found if x[1].endswith("result-box.component.ts")] == []


def test_inline_template_and_alias(tmp_path: Path) -> None:
    parent = PARENT_TS.replace("templateUrl: './search-page.component.html'",
                               "template: `<app-result-box [label]=\"term\"></app-result-box>`")
    found = _scan(tmp_path, {
        "src/app/search-page/search-page.component.ts": parent,
        "src/app/result-box/result-box.component.ts": CHILD_TS,
    })
    assert [(v, ln) for v, p, ln, _ in found if p.endswith("result-box.component.ts")] == [("xss", 23)]


def test_property_set_in_one_method_is_tainted_in_another(tmp_path: Path) -> None:
    ts = PARENT_TS.replace("  ngOnInit () {", "  show () {\n    document.body.innerHTML = this.term\n  }\n\n  ngOnInit () {")
    found = _scan(tmp_path, {"src/app/search-page/search-page.component.ts": ts})
    assert [(v, ln) for v, _, ln, _ in found] == [("xss", 14)]


def test_sanitised_or_reassigned_property_is_quiet(tmp_path: Path) -> None:
    ts = PARENT_TS.replace("this.term = params.q", "this.term = encodeURIComponent(params.q)").replace(
        "  ngOnInit () {", "  show () {\n    document.body.innerHTML = this.term\n  }\n\n  ngOnInit () {")
    assert _scan(tmp_path, {"src/app/search-page/search-page.component.ts": ts}) == []


def test_input_passes_through_two_components(tmp_path: Path) -> None:
    middle = CHILD_TS.replace("selector: 'app-result-box'", "selector: 'app-middle'").replace(
        "template: '<div #box></div>'", "template: '<app-leaf [text]=\"heading\"></app-leaf>'").replace(
        "this.el.nativeElement.innerHTML = '<h2>' + this.heading + '</h2>'", "console.log(1)").replace("ResultBox", "Middle")
    leaf = ("import { Component, Input, ElementRef } from '@angular/core'\n"
            "@Component({ selector: 'app-leaf', template: '' })\n"
            "export class LeafComponent {\n  @Input() text: string\n  constructor (private readonly el: ElementRef) {}\n"
            "  go () {\n    this.el.nativeElement.innerHTML = this.text\n  }\n}\n")
    parent_html = PARENT_HTML.replace("app-result-box", "app-middle")
    found = _scan(tmp_path, {
        "src/app/search-page/search-page.component.ts": PARENT_TS,
        "src/app/search-page/search-page.component.html": parent_html,
        "src/app/middle/middle.component.ts": middle,
        "src/app/leaf/leaf.component.ts": leaf,
    })
    assert [(v, ln) for v, p, ln, _ in found if p.endswith("leaf.component.ts")] == [("xss", 7)]


def test_request_data_in_the_path_of_a_fixed_host_is_not_a_redirect(tmp_path: Path) -> None:
    ts = ("import { Component } from '@angular/core'\n@Component({ selector: 'app-x', template: '' })\nexport class XComponent {\n"
          "  openPdf () {\n    const url = `${this.host}/ftp/order_${this.orderId}.pdf`\n    window.open(url, '_blank')\n  }\n\n"
          "  load () {\n    this.route.queryParams.subscribe((p) => {\n      this.orderId = p.id\n    })\n  }\n}\n")
    assert _scan(tmp_path, {"src/app/x/x.component.ts": ts}) == []
    open_url = ts.replace("`${this.host}/ftp/order_${this.orderId}.pdf`", "this.orderId")
    assert [(v, ln) for v, _, ln, _ in _scan(tmp_path, {"src/app/x/x.component.ts": open_url})] == [("open_redirect", 6)]


def test_signal_inputs_and_the_decorator_inputs_list(tmp_path: Path) -> None:
    child = ("import { Component, ElementRef, input } from '@angular/core'\n"
             "@Component({ selector: 'app-result-box', template: '', inputs: ['legacy: old'] })\n"
             "export class ResultBoxComponent {\n  heading = input<string>()\n  total = input.required<number>()\n"
             "  caption = input('', { alias: 'label' })\n  legacy: string\n"
             "  constructor (private readonly el: ElementRef) {}\n"
             "  a () {\n    this.el.nativeElement.innerHTML = this.heading()\n  }\n"
             "  b () {\n    this.el.nativeElement.innerHTML = this.total()\n  }\n"
             "  c () {\n    this.el.nativeElement.innerHTML = this.caption()\n  }\n"
             "  d () {\n    this.el.nativeElement.innerHTML = this.legacy\n  }\n}\n")
    html = '<app-result-box [heading]="term" [total]="term" [label]="term" [old]="term"></app-result-box>'
    found = _scan(tmp_path, {
        "src/app/search-page/search-page.component.ts": PARENT_TS,
        "src/app/search-page/search-page.component.html": html,
        "src/app/result-box/result-box.component.ts": child,
    })
    lines = sorted(ln for v, p, ln, _ in found if p.endswith("result-box.component.ts"))
    assert lines == [10, 16, 19]  # heading(), caption() (alias) and legacy (inputs list); the number-typed signal is skipped


SERVICE_TS = """import { Injectable } from '@angular/core'

@Injectable({ providedIn: 'root' })
export class SearchState {
  public term: string = ''
  public page: number = 1
  private last: string = ''

  setLast (value: string) {
    this.last = value
  }
}
"""

WRITER_TS = """import { Component, OnInit } from '@angular/core'
import { ActivatedRoute } from '@angular/router'
import { SearchState } from '../search-state'

@Component({ selector: 'app-writer', template: '<p></p>' })
export class WriterComponent implements OnInit {
  constructor (private readonly route: ActivatedRoute, private readonly state: SearchState) {}

  ngOnInit () {
    this.route.queryParams.subscribe((params) => {
      this.state.term = params.q
      this.state.page = 2
      this.state.setLast(params.last)
    })
  }
}
"""

READER_TS = """import { Component, ElementRef } from '@angular/core'
import { SearchState } from '../search-state'

@Component({ selector: 'app-reader', template: '<div></div>' })
export class ReaderComponent {
  constructor (private readonly el: ElementRef, private readonly state: SearchState) {}

  showTerm () {
    this.el.nativeElement.innerHTML = '<b>' + this.state.term + '</b>'
  }

  showPage () {
    this.el.nativeElement.innerHTML = this.state.page
  }
}
"""


def test_value_stored_in_a_shared_service_reaches_another_component(tmp_path: Path) -> None:
    found = _scan(tmp_path, {
        "src/app/search-state.ts": SERVICE_TS,
        "src/app/writer/writer.component.ts": WRITER_TS,
        "src/app/reader/reader.component.ts": READER_TS,
    })
    reader = [(v, ln) for v, p, ln, _ in found if p.endswith("reader.component.ts")]
    assert reader == [("xss", 9)]


def test_service_property_nobody_fills_from_a_request_stays_quiet(tmp_path: Path) -> None:
    found = _scan(tmp_path, {
        "src/app/search-state.ts": SERVICE_TS,
        "src/app/writer/writer.component.ts": WRITER_TS.replace("params.q", "'fixed'"),
        "src/app/reader/reader.component.ts": READER_TS,
    })
    assert not [1 for _, p, _, _ in found if p.endswith("reader.component.ts")]



def test_service_setter_that_stores_its_argument_carries_the_value(tmp_path: Path) -> None:
    found = _scan(tmp_path, {
        "src/app/search-state.ts": SERVICE_TS.replace("private last", "public last"),
        "src/app/writer/writer.component.ts": WRITER_TS,
        "src/app/reader/reader.component.ts": READER_TS.replace("this.state.page", "this.state.last"),
    })
    reader = sorted(ln for v, p, ln, _ in found if p.endswith("reader.component.ts"))
    assert reader == [9, 13]
