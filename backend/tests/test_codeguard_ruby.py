"""Ruby support in the lexical taint engine (capped at 'potential')."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

VULN = """class UsersController < ApplicationController
  def show
    id = params[:id]
    User.where("id = #{id}")
    name = params[:name]
    system("ls #{name}")
    File.read("/srv/" + params[:file])
    Net::HTTP.get(URI(params[:url]))
    @bio = params[:bio].html_safe
    redirect_to params[:next]
    Marshal.load(params[:blob])
    eval(params[:code])
  end
end
"""

SAFE = """class UsersController < ApplicationController
  def show
    id = params[:id].to_i
    User.where("id = #{id}")
    User.where(name: params[:name])
    User.where("name = ?", params[:name])
    f = File.basename(params[:file])
    File.read("/srv/" + f)
    @bio = sanitize(params[:bio]).html_safe
    redirect_to params[:next], only_path: true
    cmd = Shellwords.escape(params[:q])
    system("grep #{cmd} log")
    # User.where("id = #{params[:id]}")
  end
end
"""


def _write(root: Path, name: str, text: str) -> None:
    (root / name).write_text(text, encoding="utf-8")


def test_ruby_files_are_inventoried_and_no_longer_unsupported(tmp_path: Path) -> None:
    _write(tmp_path, "app.rb", VULN)
    _write(tmp_path, "x.m", "fn main() {}\n")
    cov = build_inventory(tmp_path).coverage()
    assert "ruby" in cov["languages"]
    assert cov["unsupported_source_files"] == {"objective-c": 1}


def test_ruby_vulnerable_controller_reports_each_class_as_potential_only(tmp_path: Path) -> None:
    _write(tmp_path, "app.rb", VULN)
    findings = analyze(build_inventory(tmp_path).files)
    by_class = {f.extra["vuln_class"]: f.line for f in findings}
    assert {
        "sql_injection", "command_injection", "path_traversal", "ssrf", "xss",
        "open_redirect", "deserialization", "code_injection",
    } <= set(by_class)
    assert by_class["sql_injection"] == 4 and by_class["command_injection"] == 6
    assert all(f.confidence == "potential" and f.extra["analysis"] == "lexical" for f in findings)


def test_ruby_sanitised_parameterised_and_commented_code_is_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "app.rb", SAFE)
    assert [(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)] == []


def test_ruby_taint_does_not_leak_between_methods(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app.rb",
        'class A\n  def one\n    x = params[:x]\n  end\n  def two\n    User.where("id = #{x}")\n  end\nend\n',
    )
    assert analyze(build_inventory(tmp_path).files) == []


def test_ruby_runs_through_the_full_engine_without_failed_engines(tmp_path: Path) -> None:
    _write(tmp_path, "app.rb", VULN)
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.rule_id == "CG-LX-SQLI" and f.path == "app.rb" for f in res.findings)
