"""Gaps found by scanning independent vulnerable applications (VulnerableApp, XVWA, hack-this, an XSS demo):
each case is a reduced version of code those applications contain."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze


def _found(tmp_path: Path, name: str, code: str) -> set[tuple[str, int]]:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(code, encoding="utf-8")
    return {(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)}


SPRING = """import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import java.util.*;
@RestController
public class A {
    @GetMapping("/a")
    public ResponseEntity<String> a(@RequestParam Map<String, String> queryParams) {
        StringBuilder payload = new StringBuilder();
        for (Map.Entry<String, String> e : queryParams.entrySet()) {
            payload.append(String.format("<div>%s</div>", e.getValue()));
        }
        return new ResponseEntity<String>(payload.toString(), HttpStatus.OK);
    }
    @GetMapping("/r")
    public ResponseEntity<Void> r(@RequestParam("returnTo") String to) {
        MultiValueMap<String, String> headers = new HttpHeaders();
        headers.put("Location", new ArrayList<>());
        headers.get("Location").add(to);
        return new ResponseEntity<>(headers, HttpStatus.FOUND);
    }
    @GetMapping("/j")
    public ResponseEntity<Map<String, String>> j(@RequestParam String name) {
        return ResponseEntity.ok(Map.of("to", name));
    }
    @GetMapping("/s")
    public ResponseEntity<String> s(@RequestParam String name) {
        return ResponseEntity.ok(org.springframework.web.util.HtmlUtils.htmlEscape(name));
    }
}
"""


def test_spring_generic_map_parameter_string_body_and_redirect_headers(tmp_path: Path) -> None:
    got = _found(tmp_path, "A.java", SPRING)
    assert ("xss", 12) in got  # for-each over the map, append into a builder, String body
    assert ("open_redirect", 19) in got  # Location header filled from a parameter, 302 status
    assert ("xss", 23) not in got  # a Map body is serialised as JSON
    assert ("xss", 27) not in got  # escaped


def test_executor_execute_is_not_a_sql_sink(tmp_path: Path) -> None:
    code = ("import org.springframework.web.bind.annotation.*;\n@RestController\npublic class B {\n"
            "  @GetMapping(\"/b\")\n  public void b(@RequestParam String url) {\n    blindSsrfTaskExecutor.execute(() -> go(url));\n  }\n}\n")
    assert all(v != "sql_injection" for v, _ in _found(tmp_path, "B.java", code))


def test_php_parse_str_multi_query_digests_and_log_writes(tmp_path: Path) -> None:
    code = """<?php
function home() {
    parse_str($_SERVER['QUERY_STRING'], $query);
    $msg = $query['msg'];
    echo '<div>' . $msg . '</div>';
    echo '<td>' . md5($_GET['x']) . '</td>';
    echo '<td>' . base64_encode($_GET['y']) . '</td>';
    file_put_contents(LOG_FILE, "bad login " . $_POST['u']);
}
function q($c, $sql) {
    mysqli_multi_query($c, $sql);
}
function caller($c) {
    q($c, "select * from t where id = " . $_GET['id']);
}
"""
    got = _found(tmp_path, "p.php", code)
    assert ("xss", 5) in got
    assert ("xss", 6) not in got and ("xss", 7) not in got
    assert not any(v == "path_traversal" for v, _ in got)
    assert ("sql_injection", 11) in got


def test_constants_chosen_by_a_tainted_condition_and_words_in_strings_carry_no_taint(tmp_path: Path) -> None:
    code = """import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
@RestController
public class C {
    @GetMapping("/t")
    public ResponseEntity<String> t(@RequestParam String link, @RequestParam boolean valid) {
        if (link.equals("x")) {
            return ResponseEntity.ok(valid ? "VALID" : "INVALID");
        }
        return ResponseEntity.status(HttpStatus.I_AM_A_TEAPOT).body("That is not the reset link");
    }
    @GetMapping("/u")
    public ResponseEntity<String> u(@RequestParam String name, @RequestParam boolean raw) {
        return ResponseEntity.ok(raw ? name : "none");
    }
}
"""
    got = _found(tmp_path, "C.java", code)
    assert ("xss", 8) not in got and ("xss", 10) not in got
    assert ("xss", 14) in got  # a branch that is the parameter still carries it


def test_redirect_to_a_fixed_relative_path_is_quiet_and_a_parameter_url_is_not(tmp_path: Path) -> None:
    code = """import org.springframework.web.bind.annotation.*;
import org.springframework.http.*;
import java.net.URI;
@RestController
public class D {
    @GetMapping("/a")
    public ResponseEntity<Void> a(@RequestParam String id) throws Exception {
        return ResponseEntity.status(HttpStatus.FOUND).location(new URI("/pic?id=" + id)).build();
    }
    @GetMapping("/b")
    public ResponseEntity<Void> b(@RequestParam String url) {
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(url)).build();
    }
}
"""
    got = _found(tmp_path, "D.java", code)
    assert ("open_redirect", 8) not in got and ("open_redirect", 12) in got


def test_a_second_parameter_that_reaches_the_sink_is_summarised_too(tmp_path: Path) -> None:
    code = """<?php
function run_two($c, $sql) {
    mysqli_query($c, $sql);
}
function caller($c) {
    run_two($c, "select * from t where id = " . $_GET['id']);
}
"""
    assert ("sql_injection", 3) in _found(tmp_path, "m.php", code)


def test_php_close_tag_is_not_a_ternary(tmp_path: Path) -> None:
    code = ("<?php\n$q = mysql_query(\"select * from b where id=\" . $_GET['id']);\n$row = mysql_fetch_assoc($q);\n?>\n"
            "<input name=\"p\" value=\"<?php echo $row['price'] ?>\" style=\"width:100px;\" />\n")
    assert ("xss", 5) in _found(tmp_path, "b.php", code)


LDAP = """import com.unboundid.ldap.sdk.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class L {
    private LDAPConnection connection;
    @GetMapping("/bad")
    public Object bad(@RequestParam String username) throws Exception {
        String f = "(uid=" + username + ")";
        return connection.search("dc=x,dc=org", SearchScope.SUB, f);
    }
    @GetMapping("/good")
    public Object good(@RequestParam String username) throws Exception {
        String f = "(uid=" + Filter.encodeValue(username) + ")";
        return connection.search("dc=x,dc=org", SearchScope.SUB, f);
    }
}
"""


def test_unboundid_ldap_search_is_a_sink_and_filter_encode_value_cleans(tmp_path: Path) -> None:
    got = _found(tmp_path, "L.java", LDAP)
    assert ("ldap_injection", 9) in got
    assert ("ldap_injection", 14) not in got


XXE = """import javax.xml.parsers.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class X {
    @PostMapping("/a")
    public String a(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        return f.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(xml.getBytes())).toString();
    }
    @PostMapping("/b")
    public String b(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(xml.getBytes())).toString();
    }
}
"""


def test_xxe_hardening_is_judged_per_method_that_builds_the_parser(tmp_path: Path) -> None:
    got = _found(tmp_path, "X.java", XXE)
    assert ("xxe", 8) in got
    assert ("xxe", 14) not in got


PLAIN = """import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.Controller;
@RestController
public class P {
    @GetMapping("/a")
    public String a(@RequestParam String name) {
        String s = "<p>" + name + "</p>";
        return s;
    }
    @GetMapping("/b")
    public String b(@RequestParam String name) {
        return org.springframework.web.util.HtmlUtils.htmlEscape(name);
    }
    @GetMapping("/c")
    public int c(@RequestParam String name) {
        return name.length();
    }
    private String helper(String name) {
        return name;
    }
}
"""

VIEW = """import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.Controller;
@Controller
public class V {
    @GetMapping("/v")
    public String v(@RequestParam String name) {
        String view = name;
        return view;
    }
    @GetMapping("/r")
    @ResponseBody
    public String r(@RequestParam String name) {
        String s = name;
        return s;
    }
}
"""


def test_plain_return_of_a_string_from_a_rest_handler_is_an_xss_sink(tmp_path: Path) -> None:
    got = _found(tmp_path, "P.java", PLAIN)
    assert ("xss", 8) in got
    assert not {ln for v, ln in got if v == "xss" and ln > 8}


def test_returning_a_view_name_from_a_plain_controller_is_not_xss_but_response_body_is(tmp_path: Path) -> None:
    got = _found(tmp_path, "V.java", VIEW)
    assert ("xss", 8) not in got
    assert ("xss", 14) in got

