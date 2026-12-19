"""The plugin standard: the checker, `wafmap plugins validate`, and how the loader applies it."""

import os

import pytest
from click.testing import CliRunner

from wafmap import plugin_schema as ps
from wafmap import plugins as loader

BUNDLED = os.path.join(os.path.dirname(loader.__file__))

GOOD = """\
schema_version: "1"
id: acme-sqli-basic
version: "1.0.0"
author: acme
license: Apache-2.0
references: ["https://owasp.org/www-community/attacks/SQL_Injection"]
min_wafmap_version: "1.0.0"
tags: [sqli]
name: ACME_SQLI
cwe: "SQL Injection (CWE-89)"
payloads:
  - id: union
    payload: "' UNION SELECT 1 --"
"""


def _levels(found):
    return [(f["level"], f["field"]) for f in found]


def test_every_bundled_plugin_is_clean():
    import yaml

    count = 0
    for sub in ("attacks", "detection"):
        for root, _, files in os.walk(os.path.join(BUNDLED, sub)):
            for name in files:
                if name.endswith(".yaml"):
                    with open(os.path.join(root, name), encoding="utf-8") as f:
                        assert ps.check_plugin(yaml.safe_load(f)) == [], name
                    count += 1
    assert count == 72


def test_a_legacy_plugin_without_metadata_is_fine_unless_strict():
    plugin = {"name": "OLD", "payloads": [{"id": "a", "payload": "x"}]}
    assert ps.check_plugin(plugin) == []
    strict = ps.check_plugin(plugin, strict=True)
    assert {f for lvl, f in _levels(strict) if lvl == "error"} == set(ps.STRICT_FIELDS)


def test_unknown_fields_are_always_allowed():
    assert ps.check_plugin({"name": "X", "future_field": {"a": 1}, "payloads": [{"id": "a", "payload": "x"}]}) == []


@pytest.mark.parametrize("plugin, field", [
    ({"payloads": [{"id": "a", "payload": "x"}]}, "name"),
    ({"name": "X", "payloads": []}, "payloads"),
    ({"name": "X", "payloads": [{"payload": "x"}]}, "payloads[0].id"),
    ({"name": "X", "request": {"header": "Transfer-Encoding"}, "payloads": [{"id": "a", "payload": "x"}]},
     "request.header"),
    ({"name": "X", "request": {"method": "PUT"}, "payloads": [{"id": "a", "payload": "x"}]}, "request.method"),
    ({"name": "X", "request": {"multipart": {"fields": {"a": "{payload}"}}}, "payloads": [{"id": "a", "payload": "x"}]},
     "request.multipart"),
    ({"name": "X", "id": "Not_Valid", "payloads": [{"id": "a", "payload": "x"}]}, "id"),
    ({"name": "X", "version": 1.0, "payloads": [{"id": "a", "payload": "x"}]}, "version"),
    ({"name": "X", "references": ["http://insecure.example"], "payloads": [{"id": "a", "payload": "x"}]},
     "references"),
    ({"name": "X", "license": "Apache 2", "payloads": [{"id": "a", "payload": "x"}]}, "license"),
    ({"name": "X", "schema_version": "2", "payloads": [{"id": "a", "payload": "x"}]}, "schema_version"),
    ({"name": "V", "type": "firewall", "patterns": [{"header": "server"}]}, "type"),
    ({"name": "V", "type": "waf", "patterns": [{"header": "server", "regex": "("}]}, "patterns[0].regex"),
])
def test_each_problem_gets_one_clear_error(plugin, field):
    errors = [f for f in ps.check_plugin(plugin) if f["level"] == "error"]
    assert [f["field"] for f in errors] == [field]
    assert errors[0]["message"]


def test_likely_mistakes_are_warnings():
    found = ps.check_plugin({"name": "X", "schema_version": 1, "payloads": [
        {"id": "a", "payload": "x", "cve": "CVE-21-1"}, {"id": "a", "payload": "y"}]})
    assert all(f["level"] == "warning" for f in found)
    assert {f["field"] for f in found} == {"schema_version", "payloads[a].cve", "payloads[a].id"}


def test_the_loader_skips_plugins_for_a_newer_schema_or_wafmap(tmp_path, monkeypatch):
    (tmp_path / "now.yaml").write_text(GOOD, encoding="utf-8")
    (tmp_path / "schema.yaml").write_text('schema_version: "2"\nname: S\npayloads: [{id: a, payload: x}]\n',
                                          encoding="utf-8")
    (tmp_path / "engine.yaml").write_text('min_wafmap_version: "99.0.0"\nname: E\npayloads: [{id: a, payload: x}]\n',
                                          encoding="utf-8")
    monkeypatch.setattr(loader, "_engine_version", lambda: "1.1.0")
    warnings = []
    plugins = loader.load_plugins(str(tmp_path), warnings)
    assert [p["name"] for p in plugins] == ["ACME_SQLI"]
    assert any("schema 2" in w and "schema.yaml" in w for w in warnings)
    assert any("needs wafmap 99.0.0" in w and "engine.yaml" in w for w in warnings)


def test_an_unknown_engine_version_never_skips_a_plugin(tmp_path, monkeypatch):
    (tmp_path / "engine.yaml").write_text('min_wafmap_version: "99.0.0"\nname: E\npayloads: [{id: a, payload: x}]\n',
                                          encoding="utf-8")
    monkeypatch.setattr(loader, "_engine_version", lambda: "dev")
    assert len(loader.load_plugins(str(tmp_path), [])) == 1


def test_malformed_metadata_is_dropped_and_the_plugin_still_runs(tmp_path):
    (tmp_path / "p.yaml").write_text('name: P\nid: [not, text]\nversion: "1.2.0"\npayloads: [{id: a, payload: x}]\n',
                                     encoding="utf-8")
    warnings = []
    (plugin,) = loader.load_plugins(str(tmp_path), warnings)
    assert "id" not in plugin and plugin["version"] == "1.2.0"
    assert any("id ignored" in w for w in warnings)


def test_duplicate_names_and_ids_are_warned_not_refused(tmp_path, monkeypatch):
    for n in ("a", "b"):
        (tmp_path / f"{n}.yaml").write_text("name: SQL_Injection\nid: dup-id\npayloads: [{id: a, payload: x}]\n",
                                            encoding="utf-8")
    monkeypatch.setattr(loader, "extra_dirs", [str(tmp_path)])
    monkeypatch.delenv(loader.PLUGINS_ENV, raising=False)
    plugins = loader.load_attack_plugins()
    assert sum(1 for p in plugins if p["name"] == "SQL_Injection") == 3  # bundled + both copies still load
    assert any("3 plugins use the name 'sql_injection'" in w for w in loader.load_warnings)
    assert any("2 plugins use the id 'dup-id'" in w for w in loader.load_warnings)


def test_bundled_plugins_load_without_warnings(monkeypatch):
    monkeypatch.setattr(loader, "extra_dirs", [])
    monkeypatch.delenv(loader.PLUGINS_ENV, raising=False)
    loader.load_attack_plugins()
    assert loader.load_warnings == []


def _cli():
    # Imported late: test_cli.py checks the banner of a wafmap.cli first imported under a patched version.
    from wafmap.cli import cli

    return cli


def test_validate_command_exit_codes(tmp_path, monkeypatch):
    import wafmap.cli

    monkeypatch.setattr(wafmap.cli, "__version__", "1.1.0")  # GOOD needs wafmap 1.0.0 or later
    good, bad = tmp_path / "good.yaml", tmp_path / "bad.yaml"
    good.write_text(GOOD, encoding="utf-8")
    bad.write_text("name: B\npayloads: [{payload: x}]\n", encoding="utf-8")
    runner = CliRunner()

    ok = runner.invoke(_cli(), ["plugins", "validate", "--strict", str(good)])
    assert ok.exit_code == 0, ok.output
    assert "1 file checked: 0 errors, 0 warnings." in ok.output

    failed = runner.invoke(_cli(), ["plugins", "validate", str(tmp_path)])
    assert failed.exit_code == 1
    assert "payloads[0].id: is required" in failed.output
    assert "2 files checked: 1 error" in failed.output


def test_validate_reports_files_the_engine_would_not_load(tmp_path):
    (tmp_path / "x.yml").write_text("name: X\n", encoding="utf-8")
    (tmp_path / "broken.yaml").write_text("name: [unclosed\n", encoding="utf-8")
    result = CliRunner().invoke(_cli(), ["plugins", "validate", str(tmp_path)])
    assert result.exit_code == 1
    assert "not valid YAML" in result.output
    assert ".yaml files only" in result.output


def test_validate_bundled_plugins_pass(monkeypatch):
    from wafmap import plugins as loader

    # The bundled technique plugins need 1.4.0, whatever version the package under test reports.
    monkeypatch.setattr(loader, "_engine_version", lambda: "1.4.0")
    result = CliRunner().invoke(_cli(), ["plugins", "validate", BUNDLED])
    assert result.exit_code == 0, result.output
    assert "83 files checked: 0 errors, 0 warnings." in result.output


def test_a_payloads_request_is_checked_merged_with_its_plugins():
    plugin = {"name": "UPLOAD", "request": {"method": "POST"}, "payloads": [
        {"id": "a", "payload": "x", "request": {"multipart": {"fields": {"f": "{payload}"}}}}]}
    assert ps.check_plugin(plugin) == []
    plugin["request"] = {}
    assert [f["field"] for f in ps.check_plugin(plugin)] == ["payloads[a].request.multipart"]


HUGE = "0x" + "F" * 5000  # YAML reads it as an int too long for Python to print
HOSTILE = {
    "deep.yaml": "name: D\npayloads: " + "[" * 3000 + "]" * 3000 + "\n",
    "huge_name.yaml": f"name: {HUGE}\npayloads: [{{id: a, payload: x}}]\n",
    "huge_reference.yaml": f"name: R\nreferences: [{HUGE}]\npayloads: [{{id: a, payload: x}}]\n",
    "superscript_schema.yaml": 'name: S\nschema_version: "²"\npayloads: [{id: a, payload: x}]\n',
    "long_min_version.yaml": 'name: M\nmin_wafmap_version: "' + "9" * 5000 + '.0.0"\npayloads: [{id: a, payload: x}]\n',
}


def test_hostile_plugin_files_are_skipped_and_never_stop_the_others_loading(tmp_path, monkeypatch):
    for name, text in HOSTILE.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    (tmp_path / "good.yaml").write_text(GOOD, encoding="utf-8")
    monkeypatch.setattr(loader, "_engine_version", lambda: "1.1.0")
    warnings = []
    names = sorted(p["name"] for p in loader.load_plugins(str(tmp_path), warnings))
    # The superscript schema is malformed metadata, dropped with a warning; the plugin itself still runs.
    assert names == ["ACME_SQLI", "S"]
    text = "\n".join(warnings)
    for name, why in [("deep.yaml", "nested"), ("huge_name.yaml", "number too long"),
                      ("huge_reference.yaml", "number too long"), ("long_min_version.yaml", "needs wafmap")]:
        assert any(name in w and why in w for w in warnings), (name, text)
    assert "schema_version ignored" in text


def test_validate_reports_hostile_files_without_crashing(tmp_path):
    for name, text in HOSTILE.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    det = "name: D\ntype: waf\n"
    (tmp_path / "body_regex.yaml").write_text(det + "block_page:\n  body_regex: 5\n", encoding="utf-8")
    (tmp_path / "nested_regex.yaml").write_text(
        det + 'patterns:\n  - header: server\n    regex: "' + "(" * 2000 + ")" * 2000 + '"\n', encoding="utf-8")
    (tmp_path / "statuses.yaml").write_text(
        'name: X\nmatch_criteria: {blocked_statuses: ["²"]}\npayloads: [{id: a, payload: x}]\n', encoding="utf-8")
    result = CliRunner().invoke(_cli(), ["plugins", "validate", str(tmp_path)])
    assert result.exit_code == 1, result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)  # not a crash
    assert "8 files checked" in result.output
    assert "body_regex: must be a list" in result.output
    assert "blocked_statuses: should be a list of HTTP status codes" in result.output


def test_schema_versions_written_differently_all_count():
    for value in ("2", 2, "2.0", 2.0):
        assert "schema 2" in ps.compatibility({"schema_version": value}, "1.1.0"), value
    for value in ("1", 1, "1.0", True, "²", "two"):
        assert ps.compatibility({"schema_version": value}, "1.1.0") is None, value


def test_metadata_must_match_whole_values_and_payload_ids_must_be_usable():
    assert ps._metadata_problem("id", "ab\n") and ps._metadata_problem("tags", ["x\n"])
    assert ps._metadata_problem("references", ["https://example.com/\n"])
    assert ps._metadata_problem("id", "ab") is None
    for pid in (0, False, [], ""):
        found = ps.check_plugin({"name": "X", "payloads": [{"id": pid, "payload": "x"}]})
        assert ("error", "payloads[0].id") in _levels(found), pid


@pytest.mark.parametrize("regex, problem", [
    ("^cache-[a-z0-9]+-[a-z]{3}", None),
    ("(^|,)\\s*1\\.1 google\\s*(,|$)", None),
    ("^(?:ab)+", None),
    ("Reference #\\d+\\.[0-9a-f]+\\.\\d{10}\\.[0-9a-f]+", None),
    # shapes the 1.2.0 review found slow despite the first rules
    (".*.*=", "repeats . or a negated"),
    ("(?s).*\\x00", "repeats . or a negated"),
    ("[^x]+y", "repeats . or a negated"),
    ("\\d+\\d+\\d+\\d+x", "starts with a repetition"),
    ("(?=.*x)(?=.*y)", "lookahead or lookbehind"),
    ("a[a-z]+b", "right after text it can match"),
    ("x\\w+a\\w+=", "right after text it can match"),
    ("a\\d{0,5000}\\d{0,5000}x", "right after text it can match"),
    ("(a+)+$", "repeats inside a repetition"),
    ("(a*)*", "repeats inside a repetition"),
    ("(?:\\d{2})+", "repeats inside a repetition"),
    ("(a|aa)*b", "alternatives inside a repetition"),
    ("(x)\\1", "backreference"),
    ("(?P<a>x)(?P=a)", "backreference"),
    ("[", "isn't a valid regular expression"),
    ("a" * 201, "longer than 200"),
    # choices that multiply: each one is harmless, together they never finish
    ("(?:a?){32}b", "too many ways"),
    ("x" + "a?" * 40 + "a{30}", "too many ways"),
    ("x" + "a{0,32}" * 6 + "b", "too many ways"),
    ("x[ab]{0,32}[ab]{0,32}[ab]{0,32}c", "too many ways"),
    ("(?:a?b?){6}c", "too many ways"),
    ("^a+" + "a?" * 26 + "b", "too many ways"),
    ("(?:ab|a\\b)" * 8 + "!", "too many ways"),
    ("^(?:aa?)+c", "too many ways"),
    ("^(?:a?a?)+b", "too many ways"),
    # the same parts in small numbers, and counts that leave no choice
    ("https?://(?:www\\.)?example\\.com", None),
    ("v\\d{1,2}\\.\\d{1,2}", None),
    ("\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}", None),
    ("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", None),
    ("(?:cat|dog|bird)-(?:red|green|blue)-(?:one|two|six)-(?:up|down)-(?:in|out)-(?:x|y)-(?:a|b)", None),
])
def test_regex_limits(regex, problem):
    found = ps.regex_problem(regex)
    assert (found is None) if problem is None else (problem in found)


@pytest.mark.parametrize("value, problem", [
    ("104.16.0.0/13", None), ("2606:4700::/32", None), ("76.76.21.21/32", None),
    ("10.0.0.0/8", "public"), ("203.0.113.0/24", "public"), ("8.0.0.0/7", "broader"), ("2600::/12", "broader"),
    ("not-a-network", "isn't an IP network"), (12, "must be text"),
])
def test_ip_range_limits(value, problem):
    found = ps.ip_range_problem(value)
    assert (found is None) if problem is None else (problem in found)


def test_detection_plugins_with_unsafe_signals_fail_validation():
    plugin = {"name": "X", "type": "cdn", "patterns": [{"header": "server", "regex": "(a+)+"}],
              "block_page": {"body_regex": ["(x)\\1"]}, "ip_ranges": ["10.0.0.0/8"]}
    fields = {f["field"] for f in ps.check_plugin(plugin) if f["level"] == "error"}
    assert {"patterns[0].regex", "block_page.body_regex[0]", "ip_ranges[0]"} <= fields
    assert ps.detection_load_problem({"name": "X", "cookies": ["c"] * 101}) == "cookies has more than 100 entries"


def test_accepted_regexes_stay_fast_on_hostile_input():
    """Every pattern the rules accept, from a pile of random ones, runs in well under a second on
    the most text wafmap ever gives a regex (the 1.2.0 review found several that took minutes)."""
    import random
    import re
    import time

    random.seed(7)
    atoms = ["a", "b", "x", "-", "\\.", "#", "\\d+", "\\w+", "[a-z]+", "[0-9a-f]+", "\\s*", "\\d{2}", "-?",
             "(a|b)", "^", "$", ".{0,9}", "a?", "\\w?", "[ab]{0,5}", "\\w{1,3}", "a{0,32}", "(?:a?){3}",
             "(?:ab?){2}", "(?:a|ab)", "(?:\\w|\\w\\b)", "(?:a?b?){2}"]
    texts = ["a" * ps.MAX_REGEX_BODY, "1" * ps.MAX_REGEX_BODY, "a1" * (ps.MAX_REGEX_BODY // 2),
             "a-" * (ps.MAX_REGEX_BODY // 2), " " * ps.MAX_REGEX_BODY, "#1" * (ps.MAX_REGEX_BODY // 2)]
    slowest = 0.0
    accepted = 0
    for _ in range(1500):
        pattern = "".join(random.choice(atoms) for _ in range(random.randint(2, 9)))
        if ps.regex_problem(pattern):
            continue
        accepted += 1
        for text in texts:
            start = time.perf_counter()
            re.search(pattern, text, re.IGNORECASE)
            slowest = max(slowest, time.perf_counter() - start)
    assert slowest < 0.25
    assert accepted > 100  # the rules still leave room to write patterns


@pytest.mark.parametrize("a, b", [("XSS", "xss"), ("SQL_Injection", "sql-injection"), ("XSS", "XſS"),
                                  ("Akamai", "Akamai​"), ("Akamai", "Ａkamai")])
def test_names_compare_on_folded_letters_and_digits(a, b):
    assert ps.name_key(a) == ps.name_key(b)


def test_two_repeats_need_a_separator_the_first_cant_match():
    assert "two repetitions" in ps.regex_problem("#\\w+a\\d+")  # a: a separator \\w+ can match
    assert ps.regex_problem("^s\\d+\\.\\d+,vs\\d+") is None
