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
    assert count == 68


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


def test_validate_bundled_plugins_pass():
    result = CliRunner().invoke(_cli(), ["plugins", "validate", BUNDLED])
    assert result.exit_code == 0, result.output
    assert "68 files checked: 0 errors, 0 warnings." in result.output


def test_a_payloads_request_is_checked_merged_with_its_plugins():
    plugin = {"name": "UPLOAD", "request": {"method": "POST"}, "payloads": [
        {"id": "a", "payload": "x", "request": {"multipart": {"fields": {"f": "{payload}"}}}}]}
    assert ps.check_plugin(plugin) == []
    plugin["request"] = {}
    assert [f["field"] for f in ps.check_plugin(plugin)] == ["payloads[a].request.multipart"]
