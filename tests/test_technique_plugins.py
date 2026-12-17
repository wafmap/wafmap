"""Technique plugins (1.4.0): the third plugin kind, its checks, loading and the plugin commands."""
import json
import copy

import pytest
import yaml
from click.testing import CliRunner

from wafmap import plugin_schema, plugins as loader, updates

SQL_COMMENTS = {
    "schema_version": "1",
    "id": "sql-inline-comments",
    "version": "1.0.0",
    "author": "wafmap",
    "license": "Apache-2.0",
    "min_wafmap_version": "1.4.0",
    "references": ["https://dev.mysql.com/doc/refman/8.4/en/comments.html"],
    "name": "SQL_INLINE_COMMENTS",
    "description": "Writes spaces as SQL comments, which the database reads as whitespace.",
    "family": "syntax",
    "applies_to": {"categories": ["SQL_Injection", "AUTH_ATTACK"], "sent_in": ["query", "form", "json"]},
    "variants": [
        {"id": "comment_spaces", "description": "Every space becomes /**/",
         "transforms": [{"replace": {" ": "/**/"}}]},
        {"id": "comment_spaces_encoded", "description": "The same, then double percent-encoded",
         "transforms": [{"replace": {" ": "/**/"}}, {"double_percent_encode": {"chars": "special"}}]},
    ],
}
BODY_LIMIT = {
    "name": "BODY_INSPECTION_LIMIT",
    "family": "request",
    "applies_to": "any",
    "variants": [
        {"id": "form_8k", "transforms": [{"placement": "form"}, {"pad_body": {"bytes": 8192}}]},
        {"id": "json_128k", "transforms": [{"placement": "json"}, {"pad_body": {"bytes": 131072}}]},
    ],
}
ATTACK = {"name": "LOCAL_ATTACK", "payloads": [{"id": "one", "payload": "' OR 1=1 -- "}]}


@pytest.fixture(autouse=True)
def _engine_is_1_4(monkeypatch):
    """The example plugins need wafmap 1.4.0, the version technique plugins first shipped in, whatever
    version the package under test reports."""
    monkeypatch.setattr(loader, "_engine_version", lambda: "1.4.0")


@pytest.fixture(autouse=True)
def _no_bundled_techniques(monkeypatch, tmp_path):
    """These tests build their own technique sets; the bundled starter set is tested in
    test_technique_updates.py."""
    empty = tmp_path / "no-bundled-techniques"
    empty.mkdir()
    monkeypatch.setattr(loader, "EVASION_DIR", str(empty))


def _errors(plugin, strict=False):
    return [f for f in plugin_schema.check_plugin(plugin, strict=strict) if f["level"] == plugin_schema.ERROR]


def _write(folder, name, data):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _installed_by_1_4(community=True):
    """The state.json a 1.4 update leaves: downloaded techniques are only loaded with it."""
    state = updates.data_dir() / updates.STATE_NAME
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps({"sequence": 1, "techniques_sequence": 1, "community": community}), encoding="utf-8")


# ---- the kind and the validator ----

def test_variants_without_payloads_is_a_technique_plugin():
    assert plugin_schema.plugin_kind(SQL_COMMENTS) == "technique"
    assert plugin_schema.plugin_kind({**ATTACK, "variants": []}) == "attack"
    assert plugin_schema.plugin_kind(ATTACK) == "attack"


def test_the_design_examples_are_valid():
    assert plugin_schema.check_plugin(SQL_COMMENTS, strict=True) == []
    assert _errors(BODY_LIMIT) == []


def test_payloads_and_variants_together_are_an_error():
    found = _errors({**ATTACK, "variants": SQL_COMMENTS["variants"]})
    assert any(f["field"] == "variants" and "not both" in f["message"] for f in found)


@pytest.mark.parametrize("change, field, message", [
    ({"family": "magic"}, "family", "must be encoding, syntax, request"),
    ({"applies_to": None}, "applies_to", "must be any, or a mapping"),
    ({"applies_to": "all"}, "applies_to", "must be any, or a mapping"),
    ({"applies_to": {"sent_in": ["query", "smtp"]}}, "applies_to", "sent_in entries must be among"),
    ({"applies_to": {"sent_in": ["body"]}}, "applies_to", "sent_in entries must be among"),
    ({"applies_to": {"categories": []}}, "applies_to", "list of 1-100"),
    ({"applies_to": {"tags": ["Not A Tag"]}}, "applies_to", "short lowercase words"),
    ({"applies_to": {"vendors": ["x"]}}, "applies_to", "has no field 'vendors'"),
    ({"variants": []}, "variants", "non-empty list"),
    ({"variants": [{"id": f"v{i}", "transforms": [{"case": "upper"}]} for i in range(51)]}, "variants", "at most 50"),
])
def test_plugin_level_errors(change, field, message):
    plugin = {**copy.deepcopy(SQL_COMMENTS), **change}
    assert any(f["field"] == field and message in f["message"] for f in _errors(plugin)), _errors(plugin)


def test_a_missing_applies_to_is_an_error():
    plugin = copy.deepcopy(SQL_COMMENTS)
    del plugin["applies_to"]
    assert any(f["field"] == "applies_to" and "is required" in f["message"] for f in _errors(plugin))


@pytest.mark.parametrize("variant, field, message", [
    ({"id": "bad", "transforms": [{"rot13": None}]}, "variants[bad].transforms", "unknown transform"),
    ({"id": "bad", "transforms": [{"percent_encode": {}}, {"case": "upper"}]}, "variants[bad].transforms",
     "comes after the encoding"),
    ({"id": "bad", "transforms": [{"placement": "json"}, {"percent_u": None}]}, "variants[bad].transforms",
     "fit no placement"),
    ({"id": "Bad Id", "transforms": [{"case": "upper"}]}, "variants[2].id", "is required"),
    ({"transforms": [{"case": "upper"}]}, "variants[2].id", "is required"),
    ({"id": "comment_spaces", "transforms": [{"case": "upper"}]}, "variants[comment_spaces].id",
     "used by another variant"),
    ("case", "variants[2]", "must be a mapping"),
])
def test_variant_level_errors(variant, field, message):
    plugin = copy.deepcopy(SQL_COMMENTS)
    plugin["variants"].append(variant)
    found = _errors(plugin)
    assert any(f["field"] == field and message in f["message"] for f in found), found


def test_a_plugin_whose_variants_are_all_broken_is_skipped():
    plugin = {**copy.deepcopy(BODY_LIMIT), "variants": [{"id": "x", "transforms": [{"rot13": None}]}]}
    assert any(f["field"] == "variants" and "no usable variant" in f["message"] for f in _errors(plugin))


def test_usable_technique_drops_broken_variants_only():
    plugin = copy.deepcopy(SQL_COMMENTS)
    plugin["variants"].append({"id": "broken", "transforms": [{"rot13": None}]})
    cleaned, notes = plugin_schema.usable_technique(plugin)
    assert [v["id"] for v in cleaned["variants"]] == ["comment_spaces", "comment_spaces_encoded"]
    assert len(notes) == 1 and "variants[broken]" in notes[0]
    assert plugin_schema.usable_technique({**plugin, "family": None})[0] is None


# ---- loading ----

@pytest.fixture
def local(tmp_path, monkeypatch):
    monkeypatch.setattr(loader, "extra_dirs", [str(tmp_path)])
    monkeypatch.delenv(loader.PLUGINS_ENV, raising=False)
    return tmp_path


def test_a_local_folder_may_hold_both_kinds(local):
    _write(local, "sql-inline-comments.yaml", SQL_COMMENTS)
    _write(local, "local-attack.yaml", ATTACK)
    techniques = loader.load_evasion_plugins()
    assert [(p["name"], p[loader.SOURCE_KEY]) for p in techniques] == [("SQL_INLINE_COMMENTS", "local")]
    attacks = loader.load_attack_plugins()
    assert "LOCAL_ATTACK" in [p["name"] for p in attacks]
    assert "SQL_INLINE_COMMENTS" not in [p["name"] for p in attacks]
    assert not [w for w in loader.load_warnings if "SQL_INLINE_COMMENTS" in w or "sql-inline" in w]
    assert loader.evasion_warnings == []


def test_broken_variants_are_skipped_with_a_warning(local):
    plugin = copy.deepcopy(SQL_COMMENTS)
    plugin["variants"].append({"id": "broken", "transforms": [{"rot13": None}]})
    _write(local, "sql-inline-comments.yaml", plugin)
    _write(local, "dead.yaml", {**BODY_LIMIT, "name": "DEAD", "family": "magic"})
    techniques = loader.load_evasion_plugins()
    assert [len(p["variants"]) for p in techniques] == [2]
    assert any("variants[broken]" in w and "unknown transform" in w for w in loader.evasion_warnings)
    assert any("Skipping technique plugin 'DEAD'" in w for w in loader.evasion_warnings)


def test_a_plugin_with_payloads_and_variants_is_skipped(local):
    _write(local, "both.yaml", {**ATTACK, "name": "BOTH", "variants": SQL_COMMENTS["variants"]})
    assert "BOTH" not in [p["name"] for p in loader.load_attack_plugins()]
    assert any("'BOTH'" in w and "both payloads and variants" in w for w in loader.load_warnings)
    assert loader.load_evasion_plugins() == []


def test_a_technique_for_a_newer_wafmap_is_skipped(local, monkeypatch):
    monkeypatch.setattr(loader, "_engine_version", lambda: "1.3.0")
    _write(local, "sql-inline-comments.yaml", SQL_COMMENTS)
    assert loader.load_evasion_plugins() == []


def test_downloaded_techniques_come_from_their_own_folder(monkeypatch):
    monkeypatch.setattr(loader, "extra_dirs", [])
    monkeypatch.delenv(loader.PLUGINS_ENV, raising=False)
    _write(updates.techniques_dir("official"), "sql-inline-comments.yaml", SQL_COMMENTS)
    _write(updates.techniques_dir("community"), "body.yaml", BODY_LIMIT)
    _write(updates.plugins_dir("official"), "stray.yaml", {**BODY_LIMIT, "name": "STRAY"})  # wrong folder
    _installed_by_1_4()
    found = {p["name"]: p[loader.SOURCE_KEY] for p in loader.load_evasion_plugins()}
    assert found == {"SQL_INLINE_COMMENTS": "official", "BODY_INSPECTION_LIMIT": "community"}
    assert "STRAY" not in [p["name"] for p in loader.load_attack_plugins()]
    monkeypatch.setattr(loader, "include_downloads", False)  # --source bundled
    assert loader.load_evasion_plugins() == []


def test_a_community_technique_never_replaces_an_official_one(monkeypatch):
    monkeypatch.setattr(loader, "extra_dirs", [])
    _write(updates.techniques_dir("official"), "a.yaml", SQL_COMMENTS)
    _write(updates.techniques_dir("community"), "a.yaml", {**SQL_COMMENTS, "version": "9.0.0"})
    _installed_by_1_4()
    found = loader.load_evasion_plugins()
    assert [(p["name"], p["version"]) for p in found] == [("SQL_INLINE_COMMENTS", "1.0.0")]
    assert any("already uses that name" in w for w in loader.evasion_warnings)


def test_downloads_an_older_engine_left_behind_are_not_loaded(monkeypatch):
    """wafmap 1.2/1.3 rewrite state.json without techniques_sequence (update or reset) and can turn
    community off: the technique files they leave behind aren't loaded."""
    monkeypatch.setattr(loader, "extra_dirs", [])
    monkeypatch.delenv(loader.PLUGINS_ENV, raising=False)
    _write(updates.techniques_dir("official"), "sql-inline-comments.yaml", SQL_COMMENTS)
    _write(updates.techniques_dir("community"), "body.yaml", BODY_LIMIT)
    assert loader.load_evasion_plugins() == []  # never updated by 1.4 (or reset by 1.3: no state)
    _installed_by_1_4(community=False)  # an older engine's update without --community
    assert [p["name"] for p in loader.load_evasion_plugins()] == ["SQL_INLINE_COMMENTS"]
    _installed_by_1_4(community=True)
    assert len(loader.load_evasion_plugins()) == 2


def test_reset_removes_downloaded_techniques():
    _write(updates.techniques_dir("official"), "a.yaml", SQL_COMMENTS)
    assert updates.reset()
    assert not (updates.data_dir() / "techniques").exists()


# ---- commands ----

def _cli():
    from wafmap.cli import cli  # imported late: test_cli checks the banner of a freshly imported CLI

    return cli


def test_plugins_validate_checks_technique_plugins(tmp_path):
    cli = _cli()
    _write(tmp_path / "good", "sql-inline-comments.yaml", SQL_COMMENTS)
    result = CliRunner().invoke(cli, ["plugins", "validate", "--strict", str(tmp_path / "good")])
    assert result.exit_code == 0, result.output
    broken = copy.deepcopy(SQL_COMMENTS)
    broken["variants"][0]["transforms"] = [{"rot13": None}]
    _write(tmp_path / "bad", "sql-inline-comments.yaml", broken)
    result = CliRunner().invoke(cli, ["plugins", "validate", str(tmp_path / "bad")])
    assert result.exit_code == 1
    assert "variants[comment_spaces].transforms" in result.output and "unknown transform" in result.output


def test_plugins_list_shows_technique_plugins(tmp_path, monkeypatch):
    cli = _cli()
    monkeypatch.setattr(loader, "extra_dirs", [])
    monkeypatch.delenv(loader.PLUGINS_ENV, raising=False)
    _write(tmp_path, "sql-inline-comments.yaml", SQL_COMMENTS)
    _write(tmp_path, "local-attack.yaml", ATTACK)
    result = CliRunner().invoke(cli, ["plugins", "list", "--plugins", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "Technique" in result.output and "SQL_INLINE_COMMENTS" in result.output and "syntax" in result.output
    assert "LOCAL_ATTACK" in result.output
    assert "missing payloads" not in result.output


def test_plugins_list_has_no_technique_table_without_techniques(monkeypatch):
    cli = _cli()
    monkeypatch.setattr(loader, "extra_dirs", [])
    monkeypatch.delenv(loader.PLUGINS_ENV, raising=False)
    result = CliRunner().invoke(cli, ["plugins", "list"])
    assert result.exit_code == 0 and "Technique" not in result.output
