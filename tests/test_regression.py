"""
Regression snapshot of what the bundled plugins load as and how a signature run reports.

Loader, validation and engine changes must not change how an existing plugin behaves. This
test compares a compact summary of every bundled plugin (selection name, payload IDs,
where each payload is sent, CVEs, blocking criteria, detection signals) and the fields of
a result row and summary with tests/fixtures/regression.json.

A deliberate change, such as a new or edited bundled plugin, updates the snapshot:

    WAFMAP_UPDATE_SNAPSHOT=1 pytest tests/test_regression.py

then review the diff of tests/fixtures/regression.json before committing it.
"""
import json
import os
from pathlib import Path

import pytest

from wafmap import plugins as plugin_loader
from wafmap import signature_tests as sigtest

SNAPSHOT = Path(__file__).parent / "fixtures" / "regression.json"


def _attack(plugin: dict) -> dict:
    match = plugin.get("match_criteria") or {}
    return {
        "cve": sigtest.cve_ids(plugin),
        "cwe": plugin.get("cwe"),
        "mitre_ttps": plugin.get("mitre_ttps"),
        "blocked_statuses": sorted(sigtest._normalize_statuses(match.get("blocked_statuses"))),
        "error_signatures": len(match.get("error_signatures") or []),
        "payloads": [
            {"id": p["id"], "cve": sigtest.cve_ids(plugin, p),
             "sent_in": sigtest.placements_for(sigtest.payload_plugin(plugin, p), list(sigtest.PLACEMENTS))}
            for p in plugin["payloads"]
        ],
    }


def _detection(plugin: dict) -> dict:
    block = plugin.get("block_page") or {}
    return {
        "type": plugin.get("type"),
        "edge": bool(plugin.get("edge")),
        "patterns": len(plugin.get("patterns") or []),
        "weak": sum(1 for p in plugin.get("patterns") or [] if isinstance(p, dict) and p.get("weight") == "weak"),
        "cookies": len(plugin.get("cookies") or []),
        "cname": len(plugin.get("cname") or []),
        "block_page": sorted(block),
    }


def _canned_run() -> dict:
    """One run against a fake site: the shape of rows and summary, not their values."""

    class Resp:
        def __init__(self, code):
            self.status_code, self.headers, self.text, self.url, self.history = code, {}, "", "https://site.test", []

    class Session:
        def get(self, url, params=None, timeout=5, headers=None):
            return Resp(403 if params and params.get("q") != sigtest.BASELINE_VALUE else 200)

    plugin = {"name": "SNAP", "cwe": "CWE-1", "payloads": [{"id": "a", "payload": "x"}]}
    result = sigtest.run_signature_test("https://site.test", [plugin], Session(), timeout=1)
    return {"row_fields": list(result["rows"][0]), "result_fields": sorted(result),
            "summary_fields": list(sigtest.summarize(result["rows"]))}


def _evasion_shape() -> dict:
    """The fields of an evasion row, summary and export object (signatures --evasion, 1.4.0)."""
    from wafmap import evasion
    from wafmap import evasion_transforms as et

    item = {"plugin": {"name": "SNAP", "cwe": "CWE-1"}, "payload": {"id": "a", "payload": "x"},
            "technique": {"name": "T", "family": "syntax"}, "variant": {"id": "v"},
            "rendered": et.render("x", [{"case": "upper"}], "query"), "control_id": "snap/a@query",
            "row": {"basis": "status", "placement": "query"}}
    row = evasion._row(item, 403, {"status": sigtest.BLOCKED, "reason": "", "vendor": None,
                                   "reached_app": False, "basis": "status"})
    return {"row_fields": list(row), "summary_fields": list(evasion.summarize([], {})),
            "export_fields": list(evasion.export({}, {}))}


def _snapshot() -> dict:
    here = os.path.dirname(plugin_loader.__file__)
    attacks, warnings = sigtest.prepare_plugins(plugin_loader.load_plugins(os.path.join(here, "attacks")))
    assert warnings == []
    detection = plugin_loader.load_plugins(os.path.join(here, "detection"))
    return {
        "attack": {p["name"]: _attack(p) for p in attacks},
        "attack_names": sigtest.plugin_names(attacks),
        "detection": {p["name"]: _detection(p) for p in detection},
        "detection_order": [p["name"] for p in detection],
        "run": _canned_run(),
        "evasion": _evasion_shape(),
    }


def test_bundled_plugins_and_result_shape_match_the_snapshot(monkeypatch):
    monkeypatch.setattr(sigtest, "block_page_matcher", lambda: (lambda result: None))
    monkeypatch.setattr(sigtest, "match_block_page", lambda result: None)
    current = json.loads(json.dumps(_snapshot()))
    if os.environ.get("WAFMAP_UPDATE_SNAPSHOT"):
        SNAPSHOT.write_text(json.dumps(current, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        pytest.skip("snapshot written: review the diff of tests/fixtures/regression.json")
    expected = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    for section in expected:
        assert current[section] == expected[section], (
            f"'{section}' changed. If that was intended, run WAFMAP_UPDATE_SNAPSHOT=1 pytest "
            "tests/test_regression.py and review the diff.")
    assert set(current) == set(expected)
