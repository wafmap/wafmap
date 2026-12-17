"""Evasion in the web UI (1.4.0): the checkbox's request fields, the second phase in the same
job, stopping, and the reports."""

import time

import pytest

import wafmap.gui as gui
from wafmap import evasion, plugins as plugin_loader
from wafmap.gui import create_app
from tests.test_evasion import CASE, ENCODINGS, SQL_PLUGIN, technique, waf  # noqa: F401  (waf is a fixture)


# Two variants with the same request shape (a form body padded to 8 KB).
TWO_FORMS = technique("TWO_FORMS", "request", [
    ("plain_case", [{"placement": "form"}, {"pad_body": {"bytes": 8192}}]),
    ("other_case", [{"case": "alternate"}, {"placement": "form"}, {"pad_body": {"bytes": 8192}}]),
], applies_to="any")


@pytest.fixture
def setup(monkeypatch):
    monkeypatch.setattr(gui, "_select_plugins", lambda payload: ([SQL_PLUGIN], 1))
    monkeypatch.setattr(plugin_loader, "load_evasion_plugins", lambda: [CASE, ENCODINGS])
    return create_app().test_client()


def _wait(client, job_id, timeout=10):
    deadline = time.monotonic() + timeout
    while True:
        view = client.get(f"/api/jobs/{job_id}").get_json()
        if view["state"] != "running" or time.monotonic() > deadline:
            return view
        time.sleep(0.02)


def _job(client, url, **extra):
    body = {"command": "test", "url": url, "confirmed": True, **extra}
    return client.post("/api/jobs", json=body)


@pytest.mark.parametrize("extra, message", [
    ({"evasion": "yes"}, "evasion must be true or false"),
    ({"evasion": True, "evasion_controls": "some"}, "Evasion controls must be one of"),
    ({"evasion": True, "max_evasion_requests": 0}, "between 1 and 2000"),
    ({"evasion": True, "max_evasion_requests": 2001}, "between 1 and 2000"),
    ({"evasion": True, "max_evasion_requests": 1e400}, "between 1 and 2000"),  # JSON Infinity
    ({"evasion": True, "techniques": 5}, "Techniques must be text"),
    ({"evasion": True, "techniques": "nonesuch"}, "Unknown techniques: nonesuch"),
])
def test_bad_evasion_fields_are_refused_before_anything_is_sent(setup, waf, extra, message):
    url, server = waf
    response = _job(setup, url, **extra)
    assert response.status_code == 400 and message in response.get_json()["error"]
    assert server.seen == []


def test_without_evasion_the_result_has_no_evasion_section(setup, waf):
    url, _ = waf
    view = _wait(setup, _job(setup, url).get_json()["id"])
    assert view["state"] == "done" and view["phase"] == "signatures"
    assert "evasion" not in view["result"] and "evasion_view" not in view["result"]


def test_the_second_phase_runs_in_the_same_job(setup, waf):
    url, server = waf
    job = _job(setup, url, evasion=True, techniques="case-alternation").get_json()
    assert job["total"] == 1  # the signature phase; Evasion gives its own total when it starts
    view = _wait(setup, job["id"])
    assert view["state"] == "done" and view["phase"] == "evasion"
    assert view["done"] <= view["total"]
    ev, shown = view["result"]["evasion"], view["result"]["evasion_view"]
    assert ev["settings"] == {"controls": "first", "max_requests": evasion.DEFAULT_MAX_REQUESTS,
                              "techniques": "case-alternation"}
    assert [t["name"] for t in ev["techniques"]] == ["CASE_ALTERNATION"]
    assert [r["result"] for r in ev["rows"]] == [evasion.GOT_THROUGH]  # the test WAF matches case-sensitively
    assert shown["kind"] == "through" and "1 got through" in shown["headline"]
    assert shown["sent_in"] == ["Query string"]
    # Signature results are untouched by the second phase.
    assert [r["status"] for r in view["result"]["results"]] == ["BLOCKED"]


def test_the_page_gets_why_variants_were_skipped_grouped(setup, waf, monkeypatch):
    """Two variants in one request shape that is rate limited: the page's view has one reason, counted
    twice, and the HTML report lists it too."""
    url, server = waf
    monkeypatch.setattr(plugin_loader, "load_evasion_plugins", lambda: [TWO_FORMS])
    server.state.update(limit_posts=set(range(1, 50)), retry_after=None)  # no Retry-After: nothing to wait for
    view = _wait(setup, _job(setup, url, evasion=True).get_json()["id"])
    ev, shown = view["result"]["evasion"], view["result"]["evasion_view"]
    assert len(ev["skipped_variants"]) == 2 and ev["rows"] == []
    assert shown["skipped"] == [
        {"reason": "Form body, 8 KB of padding: its normal request was rate limited (HTTP 429)", "count": 2}]
    assert "view.skipped" in setup.get("/").get_data(as_text=True)  # the page draws the groups
    html = setup.post("/api/report", json={"format": "html", "data": view["result"]}).get_data(as_text=True)
    assert "Skipped variants" in html and "<td>2</td><td>Form body, 8 KB of padding: its normal request" in html


def test_stopping_during_evasion_keeps_both_phases(setup, waf, monkeypatch):
    url, server = waf
    many = technique("MANY", "syntax", [(f"v{i}", [{"replace": {" ": " " * (i + 2)}}]) for i in range(30)])
    monkeypatch.setattr(plugin_loader, "load_evasion_plugins", lambda: [many])
    client = setup
    job = _job(client, url, evasion=True, delay=0.05).get_json()  # 30 variants take over a second
    for _ in range(500):
        view = client.get(f"/api/jobs/{job['id']}").get_json()
        if view["phase"] == "evasion" and view["done"] >= 3:
            break
        time.sleep(0.01)
    client.post(f"/api/jobs/{job['id']}/stop")
    view = _wait(client, job["id"])
    assert view["state"] == "stopped"
    result = view["result"]
    assert [r["status"] for r in result["results"]] == ["BLOCKED"]
    assert 0 < len(result["evasion"]["rows"]) < 30 and result["evasion"]["stopped"]


def test_reports_carry_the_evasion_section_but_not_the_page_view(setup, waf):
    url, _ = waf
    view = _wait(setup, _job(setup, url, evasion=True).get_json()["id"])
    data = view["result"]
    as_json = setup.post("/api/report", json={"format": "json", "data": data})
    assert as_json.status_code == 200
    body = as_json.get_json()
    assert body["evasion"]["rows"] and "evasion_view" not in body
    as_html = setup.post("/api/report", json={"format": "html", "data": data}).get_data(as_text=True)
    assert "<h2 style=\"margin-bottom:4px\">Evasion</h2>" in as_html and "Held against" in as_html


def test_categories_list_the_techniques(setup):
    data = setup.get("/api/categories").get_json()
    assert [t["name"] for t in data["techniques"]] == ["ENCODINGS", "CASE_ALTERNATION"]  # by family, then name
    assert data["techniques"][1] == {"id": "case-alternation", "name": "CASE_ALTERNATION", "family": "syntax",
                                     "description": "", "variants": 1, "source": "local"}
    assert data["evasion_max_requests"] == evasion.DEFAULT_MAX_REQUESTS


def test_the_page_has_the_evasion_checkbox_collapsed():
    page = gui.page_html()
    assert 'id="test-evasion"' in page and '<div id="test-evasion-options" hidden>' in page
    assert "Evasion: also test encoded and reshaped versions of blocked payloads" in page
    assert "bypass" not in page.lower()


def test_a_local_technique_without_a_text_name_is_skipped(tmp_path, monkeypatch):
    """A local technique plugin named null or a list is skipped by the loader, so /api/categories
    (and the attack category picker with it) keeps working."""
    (tmp_path / "bad.yaml").write_text("name: null\nfamily: syntax\napplies_to: any\nvariants:\n"
                                       "  - id: up\n    transforms: [{case: upper}]\n", encoding="utf-8")
    monkeypatch.setattr(plugin_loader, "extra_dirs", [str(tmp_path)])
    names = [t["name"] for t in plugin_loader.load_evasion_plugins()]
    assert None not in names
    assert any("name must be a non-empty string" in w for w in plugin_loader.evasion_warnings)
    response = create_app().test_client().get("/api/categories")
    assert response.status_code == 200 and "techniques" in response.get_json()
