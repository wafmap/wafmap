import re
from wafmap.gui import create_app


def test_gui_index_page():
    app = create_app()
    client = app.test_client()

    response = client.get("/")

    assert response.status_code == 200
    assert b"<title>wafmap</title>" in response.data


def test_gui_categories_endpoint():
    client = create_app().test_client()

    response = client.get("/api/categories")

    assert response.status_code == 200
    cats = response.get_json()["categories"]
    assert cats and all(c["name"] and c["payloads"] > 0 for c in cats)
    assert [c["name"] for c in cats] == sorted(c["name"] for c in cats)


def test_gui_health_endpoint():
    app = create_app()
    client = app.test_client()

    response = client.get("/api/health")

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["ok"] is True
    assert payload["service"] == "wafmap-gui"


def test_gui_discover_endpoint(monkeypatch):
    app = create_app()
    client = app.test_client()

    monkeypatch.setattr(
        "wafmap.gui.run_discover",
        lambda payload: {
            "command": "discover",
            "target": "https://example.com",
            "detected": ["Cloudflare"],
            "evidence": {"Cloudflare": {"header": "CF-Ray", "value": "123"}},
            "possible": [],
            "status_code": 200,
        },
    )

    response = client.post("/api/discover", json={"url": "example.com"})
    data = response.get_json()
    assert response.status_code == 200
    assert data["command"] == "discover"
    assert data["detected"] == ["Cloudflare"]


def test_gui_test_endpoint(monkeypatch):
    app = create_app()
    client = app.test_client()

    monkeypatch.setattr(
        "wafmap.gui.run_signature_test",
        lambda payload: {
            "command": "test",
            "target": "https://example.com",
            "summary": {"total": 1, "blocked": 1, "passed": 0, "errors": 0, "blocked_pct": 100.0, "passed_pct": 0.0, "coverage": "HIGH"},
            "results": [
                {
                    "category": "SQL_Injection",
                    "cwe": "SQL Injection (CWE-89)",
                    "id": "boolean_true",
                    "payload_display": "' OR '1'='1' --",
                    "status": "BLOCKED",
                    "http_code": 403,
                }
            ],
        },
    )

    response = client.post("/api/test", json={"url": "example.com", "confirmed": True})
    data = response.get_json()
    assert response.status_code == 200
    assert data["command"] == "test"
    assert data["summary"]["coverage"] == "HIGH"


def test_gui_rate_limit_endpoint(monkeypatch):
    app = create_app()
    client = app.test_client()

    monkeypatch.setattr(
        "wafmap.gui.run_rate_limit",
        lambda payload: {
            "command": "rate-limit",
            "target": "https://example.com",
            "summary": {"rate_limit_detected": True, "statuses": {"200": 3, "429": 1}},
        },
    )

    response = client.post("/api/rate-limit", json={"url": "example.com", "confirmed": True})
    data = response.get_json()
    assert response.status_code == 200
    assert data["command"] == "rate-limit"
    assert data["summary"]["rate_limit_detected"] is True


def test_gui_missing_url_rejected():
    app = create_app()
    client = app.test_client()

    response = client.post("/api/test", json={})
    payload = response.get_json()
    assert response.status_code == 400
    assert "url is required" in payload["error"]


def test_gui_discover_unreachable_target_returns_plain_error(monkeypatch):
    import requests
    from wafmap.discovery import DnsResult, Discovery

    monkeypatch.setattr("wafmap.gui.run_discovery", lambda url, session=None, timeout=5, probe=False: Discovery(
        target=url, http=None, dns=DnsResult(), evidence={},
        error="nope.example was not found in DNS. Check the hostname for typos.", error_detail="raw"))
    monkeypatch.setattr("wafmap.gui.run_signature_test", lambda payload: (_ for _ in ()).throw(
        requests.ConnectionError("[Errno 61] Connection refused")))
    client = create_app().test_client()

    discover = client.post("/api/discover", json={"url": "nope.example"})
    test = client.post("/api/test", json={"url": "nope.example", "confirmed": True})

    assert discover.status_code == 502
    assert discover.get_json()["error"] == "nope.example was not found in DNS. Check the hostname for typos."
    assert test.get_json()["error"] == "nope.example refused the connection on port 443."


def test_gui_serves_brand_logo_and_icons():
    client = create_app().test_client()

    page = client.get("/").data
    assert b'src="/static/brand/wafmap-logo-dark.svg"' in page
    assert b'rel="manifest" href="/static/brand/site.webmanifest"' in page
    assert b'<meta name="theme-color" content="#080F26">' in page
    for path in ("/favicon.ico", "/static/brand/favicon.svg", "/static/brand/apple-touch-icon.png",
                 "/static/brand/site.webmanifest", "/static/brand/icon-192.png",
                 "/static/brand/icon-512.png", "/static/brand/maskable-512.png",
                 "/static/brand/wafmap-logo-dark.svg"):
        response = client.get(path)
        assert response.status_code == 200, path
        response.close()


class _FakeServer:
    def __init__(self, port):
        self.port, self.served, self.closed = port, False, False

    def serve_forever(self):
        self.served = True

    def server_close(self):
        self.closed = True


def _fake_make_server(busy):
    def make_server(host, port, app, threaded=False, request_handler=None):
        if port in busy:
            raise OSError(48, "Address already in use")
        return _FakeServer(port)
    return make_server


import pytest


@pytest.fixture(autouse=True)
def _ports_look_free(monkeypatch):
    # The real port probe would depend on what this machine is running.
    monkeypatch.setattr("wafmap.gui._port_is_free", lambda host, port: None)


def test_gui_uses_next_free_port_and_opens_browser(monkeypatch, capsys):
    import webbrowser
    from wafmap import gui

    opened = []
    monkeypatch.setattr("werkzeug.serving.make_server", _fake_make_server(busy={8000, 8001}))
    monkeypatch.setattr(webbrowser, "open", opened.append)

    gui.main([])

    out = capsys.readouterr().out
    token = re.search(r"\?token=([A-Za-z0-9_-]{32})", out).group(1)
    assert opened == [f"http://127.0.0.1:8002/?token={token}"]  # the browser gets the token too
    assert f"running at http://127.0.0.1:8002/?token={token} (port 8000 was in use)" in out


def test_gui_default_port_is_8000_and_no_browser_flag(monkeypatch, capsys):
    import webbrowser
    from wafmap import gui

    opened = []
    monkeypatch.setattr("werkzeug.serving.make_server", _fake_make_server(busy=set()))
    monkeypatch.setattr(webbrowser, "open", opened.append)

    gui.main(["--no-browser"])

    assert opened == []
    assert re.search(r"running at http://127\.0\.0\.1:8000/\?token=[A-Za-z0-9_-]{32}\n", capsys.readouterr().out)


def test_gui_exits_clearly_when_no_port_is_free(monkeypatch):
    import pytest
    from wafmap import gui

    monkeypatch.setattr("werkzeug.serving.make_server", _fake_make_server(busy=set(range(8000, 8051))))
    with pytest.raises(SystemExit, match="Ports 8000-8050 on 127.0.0.1 are all in use"):
        gui.main(["--no-browser"])

    # An explicit --port is used as given, with no fallback.
    monkeypatch.setattr("werkzeug.serving.make_server", _fake_make_server(busy={9000}))
    with pytest.raises(SystemExit, match="Port 9000 on 127.0.0.1 is not available"):
        gui.main(["--port", "9000", "--no-browser"])


def test_gui_rate_limit_requires_confirmation_and_caps_window(monkeypatch):
    calls = []
    monkeypatch.setattr("wafmap.gui.run_rate_limit", lambda payload: calls.append(payload) or {"summary": {}})
    client = create_app().test_client()

    unconfirmed = client.post("/api/rate-limit", json={"url": "example.com"})
    too_long = client.post("/api/rate-limit", json={"url": "example.com", "confirmed": True, "window": 61})
    page = client.get("/").data

    assert unconfirmed.status_code == 400
    assert "Confirm that you are authorised" in unconfirmed.get_json()["error"]
    assert too_long.status_code == 400
    assert "between 1 and 60 seconds" in too_long.get_json()["error"]
    assert calls == []
    assert b'id="rate-review"' in page and b'id="confirm-box" data-consent' in page and b'max="60"' in page


def test_gui_rate_limit_caps_rps_and_has_no_user_agent_field(monkeypatch):
    calls = []
    monkeypatch.setattr("wafmap.gui.run_rate_limit", lambda payload: calls.append(payload) or {"summary": {}})
    client = create_app().test_client()

    too_fast = client.post("/api/rate-limit", json={"url": "example.com", "confirmed": True, "rps": 51})
    too_many_workers = client.post("/api/rate-limit", json={"url": "example.com", "confirmed": True, "concurrency": 500})
    page = client.get("/").data

    assert too_fast.status_code == 400 and "between 1 and 50" in too_fast.get_json()["error"]
    assert too_many_workers.status_code == 400
    assert calls == []
    assert b'id="rate-ua"' not in page


def test_gui_signature_test_requires_confirmation(monkeypatch):
    called = []
    monkeypatch.setattr("wafmap.gui.run_signature_test", lambda payload: called.append(payload) or {})
    client = create_app().test_client()

    response = client.post("/api/test", json={"url": "example.com"})

    assert response.status_code == 400
    assert "authorised" in response.get_json()["error"]
    assert called == []


def test_gui_signature_test_reports_blocked_normal_request(monkeypatch):
    monkeypatch.setattr("wafmap.gui.run_signature_test", lambda payload: {
        "command": "test", "error": "The normal request was already blocked (HTTP 403), so ...", "results": []})
    response = create_app().test_client().post("/api/test", json={"url": "example.com", "confirmed": True})

    assert response.status_code == 409
    assert response.get_json()["error"].startswith("The normal request was already blocked")


def test_gui_page_has_signature_confirmation_box():
    page = create_app().test_client().get("/").get_data(as_text=True)
    # One confirm step for both active tests: nothing is sent until its box is ticked.
    assert '<dialog id="confirm"' in page and 'id="confirm-box" data-consent' in page
    assert 'id="confirm-yes" value="yes" disabled' in page and "confirmed: true" in page


def test_gui_rate_limit_reports_refused_first_request(monkeypatch):
    monkeypatch.setattr("wafmap.gui.run_rate_limit", lambda payload: {
        "command": "rate-limit", "summary": {"error": "The first request was already refused (HTTP 403), ..."}})
    response = create_app().test_client().post("/api/rate-limit", json={"url": "example.com", "confirmed": True})

    assert response.status_code == 409
    assert response.get_json()["error"].startswith("The first request was already refused")


# ---- Hardening ----

import threading
import time

import pytest

import wafmap.gui as gui


def test_gui_refuses_requests_addressed_to_another_host():
    client = create_app().test_client()

    rebound = client.post("/api/discover", json={"url": "example.com"}, headers={"Host": "attacker.example:8000"})
    page = client.get("/", headers={"Host": "attacker.example:8000"})
    local = client.get("/api/health", headers={"Host": "127.0.0.1:8000"})
    ipv6 = client.get("/api/health", headers={"Host": "[::1]:8000"})

    assert rebound.status_code == 403 and "127.0.0.1 or localhost" in rebound.get_json()["error"]
    assert page.status_code == 403
    assert local.status_code == 200 and ipv6.status_code == 200


def test_gui_refuses_requests_from_other_sites():
    client = create_app().test_client()

    foreign = client.post("/api/discover", json={"url": "example.com"},
                          headers={"Host": "127.0.0.1:8000", "Origin": "https://attacker.example"})
    same = client.get("/api/health", headers={"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8000"})

    assert foreign.status_code == 403
    assert same.status_code == 200


def test_gui_allow_remote_accepts_other_host_names():
    client = create_app(allow_any_host=True).test_client()
    assert client.get("/api/health", headers={"Host": "192.168.1.20:8000"}).status_code == 200


def test_gui_sends_protective_headers():
    response = create_app().test_client().get("/")

    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"


@pytest.mark.parametrize("endpoint, extra", [("/api/discover", {}), ("/api/test", {"confirmed": True}),
                                             ("/api/rate-limit", {"confirmed": True})])
@pytest.mark.parametrize("timeout", ["abc", 0, 121, 100000, True])
def test_gui_rejects_bad_timeouts(monkeypatch, endpoint, extra, timeout):
    for name in ("run_discover", "run_signature_test", "run_rate_limit"):
        monkeypatch.setattr(gui, name, lambda *a, **k: pytest.fail("should not run"))
    response = create_app().test_client().post(endpoint, json={"url": "example.com", "timeout": timeout, **extra})

    assert response.status_code == 400
    assert response.get_json()["error"] == "Timeout must be between 1 and 120 seconds."


def test_gui_internal_errors_are_plain_unless_debug(monkeypatch, capsys):
    def boom(payload):
        raise KeyError("secret detail")

    monkeypatch.setattr(gui, "run_discover", boom)
    plain = create_app()
    debug = create_app()
    debug.debug = True

    quiet = plain.test_client().post("/api/discover", json={"url": "example.com"}).get_json()
    loud = debug.test_client().post("/api/discover", json={"url": "example.com"}).get_json()

    assert quiet["error"].startswith("wafmap hit an internal error (KeyError)")
    assert "secret detail" not in quiet["error"] and "detail" not in quiet
    assert "secret detail" in loud["detail"]
    assert "secret detail" in capsys.readouterr().err  # The traceback goes to the terminal.


def test_gui_main_refuses_a_reachable_host_without_allow_remote(monkeypatch):
    monkeypatch.setattr(gui, "_bind_server", lambda *a: pytest.fail("should not bind"))
    with pytest.raises(SystemExit) as exc:
        gui.main(["--host", "0.0.0.0", "--no-browser"])
    assert "Refusing to listen on 0.0.0.0" in str(exc.value) and "--allow-remote" in str(exc.value)


def test_gui_main_warns_with_allow_remote(monkeypatch, capsys):
    class Server:
        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    seen = {}
    monkeypatch.setattr(gui, "_bind_server", lambda app, host, ports, verbose=False: (seen.setdefault("app", app), Server())[1:] + (8000,))
    gui.main(["--host", "0.0.0.0", "--allow-remote", "--no-browser"])

    out, err = capsys.readouterr()
    assert "reachable on 0.0.0.0. Anyone who gets the address with its token" in err
    token = re.search(r"\?token=([A-Za-z0-9_-]+)", out).group(1)
    client = seen["app"].test_client()
    remote = {"Host": "192.168.1.20:8000"}
    assert client.get("/api/health", headers=remote).status_code == 401  # reachable, but not without the token
    assert client.get(f"/?token={token}", headers=remote).status_code == 302
    assert client.get("/api/health", headers=remote).status_code == 200



def test_gui_container_listens_everywhere_but_keeps_the_localhost_check(monkeypatch, capsys):
    import webbrowser

    class Server:
        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    seen = {}

    def bind(app, host, ports, verbose=False):
        seen.update(app=app, host=host, ports=ports)
        return Server(), 8000

    monkeypatch.setattr(gui, "_bind_server", bind)
    monkeypatch.setattr(webbrowser, "open", lambda url: pytest.fail("no browser in a container"))
    gui.main(["--container"])

    out, err = capsys.readouterr()
    assert seen["host"] == "0.0.0.0" and seen["ports"][0] == 8000
    assert "-p 127.0.0.1:8000:8000" in out and "no login" not in err
    token = re.search(r"\?token=([A-Za-z0-9_-]+)", out).group(1)
    local = {"Host": "localhost:8000"}

    # Without the token nothing answers, even to a client that claims to be localhost.
    client = seen["app"].test_client()
    assert client.get("/", headers=local).status_code == 401
    assert client.get("/api/health", headers=local).status_code == 401
    assert client.get("/?token=wrong", headers=local).status_code == 401

    # The printed address swaps the token for a cookie, then everything works.
    first = client.get(f"/?token={token}", headers=local)
    assert first.status_code == 302 and first.headers["Location"].endswith("/")
    cookie = first.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert client.get("/", headers=local).status_code == 200
    assert client.get("/api/health", headers=local).status_code == 200

    # A page using DNS rebinding is refused before the token matters.
    assert client.get("/api/health", headers={"Host": "evil.example:8000"}).status_code == 403
    # A second run has its own token: the first one's cookie doesn't open it.
    capsys.readouterr()
    gui.main(["--container"])
    assert client.get("/api/health", headers=local).status_code == 200  # first app, still fine
    other = seen["app"].test_client()
    assert other.get("/api/health", headers=local).status_code == 401


def test_gui_without_container_needs_no_token():
    client = create_app().test_client()
    assert client.get("/api/health").status_code == 200


def test_gui_container_refuses_a_host():
    with pytest.raises(SystemExit, match="leave out --host"):
        gui.main(["--container", "--host", "127.0.0.1"])

# ---- Background runs ----

def _wait(client, job_id, timeout=5):
    deadline = time.monotonic() + timeout
    while True:
        view = client.get(f"/api/jobs/{job_id}").get_json()
        if view["state"] != "running" or time.monotonic() > deadline:
            return view
        time.sleep(0.02)


def test_gui_job_runs_in_background_reports_progress_and_result(monkeypatch):
    release = threading.Event()

    def fake(payload, on_progress=None, should_stop=None):
        on_progress(3, {"200": 3})
        release.wait(2)
        return {"command": "rate-limit", "summary": {"error": None, "requests_sent": 50}}

    monkeypatch.setattr(gui, "run_rate_limit", fake)
    client = create_app().test_client()
    started = client.post("/api/jobs", json={"command": "rate-limit", "url": "example.com", "confirmed": True,
                                             "rps": 10, "window": 5})
    job = started.get_json()
    assert started.status_code == 202 and job["state"] == "running" and job["total"] == 50

    time.sleep(0.05)
    assert client.get(f"/api/jobs/{job['id']}").get_json()["done"] == 3
    release.set()
    done = _wait(client, job["id"])
    assert done["state"] == "done" and done["result"]["summary"]["requests_sent"] == 50


def test_gui_job_can_be_stopped(monkeypatch):
    def fake(payload, on_progress=None, should_stop=None, on_wait=None, on_planned=None):
        while not should_stop():
            time.sleep(0.01)
        return {"command": "test", "error": None, "stopped": "Stopped by you: sent 2 of 19 payloads.", "results": []}

    monkeypatch.setattr(gui, "run_signature_test", fake)
    client = create_app().test_client()
    job = client.post("/api/jobs", json={"command": "test", "url": "example.com", "confirmed": True}).get_json()

    client.post(f"/api/jobs/{job['id']}/stop")
    view = _wait(client, job["id"])
    assert view["state"] == "stopped" and view["abandoned"] is False
    assert view["result"]["stopped"].startswith("Stopped by you")


def test_gui_job_stops_when_the_page_stops_following_it(monkeypatch):
    monkeypatch.setattr(gui, "ABANDONED_AFTER", 0.1)
    stopped = threading.Event()

    def fake(payload, on_progress=None, should_stop=None):
        while not should_stop():
            time.sleep(0.01)
        stopped.set()
        return {"command": "rate-limit", "summary": {"error": None, "stopped_by_user": True}}

    monkeypatch.setattr(gui, "run_rate_limit", fake)
    client = create_app().test_client()
    client.post("/api/jobs", json={"command": "rate-limit", "url": "example.com", "confirmed": True})

    assert stopped.wait(2)  # Nobody asked for progress, so the run stopped by itself.


def test_gui_only_one_rate_limit_run_at_a_time(monkeypatch):
    release = threading.Event()

    def fake(payload, on_progress=None, should_stop=None):
        release.wait(2)
        return {"command": "rate-limit", "summary": {"error": None}}

    monkeypatch.setattr(gui, "run_rate_limit", fake)
    client = create_app().test_client()
    body = {"command": "rate-limit", "url": "example.com", "confirmed": True}

    first = client.post("/api/jobs", json=body)
    second = client.post("/api/jobs", json=body)
    direct = client.post("/api/rate-limit", json=body)
    assert first.status_code == 202
    assert second.status_code == 409 and "already running" in second.get_json()["error"]
    assert direct.status_code == 409

    release.set()
    _wait(client, first.get_json()["id"])
    assert client.post("/api/jobs", json=body).status_code == 202  # Free again once it ends.
    release.set()


def test_gui_job_failure_carries_the_reason(monkeypatch):
    monkeypatch.setattr(gui, "run_signature_test", lambda payload, **kw: {
        "command": "test", "error": "The normal request was already blocked (HTTP 403).", "results": []})
    client = create_app().test_client()
    job = client.post("/api/jobs", json={"command": "test", "url": "example.com", "confirmed": True}).get_json()

    view = _wait(client, job["id"])
    assert view["state"] == "failed" and view["error"].startswith("The normal request was already blocked")


def test_gui_job_checks_input_before_starting(monkeypatch):
    monkeypatch.setattr(gui, "run_rate_limit", lambda *a, **k: pytest.fail("should not run"))
    client = create_app().test_client()

    unconfirmed = client.post("/api/jobs", json={"command": "rate-limit", "url": "example.com"})
    too_fast = client.post("/api/jobs", json={"command": "rate-limit", "url": "example.com", "confirmed": True, "rps": 99})
    unknown = client.post("/api/jobs", json={"command": "test", "url": "example.com", "confirmed": True, "only": "Nope"})
    missing = client.get("/api/jobs/nope")

    assert unconfirmed.status_code == 400 and too_fast.status_code == 400
    assert unknown.status_code == 400 and "Unknown attack categories: Nope" in unknown.get_json()["error"]
    assert missing.status_code == 404


def test_signature_engine_stops_when_asked():
    import wafmap.signature_tests as sigtest

    class Resp:
        status_code, headers, text, url, history = 200, {}, "ok", "https://example.com", []

    class Session:
        headers = {}
        def get(self, *a, **k): return Resp()
        def request(self, *a, **k): return Resp()
        def post(self, *a, **k): return Resp()

    plugins = [{"name": "X", "payloads": [{"id": str(i), "payload": "p"} for i in range(5)]}]
    calls = iter([False, False, True])
    run = sigtest.run_signature_test("https://example.com", plugins, Session(), should_stop=lambda: next(calls))

    assert len(run["rows"]) == 2
    assert run["stopped"] == "Stopped by you: sent 2 of 5 payloads."


# ---- Saving results ----

def test_gui_report_saves_signature_results_in_the_cli_shape():
    result = {"command": "test", "target": "https://Example.com/x", "summary": {}, "results": [
        {"category": "SQL_Injection", "cwe": "CWE-89", "id": "a", "payload_raw": "' OR 1=1", "payload_display": "' OR",
         "status": "BLOCKED", "http_code": 403, "reason": "HTTP 403"}]}
    client = create_app().test_client()

    as_json = client.post("/api/report", json={"format": "json", "data": result})
    as_html = client.post("/api/report", json={"format": "html", "data": result})

    assert as_json.status_code == 200
    assert as_json.get_json()["command"] == "signatures"
    # Columns are only ever added: 1.0.1 appended basis, plugin_id and plugin_version (None for this old-shaped row).
    assert as_json.get_json()["results"] == [["SQL_Injection", "CWE-89", "a", "' OR 1=1", "BLOCKED", 403, "HTTP 403",
                                              "query", "", None, None, None, None]]
    assert as_json.get_json()["wafmap_version"]
    assert 'filename="wafmap-signatures-example.com-' in as_json.headers["Content-Disposition"]
    assert as_html.mimetype == "text/html" and b"Signature test report" in as_html.data
    assert b"&#x27; OR 1=1" in as_html.data


def test_gui_report_rejects_bad_requests():
    client = create_app().test_client()
    assert client.post("/api/report", json={"format": "pdf", "data": {}}).status_code == 400
    assert client.post("/api/report", json={"format": "json"}).status_code == 400


def test_gui_page_has_stop_progress_and_save_controls():
    page = create_app().test_client().get("/").get_data(as_text=True)
    assert 'id="test-meter"' in page and 'id="rate-meter"' in page
    assert '"/api/jobs"' in page and "/stop" in page and "sendBeacon" in page
    assert 'data-save="html"' in page and 'id="test-count">every attack payload<' in page


def test_gui_page_discover_has_its_own_progress_and_failure_views():
    # Discover is one request, not a background run: it has no measured bar and no Stop.
    page = create_app().test_client().get("/").get_data(as_text=True)
    assert 'id="discover-meter"' not in page and 'data-stop="discover"' not in page
    assert '<div class="meter unknown">' in page and 'data-again="discover">Try again<' in page


@pytest.mark.parametrize("delay", ["abc", -1, 11, True])
def test_gui_rejects_a_bad_delay(delay):
    client = create_app().test_client()

    response = client.post("/api/jobs", json={"command": "test", "url": "example.com", "confirmed": True,
                                              "delay": delay})

    assert response.status_code == 400
    assert "Delay must be between 0 and 10 seconds." in response.get_json()["error"]


def test_gui_job_shows_a_rate_limit_wait(monkeypatch):
    seen = []

    def fake(payload, on_progress=None, should_stop=None, on_wait=None, on_planned=None):
        on_wait(10)
        while not should_stop() and not seen:
            time.sleep(0.01)
        on_wait(0)
        return {"command": "test", "error": None, "stopped": None, "results": []}

    monkeypatch.setattr(gui, "run_signature_test", fake)
    client = create_app().test_client()
    job = client.post("/api/jobs", json={"command": "test", "url": "example.com", "confirmed": True,
                                         "delay": 1.5}).get_json()
    for _ in range(100):
        view = client.get(f"/api/jobs/{job['id']}").get_json()
        if view["waiting"]:
            break
        time.sleep(0.01)
    seen.append(True)

    assert view["waiting"] == 10
    for _ in range(100):
        view = client.get(f"/api/jobs/{job['id']}").get_json()
        if view["state"] != "running":
            break
        time.sleep(0.01)
    assert (view["state"], view["waiting"]) == ("done", 0)


def test_gui_page_has_the_delay_field_and_wait_message():
    page = create_app().test_client().get("/").get_data(as_text=True)

    assert 'id="test-delay"' in page
    assert 'delay: num("#test-delay", 0)' in page
    assert "Rate limited: waiting " in page
    assert "(based on " in page


def test_every_default_user_agent_carries_the_version():
    import wafmap
    from wafmap import rate_limiter

    version = wafmap.__version__

    own = f"wafmap/{version} (https://wafmap.com)"
    assert gui.resolve_user_agent(None) == own
    assert gui.resolve_user_agent("  ") == own
    assert gui.resolve_user_agent("my-scanner") == "my-scanner"
    assert rate_limiter._identifying_user_agent() == own
    page = create_app().test_client().get("/").get_data(as_text=True)
    assert page.count(f'placeholder="{own}, random or your own"') == 1  # one set of request options
    assert "{{GUI_USER_AGENT}}" not in page


def test_gui_page_keeps_results_inside_a_phone_screen_and_findings_first():
    page = create_app().test_client().get("/").get_data(as_text=True)
    # A wide results table scrolls or becomes cards instead of widening the page.
    assert "grid-template-columns: minmax(0, 1fr)" in page and "table.cards" in page
    # Send stays grey until the authorisation box in the confirm step is ticked.
    assert "data-consent" in page and ".run:disabled, .run.locked" in page
    # Payloads that got through are listed first, and so are the categories with gaps.
    assert "PASSED: 0" in page and "b.c.through - a.c.through" in page


def test_gui_page_asks_for_one_site_and_shares_it_between_the_checks():
    page = create_app().test_client().get("/").get_data(as_text=True)
    assert page.count('autocomplete="url"') == 1 and 'id="site-url"' in page
    for name in ("discover", "test", "rate"):
        assert f'id="nav-{name}" data-view="{name}"' in page and f'id="{name}-view"' in page
    # One set of request options, not one per check.
    assert page.count('id="req-headers"') == 1 and "REQUEST_FIELDS" not in page


def test_gui_logs_each_request_only_with_verbose():
    from io import BytesIO
    from wafmap import gui

    def logged(verbose):
        handler = gui._request_handler(verbose)
        lines = []
        request = handler.__new__(handler)  # Only the logging is under test, not a live socket.
        request.requestline, request.command, request.client_address = "GET /api/jobs/abc HTTP/1.1", "GET", ("127.0.0.1", 5000)
        request.log = lambda kind, message, *args: lines.append(message % args)
        request.log_request(200)
        return lines

    assert logged(False) == []
    assert len(logged(True)) == 1 and "/api/jobs/abc" in logged(True)[0]


def test_gui_prints_errors_and_warnings_without_verbose(capsys):
    from wafmap import gui

    client = create_app().test_client()
    client.post("/api/test", json={"url": "https://site.test"})  # not confirmed: refused
    err = capsys.readouterr().err
    assert "warning: POST /api/test (400):" in err and "authorised" in err

    gui.log_problem("warning", "Skipping plugin 'X': missing payloads list.", once=True)
    gui.log_problem("warning", "Skipping plugin 'X': missing payloads list.", once=True)
    assert capsys.readouterr().err.count("Skipping plugin 'X'") == 1

    assert client.get("/api/health").status_code == 200
    assert capsys.readouterr().err == ""  # requests that worked stay quiet


def test_gui_terminal_lines_carry_no_control_characters(capsys):
    client = create_app().test_client()
    client.get("/%1b[2J%1b]0;owned%07x%0d%0afake line")
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "\x1b" not in err and "\x07" not in err and "\r" not in err
    assert "warning: GET /[2J]0;ownedx fake line (404)" in err


def test_the_page_footer_links_to_the_website_and_names_the_version():
    from wafmap import __version__
    page = gui.page_html()
    assert '<footer class="foot">' in page
    assert 'href="https://wafmap.com"' in page
    assert 'rel="noopener noreferrer"' in page
    assert f"wafmap {__version__}" in page
    assert "{{VERSION}}" not in page


def test_the_page_asks_before_each_run_by_default():
    page = gui.page_html()
    assert 'data-assume-yes=""' in page
    assert "Asked again before each run." in page
    assert "{{ASSUME_YES}}" not in page


@pytest.mark.parametrize("flag", ["--yes", "-y"])
def test_gui_yes_keeps_the_authorisation_boxes_ticked(monkeypatch, flag):
    class Server:
        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    seen = {}
    monkeypatch.setattr(gui, "_bind_server", lambda app, host, ports, verbose=False: (seen.setdefault("app", app), Server())[1:] + (8000,))
    gui.main([flag, "--no-browser", "--no-token"])

    client = seen["app"].test_client()
    page = client.get("/", headers={"Host": "127.0.0.1:8000"}).get_data(as_text=True)
    assert 'data-assume-yes="1"' in page
    # The server still refuses a run that doesn't say it is authorised.
    response = client.post("/api/jobs", json={"command": "test", "url": "https://example.com"},
                           headers={"Host": "127.0.0.1:8000"})
    assert response.status_code == 400


def test_gui_checks_placements_and_marks_movable_categories():
    client = gui.create_app().test_client()
    base = {"command": "test", "url": "https://example.com", "confirmed": True}
    for bad, message in ((["body"], "Unknown placement"), ("json", "Placements must be a list")):
        response = client.post("/api/jobs", json={**base, "placements": bad}, headers={"Host": "127.0.0.1:8000"})
        assert response.status_code == 400 and message in response.get_json()["error"]
    cats = {c["name"]: c for c in client.get("/api/categories", headers={"Host": "127.0.0.1:8000"}).get_json()["categories"]}
    assert cats["SQL_Injection"]["movable"] is True and cats["NON_BROWSER_CLIENT"]["movable"] is False


def test_gui_job_total_counts_every_placement(monkeypatch):
    monkeypatch.setattr("wafmap.plugins.load_attack_plugins", lambda: [
        {"name": "SQL_Injection", "payloads": [{"id": "a", "payload": "'"}, {"id": "b", "payload": "<b>"}]},
        {"name": "NON_BROWSER_CLIENT", "request": {"header": "User-Agent"}, "payloads": [{"id": "c", "payload": "curl/8"}]}])
    base = {"url": "https://example.com", "confirmed": True}
    assert gui.check_request("test", base) == 3
    assert gui.check_request("test", {**base, "placements": ["query", "json", "cookie"]}) == 7


# --desktop: the mode an app uses to show the web UI in its own window.

DESKTOP_TOKEN = "a" * 64


def _desktop_server(port_chosen=43210):
    class Server:
        def __init__(self, port):
            self.server_port = port or port_chosen

        def serve_forever(self):
            pass

        def server_close(self):
            pass

    return lambda host, port, app, threaded=False, request_handler=None: Server(port)


def test_gui_desktop_reads_token_from_stdin_and_prints_one_ready_line(monkeypatch, capsys):
    import io
    import json
    import webbrowser
    from wafmap import gui, __version__

    bound = []
    monkeypatch.setattr("sys.stdin", io.StringIO(DESKTOP_TOKEN + "\n"))
    monkeypatch.setattr(gui, "_exit_when_stdin_closes", lambda: None)  # the real one ends the process
    monkeypatch.setattr(webbrowser, "open", lambda url: pytest.fail("--desktop never opens a browser"))
    real_create_app = gui.create_app
    monkeypatch.setattr(gui, "create_app", lambda **kw: bound.append(kw) or real_create_app(**kw))
    monkeypatch.setattr("werkzeug.serving.make_server", _desktop_server())

    gui.main(["--desktop"])

    out = capsys.readouterr().out
    assert len(out.splitlines()) == 1  # stdout carries the ready line and nothing else
    ready = json.loads(out)
    assert ready == {"event": "ready", "protocol": 1, "port": 43210, "engine": __version__,
                     "cookie": gui.token_cookie_name(DESKTOP_TOKEN)}
    assert bound[0]["token"] == DESKTOP_TOKEN and bound[0]["cookie_samesite"] == "Lax"
    assert bound[0]["allow_any_host"] is False
    assert DESKTOP_TOKEN not in out  # the token never leaves through stdout


def test_gui_desktop_refuses_a_bad_token_and_remote_options(monkeypatch):
    import io
    from wafmap import gui

    monkeypatch.setattr(gui, "_exit_when_stdin_closes", lambda: pytest.fail("not reached"))
    for bad in ("", "short\n", "a" * 40 + " b\n", "a" * 300 + "\n"):
        monkeypatch.setattr("sys.stdin", io.StringIO(bad))
        with pytest.raises(SystemExit, match="access token on the first line of stdin"):
            gui.main(["--desktop"])
    monkeypatch.setattr("sys.stdin", None)
    with pytest.raises(SystemExit, match="access token"):
        gui.main(["--desktop"])
    for extra in (["--host", "127.0.0.1"], ["--container"], ["--allow-remote"]):
        with pytest.raises(SystemExit, match=f"127.0.0.1 only; leave out {extra[0]}"):
            gui.main(["--desktop", *extra])


def test_gui_desktop_cookie_is_lax_and_works_without_the_token_address():
    from wafmap import gui

    client = gui.create_app(token=DESKTOP_TOKEN, cookie_samesite="Lax").test_client()
    local = {"Host": "127.0.0.1:43210"}
    assert client.get("/api/health", headers=local).status_code == 401
    # The icon is public (browsers ask for it before the cookie exists); nothing else is.
    assert client.get("/favicon.ico", headers=local).status_code == 200
    assert client.get("/favicon.ico", headers={"Host": "evil.example"}).status_code == 403
    first = client.get(f"/?token={DESKTOP_TOKEN}", headers=local)
    assert first.status_code == 302 and "SameSite=Lax" in first.headers["Set-Cookie"]
    assert "HttpOnly" in first.headers["Set-Cookie"]

    # An app may set the cookie itself and never put the token in an address.
    # (The Cookie header, not set_cookie(): its arguments changed between Werkzeug versions.)
    fresh = gui.create_app(token=DESKTOP_TOKEN, cookie_samesite="Lax").test_client(use_cookies=False)
    name = gui.token_cookie_name(DESKTOP_TOKEN)
    health = fresh.get("/api/health", headers={**local, "Cookie": f"{name}={DESKTOP_TOKEN}"})
    assert health.status_code == 200 and health.get_json()["protocol"] == 1
    assert fresh.get("/api/health", headers={**local, "Cookie": f"{name}={'b' * 64}"}).status_code == 401
    assert fresh.post("/api/discover", json={"url": "https://example.com"},
                      headers={**local, "Origin": "https://evil.example"}).status_code == 403


def test_gui_port_zero_reports_the_port_it_got():
    from wafmap import gui

    server, port = gui._bind_server(gui.create_app(), "127.0.0.1", [0])
    try:
        assert port == server.server_port and port > 0
    finally:
        server.server_close()


def test_gui_desktop_end_to_end_as_an_app_starts_it(tmp_path):
    """A real engine process, started the way an app does: token on stdin, ready line, exit on EOF."""
    import json
    import subprocess
    import sys
    import time
    import urllib.error
    import urllib.request
    from wafmap import gui

    engine = subprocess.Popen([sys.executable, "-m", "wafmap.gui", "--desktop"], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
    try:
        engine.stdin.write(DESKTOP_TOKEN + "\n")
        engine.stdin.flush()
        ready = json.loads(engine.stdout.readline())
        assert ready["event"] == "ready" and ready["port"] > 0
        assert DESKTOP_TOKEN not in " ".join(engine.args)
        base = f"http://127.0.0.1:{ready['port']}"

        def get(path, cookie=None):
            req = urllib.request.Request(base + path, headers={"Cookie": cookie} if cookie else {})
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return resp.status, json.loads(resp.read() or b"null")
            except urllib.error.HTTPError as exc:
                return exc.code, None

        assert get("/api/health")[0] == 401 and get("/")[0] == 401
        status, body = get("/api/health", f"{ready['cookie']}={DESKTOP_TOKEN}")
        assert status == 200 and body["version"] == ready["engine"]
        assert ready["cookie"] == gui.token_cookie_name(DESKTOP_TOKEN)

        engine.stdin.close()  # the app quit or crashed
        deadline = time.monotonic() + 10
        while engine.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert engine.returncode == 0
        assert engine.stdout.read() == ""  # nothing after the ready line
    finally:
        if engine.poll() is None:
            engine.kill()
        engine.wait(timeout=10)
        for pipe in (engine.stdout, engine.stderr):
            pipe.close()



def _capture_app(monkeypatch):
    class Server:
        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    seen = {}
    monkeypatch.setattr(gui, "_bind_server", lambda app, host, ports, verbose=False: (seen.setdefault("app", app), Server())[1:] + (8000,))
    return seen


def test_gui_requires_the_printed_token_by_default(monkeypatch, capsys):
    """DK3: the standalone web UI needs the token, so other programs on the computer can't drive it."""
    seen = _capture_app(monkeypatch)
    gui.main(["--no-browser"])
    token = re.search(r"\?token=([A-Za-z0-9_-]+)", capsys.readouterr().out).group(1)

    client = seen["app"].test_client()
    local = {"Host": "127.0.0.1:8000"}
    assert client.get("/api/health", headers=local).status_code == 401
    page = client.get("/", headers=local)  # a bookmark without the token: a page that says what to do
    assert page.status_code == 401 and page.mimetype == "text/html"
    assert "needs the access token" in page.get_data(as_text=True)
    assert client.post("/api/discover", json={"url": "https://example.com"}, headers=local).is_json
    first = client.get(f"/?token={token}", headers=local)
    assert first.status_code == 302 and "SameSite=Strict" in first.headers["Set-Cookie"]
    assert client.get("/api/health", headers=local).status_code == 200
    assert "no access token, or the wrong one" in capsys.readouterr().err


def test_gui_no_token_keeps_the_old_behaviour(monkeypatch, capsys):
    seen = _capture_app(monkeypatch)
    gui.main(["--no-browser", "--no-token"])
    out = capsys.readouterr().out
    assert "running at http://127.0.0.1:8000 with no access token" in out and "token=" not in out
    assert seen["app"].test_client().get("/api/health", headers={"Host": "127.0.0.1:8000"}).status_code == 200

    for other in ("--container", "--desktop"):
        with pytest.raises(SystemExit, match="always use an access token; leave out --no-token"):
            gui.main([other, "--no-token"])


def test_gui_no_token_with_allow_remote_warns_there_is_no_login(monkeypatch, capsys):
    _capture_app(monkeypatch)
    gui.main(["--host", "0.0.0.0", "--allow-remote", "--no-browser", "--no-token"])
    assert "It has no login: anyone who can reach it" in capsys.readouterr().err


# ---- requests the web UI must answer plainly ------------------------------------------------------

import pytest  # noqa: E402


@pytest.mark.parametrize("path", ["/api/discover", "/api/test", "/api/rate-limit", "/api/jobs", "/api/report"])
@pytest.mark.parametrize("body", ["[1]", '"text"', "5", "true"])
def test_gui_refuses_a_json_body_that_is_not_an_object(path, body):
    response = create_app().test_client().post(path, data=body, content_type="application/json")
    assert response.status_code == 400 and response.get_json() == {"error": "Send the request as a JSON object."}


def test_gui_token_check_answers_401_for_a_token_that_is_not_ascii():
    client = create_app(token="s3cret-token").test_client()
    assert client.get("/?token=%C3%A9").status_code == 401
    client.set_cookie("wafmap_token", "é")
    assert client.get("/api/health").status_code == 401
    assert client.get("/?token=s3cret-token").status_code == 302  # the right one still gets in


@pytest.mark.parametrize("payload, message", [
    ({"url": "http://[::1"}, "is not a valid URL or host name"),
    ({"url": "http://a..b.invalid/"}, "is not a valid URL or host name"),
    ({"url": "example.com", "user_agent": 5}, "The User-Agent must be text."),
    ({"url": "example.com", "headers": "X-Note: snow☃man"}, "can't carry"),
    ({"url": "example.com", "user_agent": "Mozilla/5.0 snow☃man"}, "The User-Agent has a character HTTP headers can't carry"),
    ({"url": "example.com", "user_agent": "Mozilla/5.0\r\nX-Other: 1"}, "The User-Agent has a control character"),
])
def test_gui_refuses_what_it_cannot_send(monkeypatch, payload, message):
    monkeypatch.setattr("wafmap.gui.run_discover", lambda payload: pytest.fail("a request was about to be sent"))
    response = create_app().test_client().post("/api/discover", json=payload)
    assert response.status_code == 400 and message in response.get_json()["error"]


def test_gui_rate_limit_refuses_another_method_and_reads_null_as_the_default(monkeypatch):
    import wafmap.gui as gui

    client = create_app().test_client()
    refused = client.post("/api/rate-limit", json={"url": "example.com", "confirmed": True, "method": "DELETE"})
    assert refused.status_code == 400 and refused.get_json()["error"] == "The method must be GET or POST."

    seen = {}
    monkeypatch.setattr(gui, "test_rate_limiter", lambda **kwargs: seen.update(kwargs) or {"error": None, "statuses": {}})
    answered = client.post("/api/rate-limit", json={"url": "example.com", "confirmed": True, "rps": "null",
                                                    "window": "null", "timeout": "null", "concurrency": "null"})
    assert answered.status_code == 200, answered.get_json()
    assert (seen["rps"], seen["window"], seen["timeout"], seen["concurrency"]) == (10, 5, gui.DEFAULT_TIMEOUT, None)


def test_gui_discover_reads_a_null_timeout_as_the_default(monkeypatch):
    import wafmap.gui as gui
    from wafmap.discovery import Discovery, DnsResult, FetchResult

    seen = {}

    def fake(url, session=None, timeout=5, probe=False):
        seen["timeout"] = timeout
        headers = {"Set-Cookie": "session=SECRET-9f3a71; Path=/"}
        return Discovery(target=url, http=FetchResult(url=url, status_code=200, headers=headers), dns=DnsResult(),
                         evidence={}, waf={"state": "not_run", "detail": "not tested", "response": {"headers": headers}})

    monkeypatch.setattr(gui, "run_discovery", fake)
    response = create_app().test_client().post("/api/discover", json={
        "url": "https://user:s3cretpw@example.com/", "timeout": "null", "cookie": "session=SECRET-9f3a71"})

    assert response.status_code == 200 and seen["timeout"] == gui.DEFAULT_TIMEOUT
    text = response.get_data(as_text=True)
    # What the page shows, and what its reports are made from, carries neither secret.
    assert "SECRET-9f3a71" not in text and "s3cretpw" not in text
    assert response.get_json()["target"] == "https://example.com/"
    assert response.get_json()["waf_test"]["response"]["headers"]["Set-Cookie"] == "session=(not shown); Path=/"


@pytest.mark.parametrize("value", ["70000", "-5", "http", "8000.5"])
def test_gui_port_must_be_a_port(value, capsys):
    import wafmap.gui as gui

    with pytest.raises(SystemExit) as stopped:
        gui.main(["--no-browser", "--port", value])
    assert stopped.value.code == 2 and "the port must be a number from 0 to 65535" in capsys.readouterr().err


def test_gui_run_again_repeats_what_was_run():
    import wafmap.gui as gui

    page = gui.page_html()
    # Discover: the test request goes again only if the last run sent it. A refused normal request
    # gives state "inconclusive" with probe_sent false, which must not turn into a probe.
    assert 'runDiscover((lastResult.discover?.waf_test || {}).probe_sent === true)' in page
    assert 'state !== "not_run"' not in page
    # A refused normal request's response is not headed as a test request's.
    assert 'testResponse(waf.response, waf.response_of)' in page and '"Normal request response"' in page
    # Text from the site loses the characters that reorder or hide it before it is escaped.
    assert '\\u202a-\\u202e' in page[page.index("const esc = "):page.index("const esc = ") + 200]
    # Signature gaps and Rate limits: request options are read when the run starts, not when it was set up.
    assert page.count("withOptions(body, ") == 2
    for setup in ("const body = {\n        url: site, delay:", "const body = { url: site, method:"):
        start = page.index(setup)
        assert "reqOpts()" not in page[start:page.index("askConfirm(", start)]


def test_gui_user_agent_is_checked_before_a_run_starts(monkeypatch):
    monkeypatch.setattr(gui, "run_signature_test", lambda *a, **k: pytest.fail("a request was about to be sent"))
    monkeypatch.setattr(gui, "run_rate_limit", lambda *a, **k: pytest.fail("a request was about to be sent"))
    client = create_app().test_client()

    refused = client.post("/api/jobs", json={"command": "test", "url": "example.com", "confirmed": True,
                                             "user_agent": "Mozilla/5.0 snow☃man"})
    assert refused.status_code == 400 and "The User-Agent has a character HTTP headers can't carry" in refused.get_json()["error"]
    # "random" and an empty value are still for the run to work out.
    for agent in ("random", "", None):
        gui.check_request("discover", {"url": "example.com", "user_agent": agent})  # no BadInput


def test_gui_stop_on_rate_limiting_says_where_the_delay_field_is(monkeypatch):
    engine_note = "Stopped early: 3 responses in a row were HTTP 429. Sent 3 of 4 payloads. " + gui.sigtest.RATE_LIMIT_HINT
    monkeypatch.setattr(gui, "_select_plugins", lambda payload: ([], 0))
    monkeypatch.setattr(gui.sigtest, "run_signature_test", lambda *a, **k: {
        "baseline": {"status_code": 200, "blocked": False, "error": None}, "rows": [], "planned": 4,
        "stopped": engine_note, "waits": 0, "waited_seconds": 0.0, "delay": 0.0, "placements": ["query"],
        "skipped_placements": []})

    note = gui.run_signature_test({"url": "example.com"})["stopped"]

    assert note.startswith("Stopped early: 3 responses in a row were HTTP 429. Sent 3 of 4 payloads. ")
    assert note.endswith('Choose "Change set-up" and set a Delay under "More options: delay between payloads" '
                         "to stay under the site's rate limit.")
    assert "Request options" not in note
    # The note uses the page's own words for the button, the section and the field.
    page = gui.page_html()
    assert ">Change set-up</button>" in page and "<summary>More options: delay between payloads</summary>" in page
    assert '<label for="test-delay">Delay (s)</label>' in page
    options = page[page.index('<dialog id="options"'):]
    assert "Delay" not in options[:options.index("</dialog>")]


def test_gui_run_stopped_because_the_page_left_does_not_say_stopped_by_you(monkeypatch):
    monkeypatch.setattr(gui, "ABANDONED_AFTER", 0.1)
    returned = threading.Event()

    def fake(payload, on_progress=None, should_stop=None, on_wait=None, on_planned=None):
        while not should_stop():
            time.sleep(0.01)
        returned.set()
        # The engine has one stop rule and one sentence for it, whoever asked for the stop.
        return {"command": "test", "error": None, "stopped": "Stopped by you: sent 2 of 19 payloads.", "results": [],
                "evasion": {"stopped": "Stopped by you: sent 1 of 9 variants.", "rows": []}}

    monkeypatch.setattr(gui, "run_signature_test", fake)
    client = create_app().test_client()
    job = client.post("/api/jobs", json={"command": "test", "url": "example.com", "confirmed": True}).get_json()
    assert job["abandoned"] is False

    assert returned.wait(2)  # Nobody asked for progress, so wafmap stopped the run.
    view = _wait(client, job["id"])
    assert view["state"] == "stopped" and view["abandoned"] is True
    left = "Stopped because the page stopped asking for progress (closed, or asleep in the background)"
    assert view["result"]["stopped"] == left + ": sent 2 of 19 payloads."
    assert view["result"]["evasion"]["stopped"] == left + ": sent 1 of 9 variants."
    # The rate-limit view words it in the page, from the same sentence and the job's "abandoned".
    page = gui.page_html()
    assert 'const PAGE_LEFT = "' + left + '";' in page
    assert '(left ? PAGE_LEFT : "Stopped by you")' in page and "render(data, run)" in page


def test_gui_host_on_another_loopback_address_answers_requests_addressed_to_it(monkeypatch, capsys):
    seen = _capture_app(monkeypatch)
    gui.main(["--host", "127.0.0.2", "--no-browser", "--no-token"])
    assert "running at http://127.0.0.2:8000" in capsys.readouterr().out

    client = seen["app"].test_client()
    assert client.get("/api/health", headers={"Host": "127.0.0.2:8000"}).status_code == 200
    # Only that address is added: another loopback address or any host name is still refused.
    for host in ("127.0.0.3:8000", "attacker.example:8000", "127.0.0.2.attacker.example:8000"):
        assert client.get("/api/health", headers={"Host": host}).status_code == 403
    foreign = client.get("/api/health", headers={"Host": "127.0.0.2:8000", "Origin": "https://attacker.example"})
    assert foreign.status_code == 403
    # Without --host 127.0.0.2 that address is not one this UI answers to.
    assert create_app().test_client().get("/api/health", headers={"Host": "127.0.0.2:8000"}).status_code == 403

    assert gui.own_loopback_address("127.0.0.2") == "127.0.0.2"
    for other in ("127.0.0.1", "::1", "localhost", "0.0.0.0", "192.168.1.20", "example.com"):
        assert gui.own_loopback_address(other) is None


def test_gui_page_repeats_a_failed_discover_as_it_was_asked_for():
    page = gui.page_html()
    # A failed run leaves no result, so Try again goes by what that run asked for, never by an older result.
    assert "if (!lastResult.discover) return runDiscover(askedProbe);" in page
    assert "askedProbe = !!probe;" in page
    failed = page[page.index("} catch (err) {", page.index("async function runDiscover(")):]
    failed = failed[:failed.index('part("discover", "fail")')]
    assert "delete lastResult.discover;" in failed and 'qs("#site-note").textContent = "";' in failed


def test_gui_page_counts_and_response_cells_say_what_the_rows_say():
    page = gui.page_html()
    # Response column: "HTTP" only in front of a status number, in both tables.
    assert page.count('"HTTP " + r.http_code') == 1 and "/^[1-9][0-9]{2}$/.test(String(r.http_code" in page
    assert "responseCell(r, true)" in page and "responseCell(r, r.result == null)" in page
    # Evasion: a dropped variant is not counted as held, and the bar counts it with "no answer".
    assert "|| r.dropped)" not in page
    assert "(s.errors || 0) + (s.rate_limited || 0) + (s.dropped || 0)" in page
    # Rate limits: a run with no response to its burst names no rate.
    assert "} else if (!s.responses_received) {" in page
    assert 's.all_failed || !s.responses_received ? "Nothing measured"' in page


def test_gui_terminal_line_for_a_failed_run_leaves_out_the_url_password(monkeypatch, capsys):
    def fails(payload, **kwargs):
        return {"command": "test", "error": "The normal request failed.", "results": []}

    monkeypatch.setattr(gui, "run_signature_test", fails)
    client = create_app().test_client()
    typed = ("http://user:Secretpw123@example.com/", "user:Secretpw123@example.com", "  http://user:Secretpw123@example.com/",
             "http://user:Secret pw123@example.com/", "http://user:Secretpw123/x@example.com/")
    for url in typed:
        job = client.post("/api/jobs", json={"command": "test", "url": url, "confirmed": True}).get_json()
        assert _wait(client, job["id"])["state"] == "failed"
    err = capsys.readouterr().err
    assert err.count("Signature test of ") == len(typed) and "Secret" not in err
    assert err.count("example.com") == 4 and err.count("Signature test of the site failed") == 1


def test_gui_mistyped_header_is_not_echoed_to_the_page_or_the_terminal(capsys):
    client = create_app().test_client()
    answer = client.post("/api/discover", json={"url": "example.com", "headers": "Authorization Bearer TopSecretBearer123"})
    assert answer.status_code == 400
    assert "TopSecretBearer123" not in answer.get_data(as_text=True) + capsys.readouterr().err
