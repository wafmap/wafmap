import pytest
import requests

import wafmap.signature_tests as signature_tests


class _FakeResponse:
    def __init__(self, status_code, text=""):
        self.status_code = status_code
        self.text = text


class _FakeSession:
    def get(self, url, params=None, timeout=5):
        return _FakeResponse(200, text="mysql_fetch(): SQL syntax error")

    def post(self, url, data=None, timeout=5):
        return _FakeResponse(200)


def test_test_signatures_marks_error_signature_as_reached_app(monkeypatch):
    plugins = [
        {
            "name": "SQL_INJECTION",
            "request": {"method": "GET", "param": "id"},
            "payloads": [{"id": "sig", "payload": "1"}],
            "match_criteria": {
                "blocked_statuses": [],
                "error_signatures": ["sql syntax", "mysql_fetch"],
            },
        }
    ]
    monkeypatch.setattr("wafmap.signature_tests._load_attack_plugins", lambda: plugins)

    results = signature_tests.test_signatures(
        "https://example.com",
        session=_FakeSession(),
        include_status=True,
    )

    entry = results["SQL_INJECTION_sig"]
    # A database error means the payload reached the app: it got through.
    assert entry["blocked"] is False
    assert entry["status"] == "PASSED"
    assert entry["http_status"] == 200
    assert entry["reached_app"] is True


def test_test_signatures_supports_case_insensitive_plugin_filter(monkeypatch):
    plugins = [
        {
            "name": "SQL_INJECTION",
            "request": {"method": "GET", "param": "id"},
            "payloads": [{"id": "sig", "payload": "1"}],
            "match_criteria": {"blocked_statuses": [403]},
        }
    ]
    monkeypatch.setattr("wafmap.signature_tests._load_attack_plugins", lambda: plugins)

    results = signature_tests.test_signatures(
        "https://example.com",
        session=_FakeSession(),
        plugin_filter=["sql_injection"],
    )

    assert "SQL_INJECTION_sig" in results


def test_test_signatures_posts_raw_body_when_param_missing(monkeypatch):
    plugins = [
        {
            "name": "COMMAND_EXECUTION",
            "request": {"method": "POST"},
            "payloads": [{"id": "raw", "payload": "whoami"}],
            "match_criteria": {"blocked_statuses": [403]},
        }
    ]
    monkeypatch.setattr("wafmap.signature_tests._load_attack_plugins", lambda: plugins)
    captured = {}

    class _PostSession:
        def get(self, url, params=None, timeout=5):
            return _FakeResponse(200)

        def post(self, url, data=None, timeout=5):
            captured["data"] = data
            return _FakeResponse(403)

    results = signature_tests.test_signatures(
        "https://example.com",
        session=_PostSession(),
        include_status=True,
    )

    assert captured["data"] == "whoami"
    assert results["COMMAND_EXECUTION_raw"]["blocked"] is True


def test_every_bundled_attack_plugin_is_well_formed():
    from wafmap.plugins import load_attack_plugins

    raw = load_attack_plugins()
    plugins, warnings = signature_tests.prepare_plugins(raw)

    assert warnings == []
    assert len(plugins) == len(raw)
    names = [p["name"] for p in plugins]
    assert len(names) == len(set(n.upper() for n in names)), "attack plugin names must be unique"
    for plugin in plugins:
        ids = [p["id"] for p in plugin["payloads"]]
        assert len(ids) == len(set(ids)), f"{plugin['name']}: payload ids must be unique"
        request = plugin.get("request") or {}
        # Only a header payload may be empty (an empty User-Agent); anywhere else it would test nothing.
        assert all(isinstance(p.get("payload"), str) and (p["payload"] or request.get("header"))
                   for p in plugin["payloads"]), plugin["name"]
        assert set(request) <= {"method", "param", "header", "location"}, plugin["name"]
        assert str(request.get("method", "GET")).upper() in {"GET", "POST"}, plugin["name"]
        assert request.get("location") in (None, "path"), plugin["name"]


class _Answer:
    def __init__(self, status_code, headers=None, text=""):
        self.status_code, self.headers, self.text, self.url = status_code, headers or {}, text, "https://site.test/"


class _ScriptedSession:
    """Answers the normal request with 200, then payload requests from a script (the last answer repeats)."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def get(self, url, params=None, timeout=5, headers=None):
        self.calls.append((params or {}).get("q"))
        if (params or {}).get("q") == signature_tests.BASELINE_VALUE:
            return _Answer(200)
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def _fake_clock(monkeypatch):
    """Make waits instant: _sleep moves a fake clock forward. Returns the list of slept seconds."""
    now, slept = [1000.0], []
    monkeypatch.setattr(signature_tests.time, "monotonic", lambda: now[0])

    def sleep(seconds):
        slept.append(seconds)
        now[0] += seconds

    monkeypatch.setattr(signature_tests, "_sleep", sleep)
    return slept


def _plugins(count):
    return [{"name": "XSS_INLINE", "payloads": [{"id": f"p{i}", "payload": f"x{i}"} for i in range(count)]}]


def test_retry_after_reads_seconds_and_http_dates():
    from email.utils import format_datetime
    from datetime import datetime, timedelta, timezone

    later = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=20), usegmt=True)

    assert signature_tests.retry_after(_Answer(429, {"Retry-After": "10"})) == 10
    assert 18 <= signature_tests.retry_after(_Answer(429, {"Retry-After": later})) <= 20
    assert signature_tests.retry_after(_Answer(429)) is None
    assert signature_tests.retry_after(_Answer(429, {"Retry-After": "soon"})) is None


def test_a_429_with_retry_after_is_waited_out_and_the_payload_sent_again(monkeypatch):
    slept = _fake_clock(monkeypatch)
    waits = []
    session = _ScriptedSession(_Answer(429, {"Retry-After": "10"}), _Answer(200))

    run = signature_tests.run_signature_test("https://site.test", _plugins(2), session, on_wait=waits.append)

    assert [row["status"] for row in run["rows"]] == ["PASSED", "PASSED"]
    assert session.calls == ["wafmap", "x0", "x0", "x1"]
    assert round(sum(slept), 1) == 10
    assert waits == [10, 0]
    assert (run["waits"], run["waited_seconds"], run["stopped"]) == (1, 10, None)


def test_a_429_without_retry_after_or_asking_too_long_is_not_waited(monkeypatch):
    slept = _fake_clock(monkeypatch)
    for answer, reason in [(_Answer(429), "HTTP 429"),
                           (_Answer(429, {"Retry-After": "600"}), "asked to wait 600 s")]:
        session = _ScriptedSession(answer, _Answer(200))
        run = signature_tests.run_signature_test("https://site.test", _plugins(2), session)

        assert run["rows"][0]["status"] == "RATE_LIMITED"
        assert reason in run["rows"][0]["reason"]
        assert run["rows"][1]["status"] == "PASSED"
        assert run["waits"] == 0
    assert slept == []


def test_a_payload_still_refused_after_its_retries_counts_as_rate_limited(monkeypatch):
    _fake_clock(monkeypatch)
    session = _ScriptedSession(_Answer(429, {"Retry-After": "2"}))

    run = signature_tests.run_signature_test("https://site.test", _plugins(5), session)

    per_payload = 1 + signature_tests.RETRIES_PER_PAYLOAD
    assert len(run["rows"]) == signature_tests.STOP_AFTER_RATE_LIMITED
    assert len(session.calls) == 1 + signature_tests.STOP_AFTER_RATE_LIMITED * per_payload
    assert all(row["reason"] == "HTTP 429 again after waiting 2 times" for row in run["rows"])
    assert "Add a delay between payloads" in run["stopped"]


def test_delay_spaces_out_the_payloads(monkeypatch):
    slept = _fake_clock(monkeypatch)
    session = _ScriptedSession(_Answer(200))

    run = signature_tests.run_signature_test("https://site.test", _plugins(3), session, delay=1.5)

    assert len(run["rows"]) == 3
    assert round(sum(slept), 1) == 4.5
    assert run["delay"] == 1.5


def test_stopping_during_a_rate_limit_wait_sends_nothing_more(monkeypatch):
    _fake_clock(monkeypatch)
    session = _ScriptedSession(_Answer(429, {"Retry-After": "10"}), _Answer(200))
    waiting = []

    run = signature_tests.run_signature_test("https://site.test", _plugins(3), session,
                                             on_wait=waiting.append, should_stop=lambda: bool(waiting))

    assert session.calls == ["wafmap", "x0"]
    assert run["rows"] == []
    assert run["stopped"] == "Stopped by you: sent 0 of 3 payloads."


def test_header_payloads_are_sent_as_written_and_empty_one_is_labelled(monkeypatch):
    plugin = {"name": "NON_BROWSER_CLIENT", "request": {"header": "User-Agent"},
              "payloads": [{"id": "curl", "payload": "curl/8.7.1"}, {"id": "empty", "payload": ""}]}
    sent = []

    class Session:
        def get(self, url, headers=None, params=None, timeout=None):
            sent.append(headers)
            return _Answer(200)

    rows = [signature_tests._row(plugin, p, 200, {"status": "PASSED", "reason": "", "vendor": None,
                                                  "reached_app": False}) for p in plugin["payloads"]]
    for p in plugin["payloads"]:
        signature_tests._send(Session(), "https://site.test/", plugin, p["payload"], 5)
    assert sent == [{"User-Agent": "curl/8.7.1"}, {"User-Agent": ""}]
    assert [r["payload_display"] for r in rows] == ["curl/8.7.1", "(empty)"]
    assert rows[1]["payload_raw"] == ""  # exports keep the real value


def test_classify_checks_block_pages_before_429():
    kasada = _Answer(429, {"x-kpsdk-ct": "0ab1"})
    verdict = signature_tests.classify(kasada, {}, 200)
    assert verdict["status"] == "BLOCKED" and verdict["vendor"] == "Kasada"
    assert signature_tests.classify(_Answer(429), {}, 200)["status"] == "RATE_LIMITED"


def test_a_dropped_connection_after_a_healthy_baseline_counts_as_blocked():
    import requests

    dropped = signature_tests.classify_no_response(requests.ConnectionError("reset by peer"), 5)
    assert dropped["status"] == "BLOCKED" and dropped["dropped"] is True and dropped["vendor"] is None
    timeout = signature_tests.classify_no_response(requests.ReadTimeout("slow"), 5)
    assert timeout["status"] == "ERROR" and "no response within 5 s" in timeout["reason"]
    # requests.ConnectTimeout is both a ConnectionError and a Timeout: it says nothing, so it stays an error.
    assert signature_tests.classify_no_response(requests.ConnectTimeout("slow"), 5)["status"] == "ERROR"

    rows = [signature_tests._row({"name": "X"}, {"id": "1", "payload": "p"}, "ERR", dropped),
            signature_tests._row({"name": "X"}, {"id": "2", "payload": "p"}, 200,
                                 {"status": "PASSED", "reason": "HTTP 200", "vendor": None, "reached_app": False})]
    summary = signature_tests.summarize(rows)
    assert summary["blocked"] == 1 and summary["dropped"] == 1 and summary["usable"] == 2
    assert rows[1]["dropped"] is False


# Cloudflare's rate-limit page (error 1015), as testme.wafmap.com serves it: a 429 with the same
# cf-error-details markup as its block pages. It is rate limiting, never "blocked by Cloudflare".
_CLOUDFLARE_1015 = ('<title>Access denied | example.com used Cloudflare to restrict access</title>'
                    '<div id="cf-error-details"><h1>Error 1015</h1><h2>You are being rate limited</h2></div>')


def test_cloudflare_rate_limit_page_is_rate_limited_not_blocked():
    page = _Answer(429, {"Server": "cloudflare", "Retry-After": "10"}, text=_CLOUDFLARE_1015)
    verdict = signature_tests.classify(page, {}, 200)
    assert verdict["status"] == "RATE_LIMITED" and verdict["vendor"] is None
    # The same markup on a 403 is still Cloudflare's block page.
    blocked = signature_tests.classify(_Answer(403, {"Server": "cloudflare"}, text=_CLOUDFLARE_1015), {}, 200)
    assert blocked["status"] == "BLOCKED" and blocked["vendor"] == "Cloudflare"


def test_a_rate_limited_normal_request_says_so():
    class _Session:
        def get(self, url, params=None, timeout=5):
            return _Answer(429, {"Server": "cloudflare", "Retry-After": "10"}, text=_CLOUDFLARE_1015)

    base = signature_tests.baseline_request(_Session(), "https://site.test/", 5)
    assert base["blocked"] is True and base["vendor"] is None
    assert "rate limited (HTTP 429)" in base["error"] and "blocked" not in base["error"]


# ---- payload placement --------------------------------------------------------------------

class _PlacedSession:
    """A site whose WAF only reads the query string: a quote there gets a 403, anywhere else gets through."""

    def __init__(self, post_status=200):
        self.post_status, self.seen = post_status, []

    def get(self, url, params=None, timeout=5, headers=None):
        self.seen.append(("GET", params, headers))
        value = (params or {}).get("q", "")
        return _Answer(403 if "'" in value else 200)

    def post(self, url, data=None, json=None, timeout=5):
        self.seen.append(("POST", data, json))
        return _Answer(self.post_status)


_SQLI = {"name": "SQL_Injection", "payloads": [{"id": "a", "payload": "' OR 1=1"}]}
_UA = {"name": "NON_BROWSER_CLIENT", "request": {"header": "User-Agent"},
       "payloads": [{"id": "curl", "payload": "curl/8"}]}


def test_placement_sends_movable_payloads_everywhere_and_fixed_ones_once():
    session = _PlacedSession()
    run = signature_tests.run_signature_test("https://site.test/", [_SQLI, _UA], session,
                                             placements=signature_tests.parse_placements("all"))
    placed = {(r["category"], r["placement"]): r["status"] for r in run["rows"]}
    assert placed == {("SQL_Injection", "query"): "BLOCKED", ("SQL_Injection", "form"): "PASSED",
                      ("SQL_Injection", "json"): "PASSED", ("SQL_Injection", "cookie"): "PASSED",
                      ("SQL_Injection", "header"): "PASSED", ("NON_BROWSER_CLIENT", "header:User-Agent"): "PASSED"}
    assert run["planned"] == 6 and run["skipped_placements"] == {}
    by = signature_tests.summarize(run["rows"])["by_placement"]
    assert by["query"]["blocked_pct"] == 100.0 and by["json"]["blocked_pct"] == 0.0
    # The payload went where it says: form field, JSON key, cookie (with ; encoded) and Referer.
    assert ("POST", {"q": "' OR 1=1"}, None) in session.seen
    assert ("POST", None, {"q": "' OR 1=1"}) in session.seen
    assert ("GET", None, {"Cookie": "q=' OR 1=1"}) in session.seen
    assert ("GET", None, {"Referer": "' OR 1=1"}) in session.seen


def test_a_placement_whose_normal_request_is_refused_is_skipped():
    run = signature_tests.run_signature_test("https://site.test/", [_SQLI], _PlacedSession(post_status=403),
                                             placements=["query", "form", "json"])
    assert [r["placement"] for r in run["rows"]] == ["query"]
    assert set(run["skipped_placements"]) == {"form", "json"}
    assert "already refused (HTTP 403)" in run["skipped_placements"]["form"]
    assert run["planned"] == 1


def test_the_default_is_the_query_string_only():
    run = signature_tests.run_signature_test("https://site.test/", [_SQLI], _PlacedSession())
    assert [r["placement"] for r in run["rows"]] == ["query"]
    assert "by_placement" not in signature_tests.summarize(run["rows"])


def test_parse_placements():
    assert signature_tests.parse_placements("json, query") == ["query", "json"]
    assert signature_tests.parse_placements("") == ["query"]
    assert signature_tests.parse_placements(["ALL"]) == list(signature_tests.PLACEMENTS)
    with pytest.raises(ValueError, match="Unknown placement: body"):
        signature_tests.parse_placements("query,body")


def test_header_and_cookie_values_are_made_safe_to_send():
    assert signature_tests._header_safe("a\r\nb") == "a%0D%0Ab"
    assert signature_tests._header_safe("x;y,z", ";,") == "x%3By%2Cz"
    assert signature_tests._header_safe("é€") == "é%E2%82%AC"  # Latin-1 stays, the rest is UTF-8 encoded


def test_placements_reach_a_real_server_as_described():
    """Through requests and a real socket: each placement arrives where it should."""
    import json as jsonlib
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import requests

    got = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            got.append((self.command, self.path, self.headers.get("Content-Type"), self.headers.get("Cookie"),
                        self.headers.get("Referer"), self.rfile.read(length).decode()))
            self.send_response(200)
            self.end_headers()

        do_GET = do_POST = _answer

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        payload = {"name": "XSS_INLINE", "payloads": [{"id": "x", "payload": "<b a='1'>;\r\n"}]}
        run = signature_tests.run_signature_test(url, [payload], requests.Session(),
                                                 placements=list(signature_tests.PLACEMENTS))
    finally:
        server.shutdown()
    assert all(r["status"] == "PASSED" for r in run["rows"]) and len(run["rows"]) == 5
    sent = [g for g in got if "wafmap" not in g[1] + g[5] + (g[3] or "") + (g[4] or "")]
    form = next(g for g in sent if g[0] == "POST" and "urlencoded" in (g[2] or ""))
    assert form[5] == "q=%3Cb+a%3D%271%27%3E%3B%0D%0A"
    js = next(g for g in sent if g[0] == "POST" and "json" in (g[2] or ""))
    assert jsonlib.loads(js[5]) == {"q": "<b a='1'>;\r\n"}
    assert any(g[3] == "q=<b a='1'>%3B%0D%0A" for g in sent)       # cookie
    assert any(g[4] == "<b a='1'>;%0D%0A" for g in sent)           # Referer


def test_a_placement_whose_normal_request_gets_a_server_error_is_skipped():
    run = signature_tests.run_signature_test("https://site.test/", [_SQLI], _PlacedSession(post_status=501),
                                             placements=["query", "form"])
    assert [r["placement"] for r in run["rows"]] == ["query"]
    assert "server error (HTTP 501)" in run["skipped_placements"]["form"]


def test_on_planned_reports_requests_and_lowers_after_a_skip():
    planned = []
    signature_tests.run_signature_test("https://site.test/", [_SQLI, _UA], _PlacedSession(post_status=403),
                                       placements=list(signature_tests.PLACEMENTS), on_planned=planned.append)
    assert planned == [6, 4]  # 5 placements + 1 User-Agent, then form and JSON skipped


class _RecordingSession:
    def __init__(self):
        self.calls = []

    def get(self, url, params=None, timeout=5, headers=None):
        self.calls.append(("GET", url, params))
        return _Answer(200)

    def post(self, url, data=None, json=None, files=None, cookies=None, timeout=5):
        self.calls.append(("POST", url, files, cookies))
        return _Answer(200)


def test_multipart_payloads_with_their_own_request_settings():
    plugin = {"name": "UPLOADS", "request": {"method": "POST"}, "payloads": [
        {"id": "field", "payload": "v1", "request": {"cookies": {"SID": "x"},
                                                    "multipart": {"fields": {"F": "{payload}"}}}},
        {"id": "name", "payload": "n.txt", "request": {"multipart": {"file": {"field": "up", "filename": "{payload}"}}}}]}
    session = _RecordingSession()
    run = signature_tests.run_signature_test("https://site.test/", [plugin], session,
                                             placements=list(signature_tests.PLACEMENTS))
    assert run["planned"] == 2 and [r["placement"] for r in run["rows"]] == ["multipart", "multipart"]
    posts = [c for c in session.calls if c[0] == "POST"]
    assert posts[0][2] == [("F", (None, "v1"))] and posts[0][3] == {"SID": "x"}
    assert posts[1][2] == [("up", ("n.txt", b"wafmap", "text/plain"))] and posts[1][3] is None
    assert signature_tests.placement_name("multipart") == "Multipart upload"


def test_count_requests_uses_each_payloads_own_settings():
    plugin = {"name": "MIX", "payloads": [{"id": "a", "payload": "x"},
                                         {"id": "b", "payload": "y", "request": {"location": "path"}}]}
    assert signature_tests.count_requests([plugin], ["query", "json"]) == 3


def test_extra_plugin_folders_are_loaded(tmp_path, monkeypatch):
    from wafmap import plugins

    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir(); two.mkdir()
    (one / "a.yaml").write_text("name: PRIVATE_A\npayloads:\n  - {id: x, payload: x}\n", encoding="utf-8")
    (two / "b.yaml").write_text("name: PRIVATE_B\npayloads:\n  - {id: y, payload: y}\n", encoding="utf-8")
    monkeypatch.setattr(plugins, "extra_dirs", [str(one)])
    monkeypatch.setenv(plugins.PLUGINS_ENV, str(two))
    names = [p["name"] for p in plugins.load_attack_plugins()]
    assert names[-2:] == ["PRIVATE_A", "PRIVATE_B"] and "SQL_Injection" in names


def test_a_broken_plugin_file_is_skipped_with_a_warning(tmp_path, monkeypatch):
    from wafmap import plugins

    good = "name: PRIVATE_OK\npayloads:\n  - {id: x, payload: x}\n"
    (tmp_path / "ok.yaml").write_text(good, encoding="utf-8")
    (tmp_path / "broken.yaml").write_text("name: X\npayloads: [\n", encoding="utf-8")
    (tmp_path / "list.yaml").write_text("- just\n- a list\n", encoding="utf-8")
    (tmp_path / "empty.yaml").write_text("", encoding="utf-8")
    (tmp_path / "latin1.yaml").write_bytes("name: caf\xe9\n".encode("latin-1"))
    (tmp_path / "huge.yaml").write_text("name: HUGE\n#" + "x" * plugins.MAX_PLUGIN_BYTES, encoding="utf-8")
    monkeypatch.setattr(plugins, "extra_dirs", [str(tmp_path)])
    monkeypatch.delenv(plugins.PLUGINS_ENV, raising=False)

    names = [p["name"] for p in plugins.load_attack_plugins()]

    assert "PRIVATE_OK" in names and "SQL_Injection" in names and "HUGE" not in names
    problems = {w.split(": ", 1)[0].rsplit("/", 1)[-1]: w for w in plugins.load_warnings}
    assert set(problems) == {"broken.yaml", "list.yaml", "empty.yaml", "latin1.yaml", "huge.yaml"}
    assert "not valid YAML (line 3)" in problems["broken.yaml"]
    assert "not a plugin" in problems["list.yaml"] and "empty" in problems["empty.yaml"]
    assert "not UTF-8" in problems["latin1.yaml"] and "larger than 256 KB" in problems["huge.yaml"]
    assert all(w.startswith(f"Skipping plugin file {tmp_path}") for w in plugins.load_warnings)


def test_hidden_folders_and_files_are_not_plugins(tmp_path, monkeypatch):
    from wafmap import plugins

    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "a.yaml").write_text("name: FROM_GIT\npayloads: [{id: x, payload: x}]\n", encoding="utf-8")
    (tmp_path / "._b.yaml").write_bytes(b"\x00\x05\x16\x07 AppleDouble")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "c.yaml").write_text("name: NESTED\npayloads: [{id: x, payload: x}]\n", encoding="utf-8")
    monkeypatch.setattr(plugins, "extra_dirs", [str(tmp_path)])
    monkeypatch.delenv(plugins.PLUGINS_ENV, raising=False)

    names = [p["name"] for p in plugins.load_attack_plugins()]

    assert "NESTED" in names and "FROM_GIT" not in names and plugins.load_warnings == []


def test_bundled_plugins_load_without_warnings(monkeypatch):
    from wafmap import plugins

    monkeypatch.setattr(plugins, "extra_dirs", [])
    monkeypatch.delenv(plugins.PLUGINS_ENV, raising=False)
    detection_warnings = []
    plugins.load_plugins(plugins.os.path.join(plugins.os.path.dirname(plugins.__file__), "detection"),
                         detection_warnings)
    assert plugins.load_attack_plugins() and plugins.load_warnings == [] and detection_warnings == []


def test_cve_ids_come_from_the_payload_or_the_category():
    plugin = {"name": "X", "cve": ["cve-2026-1", "CVE-2026-2"]}
    assert signature_tests.cve_ids(plugin) == ["CVE-2026-1", "CVE-2026-2"]
    assert signature_tests.cve_ids(plugin, {"cve": "CVE-2021-44228"}) == ["CVE-2021-44228"]
    assert signature_tests.cve_ids({"name": "Y"}, {}) == []


# Payload requests stay on the target ------------------------------------------------------------

def test_plugins_cannot_set_host_or_framing_headers():
    host = {"name": "HOSTILE", "request": {"header": "Host"}, "payloads": [{"id": "a", "payload": "x"}]}
    mixed = {"name": "MIXED", "payloads": [{"id": "ok", "payload": "x"},
                                           {"id": "te", "payload": "x", "request": {"header": "Transfer-Encoding"}}]}
    agent = {"name": "AGENT", "request": {"header": "User-Agent"}, "payloads": [{"id": "a", "payload": "x"}]}

    plugins, warnings = signature_tests.prepare_plugins([host, mixed, agent])

    assert [p["name"] for p in plugins] == ["MIXED", "AGENT"]
    assert [p["id"] for p in plugins[0]["payloads"]] == ["ok"]
    assert any("HOSTILE" in w and "Host header" in w for w in warnings)
    assert any("'te'" in w and "Transfer-Encoding" in w for w in warnings)
    assert not any("invalid payload" in w for w in warnings)
    with pytest.raises(ValueError, match="(?i)host"):
        signature_tests._send(object(), "https://site.test", {"request": {"header": "host"}}, "x", 5)


@pytest.fixture
def redirect_site():
    """A local site reachable as 127.0.0.1 and as localhost (two host names, one server)."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit

    seen = []

    class Handler(BaseHTTPRequestHandler):
        start_to = "127.0.0.1"  # where /start redirects; a test may change it

        def do_GET(self):
            parts = urlsplit(self.path)
            q = parse_qs(parts.query).get("q", [""])[0]
            host = self.headers.get("Host", "")
            seen.append((host.split(":")[0], parts.path, q))
            port = self.server.server_address[1]
            if parts.path == "/start":                      # the typed name redirects, like example.com -> www
                return self._redirect(f"http://{type(self).start_to}:{port}/?{parts.query}")
            if q == "offsite":
                return self._redirect(f"http://elsewhere.invalid:{port}/catch?q={q}")
            if q == "tricky":  # urllib.parse reads host 127.0.0.1 here, the HTTP client elsewhere.invalid
                return self._redirect(f"http://elsewhere.invalid:{port}\\@127.0.0.1:{port}/catch?q={q}")
            if q == "same" and parts.path == "/":
                return self._redirect(f"/landing?q={q}")
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def _redirect(self, where):
            self.send_response(302)
            self.send_header("Location", where)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], seen, Handler
    server.shutdown()


_REDIRECT_PLUGIN = {"name": "REDIRECTS", "payloads": [{"id": "off", "payload": "offsite"},
                                                      {"id": "tricky", "payload": "tricky"},
                                                      {"id": "same", "payload": "same"},
                                                      {"id": "plain", "payload": "plain"}]}


def test_payload_redirects_are_followed_only_within_the_named_site(redirect_site, monkeypatch):
    import socket

    port, seen, handler = redirect_site
    handler.start_to = "www.site.test"  # the name given redirects to itself with "www.": the same site
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **kw: real(
        "127.0.0.1" if host in ("site.test", "www.site.test") else host, *a, **kw))
    session = requests.Session()
    session.trust_env = False

    result = signature_tests.run_signature_test(f"http://site.test:{port}/start", [_REDIRECT_PLUGIN], session,
                                                timeout=5)

    assert result["baseline"]["error"] is None
    rows = {row["id"]: row for row in result["rows"]}
    assert rows["off"]["status"] == "ERROR" and "elsewhere.invalid" in rows["off"]["reason"]
    assert rows["off"]["http_code"] == 302
    assert rows["tricky"]["status"] == "ERROR" and rows["tricky"]["http_code"] == 302
    assert rows["same"]["status"] == "PASSED" and rows["same"]["http_code"] == 200
    assert rows["plain"]["status"] == "PASSED"
    assert ("www.site.test", "/landing", "same") in seen          # same-site redirect followed
    assert not any(path == "/catch" for _, path, _ in seen)       # the other site never got the payload
    assert "get_redirect_target" not in vars(session)             # the session is left as it was


def test_a_site_that_redirects_to_another_host_gets_no_payloads(redirect_site):
    # localhost redirects its normal request to 127.0.0.1: another host name, so another site.
    port, seen, _ = redirect_site
    session = requests.Session()
    session.trust_env = False

    result = signature_tests.run_signature_test(f"http://localhost:{port}/start", [_REDIRECT_PLUGIN], session,
                                                timeout=5)

    assert result["rows"] == [] and result["baseline"]["elsewhere"] == "127.0.0.1"
    assert "another host (127.0.0.1)" in result["baseline"]["error"]
    assert "run wafmap against it" in result["baseline"]["error"]
    assert {q for _, _, q in seen} == {"wafmap"}  # only the normal request went out, to either name


# ---- Dropped connections are re-checked (D5) ----

class _FlakySite:
    """A site scripted per request: each entry is an HTTP status or "drop" (connection reset).
    The normal request (q=wafmap) follows `normal`, a list consumed in order (the last repeats)."""

    def __init__(self, payloads, normal):
        self.payloads, self.normal, self.normal_calls = list(payloads), list(normal), 0

    @staticmethod
    def _answer(what):
        import requests

        if what == "drop":
            raise requests.ConnectionError("Connection reset by peer")
        return what if isinstance(what, _Answer) else _Answer(what)

    def get(self, url, params=None, timeout=5, headers=None):
        if (params or {}).get("q") == signature_tests.BASELINE_VALUE:
            self.normal_calls += 1
            return self._answer(self.normal.pop(0) if len(self.normal) > 1 else self.normal[0])
        return self._answer(self.payloads.pop(0) if len(self.payloads) > 1 else self.payloads[0])


def test_a_site_that_goes_down_mid_run_is_an_error_and_stops_the_run_not_a_block():
    # Three payloads blocked with 403, then the site dies: payloads and normal requests both drop.
    site = _FlakySite([403, 403, 403, "drop"], normal=[200, "drop"])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(10), site)
    statuses = [row["status"] for row in run["rows"]]
    assert statuses == ["BLOCKED"] * 3 + ["ERROR"] * signature_tests.STOP_AFTER_SITE_DOWN
    assert "site stopped responding" in run["rows"][-1]["reason"]
    assert run["stopped"].startswith("Stopped early: the site stopped responding.")
    assert "Sent 6 of 10 payloads" in run["stopped"]
    summary = signature_tests.summarize(run["rows"], run["planned"])
    assert summary["blocked"] == 3 and summary["dropped"] == 0 and summary["errors"] == 3
    assert [row["basis"] for row in run["rows"][:3]] == ["status"] * 3


def test_a_drop_while_the_site_still_answers_is_a_possible_block_left_out_of_confirmed_coverage():
    site = _FlakySite([403, "drop", "drop", 403], normal=[200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(4), site)
    assert [row["basis"] for row in run["rows"]] == ["status", "dropped", "dropped", "status"]
    assert all(row["status"] == "BLOCKED" for row in run["rows"]) and run["stopped"] is None
    assert site.normal_calls == 4  # the first normal request, one after each drop, one after the last block
    summary = signature_tests.summarize(run["rows"], run["planned"])
    # 1.0's fields keep their meaning: drops count as blocked there.
    assert (summary["blocked"], summary["blocked_pct"], summary["coverage"]) == (4, 100.0, "HIGH")
    assert (summary["confirmed_blocked"], summary["confirmed_pct"], summary["confirmed_coverage"]) == (2, 50.0, "MEDIUM")
    assert signature_tests.shown_coverage(summary) == ("MEDIUM", "50-79% of the payloads were confirmed blocked")
    text, kind = signature_tests.summary_headline(summary)
    assert kind == "defense" and "2 of them only by a dropped connection" in text
    assert "possibly blocked" in signature_tests.dropped_note(summary)


def test_only_drops_is_not_reported_as_a_defense():
    site = _FlakySite(["drop"], normal=[200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(3), site)
    summary = signature_tests.summarize(run["rows"], run["planned"])
    text, kind = signature_tests.summary_headline(summary)
    assert kind == "unknown" and "none of the 3 blocks is confirmed" in text
    assert summary["confirmed_coverage"] == "LOW" and summary["coverage"] == "HIGH"


def test_a_site_that_flaps_once_does_not_stop_the_run():
    # One payload drops while the site blips (its normal request drops too), then all is well again.
    site = _FlakySite([403, "drop", 403, 403], normal=[200, "drop", 200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(4), site)
    assert [row["status"] for row in run["rows"]] == ["BLOCKED", "ERROR", "BLOCKED", "BLOCKED"]
    assert run["stopped"] is None


def test_a_server_error_on_the_recheck_means_the_site_is_failing():
    site = _FlakySite(["drop"], normal=[200, 503])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(1), site)
    assert run["rows"][0]["status"] == "ERROR" and "HTTP 503" in run["rows"][0]["reason"]


def test_the_recheck_for_an_extra_placement_uses_that_placements_normal_request():
    sent = []

    class _Session:
        def post(self, url, data=None, json=None, timeout=5):
            sent.append(("post", data, json))
            return _Answer(200)

    assert signature_tests.recheck_site(_Session(), "https://site.test/", "json", 5) is None
    assert sent == [("post", None, {"q": signature_tests.BASELINE_VALUE})]


def test_rows_carry_the_plugin_id_and_version():
    verdict = {"status": "PASSED", "reason": "HTTP 200", "vendor": None, "reached_app": False}
    plain = signature_tests._row({"name": "SQL_Injection"}, {"id": "1", "payload": "p"}, 200, verdict)
    assert (plain["plugin_id"], plain["plugin_version"], plain["basis"]) == ("sql_injection", None, None)
    tagged = signature_tests._row({"name": "X", "id": "acme-sqli", "version": "1.2.0"}, {"id": "1", "payload": "p"},
                                  200, verdict)
    assert (tagged["plugin_id"], tagged["plugin_version"]) == ("acme-sqli", "1.2.0")


def test_a_1_0_summary_without_confirmed_figures_still_shows_its_coverage():
    old = {"usable": 4, "planned": 4, "passed": 0, "blocked": 4, "coverage": "HIGH", "dropped": 1}
    assert signature_tests.shown_coverage(old) == ("HIGH", "80% or more of the payloads were blocked")
    assert signature_tests.summary_headline(old) == ("All 4 payloads that got a response were blocked.", "defense")


def test_a_site_whose_normal_request_already_gets_a_server_error_is_not_called_down():
    # Some sites answer every request with 503; a drop there is still the payload's, as in 1.0.
    site = _FlakySite(["drop"], normal=[503])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(3), site)
    assert [row["status"] for row in run["rows"]] == ["BLOCKED"] * 3
    assert all(row["basis"] == "dropped" for row in run["rows"]) and not run.get("stopped")


def test_digit_like_characters_from_plugins_or_sites_are_ignored_not_crashed_on():
    assert signature_tests._normalize_statuses(["²", "403", "9" * 5000, 406]) == {403, 406}
    assert signature_tests.retry_after(_Answer(429, {"Retry-After": "²"})) is None
    assert signature_tests.retry_after(_Answer(429, {"Retry-After": "9" * 5000})) is None


def test_by_placement_shows_confirmed_blocks_as_the_headline_does():
    rows = ([{"placement": "query", "status": "BLOCKED", "dropped": True}] * 5
            + [{"placement": "form", "status": "BLOCKED"}] * 2 + [{"placement": "form", "status": "PASSED"}] * 3)
    by = signature_tests._by_placement(rows)
    assert (by["query"]["blocked_pct"], by["query"]["confirmed_pct"]) == (100.0, 0.0)  # 1.0 field unchanged
    assert signature_tests.placement_share(by["query"]) == (0.0, "0 of 5 (+5 possibly)")
    assert signature_tests.placement_share(by["form"]) == (40.0, "2 of 5")
    old = {"blocked": 3, "usable": 4, "blocked_pct": 75.0}  # an entry from a 1.0.x export
    assert signature_tests.placement_share(old) == (75.0, "3 of 4")


def test_an_export_from_1_0_0_is_rendered_without_made_up_confirmed_figures():
    from wafmap.report import render_html_report

    summary = {"total": 10, "planned": 10, "blocked": 10, "passed": 0, "errors": 0, "rate_limited": 0, "reached_app": 0,
               "dropped": 3, "usable": 10, "blocked_pct": 100.0, "passed_pct": 0.0, "coverage": "HIGH"}
    out = render_html_report({"command": "signatures", "target": "https://example.test/",
                              "timestamp": "2026-01-01T00:00:00", "summary": summary,
                              "baseline": {"status_code": 200}, "results": []})
    assert "0 confirmed" not in out
    assert "comes from wafmap 1.0.0" in out


def test_a_client_refused_mid_run_is_not_counted_as_blocked():
    # Two payloads get through, then the site refuses everything from this client, harmless or not.
    site = _FlakySite([200, 200, 403], normal=[200, 403])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(15), site)
    check_after = signature_tests.RECHECK_AFTER_BLOCKED
    assert [row["status"] for row in run["rows"]] == ["PASSED"] * 2 + ["ERROR"] * check_after
    assert all(row["basis"] is None and row["http_code"] == 403 for row in run["rows"][2:])
    assert "refused wafmap's normal request too" in run["rows"][-1]["reason"]
    assert run["stopped"].startswith("Stopped early: the site now refuses wafmap's normal request too (HTTP 403)")
    assert f"Sent {2 + check_after} of 15 payloads" in run["stopped"]
    # Such a site blocks the client, not its pace: no advice to add a delay.
    assert "seems to block the whole client after attack payloads" in run["stopped"] and "delay" not in run["stopped"]
    assert site.normal_calls == 2  # at the start, and after the blocks in a row
    summary = signature_tests.summarize(run["rows"], run["planned"])
    assert (summary["blocked"], summary["confirmed_blocked"], summary["errors"]) == (0, 0, check_after)
    assert summary["passed"] == 2 and summary["usable"] == 2


def test_blocks_stay_blocked_while_the_normal_request_is_still_answered():
    site = _FlakySite([403], normal=[200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(25), site)
    assert all(row["status"] == "BLOCKED" and row["basis"] == "status" for row in run["rows"])
    assert len(run["rows"]) == 25 and run["stopped"] is None
    assert site.normal_calls == 4  # the start, after 10 and 20 blocks in a row, and after the last payload


def test_a_client_refused_near_the_end_is_caught_after_the_last_payload():
    site = _FlakySite([200, 403, 403], normal=[200, 403])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(3), site)
    assert [row["status"] for row in run["rows"]] == ["PASSED", "ERROR", "ERROR"]
    assert run["stopped"].startswith("After the last payload, the site refused wafmap's normal request too (HTTP 403)")
    assert "The last 2 blocked results" in run["stopped"]
    assert "seems to block the whole client after attack payloads" in run["stopped"] and "delay" not in run["stopped"]


@pytest.mark.parametrize("answer, says, delay", [
    (429, "It limits this client's requests. Add a delay between payloads", True),
    ("drop", "Either it now drops everything this client sends, or it is down.", False),
])
def test_a_refused_client_check_says_what_the_refusal_looks_like(answer, says, delay):
    run = signature_tests.run_signature_test("https://site.test/", _plugins(3), _FlakySite([403], normal=[200, answer]))
    assert [row["status"] for row in run["rows"]] == ["ERROR"] * 3
    assert says in run["stopped"] and ("delay" in run["stopped"]) is delay
    assert "whole client" not in run["stopped"]


def test_a_payload_that_gets_through_shows_the_client_is_not_refused():
    # Nine blocks, one through, nine blocks: never ten in a row, so only the check after the last payload.
    site = _FlakySite([403] * 9 + [200] + [403] * 9, normal=[200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(19), site)
    assert [row["status"] for row in run["rows"]].count("BLOCKED") == 18 and run["stopped"] is None
    assert site.normal_calls == 2


def test_a_rate_limited_client_check_is_waited_out_and_sent_again(monkeypatch):
    monkeypatch.setattr(signature_tests, "_sleep", lambda seconds: None)
    site = _FlakySite([403], normal=[200, _Answer(429, {"Retry-After": "1"}), 200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(3), site)
    assert all(row["status"] == "BLOCKED" for row in run["rows"]) and run["stopped"] is None
    assert run["waits"] == 1 and site.normal_calls == 3


def test_a_client_check_still_rate_limited_or_unanswered_counts_as_refused():
    for after, what in ((_Answer(429), "HTTP 429"), ("drop", "no answer")):
        site = _FlakySite([403], normal=[200, after])
        run = signature_tests.run_signature_test("https://site.test/", _plugins(2), site)
        assert [row["status"] for row in run["rows"]] == ["ERROR", "ERROR"]
        assert f"({what})" in run["stopped"]


def test_a_placement_the_site_does_not_accept_is_skipped_not_counted_as_got_through():
    class NoPost:
        """Answers GET normally and refuses every POST with 405, harmless or not."""
        def get(self, url, params=None, timeout=5, headers=None):
            return _Answer(200)

        def post(self, url, data=None, json=None, timeout=5):
            return _Answer(405)

    run = signature_tests.run_signature_test("https://site.test/", _plugins(3), NoPost(),
                                             placements=["query", "form", "json"])
    assert set(run["skipped_placements"]) == {"form", "json"}
    assert "HTTP 405" in run["skipped_placements"]["json"]
    assert [row["placement"] for row in run["rows"]] == ["query"] * 3 and run["planned"] == 3


def test_an_address_that_answers_405_to_everything_gives_errors_not_got_through():
    # A POST-only address: the normal GET gets 405, and so does every payload the WAF lets pass.
    site = _FlakySite([403, 405, 405], normal=[405])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(3), site)
    assert [row["status"] for row in run["rows"]] == ["BLOCKED", "ERROR", "ERROR"]
    assert "doesn't accept this kind of request" in run["rows"][1]["reason"]
    summary = signature_tests.summarize(run["rows"], run["planned"])
    assert (summary["passed"], summary["confirmed_blocked"], summary["usable"]) == (0, 1, 1)


def test_a_405_only_on_the_payload_is_still_an_answer():
    # The normal request got 200, so a 405 is the site's answer to this request, as before.
    site = _FlakySite([405], normal=[200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(1), site)
    assert run["rows"][0]["status"] == "PASSED" and run["rows"][0]["reason"] == "HTTP 405"


def _certificate_error():
    """The exception requests raises when the certificate isn't trusted, built the way it arrives."""
    import ssl

    from urllib3.exceptions import MaxRetryError, SSLError as Urllib3SSLError

    cause = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    return requests.exceptions.SSLError(MaxRetryError(None, "/", Urllib3SSLError(cause)))


def test_a_certificate_this_machine_rejects_is_an_error_not_a_possible_block():
    verdict = signature_tests.classify_no_response(_certificate_error(), 5)
    assert verdict["status"] == "ERROR" and "certificate was not accepted" in verdict["reason"]
    assert "basis" not in verdict and not verdict.get("dropped")
    # Also when only the message says so (an HTTP library that doesn't keep the original exception).
    bare = requests.exceptions.SSLError("certificate verify failed: self-signed certificate")
    assert signature_tests.classify_no_response(bare, 5)["status"] == "ERROR"


def test_other_tls_failures_and_resets_still_count_as_dropped():
    # A WAF that resets the connection during or after the handshake shows up as these.
    for exc in (requests.exceptions.SSLError("EOF occurred in violation of protocol"),
                requests.ConnectionError("Connection reset by peer")):
        verdict = signature_tests.classify_no_response(exc, 5)
        assert verdict["status"] == "BLOCKED" and verdict["basis"] == "dropped"


# ---- Answers the HTTP library can't read, and bodies that stop arriving ----

def _names_an_unusable_character_set(status, body, charset):
    """A real response whose Content-Type names a character set its body can't be decoded with."""
    resp = requests.Response()
    resp.status_code, resp._content, resp.url = status, body, "https://site.test/"
    resp.headers["Content-Type"] = f"text/html; charset={charset}"
    resp.encoding = charset  # as the HTTP library sets it from that header
    return resp


@pytest.mark.parametrize("charset", ["undefined", "idna"])
def test_a_response_naming_an_unusable_character_set_is_judged_like_any_other(charset):
    database_error = b"You have an error in your SQL syntax; check the manual that corresponds to your server version"

    class Site:
        def get(self, url, params=None, timeout=5, headers=None):
            value = (params or {}).get("q")
            if value == signature_tests.BASELINE_VALUE:
                return _names_an_unusable_character_set(200, b"welcome " * 20, charset)
            if value == "x0":
                return _names_an_unusable_character_set(403, b"Access denied " * 20, charset)
            return _names_an_unusable_character_set(200, database_error, charset)

    with pytest.raises(ValueError):
        _names_an_unusable_character_set(200, database_error, charset).text  # what reading it the usual way does

    plugin = {**_plugins(2)[0], "match_criteria": {"error_signatures": ["sql syntax"]}}
    run = signature_tests.run_signature_test("https://site.test/", [plugin], Site())
    assert run["baseline"]["error"] is None
    assert [(row["status"], row["basis"]) for row in run["rows"]] == [("BLOCKED", "status"), ("PASSED", None)]
    assert run["rows"][1]["reached_app"] is True  # the body was still read for the application's error


class _OddSite(_FlakySite):
    """_FlakySite with two more scripted answers. "unreadable" is a redirect whose Location isn't
    valid text: the HTTP library raises a UnicodeDecodeError for it, which is not one of its own
    exceptions. "stall" is a body that stops arriving after the status line, as older versions of
    the HTTP library report it: a connection error with the read timeout inside."""

    @staticmethod
    def _answer(what):
        from urllib3.exceptions import ReadTimeoutError

        if what == "unreadable":
            raise UnicodeDecodeError("utf-8", b"/caf\xe9", 4, 5, "unexpected end of data")
        if what == "stall":
            raise requests.ConnectionError(ReadTimeoutError(None, None, "Read timed out."))
        return _FlakySite._answer(what)


def test_a_normal_request_redirected_to_an_unreadable_address_counts_as_failed():
    always = _OddSite(["unreadable"], normal=["unreadable"])
    check = signature_tests.placement_baseline(always, "https://site.test/", "cookie", 5)
    assert check["status_code"] is None and check["skip"].startswith("its normal request failed")
    down = signature_tests.recheck_site(always, "https://site.test/", "query", 5)
    assert down.startswith("no response, and the normal request sent after it got none either")
    waits = {"waits": 0, "waited_seconds": 0.0}
    assert signature_tests.client_refused(always, "https://site.test/", 5, waits) == "no answer"


def test_an_unreadable_redirect_on_the_client_check_or_the_recheck_does_not_end_the_run_in_a_crash():
    # The check after the last payload: the blocks before it can't be told from a refused client.
    run = signature_tests.run_signature_test("https://site.test/", _plugins(2),
                                             _OddSite([403], normal=[200, "unreadable"]))
    assert [row["status"] for row in run["rows"]] == ["ERROR", "ERROR"] and "(no answer)" in run["stopped"]
    # The normal request sent after a dropped payload: that payload is an error, the run goes on.
    run = signature_tests.run_signature_test("https://site.test/", _plugins(3),
                                             _OddSite([403, "drop", 403], normal=[200, "unreadable", 200]))
    assert [row["status"] for row in run["rows"]] == ["BLOCKED", "ERROR", "BLOCKED"] and run["stopped"] is None
    assert "site stopped responding" in run["rows"][1]["reason"]


def test_a_body_that_stops_arriving_is_a_timeout_not_a_possible_block():
    from urllib3.exceptions import ProtocolError, ReadTimeoutError

    for exc in (requests.ConnectionError(ReadTimeoutError(None, None, "Read timed out.")),
                requests.ConnectionError(ProtocolError("Connection broken", TimeoutError("timed out")))):
        verdict = signature_tests.classify_no_response(exc, 5)
        assert verdict["status"] == "ERROR" and verdict["reason"] == "no response within 5 s"
        assert "basis" not in verdict and not verdict.get("dropped")
    # A connection the site closed or reset has no timeout in it: still a possible block.
    reset = requests.ConnectionError(ProtocolError("Connection aborted.", ConnectionResetError(54, "reset")))
    assert signature_tests.classify_no_response(reset, 5)["basis"] == "dropped"

    site = _OddSite([403, "stall", 403], normal=[200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(3), site)
    assert [(row["status"], row["basis"]) for row in run["rows"]] == [
        ("BLOCKED", "status"), ("ERROR", None), ("BLOCKED", "status")]
    assert run["rows"][1]["dropped"] is False and run["rows"][1]["reason"] == "no response within 5 s"
    assert site.normal_calls == 2  # the start and after the last block: none after the stalled payload
    summary = signature_tests.summarize(run["rows"], run["planned"])
    assert (summary["dropped"], summary["errors"], summary["confirmed_blocked"]) == (0, 1, 2)


# ---- A dropped payload whose normal request is then refused ----

def test_a_drop_whose_normal_request_is_then_refused_is_an_error_not_a_possible_block():
    # Two blocks, then the site drops the payloads and answers 403 to wafmap's harmless request too.
    site = _FlakySite([403, 403, "drop", "drop"], normal=[200, 403])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(4), site)
    assert [row["status"] for row in run["rows"]] == ["ERROR"] * 4
    assert all(row["basis"] is None and row["dropped"] is False for row in run["rows"])
    assert run["rows"][2]["reason"] == ("connection closed or reset without a response (dropped), "
                                        "but the site then refused wafmap's normal request too")
    # The two blocks before it were still waiting for the client check, which then found the same.
    assert run["stopped"].startswith("After the last payload, the site refused wafmap's normal request too (HTTP 403)")
    assert "The last 2 blocked results" in run["stopped"]
    assert site.normal_calls == 4  # the start, one after each drop, one after the last payload
    summary = signature_tests.summarize(run["rows"], run["planned"])
    assert (summary["blocked"], summary["dropped"], summary["errors"], summary["usable"]) == (0, 0, 4, 0)


def test_a_drop_whose_normal_request_stays_rate_limited_is_an_error_too():
    site = _FlakySite(["drop"], normal=[200, _Answer(429)])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(1), site)
    assert run["rows"][0]["status"] == "ERROR" and run["rows"][0]["basis"] is None
    assert "refused wafmap's normal request too" in run["rows"][0]["reason"]
    assert run["stopped"] is None  # no block was waiting for a check: nothing to stop for


def test_a_drop_whose_rate_limited_normal_request_clears_stays_a_possible_block(monkeypatch):
    monkeypatch.setattr(signature_tests, "_sleep", lambda seconds: None)
    site = _FlakySite([403, "drop"], normal=[200, _Answer(429, {"Retry-After": "1"}), 200])
    run = signature_tests.run_signature_test("https://site.test/", _plugins(2), site)
    assert [(row["status"], row["basis"]) for row in run["rows"]] == [("BLOCKED", "status"), ("BLOCKED", "dropped")]
    assert run["waits"] == 1 and site.normal_calls == 3 and run["stopped"] is None
