import json
from importlib import metadata

from click.testing import CliRunner


def _import_cli_module(monkeypatch):
    monkeypatch.setattr(metadata, "version", lambda name: "0.0.0")
    import wafmap.cli as cli_module

    return cli_module


def _attack_plugins():
    return [
        {
            "name": "SQL_INJECTION",
            "cwe": "SQL Injection (CWE-89)",
            "request": {"method": "GET", "param": "q"},
            "match_criteria": {"blocked_statuses": [403]},
            "payloads": [
                {"id": "blocked", "payload": "blocked-payload"},
                {"id": "passed", "payload": "passed-payload"},
            ],
        }
    ]


class _FakeResponse:
    def __init__(self, status_code, text=""):
        self.status_code = status_code
        self.text = text


class _FakeSession:
    headers = {}
    last_timeout = None

    def get(self, url, params=None, timeout=5):
        self.last_timeout = timeout
        payload = (params or {}).get("q", "")
        if "blocked" in payload:
            return _FakeResponse(403)
        return _FakeResponse(200)

    def post(self, url, data=None, timeout=5):
        self.last_timeout = timeout
        return _FakeResponse(200)


def test_test_command_warns_for_sort_code_without_verbose(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", _attack_plugins)
    monkeypatch.setattr(cli_module, "get_session", lambda: _FakeSession())

    runner = CliRunner()
    result = runner.invoke(
        cli_module.cli, ["signatures", "https://example.com", "--yes", "--sort-by", "code"]
    )

    assert result.exit_code == 0
    assert "--sort-by code requires --verbose" in result.output
    assert "Summary" in result.output
    assert "Coverage" in result.output
    assert "CWE" in result.output
    assert "CWE-89" in result.output
    assert "\x1b[2J" not in result.output


def test_test_command_exports_json_and_html(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", _attack_plugins)
    monkeypatch.setattr(cli_module, "get_session", lambda: _FakeSession())

    json_path = tmp_path / "test-report.json"
    html_path = tmp_path / "test-report.html"

    runner = CliRunner()
    result = runner.invoke(
        cli_module.cli,
        [
            "signatures",
            "https://example.com",
            "--yes",
            "--verbose",
            "--json",
            str(json_path),
            "--html",
            str(html_path),
        ],
    )

    assert result.exit_code == 0
    assert json_path.exists()
    assert html_path.exists()

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["command"] == "signatures"
    assert report["target"] == "https://example.com"
    assert report["summary"]["total"] == 2
    assert report["summary"]["blocked"] == 1
    assert report["summary"]["passed"] == 1
    assert report["results"][0][1] == "SQL Injection (CWE-89)"
    assert report["wafmap_version"] and list(report)[0] == "wafmap_version"
    # 1.0's nine columns, then basis, plugin_id, plugin_version and plugin_source.
    assert all(len(row) == 13 for row in report["results"])
    assert {row[9] for row in report["results"]} <= {"status", "block_page", "dropped", None}
    assert report["summary"]["confirmed_blocked"] == 1

    html = html_path.read_text(encoding="utf-8")
    assert "Signature test report" in html
    assert "CWE" in html
    assert '<span class="pill blocked">Blocked</span>' in html
    assert '<span class="pill through">Got through</span>' in html
    assert '<h1 class="headline through">1 of 2 payloads got through.</h1>' in html
    assert '<div class="value blocked">1 <small>50.0%</small></div>' in html
    assert 'Coverage is <b class="caution">medium</b>: 50-79% of the payloads were blocked' in html


def test_test_command_marks_app_errors_as_reached_app_not_blocked(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)

    plugins = [
        {
            "name": "SQL_INJECTION",
            "request": {"method": "GET", "param": "q"},
            "match_criteria": {"blocked_statuses": [], "error_signatures": ["SQL syntax"]},
            "payloads": [{"id": "sig", "payload": "anything"}],
        }
    ]

    class _SignatureSession:
        headers = {}

        def get(self, url, params=None, timeout=5):
            return _FakeResponse(200, text="Unhandled exception: SQL syntax near 'foo'")

        def post(self, url, data=None, timeout=5):
            return _FakeResponse(200)

    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: plugins)
    monkeypatch.setattr(cli_module, "get_session", lambda: _SignatureSession())

    runner = CliRunner()
    result = runner.invoke(cli_module.cli, ["signatures", "https://example.com", "--yes", "--verbose"])

    assert result.exit_code == 0
    results = result.output.split("Results")[1]
    assert "got through, reached app" in results
    assert "reached the app and caused an error" in result.output


def test_test_command_treats_406_as_blocked_by_default(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)

    plugins = [
        {
            "name": "XSS_INLINE",
            "request": {"method": "GET", "param": "q"},
            "payloads": [{"id": "xss", "payload": "<script>alert(1)</script>"}],
        }
    ]

    class _Status406Session:
        headers = {}

        def get(self, url, params=None, timeout=5):
            return _FakeResponse(406 if "<script" in (params or {}).get("q", "") else 200)

        def post(self, url, data=None, timeout=5):
            return _FakeResponse(200)

    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: plugins)
    monkeypatch.setattr(cli_module, "get_session", lambda: _Status406Session())

    runner = CliRunner()
    result = runner.invoke(cli_module.cli, ["signatures", "https://example.com", "--yes", "--verbose"])

    assert result.exit_code == 0
    assert "blocked" in result.output.split("Results")[1]


def test_test_command_posts_raw_payload_when_param_missing(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)

    plugins = [
        {
            "name": "COMMAND_EXECUTION",
            "request": {"method": "POST"},
            "payloads": [{"id": "post_raw", "payload": "uname -a"}],
        }
    ]
    captured = {}

    class _RawPostSession:
        headers = {}

        def get(self, url, params=None, timeout=5):
            return _FakeResponse(200)

        def post(self, url, data=None, timeout=5):
            captured["data"] = data
            return _FakeResponse(403)

    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: plugins)
    monkeypatch.setattr(cli_module, "get_session", lambda: _RawPostSession())

    runner = CliRunner()
    result = runner.invoke(cli_module.cli, ["signatures", "https://example.com", "--yes"])

    assert result.exit_code == 0
    assert captured["data"] == "uname -a"
    assert "blocked" in result.output.split("Results")[1]


def test_test_command_applies_custom_timeout(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", _attack_plugins)
    fake_session = _FakeSession()
    monkeypatch.setattr(cli_module, "get_session", lambda: fake_session)

    runner = CliRunner()
    result = runner.invoke(
        cli_module.cli,
        ["signatures", "https://example.com", "--yes", "--timeout", "11"],
    )

    assert result.exit_code == 0
    assert fake_session.last_timeout == 11


def test_signatures_results_use_words_and_colours(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", _attack_plugins)
    monkeypatch.setattr(cli_module, "get_session", lambda: _FakeSession())

    plain = CliRunner().invoke(cli_module.cli, ["signatures", "https://example.com"], input="y\n").output
    coloured = CliRunner().invoke(cli_module.cli, ["signatures", "https://example.com", "--yes"], color=True).output

    assert "Results" in plain and "Summary" in plain and "Coverage" in plain
    assert "authorised to test" in plain
    assert "\x1b[" not in plain
    assert "\x1b[34m\x1b[1mblocked" in coloured or "\x1b[31m\x1b[1mgot through" in coloured


class _Session:
    """Answers by rule; records every request."""

    headers = {}

    def __init__(self, rule):
        self.rule, self.calls = rule, []

    def get(self, url, params=None, timeout=5, headers=None):
        self.calls.append((url, params, headers))
        return self.rule(url, params or {}, headers or {})

    def post(self, url, data=None, timeout=5):
        self.calls.append((url, data, None))
        return _FakeResponse(200)


def _run(monkeypatch, plugins, session, *args, input=None):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: plugins)
    monkeypatch.setattr(cli_module, "get_session", lambda: session)
    return CliRunner().invoke(cli_module.cli, ["signatures", "https://example.com", *args], input=input)


def test_signatures_stops_when_the_normal_request_is_already_blocked(monkeypatch):
    session = _Session(lambda url, params, headers: _FakeResponse(403))
    result = _run(monkeypatch, _attack_plugins(), session, "--yes")

    assert result.exit_code == 1
    assert "The normal request was already blocked (HTTP 403)" in result.output
    assert len(session.calls) == 1  # Only the normal request went out.
    assert "Results" not in result.output


def test_signatures_recognises_a_block_page_served_with_200(monkeypatch):
    f5 = "<html>The requested URL was rejected. Please consult with your administrator.</html>"
    session = _Session(lambda url, params, headers:
                       _FakeResponse(200, f5 if "blocked" in params.get("q", "") else "<html>ok</html>"))
    result = _run(monkeypatch, _attack_plugins(), session, "--yes", "-v")

    assert result.exit_code == 0, result.output
    line = next(l for l in result.output.splitlines() if "blocked-payload" in l)
    assert "blocked, F5 BIG-IP ASM" in line and "F5 BIG-IP ASM block page" in line
    assert "got through" in next(l for l in result.output.splitlines() if "passed-payload" in l)


def test_signatures_stops_after_repeated_429(monkeypatch):
    plugins = [{"name": "XSS_INLINE", "payloads": [{"id": f"p{i}", "payload": f"x{i}"} for i in range(6)]}]
    session = _Session(lambda url, params, headers:
                       _FakeResponse(200 if params.get("q") == "wafmap" else 429))
    result = _run(monkeypatch, plugins, session, "--yes")

    assert result.exit_code == 0, result.output
    assert len(session.calls) == 1 + 3
    assert "Stopped early: 3 responses in a row were HTTP 429. Sent 3 of 6 payloads." in result.output
    assert "not measured" in result.output


def test_signatures_rejects_unknown_only_names_and_lists_valid_ones(monkeypatch):
    session = _Session(lambda url, params, headers: _FakeResponse(200))
    result = _run(monkeypatch, _attack_plugins(), session, "--yes", "--only", "SQL_INJECTION,XSS")

    assert result.exit_code == 2
    assert "Unknown attack category for --only: XSS. Choose from: SQL_INJECTION." in result.output
    assert session.calls == []


def test_signatures_prompt_cancel_sends_nothing(monkeypatch):
    session = _Session(lambda url, params, headers: _FakeResponse(200))
    result = _run(monkeypatch, _attack_plugins(), session, input="n\n")

    assert result.exit_code == 1
    assert "This sends 2 attack payloads (and one normal request) to https://example.com." in result.output
    assert "Signature test cancelled. Nothing was sent." in result.output
    assert session.calls == []


def test_signatures_sends_payloads_where_the_plugin_says(monkeypatch):
    plugins = [
        {"name": "DEFAULT", "payloads": [{"id": "a", "payload": "../x"}]},
        {"name": "HEADER", "request": {"header": "User-Agent"}, "payloads": [{"id": "b", "payload": "bot/1"}]},
        {"name": "PATH", "request": {"location": "path"}, "payloads": [{"id": "c", "payload": "/.git/config"}]},
    ]
    session = _Session(lambda url, params, headers: _FakeResponse(200))
    result = _run(monkeypatch, plugins, session, "--yes")

    assert result.exit_code == 0, result.output
    assert session.calls[1] == ("https://example.com", {"q": "../x"}, None)
    assert session.calls[2] == ("https://example.com", None, {"User-Agent": "bot/1"})
    assert session.calls[3] == ("https://example.com/.git/config", None, None)


class _LimitedResponse(_FakeResponse):
    def __init__(self, status_code, retry_after=None):
        super().__init__(status_code)
        self.headers = {"Retry-After": retry_after} if retry_after else {}


def test_signatures_waits_out_a_rate_limit_and_reports_it(monkeypatch, tmp_path):
    import wafmap.signature_tests as sigtest

    now = [0.0]
    monkeypatch.setattr(sigtest.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(sigtest, "_sleep", lambda s: now.__setitem__(0, now[0] + s))
    answers = iter([_LimitedResponse(429, "10")])
    session = _Session(lambda url, params, headers: _FakeResponse(200) if params.get("q") == "wafmap"
                       else next(answers, _FakeResponse(200)))
    plugins = [{"name": "XSS_INLINE", "payloads": [{"id": f"p{i}", "payload": f"x{i}"} for i in range(3)]}]

    out = tmp_path / "out.json"
    result = _run(monkeypatch, plugins, session, "--yes", "--json", str(out))

    assert result.exit_code == 0, result.output
    assert "3 of 3 payloads got through." in result.output
    assert "Waited          10 s for the site's rate limit (once)" in result.output
    assert "based on" not in result.output  # Every payload was answered.
    with open(out, encoding="utf-8") as fh:
        assert json.load(fh)["rate_limit_waits"] == {"count": 1, "seconds": 10.0}


def test_signatures_says_how_many_payloads_coverage_rests_on(monkeypatch):
    session = _Session(lambda url, params, headers:
                       _FakeResponse(200 if params.get("q") in ("wafmap", "x0") else 429))
    plugins = [{"name": "XSS_INLINE", "payloads": [{"id": f"p{i}", "payload": f"x{i}"} for i in range(6)]}]

    result = _run(monkeypatch, plugins, session, "--yes")

    text = " ".join(result.output.split())
    assert "low under 50% of the payloads were blocked (based on 1 of 6 payloads)" in text
    assert "Add --delay SECONDS (for example --delay 2) to stay under the site's rate limit." in text


def test_signatures_delay_is_checked_and_shown_before_sending(monkeypatch):
    session = _Session(lambda url, params, headers: _FakeResponse(200))

    too_long = _run(monkeypatch, _attack_plugins(), session, "--yes", "--delay", "11")
    assert too_long.exit_code == 2
    assert session.calls == []

    cancelled = _run(monkeypatch, _attack_plugins(), session, "--delay", "2", input="n\n")
    assert "go 2 s apart, so this takes at least" in cancelled.output
    assert session.calls == []


def test_signatures_prints_plugin_text_without_escape_sequences(monkeypatch):
    """A plugin file's own text (a local folder's too) can't rewrite the terminal or reorder a line."""
    plugins = [{"name": "ODD\x1b[2J\x1b]0;title\x07\u202eNAME", "cwe": "Odd\x1b[2J weakness",
                "cve": "CVE-2026-1\x1b[2J", "payloads": [{"id": "one", "payload": "plain-payload"}]}]
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: plugins)
    monkeypatch.setattr(cli_module, "get_session", lambda: _Session(lambda url, params, headers: _FakeResponse(200)))

    shown = CliRunner().invoke(cli_module.cli, ["signatures", "https://example.com", "--yes", "-v"], color=True)
    refused = CliRunner().invoke(cli_module.cli, ["signatures", "https://example.com", "--yes",
                                                  "--only", "NOPE\x1b[2J"], color=True)

    assert shown.exit_code == 0, shown.output
    line = next(l for l in shown.output.splitlines() if "plain-payload" in l)
    assert "ODD[2J]0;titleNAME" in line and "Odd[2J weakness" in line and "CVE-2026-1[2J" in line
    assert refused.exit_code == 2 and "Unknown attack category for --only: NOPE[2J." in refused.output
    assert "Choose from: ODD[2J]0;titleNAME." in refused.output
    for output in (shown.output, refused.output):
        assert "\x1b[2J" not in output and "\x1b]0;" not in output
        assert "\x07" not in output and "\u202e" not in output
