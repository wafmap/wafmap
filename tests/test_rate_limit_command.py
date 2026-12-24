from importlib import metadata
import json

from click.testing import CliRunner


def _import_cli_module(monkeypatch):
    monkeypatch.setattr(metadata, "version", lambda name: "0.0.0")
    import wafmap.cli as cli_module

    return cli_module


def test_rate_limit_command_passes_normalized_args(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    captured = {}

    def fake_test_rate_limiter(
        url,
        method,
        rps,
        window,
        timeout,
        concurrency,
        on_progress=None,
        session=None,
        should_stop=None,
    ):
        captured["url"] = url
        captured["method"] = method
        captured["rps"] = rps
        captured["window"] = window
        captured["timeout"] = timeout
        captured["concurrency"] = concurrency
        return {"statuses": {}, "rate_limit_detected": False}

    monkeypatch.setattr(cli_module, "test_rate_limiter", fake_test_rate_limiter)
    runner = CliRunner()
    result = runner.invoke(
        cli_module.cli,
        [
            "rate-limit",
            "example.com",
            "--rps",
            "15",
            "--window",
            "3",
            "--method",
            "POST",
            "--timeout",
            "9",
            "--concurrency",
            "25",
        ],
        input="y\n",
    )

    assert result.exit_code == 0
    assert captured["url"] == "https://example.com"
    assert captured["method"] == "POST"
    assert captured["rps"] == 15
    assert captured["window"] == 3
    assert captured["timeout"] == 9
    assert captured["concurrency"] == 25


def test_rate_limit_command_rejects_zero_rps(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    runner = CliRunner()
    result = runner.invoke(cli_module.cli, ["rate-limit", "example.com", "--rps", "0"])

    assert result.exit_code != 0
    assert "range" in result.output.lower()


def test_rate_limit_command_exports_json_and_html(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)

    def fake_test_rate_limiter(**kwargs):
        return {
            "statuses": {"200": 10, "429": 2},
            "duration_seconds": 1.5,
            "total_requests": 12,
            "responses_received": 12,
            "method": "GET",
            "rps": 6,
            "window_seconds": 2,
            "timeout_seconds": 5,
            "worker_threads": 12,
            "status_families": {"2xx": 10, "3xx": 0, "4xx": 2, "5xx": 0, "err": 0},
            "rate_limited_requests": 2,
            "rate_limited_percentage": 16.7,
            "rate_limit_detected": True,
            "rate_limit_headers": {"retry-after": "1"},
            "throughput_rps": 8.0,
        }

    monkeypatch.setattr(cli_module, "test_rate_limiter", fake_test_rate_limiter)

    json_path = tmp_path / "rate-limit-report.json"
    html_path = tmp_path / "rate-limit-report.html"

    runner = CliRunner()
    result = runner.invoke(
        cli_module.cli,
        [
            "rate-limit",
            "https://example.com",
            "--json",
            str(json_path),
            "--html",
            str(html_path),
            "--yes",
        ],
    )

    assert result.exit_code == 0
    assert json_path.exists()
    assert html_path.exists()

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["command"] == "rate-limit"
    assert payload["target"] == "https://example.com"
    assert payload["summary"]["rate_limit_detected"] is True

    html = html_path.read_text(encoding="utf-8")
    assert "Rate-limit report" in html
    assert "Responses by status" in html
    assert '<h1 class="headline blocked">Rate limiting detected.</h1>' in html


def test_rate_limit_asks_for_confirmation_and_sends_nothing_on_no(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    calls = []
    monkeypatch.setattr(cli_module, "test_rate_limiter", lambda **kw: calls.append(kw) or {})

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "--rps", "20", "--window", "3"],
                                input="n\n")

    assert result.exit_code == 1
    assert "This sends 60 GET requests to https://example.com in 3 s (20 per second), after one first request." in result.output
    assert "authorised" in result.output
    assert "Rate-limit test cancelled. Nothing was sent." in result.output
    assert calls == []


def test_rate_limit_without_answer_sends_nothing(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    calls = []
    monkeypatch.setattr(cli_module, "test_rate_limiter", lambda **kw: calls.append(kw) or {})

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com"], input="")

    assert result.exit_code != 0
    assert calls == []


def test_rate_limit_window_is_capped_at_60_seconds(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "--window", "61", "--yes"])

    assert result.exit_code != 0
    assert "61 is not in the range 1<=x<=60" in result.output


def test_rate_limit_caps_rps_at_50(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "--rps", "51", "--yes"])

    assert result.exit_code != 0
    assert "51 is not in the range 1<=x<=50" in result.output


def test_rate_limit_refuses_custom_user_agent(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    calls = []
    monkeypatch.setattr(cli_module, "test_rate_limiter", lambda **kw: calls.append(kw) or {})

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "-u", "random", "--yes"])

    assert result.exit_code == 2
    assert "always sends the User-Agent" in result.output
    assert calls == []
    help_text = CliRunner().invoke(cli_module.cli, ["rate-limit", "-h"]).output
    assert "--user-agent" not in help_text


def test_rate_limit_prompt_names_user_agent_and_early_stop(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "test_rate_limiter", lambda **kw: {})

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com"], input="n\n")

    assert f'identify themselves as "{cli_module.RATE_LIMIT_USER_AGENT}"' in result.output
    assert cli_module.RATE_LIMIT_USER_AGENT.endswith(" (https://wafmap.com)")
    assert "stops early after 5 limited responses in a row" in result.output
    assert "Nothing more is sent if the first request is refused" in result.output


def test_rate_limit_prints_result_sections(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    progress = []

    def fake(**kwargs):
        kwargs["on_progress"](3, {"200": 2, "429": 1})
        progress.append(True)
        return {
            "statuses": {"200": 8, "429": 5}, "responses_received": 13, "total_requests": 50,
            "requests_sent": 13, "method": "GET", "rps": 10, "duration_seconds": 1.4,
            "throughput_rps": 9.5, "worker_threads": 20, "rate_limited_requests": 5,
            "rate_limited_percentage": 38.5, "rate_limit_detected": True,
            "rate_limit_headers": {"retry-after": "10"}, "stopped_after_rate_limiting": True,
            "stop_after_consecutive_limited": 5, "user_agent": "wafmap/0.0.0 (https://wafmap.com)",
            "window_seconds": 5, "first_status": 200, "error": None,
            "limited_by": {"HTTP 429": 5}, "limited_from_request": 9, "limited_after_seconds": 0.8,
            "limited_first_by": "HTTP 429",
            "advertised_limits": {"retry-after": {"first": "10", "last": "10"},
                                  "ratelimit-remaining": {"first": "7", "last": "0"}},
        }

    monkeypatch.setattr(cli_module, "test_rate_limiter", fake)
    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "--yes"])
    out = result.output

    assert result.exit_code == 0, out
    assert progress == [True]
    assert "Rate limiting detected" in out
    assert "Limited from request 9, about 0.8 s in (HTTP 429)." in " ".join(out.split())
    flat = " ".join(out.split())  # Paragraphs wrap to the terminal width.
    assert ("Estimated limit About 9 requests per 10 s (about 0.9 requests/s), "
            "if the limit resets in the 10 s the site's Retry-After gives.") in flat
    assert "An estimate from one burst" in flat
    assert "5 of 13 responses (38.5%) were limited: 5 x HTTP 429." in flat
    assert "Stopped early" in out
    bars = {l.split()[0]: l.count("━") for l in out.splitlines() if "━" in l}
    assert bars == {"200": 28, "429": 18}  # Lengths differ without colour.
    assert "13 of 50 GET requests, plus the first" in out
    assert "ratelimit-remaining  7  then  0" in out
    assert "not proof it was enforced" in out
    assert "\x1b[" not in out


def test_rate_limit_negative_result_names_the_tested_rate(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "test_rate_limiter", lambda **kwargs: {
        "statuses": {"200": 30}, "responses_received": 30, "total_requests": 30, "requests_sent": 30,
        "rps": 10, "window_seconds": 3, "rate_limit_detected": False, "first_status": 200, "error": None})
    out = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "--yes"]).output

    assert "No rate limiting at 10 requests per second over 3 s" in out
    assert "A limit may still exist at a higher rate or over a longer time." in out


def test_rate_limit_stops_with_an_error_when_the_first_request_is_refused(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    message = "The first request was already refused (HTTP 403), so rate limiting can't be measured."
    monkeypatch.setattr(cli_module, "test_rate_limiter", lambda **kwargs: {"error": message, "statuses": {}})
    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "--yes"])

    assert result.exit_code == 1
    assert "Error: " + message in result.output
    assert "Result" not in result.output


def test_rate_limit_command_reports_the_rate_that_was_reached(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    summary = {"rps": 10, "window_seconds": 2, "total_requests": 20, "requests_sent": 20, "responses_received": 20,
               "statuses": {"200": 20}, "rate_limit_detected": False, "error": None, "throughput_rps": 3.2,
               "below_target_rate": True, "worker_threads": 1, "first_status": 200, "method": "GET"}
    monkeypatch.setattr(cli_module, "test_rate_limiter", lambda **kwargs: dict(summary))

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "-y"])

    assert result.exit_code == 0, result.output
    output = " ".join(result.output.split())  # paragraphs wrap at the terminal's width
    assert "No rate limiting at 3.2 requests per second" in output
    assert "No rate limiting at 10 requests per second" not in output
    assert "not the 10 asked for" in output and "for 1 worker to keep up" in output


def test_rate_limit_command_hides_a_password_in_the_url(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    seen = {}

    def fake(**kwargs):
        seen["url"] = kwargs["url"]
        return {"error": None, "statuses": {"200": 2}, "rate_limit_detected": False, "rps": 2, "window_seconds": 1,
                "target_url": kwargs["url"], "tested_url": kwargs["url"] + "home", "redirected": True}

    monkeypatch.setattr(cli_module, "test_rate_limiter", fake)
    out = tmp_path / "r.json"

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "https://user:s3cretpw@example.com/", "-y",
                                                 "--rps", "2", "--window", "1", "--json", str(out)])

    assert result.exit_code == 0, result.output
    assert seen["url"] == "https://user:s3cretpw@example.com/"  # sent with it
    assert "s3cretpw" not in result.output and "s3cretpw" not in out.read_text(encoding="utf-8")
    assert "https://example.com/home" in result.output


def test_rate_limit_run_stopped_with_ctrl_c_shows_and_saves_what_it_measured(monkeypatch, tmp_path):
    import signal

    cli_module = _import_cli_module(monkeypatch)

    def fake(should_stop=None, **kwargs):
        assert should_stop() is False
        signal.raise_signal(signal.SIGINT)  # the user presses Ctrl-C during the burst
        assert should_stop() is True
        return {"error": None, "rps": 5, "window_seconds": 20, "total_requests": 100, "requests_sent": 14,
                "responses_received": 14, "statuses": {"200": 14}, "rate_limit_detected": False,
                "stopped_by_user": True, "duration_seconds": 2.8, "throughput_rps": 4.99, "first_status": 200}

    monkeypatch.setattr(cli_module, "test_rate_limiter", fake)
    out = tmp_path / "r.json"

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "--rps", "5", "--window", "20", "-y",
                                                 "--json", str(out)])

    assert result.exit_code == 0, result.output
    output = " ".join(result.output.split())
    assert "No rate limiting at 5 requests per second in the 2.8 s before you stopped" in output
    assert "over 20 s" not in output and "Aborted" not in output
    assert "Stopped by you: 14 of 100 requests were sent." in output
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["stopped_by_user"] is True


def test_rate_limit_run_stopped_before_the_burst_got_an_answer_gives_no_verdict(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "test_rate_limiter", lambda **kwargs: {
        "error": None, "rps": 5, "window_seconds": 2, "total_requests": 10, "requests_sent": 0,
        "responses_received": 0, "statuses": {}, "rate_limit_detected": False, "stopped_by_user": True,
        "duration_seconds": 0.0, "throughput_rps": 0.0, "first_status": 200})
    html = tmp_path / "r.html"

    result = CliRunner().invoke(cli_module.cli, ["rate-limit", "example.com", "--rps", "5", "--window", "2", "-y",
                                                 "--html", str(html)])

    assert result.exit_code == 0, result.output
    output = " ".join(result.output.split())
    assert "Nothing measured" in output and "No rate limiting" not in output
    assert "You stopped the run before any request of the burst was answered" in output
    assert "Stopped by you: 0 of 10 requests were sent." in output
    report = html.read_text(encoding="utf-8")
    assert "Nothing measured. You stopped the run before any request of the burst was answered." in report
    assert "No rate limiting" not in report


def test_rate_limit_html_report_shows_both_estimates_whole(monkeypatch):
    from wafmap.report import render_html_report

    def report(summary):
        return render_html_report({"command": "rate-limit", "target": "https://example.com", "summary": {
            "statuses": {"200": 8, "429": 5}, "responses_received": 13, "requests_sent": 13, "total_requests": 50,
            "rps": 10, "window_seconds": 5, "rate_limit_detected": True, "rate_limited_requests": 5,
            "limited_by": {"HTTP 429": 5}, "limited_from_request": 9, "limited_after_seconds": 0.8,
            "first_status": 200, "error": None, **summary}})

    # With Retry-After: the limit in large type, then the rate and what it rests on in one sentence.
    timed = report({"advertised_limits": {"retry-after": {"first": "10", "last": "10"}}})
    assert '<div class="big">About 9 requests per 10 s</div>' in timed
    assert (">About 0.9 requests/s, if the limit resets in the 10 s the site&#x27;s Retry-After gives.</div>") in timed
    assert "requests/s)" not in timed and "(about" not in timed
    # Without it there is only one thing to say.
    untimed = report({"advertised_limits": {}})
    assert ('<div class="big">At least 9 requests in 0.8 s were allowed; the rate can&#x27;t be measured from one '
            'burst</div>') in untimed
