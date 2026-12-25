import json

import pytest
from click.testing import CliRunner

from wafmap.discovery import DnsResult

from importlib import metadata


def _import_cli(monkeypatch):
    """Import cli module with patched metadata.version"""
    monkeypatch.setattr(metadata, "version", lambda name: "0.0.0")
    from wafmap.cli import normalize_url
    return normalize_url


def test_normalize_url_scheme_added(monkeypatch):
    normalize_url = _import_cli(monkeypatch)
    assert normalize_url("example.com") == "https://example.com"


def test_normalize_url_preserves_scheme(monkeypatch):
    normalize_url = _import_cli(monkeypatch)
    assert normalize_url("http://example.com") == "http://example.com"


def _import_cli_module(monkeypatch):
    monkeypatch.setattr(metadata, "version", lambda name: "0.0.0")
    import wafmap.cli as cli_module
    return cli_module


def test_help_includes_banner(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    runner = CliRunner()

    result = runner.invoke(cli_module.cli, ["--help"])

    assert result.exit_code == 0
    assert cli_module.WAFMAP_BANNER.splitlines()[0] in result.output
    assert "Usage  cli COMMAND URL [OPTIONS]" in result.output
    # Commands in workflow order, each with its short alias.
    section = result.output.split("\nCommands\n")[1].split("\nExamples\n")[0]
    commands = [line.split()[0].rstrip(",") for line in section.splitlines() if line.strip()]
    assert commands == ["discover", "signatures", "rate-limit", "plugins"]
    assert "discover, d " in result.output and "signatures, sig " in result.output and "rate-limit, rl " in result.output
    assert "wafmap discover testme.wafmap.com --probe" in result.output
    assert "authorised to test" in result.output
    assert "wafmap COMMAND -h" in result.output
    assert "\x1b[" not in result.output  # No colour codes when output is not a terminal.


def test_help_is_coloured_on_a_terminal_unless_no_color(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    coloured = CliRunner().invoke(cli_module.cli, ["--help"], color=True).output
    assert "\x1b[1mUsage\x1b[0m" in coloured
    assert "\x1b[33m" in coloured  # Authorisation note in yellow.

    monkeypatch.setenv("NO_COLOR", "1")
    assert "\x1b[" not in CliRunner().invoke(cli_module.cli, ["--help"], color=True).output


def test_command_help_shows_banner_once_and_url_before_options(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    result = CliRunner().invoke(cli_module.cli, ["discover", "-h"])

    assert result.exit_code == 0
    assert result.output.count("Map the CDN, WAF and bot protection") == 1
    assert "Usage  cli discover (URL | -i FILE) [OPTIONS]" in result.output
    assert "\nOptions\n" in result.output


def test_command_execution_includes_banner(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: [])

    runner = CliRunner()
    result = runner.invoke(cli_module.cli, ["signatures", "https://example.com"])

    assert result.exit_code == 0
    assert "wafmap 0.0.0\nMap the CDN, WAF and bot protection in front of a site.\n" in result.output
    assert "=====" not in result.output
    assert "No matching attack plugins found" in result.output


def test_help_excludes_http2_and_ja4_commands(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    runner = CliRunner()

    result = runner.invoke(cli_module.cli, ["--help"])

    assert result.exit_code == 0
    assert "http2" not in result.output
    assert "ja4" not in result.output


def test_short_alias_d_maps_to_discover(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    captured = {}

    def fake_run_discovery(url, session=None, timeout=5, probe=False):
        captured["url"] = url
        captured["probe"] = probe
        return cli_module.Discovery(
            target=url,
            http=None,
            dns=DnsResult(cnames=["x.cdn.cloudflare.net"], addresses=["104.16.1.1"]),
            evidence={
                "Cloudflare": {"type": "cdn", "header": "CNAME", "value": "x.cdn.cloudflare.net", "confidence": "confirmed"},
                "Varnish": {"header": "X-Varnish", "value": "1", "confidence": "possible"},
            },
            error="connect timeout",
        )

    monkeypatch.setattr(cli_module, "run_discovery", fake_run_discovery)

    runner = CliRunner()
    result = runner.invoke(cli_module.cli, ["d", "example.com"])

    assert result.exit_code == 0
    assert captured["url"] == "https://example.com"
    assert captured["probe"] is False
    lines = result.output.splitlines()
    assert any(l.split() == ["CDN", "/", "edge", "Cloudflare"] for l in lines)
    assert any(l.strip().startswith("Other") and "Varnish possible, weak evidence only" in l for l in lines)
    assert "Not run. Add --probe" in result.output
    assert "Warning: Results below come from DNS and IP evidence only." in result.output


def test_short_alias_sig_maps_to_signatures(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: [])

    runner = CliRunner()
    result = runner.invoke(cli_module.cli, ["sig", "https://example.com"])

    assert result.exit_code == 0
    assert "No matching attack plugins found" in result.output


def test_short_alias_rl_maps_to_rate_limit(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    captured = {}

    def fake_test_rate_limiter(**kwargs):
        captured.update(kwargs)
        return {"statuses": {}, "rate_limit_detected": False}

    monkeypatch.setattr(cli_module, "test_rate_limiter", fake_test_rate_limiter)

    runner = CliRunner()
    result = runner.invoke(
        cli_module.cli, ["rl", "example.com", "--rps", "2", "--window", "1", "--yes"]
    )

    assert result.exit_code == 0
    assert captured["url"] == "https://example.com"
    assert captured["rps"] == 2
    assert captured["window"] == 1


def test_discover_dns_failure_prints_plain_error(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    raw = "HTTPSConnectionPool(host='nope.example', port=443): Max retries exceeded (NameResolutionError)"
    monkeypatch.setattr(cli_module, "run_discovery", lambda url, session=None, timeout=5, probe=False:
                        cli_module.Discovery(target=url, http=None, dns=DnsResult(), evidence={},
                                             error="nope.example was not found in DNS. Check the hostname for typos.",
                                             error_detail=raw))

    result = CliRunner().invoke(cli_module.cli, ["discover", "nope.example"])
    debug = CliRunner().invoke(cli_module.cli, ["discover", "nope.example", "--debug"])

    assert "Error: nope.example was not found in DNS. Check the hostname for typos." in result.output
    assert "HTTPSConnectionPool" not in result.output
    assert "Request error" in debug.output and "NameResolutionError" in debug.output
    # Nothing was learnt about the site: status 1, so a script can tell.
    assert result.exit_code == 1 and debug.exit_code == 1


def test_discover_that_learnt_nothing_still_saves_its_reports_before_status_1(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "run_discovery", lambda url, session=None, timeout=5, probe=False:
                        cli_module.Discovery(target=url, http=None, dns=DnsResult(), evidence={},
                                             error="nope.example was not found in DNS. Check the hostname for typos."))
    json_path, csv_path = tmp_path / "out.json", tmp_path / "out.csv"

    result = CliRunner().invoke(cli_module.cli, ["discover", "nope.example", "--json", str(json_path),
                                                 "--csv", str(csv_path)])

    assert result.exit_code == 1 and "Saved the JSON report" in result.output
    assert "not found in DNS" in json.loads(json_path.read_text(encoding="utf-8"))["error"]
    assert "not found in DNS" in csv_path.read_text(encoding="utf-8")


def test_discover_with_no_answer_but_dns_evidence_is_status_0(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    evidence = {"AWS CloudFront": {"type": "cdn", "confidence": "possible", "items": []}}
    monkeypatch.setattr(cli_module, "run_discovery", lambda url, session=None, timeout=5, probe=False:
                        cli_module.Discovery(target=url, http=None, dns=DnsResult(), evidence=evidence,
                                             error="down.example did not answer within 5 s."))

    result = CliRunner().invoke(cli_module.cli, ["discover", "down.example"])

    assert result.exit_code == 0, result.output
    assert "Results below come from DNS and IP evidence only." in result.output and "AWS CloudFront" in result.output


def test_cli_default_user_agent_is_wafmap_with_the_version():
    import wafmap
    from wafmap import cli as cli_module

    assert cli_module.get_user_agent(None) == f"wafmap/{wafmap.__version__} (https://wafmap.com)"


def _list_discovery(cli_module, monkeypatch, seen=None):
    """run_discovery stub: a.test is Cloudflare + AWS WAF, b.test shows nothing, c.test doesn't answer."""
    from wafmap.discovery import FetchResult

    def fake(url, session=None, timeout=5, probe=False):
        if seen is not None:
            seen.append((url, probe, session.headers.get("User-Agent")))
        host = url.split("//", 1)[1].split("/", 1)[0]
        if host == "c.test":
            return cli_module.Discovery(target=url, http=None, dns=DnsResult(), evidence={},
                                        error="c.test did not answer within 5 s.")
        evidence = {"Cloudflare": {"type": "cdn", "confidence": "confirmed", "items": []},
                    "AWS WAF": {"type": "waf", "confidence": "confirmed", "items": []}} if host == "a.test" else {}
        return cli_module.Discovery(target=url, http=FetchResult(url=url, status_code=200, headers={}),
                                    dns=DnsResult(), evidence=evidence)
    monkeypatch.setattr(cli_module, "run_discovery", fake)


def test_discover_list_checks_every_site_once_and_saves_csv_and_json(monkeypatch, tmp_path):
    import csv
    import json

    cli_module = _import_cli_module(monkeypatch)
    seen = []
    _list_discovery(cli_module, monkeypatch, seen)
    targets = tmp_path / "targets.txt"
    targets.write_text("# my sites\na.test\n\nhttps://b.test\nc.test\na.test\n", encoding="utf-8")
    out_csv, out_json = tmp_path / "out.csv", tmp_path / "out.json"

    result = CliRunner().invoke(cli_module.cli, ["discover", "-i", str(targets), "--csv", str(out_csv),
                                                 "--json", str(out_json)])

    assert result.exit_code == 0, result.output
    assert sorted(url for url, _, _ in seen) == ["https://a.test", "https://b.test", "https://c.test"]
    assert all(probe is False for _, probe, _ in seen)
    assert all(ua and ua.startswith("wafmap/") for _, _, ua in seen)
    assert "Cloudflare" in result.output and "AWS WAF" in result.output and "no answer" in result.output
    assert "No vendor seen" in result.output

    rows = list(csv.DictReader(out_csv.open(encoding="utf-8")))
    assert [r["target"] for r in rows] == ["https://a.test", "https://b.test", "https://c.test"]  # input order
    assert rows[0]["cdn"] == "Cloudflare" and rows[0]["waf"] == "AWS WAF" and rows[0]["status_code"] == "200"
    assert rows[2]["status_code"] == "" and "did not answer" in rows[2]["error"]
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["mode"] == "list" and data["targets"] == 3 and len(data["results"]) == 3


def test_discover_list_reads_standard_input(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    seen = []
    _list_discovery(cli_module, monkeypatch, seen)
    result = CliRunner().invoke(cli_module.cli, ["discover", "-i", "-"], input="b.test\n")
    assert result.exit_code == 0, result.output
    assert [url for url, _, _ in seen] == ["https://b.test"]


@pytest.mark.parametrize("args, message", [
    (["discover"], "Give a URL to check, or a file of targets with -i"),
    (["discover", "a.test", "-i", "LIST"], "not both"),
    (["discover", "-i", "LIST", "--probe"], "--probe sends attack strings"),
    (["discover", "-i", "LIST", "--html", "r.html"], "An HTML report covers one site"),
    (["discover", "-i", "LIST", "-v"], "-v and -d show one site's evidence"),
])
def test_discover_list_refuses_what_it_cant_do(monkeypatch, tmp_path, args, message):
    cli_module = _import_cli_module(monkeypatch)
    _list_discovery(cli_module, monkeypatch, [])
    (tmp_path / "LIST").write_text("a.test\n", encoding="utf-8")
    result = CliRunner().invoke(cli_module.cli, [str(tmp_path / "LIST") if a == "LIST" else a for a in args])
    assert result.exit_code == 2 and message in result.output


@pytest.mark.parametrize("content, message", [
    ("# nothing\n\n", "lists no targets"),
    ("a.test b.test\n", "isn't a single URL or host name"),
    ("https://\n", "has no host name"),
])
def test_discover_list_reports_bad_lines(monkeypatch, tmp_path, content, message):
    cli_module = _import_cli_module(monkeypatch)
    _list_discovery(cli_module, monkeypatch, [])
    (tmp_path / "t.txt").write_text(content, encoding="utf-8")
    result = CliRunner().invoke(cli_module.cli, ["discover", "-i", str(tmp_path / "t.txt")])
    assert result.exit_code == 2 and message in result.output


def test_discover_csv_cells_cant_start_a_formula(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    assert cli_module._csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert cli_module._csv_cell("Cloudflare") == "Cloudflare" and cli_module._csv_cell(None) == ""


def test_discover_one_site_can_save_csv(monkeypatch, tmp_path):
    import csv

    cli_module = _import_cli_module(monkeypatch)
    _list_discovery(cli_module, monkeypatch, [])
    out = tmp_path / "one.csv"
    result = CliRunner().invoke(cli_module.cli, ["discover", "a.test", "--csv", str(out)])
    assert result.exit_code == 0, result.output
    rows = list(csv.DictReader(out.open(encoding="utf-8")))
    assert len(rows) == 1 and rows[0]["cdn"] == "Cloudflare"


def test_signatures_placement_option(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: [
        {"name": "SQL_Injection", "payloads": [{"id": "a", "payload": "' OR 1=1"}]}])
    seen = {}

    def fake_run(url, plugins, session, timeout, on_progress=None, delay=0, on_wait=None, should_stop=None, placements=None,
                 on_planned=None):
        seen["placements"] = placements
        rows = [{"category": "SQL_Injection", "cwe": "N/A", "id": "a", "payload_display": "' OR 1=1",
                 "payload_raw": "' OR 1=1", "status": s, "http_code": c, "reason": f"HTTP {c}", "vendor": None,
                 "reached_app": False, "dropped": False, "placement": p}
                for p, s, c in (("query", "BLOCKED", 403), ("json", "PASSED", 200))]
        return {"baseline": {"status_code": 200, "blocked": False, "error": None}, "rows": rows, "stopped": None,
                "planned": 2, "delay": 0, "waits": 0, "waited_seconds": 0, "placements": placements,
                "skipped_placements": {"form": "its normal request was already refused (HTTP 403)"}}
    monkeypatch.setattr(cli_module.sigtest, "run_signature_test", fake_run)

    result = CliRunner().invoke(cli_module.cli, ["signatures", "site.test", "--placement", "json,query,form", "-y"])
    assert result.exit_code == 0, result.output
    assert seen["placements"] == ["query", "form", "json"]
    assert "By placement" in result.output and "JSON body" in result.output and "skipped" in result.output
    bad = CliRunner().invoke(cli_module.cli, ["signatures", "site.test", "--placement", "body", "-y"])
    assert bad.exit_code == 2 and "Unknown placement: body" in bad.output


def test_signatures_warns_about_a_broken_plugin_file_and_runs_the_rest(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    from wafmap import plugins, signature_tests

    (tmp_path / "broken.yaml").write_text("name: X\npayloads: [\n", encoding="utf-8")
    monkeypatch.setattr(plugins, "extra_dirs", [])
    monkeypatch.delenv(plugins.PLUGINS_ENV, raising=False)
    ran = {}

    def fake_run(url, plugins, session, timeout, **kwargs):
        ran["names"] = [p["name"] for p in plugins]
        return {"baseline": {"status_code": 200, "blocked": False, "error": "stop here"}, "rows": []}

    monkeypatch.setattr(signature_tests, "run_signature_test", fake_run)
    result = CliRunner().invoke(cli_module.cli, ["signatures", "site.test", "--plugins", str(tmp_path),
                                                 "--only", "SQL_Injection", "-y"])
    assert "broken.yaml: not valid YAML (line 3)" in " ".join(result.output.split())
    assert ran["names"] == ["SQL_Injection"]


def test_signatures_plugins_option_needs_an_existing_folder(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    from wafmap import plugins

    monkeypatch.setattr(plugins, "extra_dirs", [])
    monkeypatch.delenv(plugins.PLUGINS_ENV, raising=False)
    bad = CliRunner().invoke(cli_module.cli, ["signatures", "site.test", "--plugins", str(tmp_path / "nope"), "-y"])
    assert bad.exit_code == 2 and "does not exist" in bad.output
    monkeypatch.setenv(plugins.PLUGINS_ENV, str(tmp_path / "missing"))
    bad = CliRunner().invoke(cli_module.cli, ["signatures", "site.test", "-y"])
    assert bad.exit_code == 2 and "Plugin folder not found" in bad.output


def test_cve_column_is_shown_only_when_a_result_has_one(capsys):
    from wafmap import cli as cli_mod

    row = {"category": "EXAMPLE_CATEGORY", "cwe": "CWE-416", "id": "a", "payload_display": "x", "payload_raw": "x",
           "status": "BLOCKED", "http_code": 403, "reason": "HTTP 403", "placement": "query"}
    cli_mod._render_test_results("https://site.test", [dict(row)], verbose=False)
    assert "CVE" not in capsys.readouterr().out
    cli_mod._render_test_results("https://site.test", [dict(row, cve="CVE-2026-109618, CVE-2026-109619")], verbose=False)
    assert "CVE-2026-109618/109619" in capsys.readouterr().out


# ---- report files, an address that can't be read, and values that are never shown ------------------

def _report_path(kind, tmp_path):
    return {"folder": str(tmp_path), "missing": str(tmp_path / "nowhere" / "out.json")}[kind]


@pytest.mark.parametrize("command", [["discover", "a.test"], ["signatures", "a.test", "-y"], ["rate-limit", "a.test", "-y"]])
@pytest.mark.parametrize("kind, message", [("folder", "is a folder"), ("missing", "doesn't exist")])
def test_a_report_path_that_cannot_be_written_is_refused_before_anything_is_sent(monkeypatch, tmp_path, command,
                                                                                kind, message):
    cli_module = _import_cli_module(monkeypatch)

    def never(*args, **kwargs):
        raise AssertionError("a request was about to be sent")

    monkeypatch.setattr(cli_module, "run_discovery", never)
    monkeypatch.setattr(cli_module, "test_rate_limiter", never)
    monkeypatch.setattr(cli_module.sigtest, "run_signature_test", never)

    result = CliRunner().invoke(cli_module.cli, command + ["--json", _report_path(kind, tmp_path)])

    assert result.exit_code == 2 and message in result.output and "Traceback" not in result.output


def test_two_reports_cannot_name_the_same_file(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    out = str(tmp_path / "report.out")
    result = CliRunner().invoke(cli_module.cli, ["discover", "a.test", "--html", out, "--json", out])
    assert result.exit_code == 2 and "--html and --json name the same file" in result.output


def test_a_report_that_fails_while_saving_is_an_error_line_and_the_others_are_saved(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    _list_discovery(cli_module, monkeypatch, [])

    def disk_full(data, path):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(cli_module, "generate_html_report", disk_full)
    html, out = tmp_path / "a.html", tmp_path / "a.json"

    result = CliRunner().invoke(cli_module.cli, ["discover", "a.test", "--html", str(html), "--json", str(out)])

    assert result.exit_code == 1 and "Traceback" not in result.output
    assert "The HTML report couldn't be saved" in result.output and "No space left on device" in result.output
    assert "Saved the JSON report" in result.output and json.loads(out.read_text(encoding="utf-8"))["target"]


def test_discover_list_reports_a_line_that_is_not_an_address(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    targets = tmp_path / "targets.txt"
    targets.write_text("a.test\nhttp://[::1\n", encoding="utf-8")
    result = CliRunner().invoke(cli_module.cli, ["discover", "-i", str(targets)])
    assert result.exit_code == 2 and "Line 2" in result.output and "has no host name" in result.output


def _echoing_site(cli_module, monkeypatch):
    """run_discovery stub: a site that re-sets the cookie it was sent and names itself with the URL it got."""
    from wafmap.discovery import FetchResult

    def fake(url, session=None, timeout=5, probe=False):
        headers = {"Set-Cookie": "session=SECRET-9f3a71; Path=/; HttpOnly", "Server": "nginx"}
        waf = {"state": "not_blocked", "detail": "test request returned HTTP 200", "probe_sent": True,
               "response_of": "test", "status_code": 200,
               "response": {"url": url, "status_code": 200, "headers": dict(headers),
                            "body_text": "signed in as SECRET-9f3a71", "body_start": "<p>SECRET-9f3a71", "body_chars": 26}}
        return cli_module.Discovery(target=url, http=FetchResult(url=url, status_code=200, headers=headers,
                                                                 header_chain=[headers], chain_urls=[url]),
                                    dns=DnsResult(), evidence={}, waf=waf)
    monkeypatch.setattr(cli_module, "run_discovery", fake)


def test_a_cookie_value_the_site_sends_back_is_not_shown_or_saved(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    _echoing_site(cli_module, monkeypatch)
    out, html = tmp_path / "c.json", tmp_path / "c.html"

    result = CliRunner().invoke(cli_module.cli, ["discover", "a.test", "--probe", "-d", "--cookie",
                                                 "session=SECRET-9f3a71", "--json", str(out), "--html", str(html)])

    assert result.exit_code == 0, result.output
    saved = out.read_text(encoding="utf-8") + html.read_text(encoding="utf-8")
    assert "SECRET-9f3a71" not in result.output and "SECRET-9f3a71" not in saved
    assert "session=(not shown); Path=/; HttpOnly" in result.output and "session=(not shown)" in saved


def test_a_password_in_the_target_url_is_not_shown_or_saved(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    _echoing_site(cli_module, monkeypatch)
    seen = {}
    real = cli_module.run_discovery
    monkeypatch.setattr(cli_module, "run_discovery", lambda url, **kwargs: seen.setdefault("url", url) and real(url, **kwargs))
    out = tmp_path / "u.json"

    result = CliRunner().invoke(cli_module.cli, ["discover", "https://user:s3cretpw@a.test/x", "-d", "--json", str(out)])

    assert result.exit_code == 0, result.output
    assert seen["url"] == "https://user:s3cretpw@a.test/x"  # still sent with it
    assert "s3cretpw" not in result.output and "s3cretpw" not in out.read_text(encoding="utf-8")
    assert json.loads(out.read_text(encoding="utf-8"))["target"] == "https://a.test/x"


# ---- Ctrl-C stops a run and keeps what it found ---------------------------------------------------

def test_the_first_ctrl_c_asks_to_stop_and_the_second_aborts(monkeypatch):
    import signal

    cli_module = _import_cli_module(monkeypatch)
    before = signal.getsignal(signal.SIGINT)
    with cli_module._stop_on_interrupt() as should_stop:
        assert should_stop() is False
        signal.raise_signal(signal.SIGINT)
        assert should_stop() is True
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGINT)
    assert signal.getsignal(signal.SIGINT) is before


def test_a_signature_run_stopped_with_ctrl_c_shows_and_saves_what_it_found(monkeypatch, tmp_path):
    import signal

    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: [
        {"category": "XSS", "payloads": [{"id": f"x{n}", "payload": f"<p{n}>"} for n in range(5)]}])

    def fake_run(url, plugins, session, timeout, on_progress=None, should_stop=None, **kwargs):
        rows = []
        for n in range(5):
            if should_stop():
                return {"baseline": {"status_code": 200, "blocked": False, "error": None}, "rows": rows,
                        "stopped": f"Stopped by you: sent {len(rows)} of 5 payloads.", "planned": 5, "delay": 0,
                        "waits": 0, "waited_seconds": 0, "placements": ["query"], "skipped_placements": {}}
            rows.append({"category": "XSS", "cwe": "N/A", "id": f"x{n}", "payload_display": f"<p{n}>",
                         "payload_raw": f"<p{n}>", "status": "PASSED", "http_code": 200, "reason": "HTTP 200",
                         "vendor": None, "reached_app": False, "dropped": False, "placement": "query"})
            if n == 1:
                signal.raise_signal(signal.SIGINT)  # the user presses Ctrl-C while the second payload is out
        raise AssertionError("the run was not asked to stop")

    monkeypatch.setattr(cli_module.sigtest, "run_signature_test", fake_run)
    out = tmp_path / "s.json"

    result = CliRunner().invoke(cli_module.cli, ["signatures", "example.com", "-y", "--json", str(out)])

    assert result.exit_code == 0, result.output
    assert "Aborted" not in result.output
    assert "Stopped by you: sent 2 of 5 payloads." in " ".join(result.output.split())
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["stopped"] == "Stopped by you: sent 2 of 5 payloads." and len(saved["results"]) == 2


def test_text_from_the_site_is_printed_without_invisible_characters():
    from wafmap import ui
    from wafmap.report import _e

    # A right-to-left override shows "gro.live" as "evil.org"; zero-width characters hide a difference.
    hostile = "safe\u202egro.live\u202c pay\u200bpal\ufeff \u2066x\u2069 soft\u00adhyphen \U000e0041tag \x1b[31mred"
    assert ui.clean(hostile) == "safegro.live paypal x softhyphen tag [31mred"
    assert _e(hostile + " <b>") == "safegro.live paypal x softhyphen tag \x1b[31mred &lt;b&gt;"
    # Text that is only written in another script, or with accents and emoji, is left as it is.
    assert ui.clean("caf\u00e9 \u0645\u0631\u062d\u0628\u0627 \u65e5\u672c \u2764\ufe0f") == "caf\u00e9 \u0645\u0631\u062d\u0628\u0627 \u65e5\u672c \u2764\ufe0f"


# ---- the scheme of the address typed --------------------------------------------------------------

@pytest.mark.parametrize("typed, read_as", [
    ("example.com", "https://example.com"),
    ("http://example.com/a", "http://example.com/a"),
    ("HTTP://example.com/a", "http://example.com/a"),
    ("Https://Example.com/Path?Q=1", "https://Example.com/Path?Q=1"),  # only the scheme is rewritten
    ("HTTPS://example.com", "https://example.com"),
    ("example.com/next?to=http://other.test/", "https://example.com/next?to=http://other.test/"),
    ("example.com:8443", "https://example.com:8443"),
])
def test_a_scheme_typed_in_capitals_is_the_same_scheme(monkeypatch, typed, read_as):
    from wafmap import gui

    cli_module = _import_cli_module(monkeypatch)
    assert cli_module.normalize_url(typed) == read_as
    assert gui.normalize_url(typed) == read_as


def test_discover_sends_to_the_host_when_the_scheme_is_in_capitals(monkeypatch):
    cli_module = _import_cli_module(monkeypatch)
    seen = []
    _list_discovery(cli_module, monkeypatch, seen)

    result = CliRunner().invoke(cli_module.cli, ["discover", "HTTPS://a.test/x"])

    assert result.exit_code == 0, result.output
    assert [url for url, _, _ in seen] == ["https://a.test/x"]
    assert "https://HTTPS" not in result.output


# ---- text that can't be printed or written as it is -----------------------------------------------

def _site_with_half_a_surrogate_pair(cli_module, monkeypatch):
    """run_discovery stub: a site whose header, block page and raw body each hold half a surrogate
    pair, which a site can cause by naming a character set that decodes to one."""
    from wafmap.discovery import FetchResult

    def fake(url, session=None, timeout=5, probe=False):
        headers = {"Server": "edge\ud800one"}
        waf = {"state": "not_blocked", "detail": "test request returned HTTP 200", "probe_sent": True,
               "response_of": "test", "status_code": 200,
               "response": {"url": url, "status_code": 200, "headers": dict(headers),
                            "body_text": "denied \ud800 here", "body_start": "<p>denied \udfff", "body_chars": 14}}
        return cli_module.Discovery(target=url, http=FetchResult(url=url, status_code=200, headers=headers,
                                                                 header_chain=[headers], chain_urls=[url]),
                                    dns=DnsResult(), evidence={}, waf=waf)
    monkeypatch.setattr(cli_module, "run_discovery", fake)


def test_half_a_surrogate_pair_is_printed_and_saved_as_a_replacement_character(monkeypatch, tmp_path):
    from wafmap import ui

    assert ui.clean("a\ud800b\udfff") == "a\ufffdb\ufffd"
    assert ui.clean("whole \U0001f600 pair") == "whole \U0001f600 pair"

    cli_module = _import_cli_module(monkeypatch)
    _site_with_half_a_surrogate_pair(cli_module, monkeypatch)
    html, out, sheet = tmp_path / "s.html", tmp_path / "s.json", tmp_path / "s.csv"

    # \udcff is how a byte that isn't UTF-8 arrives when it is typed in the address.
    result = CliRunner().invoke(cli_module.cli, ["discover", "a.test/p\udcffq", "--probe", "-d", "--html", str(html),
                                                 "--json", str(out), "--csv", str(sheet)])

    assert result.exception is None and result.exit_code == 0, result.output
    assert "edge\ufffdone" in result.output and "denied \ufffd here" in result.output
    assert "a.test/p\ufffdq" in result.output
    for report in (html, out, sheet):
        assert "Saved" in result.output and report.stat().st_size > 0
    assert "edge\ufffdone" in html.read_text(encoding="utf-8")
    saved = out.read_text(encoding="utf-8")
    assert "\\ud800" not in saved and "\\udfff" not in saved and "\\udcff" not in saved
    assert json.loads(saved)["target"] == "https://a.test/p\ufffdq"
    assert "a.test/p\ufffdq" in sheet.read_text(encoding="utf-8")


def test_a_report_that_cannot_be_built_is_an_error_line_and_the_others_are_saved(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    _list_discovery(cli_module, monkeypatch, [])

    def broken(data, path):
        raise ValueError("this result can't be drawn")

    monkeypatch.setattr(cli_module, "generate_html_report", broken)
    html, out, sheet = tmp_path / "a.html", tmp_path / "a.json", tmp_path / "a.csv"

    result = CliRunner().invoke(cli_module.cli, ["discover", "a.test", "--html", str(html), "--json", str(out),
                                                 "--csv", str(sheet)])

    assert result.exit_code == 1 and "Traceback" not in result.output
    assert "The HTML report couldn't be saved" in result.output and not html.exists()
    assert "Saved the JSON report" in result.output and json.loads(out.read_text(encoding="utf-8"))["target"]
    assert "Saved the CSV report" in result.output and "Cloudflare" in sheet.read_text(encoding="utf-8")


def test_a_report_cut_off_while_being_written_is_not_left_behind(monkeypatch, tmp_path):
    from wafmap import report

    class FullDisk:
        """A file that takes the start of what is written to it, then has no room left."""

        def __init__(self, fh):
            self.fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.fh.close()

        def write(self, content):
            self.fh.write(content[:10])
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(report, "open", lambda path, mode: FullDisk(open(path, mode)) if path.endswith(".html")
                        else open(path, mode), raising=False)
    cli_module = _import_cli_module(monkeypatch)
    _list_discovery(cli_module, monkeypatch, [])
    html, out = tmp_path / "a.html", tmp_path / "a.json"

    result = CliRunner().invoke(cli_module.cli, ["discover", "a.test", "--html", str(html), "--json", str(out)])

    assert result.exit_code == 1 and "Traceback" not in result.output
    assert "The HTML report couldn't be saved" in result.output and "No space left on device" in result.output
    assert not html.exists()  # neither empty nor cut off
    assert "Saved the JSON report" in result.output and json.loads(out.read_text(encoding="utf-8"))["target"]


# ---- the list of targets --------------------------------------------------------------------------

def test_discover_list_reads_a_file_that_starts_with_a_byte_order_mark(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    seen = []
    _list_discovery(cli_module, monkeypatch, seen)
    targets = tmp_path / "targets.txt"
    targets.write_bytes(b"\xef\xbb\xbfhttp://a.test/x\nb.test\n")  # as some editors save UTF-8

    result = CliRunner().invoke(cli_module.cli, ["discover", "-i", str(targets)])

    assert result.exit_code == 0, result.output
    assert sorted(url for url, _, _ in seen) == ["http://a.test/x", "https://b.test"]
    assert "Cloudflare" in result.output and "no answer" not in result.output


def test_discover_list_refuses_a_very_long_list_and_counts_each_site_once(monkeypatch, tmp_path):
    cli_module = _import_cli_module(monkeypatch)
    seen = []
    _list_discovery(cli_module, monkeypatch, seen)
    targets = tmp_path / "targets.txt"
    targets.write_text("".join(f"site{n}.test\n" for n in range(30000)) * 2, encoding="utf-8")

    result = CliRunner().invoke(cli_module.cli, ["discover", "-i", str(targets)])

    assert result.exit_code == 2 and "lists 30000 targets; the limit is 1000" in result.output
    assert seen == []


def test_discover_list_counts_a_site_with_only_another_kind_of_vendor_as_having_one(monkeypatch, tmp_path):
    from wafmap.discovery import FetchResult

    cli_module = _import_cli_module(monkeypatch)

    def fake(url, session=None, timeout=5, probe=False):
        evidence = {"Azure Application Gateway": {"type": "load_balancer", "confidence": "confirmed", "items": []}} \
            if "gateway.test" in url else {}
        return cli_module.Discovery(target=url, http=FetchResult(url=url, status_code=200, headers={}),
                                    dns=DnsResult(), evidence=evidence)

    monkeypatch.setattr(cli_module, "run_discovery", fake)
    targets = tmp_path / "targets.txt"
    targets.write_text("gateway.test\nbare.test\n", encoding="utf-8")

    result = CliRunner().invoke(cli_module.cli, ["discover", "-i", str(targets)])

    assert result.exit_code == 0, result.output
    output = " ".join(result.output.split())
    assert "Azure Application Gateway" in output
    assert "No vendor seen 1 No answer 0" in output  # bare.test only


# ---- names from plugin files ----------------------------------------------------------------------

def test_plugins_list_prints_plugin_names_without_escape_sequences(monkeypatch):
    """Whatever a loaded plugin's name, version or type holds, the list can't rewrite the terminal."""
    from wafmap import plugins as plugin_loader

    cli_module = _import_cli_module(monkeypatch)
    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: [
        {"name": "ODD\x1b[2J\x1b]0;title\x07\u202eNAME", "version": "1.0\x1b[2J",
         "payloads": [{"id": "one", "payload": "<x>"}]}])
    monkeypatch.setattr(plugin_loader, "load_detection_plugins", lambda: [
        {"name": "Odd\x1b[2JVendor", "version": "1.0.0", "type": "waf\x1b[2J"}])
    monkeypatch.setattr(plugin_loader, "load_evasion_plugins", lambda: [
        {"name": "ODD\x1b[2JTECHNIQUE", "family": "syntax\u202e", "variants": []}])

    result = CliRunner().invoke(cli_module.cli, ["plugins", "list"], color=True)

    assert result.exit_code == 0, result.output
    assert "ODD[2J]0;titleNAME" in result.output and "1.0[2J" in result.output
    assert "Odd[2JVendor" in result.output and "waf[2J" in result.output and "ODD[2JTECHNIQUE" in result.output
    assert "\x1b[2J" not in result.output and "\x1b]0;" not in result.output
    assert "\x07" not in result.output and "\u202e" not in result.output


def test_the_progress_bar_shows_a_name_with_square_brackets_as_it_is(monkeypatch, capsys):
    from wafmap import ui

    # Draw the bar although this is not a terminal (FORCE_COLOR alone does it only in newer rich).
    monkeypatch.setattr("rich.console.Console.is_terminal", property(lambda self: True))
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    with ui.progress(3, "Sending payloads") as update:
        update(1, "Bracket[/]Test [bold]name[/bold] \x1b[2J")
    drawn = capsys.readouterr().err
    assert "Bracket[/]Test [bold]name[/bold] [2J" in drawn and "\x1b[2J" not in drawn
