"""signatures --evasion (1.4.0): options, terminal output, JSON and HTML, against a local fake WAF."""
import json
import re

import pytest
import requests
from click.testing import CliRunner

from tests.test_evasion import BODY, CASE, ENCODINGS, SQL_PLUGIN, waf  # noqa: F401  (waf is a fixture)
from wafmap import evasion
from wafmap import plugins as plugin_loader


@pytest.fixture
def run_cli(monkeypatch, waf):  # noqa: F811
    from wafmap import cli as cli_module  # imported late: test_cli fakes the version before importing it

    url, server = waf
    monkeypatch.setattr(cli_module, "load_attack_plugins", lambda: [dict(SQL_PLUGIN)])
    monkeypatch.setattr(plugin_loader, "load_evasion_plugins", lambda: [CASE, ENCODINGS, BODY])
    monkeypatch.setattr(cli_module, "_update_hint", lambda: None)

    def run(*args):
        monkeypatch.setattr(cli_module, "get_session", lambda: requests.Session())
        return CliRunner().invoke(cli_module.cli, ["signatures", url, "-y", *args])

    run.cli = cli_module
    return run, url, server


def _plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def test_evasion_section_in_the_terminal(run_cli):
    run, _, _ = run_cli
    result = run("--evasion")
    assert result.exit_code == 0, result.output
    out = _plain(result.output)
    assert "Evasion" in out and "Held against 2 of 4 variants (from 1 blocked payload); 2 got through." in out
    assert "Too few variants to judge." in out
    assert "CASE_ALTERNATION" in out and "alternate" in out and "got through" in out
    assert "By family" in out and "Resilience" in out and "50% held (2 of 4 variants)" in out
    assert "Controls    1 blocked payload\n" in out and "Skipped     1 variant " in out
    assert "percent_all" not in out  # held rows only with -v
    verbose = _plain(run("--evasion", "-v").output)
    assert "percent_all" in verbose and "Skipped variants" in verbose and "form_128k" in verbose


def test_signature_output_is_identical_without_evasion(run_cli, tmp_path):
    run, _, _ = run_cli
    plain_json, ev_json = tmp_path / "plain.json", tmp_path / "ev.json"
    plain = _plain(run("--json", str(plain_json)).output).splitlines()
    with_ev = _plain(run("--evasion", "--json", str(ev_json)).output).splitlines()
    signature_part = [line for line in with_ev[:with_ev.index("Evasion")] if not line.startswith("Evasion  ")]
    trim = lambda lines: "\n".join(line for line in lines if not line.lstrip().startswith("Saved")).rstrip()
    assert trim(signature_part) == trim(plain)
    a, b = json.loads(plain_json.read_text(encoding="utf-8")), json.loads(ev_json.read_text(encoding="utf-8"))
    assert "evasion" not in a and "evasion" in b
    for key in a:
        if key != "timestamp":
            assert a[key] == b[key], key


def test_json_export_has_the_evasion_object(run_cli, tmp_path):
    run, _, _ = run_cli
    out = tmp_path / "r.json"
    assert run("--evasion", "--techniques", "encoding", "--evasion-controls", "all", "--json", str(out)).exit_code == 0
    ev = json.loads(out.read_text(encoding="utf-8"))["evasion"]
    assert list(ev) == list(evasion.export({}, {}))
    assert ev["settings"] == {"controls": "all", "max_requests": evasion.DEFAULT_MAX_REQUESTS, "techniques": "encoding"}
    assert [t["name"] for t in ev["techniques"]] == ["ENCODINGS"]
    assert {r["variant_id"] for r in ev["rows"]} == {"percent_all", "double", "percent_u"}
    row = next(r for r in ev["rows"] if r["variant_id"] == "double")
    assert row["got_through_transformed"] is True and row["wire_value"].startswith("%2527")
    assert ev["summary"]["got_through"] == 1 and ev["not_run"] is None


def test_html_report_has_the_evasion_section(run_cli, tmp_path):
    run, _, _ = run_cli
    out = tmp_path / "r.html"
    assert run("--evasion", "--html", str(out), "--cookie", "secret=hunter2").exit_code == 0
    html = out.read_text(encoding="utf-8")
    assert "<h2" in html and ">Evasion</h2>" in html and "Held against 2 of 4 variants" in html
    assert "CASE_ALTERNATION" in html and "Got through" in html and "%2527" in html
    assert "hunter2" not in html  # request option values never appear


def test_not_run_is_explained(run_cli, monkeypatch):
    run, _, _ = run_cli
    monkeypatch.setattr(plugin_loader, "load_evasion_plugins", lambda: [])
    out = _plain(run("--evasion").output)
    assert "Not run: no technique plugins are loaded" in out
    out = _plain(run("--evasion", "--max-evasion-requests", "2").output)
    assert "Not run:" in out


def test_over_the_limit_sends_nothing_more(run_cli):
    run, _, server = run_cli
    before = len(server.seen)
    out = _plain(run("--evasion", "--max-evasion-requests", "3").output)
    assert "more than the limit of 3" in out and "raise the limit to" in out
    assert "Evasion may need up to" in out and "--max-evasion-requests" in out  # said before the run
    assert out.index("Evasion may need up to") < out.index("more than the limit of 3")
    # The signature run's normal request, its one payload, and the normal request again after that block.
    assert len(server.seen) - before == 3


def test_no_limit_warning_when_it_fits(run_cli):
    run, _, _ = run_cli
    assert "Evasion may need up to" not in _plain(run("--evasion").output)


@pytest.mark.parametrize("args", [["--techniques", "encoding"], ["--evasion-controls", "all"],
                                  ["--max-evasion-requests", "50"]])
def test_evasion_options_need_evasion(run_cli, args):
    run, _, server = run_cli
    result = run(*args)
    assert result.exit_code == 2 and "only works with --evasion" in result.output and server.seen == []


def test_unknown_technique_is_refused(run_cli):
    run, _, server = run_cli
    result = run("--evasion", "--techniques", "nope")
    assert result.exit_code == 2 and "Unknown technique for --techniques: nope" in result.output
    assert "case-alternation" in result.output and server.seen == []


def test_the_confirmation_says_what_evasion_adds(run_cli, monkeypatch):
    run, url, server = run_cli
    cli_module = run.cli
    monkeypatch.setattr(cli_module, "get_session", lambda: requests.Session())
    result = CliRunner().invoke(cli_module.cli, ["signatures", url, "--evasion"], input="n\n")
    assert "Evasion then adds up to" in result.output and server.seen == []


def test_select_techniques_and_upper_bound():
    chosen, unknown = evasion.select_techniques([CASE, ENCODINGS, BODY], "syntax, encodings ,nope")
    assert [t["name"] for t in chosen] == ["CASE_ALTERNATION", "ENCODINGS"] and unknown == ["nope"]
    assert evasion.select_techniques([CASE], "")[0] == [CASE]
    assert evasion.upper_bound([SQL_PLUGIN], [CASE, ENCODINGS, BODY], ["query"]) >= 7
    assert evasion.upper_bound([SQL_PLUGIN], [CASE, ENCODINGS, BODY], ["query"], max_requests=5) == 5
    assert evasion.upper_bound([SQL_PLUGIN], [], ["query"]) == 0


def test_ctrl_c_stops_evasion_and_keeps_the_results(run_cli, monkeypatch):
    """The first Ctrl-C during Evasion only asks it to stop (both parts are kept); a second one aborts.
    The previous Ctrl-C handler is put back afterwards."""
    import signal

    run, _, _ = run_cli
    cli_module = run.cli
    before = signal.getsignal(signal.SIGINT)
    seen = {}

    def fake_run(url, signature, plugins, techniques, session, should_stop=None, **kwargs):
        signal.raise_signal(signal.SIGINT)
        seen["first"] = should_stop()
        try:
            signal.raise_signal(signal.SIGINT)
        except KeyboardInterrupt:
            seen["second"] = "aborted"
        return {"rows": [], "summary": evasion.summarize([]), "techniques": [], "controls": 0, "not_run": None,
                "stopped": "Stopped by you: sent 0 of 5 variants.", "planned_requests": 5, "sent_requests": 0,
                "skipped_variants": [], "rate_limit_waits": 0}

    monkeypatch.setattr(evasion, "run_evasion", fake_run)
    result = run("--evasion")
    assert result.exit_code == 0, result.output
    assert seen == {"first": True, "second": "aborted"}
    out = _plain(result.output)
    assert "Stopped by you" in out and "SQL_Injection" in out  # the signature rows are still printed
    assert signal.getsignal(signal.SIGINT) is before


def test_ctrl_c_while_the_last_payload_is_out_keeps_evasion_from_sending(run_cli, monkeypatch, tmp_path):
    """The signature run then ends as usual, with nothing to say it was stopped: Evasion must still
    not start, and the output says why."""
    import signal

    run, _, server = run_cli
    cli_module = run.cli
    before = signal.getsignal(signal.SIGINT)
    real = cli_module.sigtest.run_signature_test
    sent = {}

    def run_then_ctrl_c(*args, **kwargs):
        result = real(*args, **kwargs)
        signal.raise_signal(signal.SIGINT)  # the user presses Ctrl-C as the last answer comes in
        sent["by_signatures"] = len(server.seen)
        return result

    monkeypatch.setattr(cli_module.sigtest, "run_signature_test", run_then_ctrl_c)
    out = tmp_path / "r.json"

    result = run("--evasion", "--json", str(out))

    assert result.exit_code == 0, result.output
    assert len(server.seen) == sent["by_signatures"]  # nothing went out after the signature run
    shown = " ".join(_plain(result.output).split())
    assert "Not run: you stopped the run with Ctrl-C before Evasion started" in shown
    assert "SQL_Injection" in shown and "Aborted" not in shown  # the signature rows are still printed
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["stopped"] is None and len(saved["results"]) == 1  # the signature run itself was complete
    ev = saved["evasion"]
    assert list(ev) == list(evasion.export({}, {}))
    assert ev["not_run"] == ev["summary"]["not_run"] == "you stopped the run with Ctrl-C before Evasion started"
    assert ev["rows"] == [] and ev["sent_requests"] == 0 and ev["stopped"] is None
    assert signal.getsignal(signal.SIGINT) is before
