"""
wafmap's own TLS fingerprint (JA4) in reports.

Three things are checked: the calculation against the worked examples in JA4's published
description, the value wafmap reports against the client hello it really sends (read by a local
listener; nothing leaves the machine), and where the value appears in JSON and HTML reports.
"""
import json
import struct

import pytest
import requests

from wafmap import exact_send, report, tls_fingerprint
from tests.test_exact_send_tls import _HelloListener

# The worked example in the JA4 description: a TLS 1.3 hello with a server name and ALPN "h2".
SPEC_CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014,
                0x009C, 0x009D, 0x002F, 0x0035]
SPEC_EXTENSIONS = [0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D, 0x0005, 0x0023, 0x0012,
                   0x002B, 0xFF01, 0x000B, 0x000A, 0x0015]
SPEC_SIGNATURE_ALGORITHMS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
SPEC_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"


@pytest.fixture
def listener():
    server = _HelloListener()
    yield server
    server.close()


@pytest.fixture(autouse=True)
def fresh_cache():
    tls_fingerprint._host_ja4.cache_clear()
    yield
    tls_fingerprint._host_ja4.cache_clear()


def test_the_worked_example_of_the_description():
    assert tls_fingerprint.ja4(0x0304, True, SPEC_CIPHERS, SPEC_EXTENSIONS, b"h2",
                               SPEC_SIGNATURE_ALGORITHMS) == SPEC_JA4


def test_without_signature_algorithms_the_extension_list_is_hashed_alone():
    value = tls_fingerprint.ja4(0x0304, True, SPEC_CIPHERS, SPEC_EXTENSIONS, b"h2", [])
    assert value == "t13d1516h2_8daaf6152771_6d807ffa2a79"


def test_reserved_values_are_never_counted_or_hashed():
    value = tls_fingerprint.ja4(0x0304, True, [0x0A0A] + SPEC_CIPHERS, [0x3A3A] + SPEC_EXTENSIONS + [0xFAFA],
                                b"h2", [0x1A1A] + SPEC_SIGNATURE_ALGORITHMS)
    assert value == SPEC_JA4


def test_no_server_name_no_alpn_and_nothing_to_hash():
    assert tls_fingerprint.ja4(0x0303, False, [], [], None, []) == "t12i000000_000000000000_000000000000"
    # Only a server name and ALPN: counted, but neither goes into the hash.
    assert tls_fingerprint.ja4(0x0303, True, [0x002F], [0x0000, 0x0010], b"http/1.1", []).endswith("_000000000000")
    assert tls_fingerprint.ja4(0x0303, True, [0x002F], [0x0000, 0x0010], b"http/1.1", []).startswith("t12d0102h1_")


def test_counts_stop_at_99_and_unknown_versions_read_00():
    value = tls_fingerprint.ja4(0x9999, True, list(range(0x0100, 0x0100 + 120)), list(range(0x0100, 0x0100 + 120)),
                                None, [])
    assert value.startswith("t00d999900_")


@pytest.mark.parametrize("first, expected", [
    (b"h2", "h2"), (b"http/1.1", "h1"), (b"a", "aa"), (None, "00"), (b"", "00"),
    (b"\xab", "ab"), (b"\x20", "20"), (b"\xab\xcd", "ad"), (b"\x20\x61", "21"), (b"\x30\xab", "3b"),
    (b"\x61\x20", "60"), (b"\x30\x31\xab\xcd", "3d"), (b"\x30\xab\xcd\x31", "01"),
    (b"\xb5x", "b8"),  # a letter outside ASCII is not alphanumeric here
])
def test_alpn_characters(first, expected):
    assert tls_fingerprint.alpn_characters(first) == expected


def _hello_records(split_at=None) -> bytes:
    """The description's example as TLS record(s), with reserved values a parser must skip."""
    def extension(kind, body=b""):
        return struct.pack("!HH", kind, len(body)) + body

    bodies = {
        0x0000: struct.pack("!HBH", 14, 0, 11) + b"example.com",
        0x0010: struct.pack("!H", 12) + b"\x02h2" + b"\x08http/1.1",
        0x000D: struct.pack("!H", 2 * len(SPEC_SIGNATURE_ALGORITHMS))
        + b"".join(struct.pack("!H", s) for s in SPEC_SIGNATURE_ALGORITHMS),
        0x002B: b"\x06" + struct.pack("!HHH", 0x2A2A, 0x0304, 0x0303),
    }
    extensions = extension(0x4A4A) + b"".join(extension(kind, bodies.get(kind, b"")) for kind in SPEC_EXTENSIONS)
    ciphers = b"".join(struct.pack("!H", c) for c in [0x8A8A] + SPEC_CIPHERS)
    hello = (struct.pack("!H", 0x0303) + bytes(32) + b"\x20" + bytes(32)
             + struct.pack("!H", len(ciphers)) + ciphers + b"\x01\x00"
             + struct.pack("!H", len(extensions)) + extensions)
    message = b"\x01" + len(hello).to_bytes(3, "big") + hello
    parts = [message] if split_at is None else [message[:split_at], message[split_at:]]
    return b"".join(b"\x16\x03\x01" + struct.pack("!H", len(part)) + part for part in parts)


def test_reading_a_client_hello():
    assert tls_fingerprint.ja4_of_client_hello(_hello_records()) == SPEC_JA4


def test_reading_a_client_hello_that_spans_two_records():
    assert tls_fingerprint.ja4_of_client_hello(_hello_records(split_at=90)) == SPEC_JA4


@pytest.mark.parametrize("data", [b"", b"\x17\x03\x03\x00\x01x", _hello_records()[:60], b"\x16\x03\x01\x00\x04\x02\x00\x00\x00"])
def test_what_is_not_a_whole_client_hello_is_refused(data):
    with pytest.raises(ValueError):
        tls_fingerprint.ja4_of_client_hello(data)


def _sent_hello(listener, exact: bool) -> bytes:
    session = requests.Session()
    session.trust_env = False
    before = len(listener.records)
    with exact_send.exact_sending(session):
        prepared = session.prepare_request(requests.Request("GET", f"https://localhost:{listener.port}/"))
        if exact:
            exact_send.mark_exact(prepared)
        with pytest.raises(requests.RequestException):
            session.send(prepared, timeout=5)
    assert len(listener.records) == before + 1
    return listener.records[-1]


@pytest.mark.parametrize("exact", [False, True])
def test_the_reported_value_is_the_one_really_sent(listener, exact):
    reported = tls_fingerprint.client_ja4(f"https://localhost:{listener.port}/")
    assert reported and reported.startswith("t") and reported[3] == "d"
    assert reported == tls_fingerprint.ja4_of_client_hello(_sent_hello(listener, exact))


def test_an_address_gives_the_form_without_a_server_name():
    by_name, by_address = tls_fingerprint.client_ja4("https://example.com/"), tls_fingerprint.client_ja4("https://192.0.2.1/")
    assert by_name[3] == "d" and by_address[3] == "i"
    assert by_address == tls_fingerprint.client_ja4("https://[2001:db8::1]:8443/x")


@pytest.mark.parametrize("url", ["http://example.com/", "example.com", "", None, "https://", "ftp://example.com/",
                                 "https://[bad/"])
def test_no_value_without_an_https_host(url):
    assert tls_fingerprint.client_ja4(url) is None


def test_a_failure_gives_no_value_and_never_an_error(monkeypatch):
    def broken(host):
        raise OSError("no TLS here")

    monkeypatch.setattr(tls_fingerprint, "client_hello", broken)
    assert tls_fingerprint.client_ja4("https://example.com/") is None
    assert "client_ja4" not in report.json_document({"command": "signatures", "target": "https://example.com/"})
    assert report._request_option_facts({"target": "https://example.com/"}) == []


def test_working_it_out_sends_nothing(monkeypatch):
    import socket

    def no_network(*args, **kwargs):
        raise AssertionError("a connection was opened")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    assert tls_fingerprint.client_ja4("https://example.com/")


def test_json_reports_end_with_the_value(tmp_path):
    expected = tls_fingerprint.client_ja4("https://example.com/")
    document = report.json_document({"command": "signatures", "target": "https://example.com/?q=1", "results": []})
    assert list(document)[0] == "wafmap_version" and list(document)[-1] == "client_ja4"
    assert document["client_ja4"] == expected
    out = tmp_path / "report.json"
    report.generate_json_report({"command": "discover", "target": "https://example.com/"}, str(out))
    assert json.loads(out.read_text(encoding="utf-8"))["client_ja4"] == expected


def test_json_reports_for_plain_http_have_no_value():
    assert "client_ja4" not in report.json_document({"command": "signatures", "target": "http://example.com/"})


def test_the_url_requests_really_went_to_decides():
    expected = tls_fingerprint.client_ja4("https://example.com/")
    # http that redirected to https, a rate-limit run's tested URL, and a list of sites.
    assert report.client_ja4({"target": "http://example.com/", "final_url": "https://www.example.com/"}) == expected
    assert report.client_ja4({"target": "http://example.com/", "summary": {"tested_url": "https://example.com/"}}) == expected
    assert report.client_ja4({"mode": "list", "results": [{"target": "http://a.example/"}, {"target": "https://b.example/"}]}) == expected
    assert report.client_ja4({"target": "http://example.com/", "results": [["XSS", "CWE-79"]]}) is None
    assert report.client_ja4({"target": "http://example.com/", "client_ja4": "t13d0000h1_aaaaaaaaaaaa_bbbbbbbbbbbb"}) \
        == "t13d0000h1_aaaaaaaaaaaa_bbbbbbbbbbbb"


def test_html_reports_show_the_value_with_the_run_details():
    expected = tls_fingerprint.client_ja4("https://example.com/")
    facts = report._request_option_facts({"target": "https://example.com/"})
    assert facts == [("TLS fingerprint", f'<span class="mono">{expected}</span> (JA4)')]
    with_proxy = report._request_option_facts({"target": "https://example.com/", "proxy": "http://127.0.0.1:8080"})
    assert with_proxy[0][0] == "TLS fingerprint" and "its own" in with_proxy[0][1]
    assert with_proxy[-1][0] == "Proxy"
    discover = {"command": "discover", "detected": [], "waf": {}, "dns": {}, "status_code": 200}
    html = report.render_html_report({**discover, "target": "https://example.com/"})
    assert html.count("TLS fingerprint") == 1 and expected in html
    assert "TLS fingerprint" not in report.render_html_report({**discover, "target": "http://example.com/"})


def test_the_terminal_names_it_for_an_https_target_only():
    from wafmap import cli

    expected = tls_fingerprint.client_ja4("https://example.com/")
    rows = cli._tls_rows("https://example.com/")
    assert len(rows) == 1 and rows[0][0] == "TLS fingerprint"
    assert expected in rows[0][1] and "(JA4)" in rows[0][1]
    assert cli._tls_rows("http://example.com/") == []
    # The first https URL decides: a site that redirected to https, or a list of sites.
    assert cli._tls_rows(None, "http://a.example/", "https://b.example/") == rows


def test_the_rate_limit_command_shows_it_before_anything_is_sent(monkeypatch):
    from click.testing import CliRunner
    from wafmap import cli

    def no_requests(*args, **kwargs):
        raise AssertionError("a request was sent")

    monkeypatch.setattr(requests.Session, "send", no_requests)
    result = CliRunner().invoke(cli.cli, ["rate-limit", "https://example.com/"], input="n\n")
    assert "TLS fingerprint" in result.output
    assert tls_fingerprint.client_ja4("https://example.com/") in result.output
    plain = CliRunner().invoke(cli.cli, ["rate-limit", "http://example.com/"], input="n\n")
    assert "Target" in plain.output and "TLS fingerprint" not in plain.output


def test_the_web_ui_result_carries_it(monkeypatch):
    from wafmap import gui

    expected = tls_fingerprint.client_ja4("https://example.com/")
    found = {"command": "discover", "detected": [], "possible": [], "evidence": {}, "status_code": 200}
    client = gui.create_app().test_client()
    monkeypatch.setattr("wafmap.gui.run_discover", lambda payload: {**found, "target": "https://example.com"})
    assert client.post("/api/discover", json={"url": "example.com"}).get_json()["client_ja4"] == expected
    monkeypatch.setattr("wafmap.gui.run_discover", lambda payload: {**found, "target": "http://example.com"})
    assert "client_ja4" not in client.post("/api/discover", json={"url": "http://example.com"}).get_json()
    assert gui.with_fingerprint({"command": "rate-limit", "target": "https://example.com/", "summary": {}})["client_ja4"] == expected
    # The results page lists it with what else was sent, in all three views.
    assert '["TLS fingerprint", d.client_ja4' in gui.HTML_PAGE


def test_a_result_that_carries_the_value_still_ends_with_it():
    document = report.json_document({"command": "signatures", "target": "https://example.com/",
                                     "client_ja4": "t13d0000h1_aaaaaaaaaaaa_bbbbbbbbbbbb", "results": []})
    assert list(document)[-1] == "client_ja4" and document["client_ja4"] == "t13d0000h1_aaaaaaaaaaaa_bbbbbbbbbbbb"
