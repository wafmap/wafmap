"""Extra headers, cookies and proxy (-H, --cookie, --proxy and the web UI's Request options)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
from click.testing import CliRunner

from wafmap import signature_tests as sigtest
from wafmap.discovery import describe_request_error
from wafmap.gui import create_app, page_html, run_discover
from wafmap import scope
from wafmap.request_options import RequestOptionError, build, parse_proxy, proxy_address


# ---- parsing and checks ------------------------------------------------------------------------

def test_headers_and_cookies_are_parsed():
    options = build(["Authorization: Bearer abc", "X-Api-Key:  k1 "], "session=s1; theme=dark")
    assert options.headers == {"Authorization": "Bearer abc", "X-Api-Key": "k1"}
    assert options.cookies == {"session": "s1", "theme": "dark"}


def test_headers_from_a_text_box_are_one_per_line():
    options = build("X-One: 1\n\nX-Two: 2\n")
    assert options.headers == {"X-One": "1", "X-Two": "2"}


def test_a_cookie_header_counts_as_the_cookie_option():
    options = build(["Cookie: session=s1; theme=dark"])
    assert options.headers == {} and options.cookies == {"session": "s1", "theme": "dark"}
    with pytest.raises(RequestOptionError, match="Give cookies once"):
        build(["Cookie: a=1"], "b=2")


@pytest.mark.parametrize("headers, message", [
    (["X-Evil: a\r\nX-Injected: b"], "line breaks"),
    (["X-Evil: a\x00b"], "control characters"),
    (["Bad Name: x"], "not a valid header name"),
    (["no colon here"], 'Write each extra header as "Name: value"'),
    (["Content-Length: 5"], "sets Content-Length itself"),
    (["Transfer-Encoding: chunked"], "sets Transfer-Encoding itself"),
    (["X-A: 1", "x-a: 2"], "given twice"),
    ([f"X-{i}: v" for i in range(31)], "At most 30"),
])
def test_bad_headers_are_refused(headers, message):
    with pytest.raises(RequestOptionError, match=message):
        build(headers)


def test_the_user_agent_has_its_own_option():
    with pytest.raises(RequestOptionError, match="use -u"):
        build(["User-Agent: x"], user_agent_hint="Set it with -u, use -u")


@pytest.mark.parametrize("cookie", ["no-equals-sign", "bad name=1", "a=1\r\nX-Injected: b", "a=1; a=2"])
def test_bad_cookies_are_refused(cookie):
    with pytest.raises(RequestOptionError):
        build(cookie=cookie)


def test_proxy_addresses():
    assert parse_proxy("127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert parse_proxy("https://proxy.example:3128/") == "https://proxy.example:3128/"
    assert parse_proxy("") is None
    for bad in ("socks5://127.0.0.1:1080", "http://127.0.0.1:99999", "http://", "http://a b:1", "http://p:1/path"):
        with pytest.raises(RequestOptionError):
            parse_proxy(bad)
    assert proxy_address("http://user:secret@proxy.example:8080") == "http://proxy.example:8080"


def test_reports_get_names_never_values():
    shown = build(["X-Api-Key: secret-key"], "session=secret-cookie", "http://u:secret-pass@127.0.0.1:8080").describe()
    assert shown == {"extra_headers": ["X-Api-Key"], "cookies": ["session"], "proxy": "http://127.0.0.1:8080"}
    assert "secret" not in json.dumps(shown)
    assert build().describe() == {}


def test_a_failing_proxy_is_an_error_not_a_block():
    exc = requests.exceptions.ProxyError("Unable to connect to proxy")
    assert sigtest.classify_no_response(exc, 5)["status"] == sigtest.ERROR
    assert "proxy" in describe_request_error(exc, "https://example.com", 5).lower()
    reset = requests.ConnectionError("Connection reset by peer")
    assert sigtest.classify_no_response(reset, 5)["status"] == sigtest.BLOCKED  # unchanged without a proxy


# ---- real requests -----------------------------------------------------------------------------

class _Recorder(BaseHTTPRequestHandler):
    """A tiny site (and, given an absolute URL, a tiny proxy) that records what it receives."""
    seen = []

    def do_GET(self):
        self.seen.append({"path": self.path, "host": self.headers.get("Host"), "headers": dict(self.headers)})
        port = self.server.server_address[1]
        if self.path.startswith("/same"):
            self.send_response(302)
            self.send_header("Location", "/")
        elif self.path.startswith("/other"):
            self.send_response(302)  # same server, another host name
            self.send_header("Location", f"http://localhost:{port}/")
        else:
            self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    _Recorder.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", _Recorder.seen
    server.shutdown()


def _session(options, url):
    session = requests.Session()
    options.apply(session, url)
    return session


def test_headers_and_cookies_reach_the_target(site):
    url, seen = site
    _session(build(["X-Api-Key: k1"], "session=s1; theme=dark"), url).get(url + "/", timeout=5)
    assert seen[0]["headers"]["X-Api-Key"] == "k1"
    assert seen[0]["headers"]["Cookie"] == "session=s1; theme=dark"


def test_a_redirect_on_the_same_host_keeps_them(site):
    url, seen = site
    _session(build(["X-Api-Key: k1"], "session=s1"), url).get(url + "/same", timeout=5)
    assert [s["path"] for s in seen] == ["/same", "/"]
    assert seen[1]["headers"].get("X-Api-Key") == "k1" and seen[1]["headers"].get("Cookie") == "session=s1"


def test_a_redirect_to_another_host_drops_them(site):
    url, seen = site
    _session(build(["X-Api-Key: k1", "Authorization: Bearer t"], "session=s1"), url).get(url + "/other", timeout=5)
    assert [s["host"].split(":")[0] for s in seen] == ["127.0.0.1", "localhost"]
    for name in ("X-Api-Key", "Authorization", "Cookie"):
        assert name in seen[0]["headers"] and name not in seen[1]["headers"]


@pytest.fixture
def other_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_a_later_request_to_another_host_or_port_goes_without_them(site, other_site):
    # Not a redirect: the rate-limit burst, for one, goes straight to a final URL that can be elsewhere.
    url, seen = site
    session = _session(build(["X-Api-Key: k1"], "session=s1"), url)
    session.get(url.replace("127.0.0.1", "localhost") + "/", timeout=5)  # same port, another host name
    session.get(other_site + "/", timeout=5)  # same host, another port
    session.get(url + "/", timeout=5)  # the target again
    assert [("X-Api-Key" in s["headers"], "Cookie" in s["headers"]) for s in seen] == [
        (False, False), (False, False), (True, True)]


def test_cookies_the_site_sets_are_kept_alongside(site):
    url, seen = site
    session = _session(build(cookie="session=s1"), url)
    session.cookies.set("theme", "dark", domain="127.0.0.1", path="/")
    session.cookies.set("session", "from-site", domain="127.0.0.1", path="/")
    session.get(url + "/", timeout=5)
    assert seen[0]["headers"]["Cookie"] == "session=s1; theme=dark"


def test_a_payload_cookie_keeps_its_whitespace_next_to_the_cookie_option(site):
    # The cookie placement sends "q=<payload>"; merging the --cookie value in must not trim the payload
    # (an SQL comment needs its trailing space: "' OR '1'='1' -- ").
    url, _ = site
    session = requests.Session()
    sent = []
    session.send = lambda request, **kwargs: sent.append(request.headers.get("Cookie"))
    build(cookie="session=s1").apply(session, url)
    for value in ("' OR '1'='1' -- ", "a\t", "  b"):
        session.send(session.prepare_request(requests.Request("GET", url + "/", headers={"Cookie": f"q={value}"})))
    assert sent == ["session=s1; q=' OR '1'='1' -- ", "session=s1; q=a\t", "session=s1; q=  b"]


def test_the_proxy_option_beats_proxies_from_the_environment(site, monkeypatch):
    proxy, seen = site
    for name in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")  # nothing listens there
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    target = "http://wafmap-target.invalid/page"
    response = _session(build(proxy=proxy), target).get(target, timeout=5)
    assert response.status_code == 200
    assert seen[0]["path"] == target  # a proxy gets the absolute URL


def _cli():
    # Imported late: tests/test_cli.py imports the CLI itself, with a fake version, for its banner tests.
    from wafmap.cli import cli
    return cli


def test_cli_discover_sends_them_and_shows_only_names(site, tmp_path):
    cli = _cli()
    url, seen = site
    out = tmp_path / "result.json"
    result = CliRunner().invoke(cli, ["discover", url, "-H", "X-Api-Key: secret-key",
                                      "--cookie", "session=secret-cookie", "--json", str(out)])
    assert result.exit_code == 0, result.output
    assert seen[0]["headers"]["X-Api-Key"] == "secret-key"
    assert seen[0]["headers"]["Cookie"] == "session=secret-cookie"
    assert "X-Api-Key" in result.output and "secret" not in result.output
    saved = out.read_text(encoding="utf-8")
    assert json.loads(saved)["extra_headers"] == ["X-Api-Key"] and "secret" not in saved


def test_cli_refuses_bad_options_before_sending_anything(site):
    cli = _cli()
    url, seen = site
    result = CliRunner().invoke(cli, ["discover", url, "-H", "Content-Length: 1"])
    assert result.exit_code == 2 and "sets Content-Length itself" in result.output
    result = CliRunner().invoke(cli, ["rate-limit", url, "-y", "-H", "User-Agent: x"])
    assert result.exit_code == 2 and "always sends the User-Agent" in result.output
    assert seen == []


def test_web_ui_has_the_fields_and_checks_them(site):
    page = page_html()
    for field in ("headers", "cookie", "proxy"):  # one set, shared by the three checks
        assert page.count(f'id="req-{field}"') == 1
    assert "{{REQUEST_FIELDS" not in page

    url, seen = site
    client = create_app().test_client()
    response = client.post("/api/discover", json={"url": url, "headers": "X-Evil: a\x01b"})
    assert response.status_code == 400 and "control characters" in response.get_json()["error"]
    response = client.post("/api/discover", json={"url": url, "headers": ["X-Evil: a\r\nX-Injected: b"]})
    assert response.status_code == 400 and "line breaks" in response.get_json()["error"]
    response = client.post("/api/discover", json={"url": url, "proxy": {"not": "text"}})
    assert response.status_code == 400
    assert seen == []


def test_web_ui_discover_sends_them_and_returns_only_names(site):
    url, seen = site
    data = run_discover({"url": url, "headers": "X-Api-Key: secret-key", "cookie": "session=secret-cookie"})
    assert seen[0]["headers"]["X-Api-Key"] == "secret-key"
    assert data["extra_headers"] == ["X-Api-Key"] and data["cookies"] == ["session"]
    assert "secret" not in json.dumps(data, default=str)


# ---- the same site under another name, values a header can't carry, and what is never shown -------

def _carried(target, *urls):
    """For each URL, the extra header and cookies a request to it carries when the run named `target`."""
    session, seen = requests.Session(), {}
    session.send = lambda request, **kwargs: seen.__setitem__(
        request.url, (request.headers.get("X-Api-Key"), request.headers.get("Cookie")))
    build(["X-Api-Key: k1"], "session=s1").apply(session, target)
    for url in urls:
        session.send(requests.Request("GET", url).prepare())
    return seen


def test_the_www_twin_is_the_same_site_so_it_gets_them():
    # wafmap tests example.com and www.example.com as one site (scope.same_site): a run that is
    # redirected to the twin must not go on unauthenticated while listing the headers as sent.
    seen = _carried("https://example.com/", "https://www.example.com/a", "https://example.com/b")
    assert set(seen.values()) == {("k1", "session=s1")}
    assert _carried("http://www.example.com/", "https://example.com/")["https://example.com/"] == ("k1", "session=s1")


@pytest.mark.parametrize("elsewhere", [
    "https://www.example.com:8443/",   # another port
    "http://www.example.com/",         # https down to http
    "https://shop.example.com/",       # another host of the same organisation
    "https://example.com.evil.test/",
])
def test_the_twin_rule_keeps_the_port_and_scheme_rules(elsewhere):
    assert _carried("https://example.com/", elsewhere)[elsewhere] == (None, None)


def test_an_internationalised_host_matches_the_name_the_client_sends():
    seen = _carried("https://bücher.example/", "https://bücher.example/a")
    assert seen == {"https://xn--bcher-kva.example/a": ("k1", "session=s1")}
    assert scope.host("https://bücher.example/") == "xn--bcher-kva.example"
    assert scope.elsewhere("https://bücher.example/", "https://xn--bcher-kva.example/") is None
    assert scope.elsewhere("https://bücher.example/", "https://www.xn--bcher-kva.example/") is None
    assert scope.elsewhere("https://bücher.example/", "https://bucher.example/") == "bucher.example"


@pytest.mark.parametrize("headers, cookie", [(["X-Note: snow☃man"], None), (None, "note=☃")])
def test_a_value_http_headers_cannot_carry_is_refused_with_a_reason(headers, cookie):
    with pytest.raises(RequestOptionError, match="can't carry"):
        build(headers, cookie)
    assert build(["X-Note: café"], "note=café").headers == {"X-Note": "café"}  # Latin-1 is sendable


def test_private_values_are_taken_out_of_a_result():
    options = build(["Authorization: Bearer tok_abcdefgh123", "Accept: text/html"], "session=abc; id=LONGSECRET99")
    private = options.private("http://user:s3cretpw@host.test/x")
    result = private.clean({
        "target": "http://user:s3cretpw@host.test/x",
        "headers": requests.structures.CaseInsensitiveDict({
            "Set-Cookie": "session=abc; Path=/; HttpOnly, other=abc; Path=/", "Content-Type": "text/html"}),
        "body_text": "token tok_abcdefgh123, id LONGSECRET99, password s3cretpw, abc",
        "rows": [("a", ["Bearer tok_abcdefgh123"])], "count": 3,
    })

    assert result["target"] == "http://host.test/x"
    # The cookie's own Set-Cookie loses its value whatever its length; another cookie keeps its own.
    assert result["headers"]["set-cookie"] == "session=(not shown); Path=/; HttpOnly, other=abc; Path=/"
    assert result["headers"]["Content-Type"] == "text/html"  # an ordinary header's value is not a secret
    assert result["body_text"] == "token (not shown), id (not shown), password (not shown), abc"
    assert result["rows"] == [("a", ["(not shown)"])] and result["count"] == 3


def test_a_run_with_nothing_private_is_left_as_it_is():
    data = {"target": "https://example.com/", "headers": {"Set-Cookie": "a=b"}}
    assert build().private("https://example.com/").clean(data) is data
    assert build().private("https://user@example.com/").clean("https://user@example.com/") == "https://user@example.com/"


def test_a_proxy_address_that_cannot_be_read_is_refused_with_a_reason():
    for bad in ("http://[::1", "[::1", "http://\u2100.example:8080"):
        with pytest.raises(RequestOptionError, match="proxy"):
            parse_proxy(bad)
    assert parse_proxy("http://[::1]:8080") == "http://[::1]:8080"


@pytest.mark.parametrize("command", [["discover"], ["signatures", "-y"], ["rate-limit", "-y"]])
def test_cli_refuses_a_proxy_address_that_cannot_be_read(site, command):
    url, seen = site
    result = CliRunner().invoke(_cli(), [*command, url, "--proxy", "http://[::1"])
    assert result.exit_code == 2 and result.exception.__class__ is SystemExit, result.output
    assert "The proxy address isn't valid" in result.output and "Traceback" not in result.output
    assert seen == []


def test_cli_plugins_update_refuses_a_proxy_address_that_cannot_be_read(monkeypatch):
    from wafmap import updates

    def never(*args, **kwargs):
        raise AssertionError("nothing is fetched")

    monkeypatch.setattr(updates, "fetch_index", never)
    result = CliRunner().invoke(_cli(), ["plugins", "update", "--check", "--proxy", "http://[::1"])
    assert result.exit_code == 2 and "The proxy address isn't valid" in result.output


@pytest.mark.parametrize("command", [["discover"], ["signatures", "-y"]])
@pytest.mark.parametrize("user_agent, reason", [
    ("bot \u2013 test", "The User-Agent has a character HTTP headers can't carry"),
    ("bot\r\nX-Injected: 1", "The User-Agent has a control character or a line break"),
])
def test_cli_refuses_a_user_agent_http_cannot_carry_before_sending_anything(site, command, user_agent, reason):
    url, seen = site
    result = CliRunner().invoke(_cli(), [*command, url, "-u", user_agent])
    assert result.exit_code == 2 and reason in result.output
    assert seen == []


def test_cli_still_takes_an_ordinary_or_random_user_agent(site):
    url, seen = site
    for user_agent in ("Mozilla/5.0 (caf\u00e9)", "random"):
        assert CliRunner().invoke(_cli(), ["discover", url, "-u", user_agent]).exit_code == 0
    assert len(seen) == 2 and seen[0]["headers"]["User-Agent"] == "Mozilla/5.0 (caf\u00e9)"


def _echoes(secret):
    """One secret in the forms a site may send it back in."""
    import base64
    import html
    import urllib.parse
    quoted = urllib.parse.quote(secret, safe="")
    return {"as given": secret, "percent-encoded": quoted, "percent-encoded, small hex": quoted.lower(),
            "form-encoded": urllib.parse.quote_plus(secret), "decoded": urllib.parse.unquote(secret),
            "HTML-escaped": html.escape(secret), "JSON-escaped": json.dumps(secret)[1:-1],
            "base64": base64.b64encode(secret.encode()).decode(),
            "base64, URL alphabet": base64.urlsafe_b64encode(secret.encode()).decode(),
            "capitals": secret.upper()}


@pytest.mark.parametrize("secret", ['s3cr3t/Cookie+Value==', 'tok_live_A1b2C3d4E5&f6"G7', "eyJpdiI6IkFCQ0RFRkdISUpLTE1OT1A%3D%3D"])
def test_a_secret_the_site_sends_back_in_another_form_is_not_shown(secret):
    for option in ({"cookie": f"session={secret}"}, {"headers": [f"X-Api-Key: {secret}"]}):
        private = build(**option).private("https://example.com/")
        for form, echoed in _echoes(secret).items():
            shown = private.clean({"body_text": f"Blocked. You sent {echoed}.", "final_url": f"https://example.com/?sid={echoed}"})
            assert shown["body_text"] == "Blocked. You sent (not shown).", form
            assert shown["final_url"] == "https://example.com/?sid=(not shown)", form


def test_part_of_a_secret_and_a_short_value_are_left_alone():
    private = build(cookie="session=s3cr3t/Cookie+Value==; theme=dark").private("https://example.com/")
    assert private.clean("s3cr3t/Cooki, dark, ZGFyaw==") == "s3cr3t/Cooki, dark, ZGFyaw=="


def test_the_basic_credentials_made_of_a_url_password_are_not_shown():
    import base64
    for url, pair in (("http://user:Pa55w0rd!long@host.test/", "user:Pa55w0rd!long"),
                      ("http://user:p%40ssw0rd-long@host.test/", "user:p@ssw0rd-long")):
        basic = base64.b64encode(pair.encode()).decode()
        shown = build().private(url).clean(f"Your headers: Authorization=Basic {basic}; password {pair.partition(':')[2]}; {url}")
        assert shown == "Your headers: Authorization=Basic (not shown); password (not shown); http://host.test/"


@pytest.mark.parametrize("url", ["http://sk_live_51Habcdefghijklmnop:@host.test/x", "http://sk_live_51Habcdefghijklmnop@host.test/x"])
def test_a_token_written_as_the_user_name_is_not_shown(url):
    import base64
    private = build().private(url)
    basic = base64.b64encode(b"sk_live_51Habcdefghijklmnop:").decode()
    assert private.clean({"target": url, "body_text": f"key sk_live_51Habcdefghijklmnop, Basic {basic}"}) == {
        "target": "http://host.test/x", "body_text": "key (not shown), Basic (not shown)"}


def test_a_short_user_name_without_a_password_is_only_a_name():
    assert build().private("https://admin@example.com/").clean("https://admin@example.com/ admin") == "https://admin@example.com/ admin"
    assert not build().private("https://admin:@example.com/")


def test_a_header_whose_name_is_not_a_credentials_keeps_its_value():
    # The rule goes by the header's name: what it is called decides whether its value is private.
    private = build(["X-Origin-Verify: 0riginSharedSecret-777777", "X-Session-Id: 0riginSharedSecret-888888"]).private("https://example.com/")
    assert private.clean("0riginSharedSecret-777777 0riginSharedSecret-888888") == "0riginSharedSecret-777777 (not shown)"


def test_a_mistyped_header_line_is_not_repeated_in_the_error():
    # A line pasted wrongly is often the credential itself: it is named by its number.
    for lines, said in ((["X-A: 1", "Authorization Bearer TopSecretBearer123"], "(extra header 2 has no colon)."),
                        (["TopSecretBearer123"], "(extra header 1 has no colon)."),
                        (["X-Api-Key=TopSecretKey1234567"], "(extra header 1 has no colon)."),
                        ([": TopSecretBearer123"], "(extra header 1 has no name before its colon).")):
        with pytest.raises(RequestOptionError) as refused:
            build(lines)
        assert str(refused.value) == 'Write each extra header as "Name: value" ' + said
    with pytest.raises(RequestOptionError) as refused:
        build("Authorization Bearer TopSecretBearer123: x")
    assert "TopSecret" not in str(refused.value) and "extra header 1 is not a valid header name" in str(refused.value)


@pytest.mark.parametrize("url, without, shown", [
    ("http://user:p@ss@host.test/x", "http://host.test/x", "http://host.test/x"),
    ("user:pw@host.test/path", "host.test/path", "host.test/path"),
    ("  http://user:Secretpw123@host.test/ ", "http://host.test/", "http://host.test/"),
    ("http://user:Secret pw123@host.test/", "http://host.test/", "http://host.test/"),
    ("HTTP://U:P@[::1]:80/", "HTTP://[::1]:80/", "HTTP://[::1]:80/"),
    ("https://host.test/path", "https://host.test/path", "https://host.test/path"),
    # An "@" after the path starts can be a password with a "/" in it: such an address is not repeated.
    ("http://user:Secret/pw123@host.test/", "http://user:Secret/pw123@host.test/", ""),
    ("https://host.test/?email=a@b", "https://host.test/?email=a@b", ""),
    ("http://http://user:Secretpw123@host.test/", "http://http://host.test/", "http://http://host.test/"),
    ("", "", "")])
def test_a_url_is_written_without_the_credentials_in_it(url, without, shown):
    from wafmap.request_options import shown_address, without_userinfo
    assert without_userinfo(url) == without and shown_address(url) == shown


@pytest.mark.parametrize("url, result, shown", [
    # An address the URL parser refuses: what stands before its last "@" is taken for the credentials.
    ("http://user:Secretpw123@[::1/", "target http://user:Secretpw123@[::1/, Secretpw123", "target http://[::1/, (not shown)"),
    # A password with a "/" in it is read as a host and a port that is no number.
    ("http://user:Secret/pw123@host.test/", "http://user:Secret/pw123@host.test/ Secret/pw123", "http://host.test/ (not shown)"),
    ("  http://user:Secretpw123@host.test/x", "http://user:Secretpw123@host.test/x", "http://host.test/x"),
    # A user name with an "@" in it, before such a password: the short "user@" is not all of it.
    ("http://user@corp:Secret/pw123@host.test/", "Target http://user@corp:Secret/pw123@host.test/ Secret/pw123",
     "Target http://host.test/ (not shown)"),
    # A scheme typed twice, or one wafmap put https:// in front of: a URL parser reads "http:" or
    # "ftp:" as the host and finds no credentials.
    ("http://http://user:Secretpw123@host.test/", "Target http://http://user:Secretpw123@host.test/ Secretpw123",
     "Target http://http://host.test/ (not shown)"),
    ("https://ftp://user:Secretpw123@host.test/", "Target https://ftp://user:Secretpw123@host.test/", "Target https://ftp://host.test/"),
])
def test_credentials_in_an_address_that_cannot_be_read_are_still_taken_out(url, result, shown):
    assert build().private(url).clean(result) == shown


@pytest.mark.parametrize("url", ["https://example.com/@someone/post?email=a@b.example", "https://unpkg.example:8443/react@18/umd/x.js",
                                 "https://example.com/", "https://admin@example.com/"])
def test_an_at_sign_in_a_path_or_query_is_not_taken_for_credentials(url):
    assert not build().private(url) and build().private(url).clean(f"Target {url}") == f"Target {url}"


def test_the_normal_request_error_names_the_site_without_its_credentials(monkeypatch):
    class Refuses:
        def get(self, url, **kwargs):
            raise requests.ConnectionError("no")

    for url, named in (("http://user:Secretpw123@host.test/", "http://host.test/"),
                       ("http://http://user:Secretpw123@host.test/", "http://http://host.test/"),
                       ("http://user:1234/Secretpw123@host.test/", "the site")):
        error = sigtest.baseline_request(Refuses(), url, 5)["error"]
        assert error.startswith(f"The normal request to {named} failed: ") and "Secretpw123" not in error


def test_an_address_that_cannot_be_read_is_named_without_its_password():
    for exc in (requests.exceptions.InvalidURL("bad"), ValueError("bad")):
        said = describe_request_error(exc, "http://user:Secretpw123@[::1/", 5)
        assert said == "http://[::1/ is not a valid URL or hostname."
    said = describe_request_error(requests.exceptions.InvalidURL("bad"), "http://user:Secret/pw123@host.test:x/", 5)
    assert said == "The target is not a valid URL or hostname."
