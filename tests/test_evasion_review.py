"""Evasion fixes from the 1.4.0 pre-release review: redirects, truncated bodies, error statuses, a
client blocked at the end, URL credentials, CA folders, path payloads, transform limits and the
pre-run bound. Each runs against a raw HTTP server on 127.0.0.1."""
import socket
import threading
import time
import urllib.parse

import pytest
import requests

from tests.test_evasion import CASE, ENCODINGS, SQL, SQL_PLUGIN, technique
from wafmap import evasion, exact_send
from wafmap import evasion_transforms as et
from wafmap import signature_tests as sig


class RawServer:
    """handler(request) -> bytes to send back, or None to close without an answer."""

    def __init__(self, handler):
        self.handler, self.log = handler, []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(50)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                data += chunk
            head, body = data.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            headers = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:])}
            while len(body) < int(headers.get("content-length", "0")):
                chunk = conn.recv(65536)
                if not chunk:
                    break
                body += chunk
            request = {"method": method, "target": target, "headers": headers, "body": body}
            self.log.append(request)
            out = self.handler(request)
            if out is not None:
                conn.sendall(out)
        finally:
            conn.close()

    def close(self):
        self.sock.close()


def answer(code, body=b"ok", extra=""):
    return (f"HTTP/1.1 {code} X\r\nContent-Length: {len(body)}\r\nConnection: close\r\n{extra}\r\n").encode() + body


def plain_sql(request):
    """Blocks the plain payload only (the WAF decodes once, case-sensitively)."""
    return "OR '1'='1" in urllib.parse.unquote_plus(request["target"])


@pytest.fixture
def serve():
    servers = []

    def start(handler):
        server = RawServer(handler)
        servers.append(server)
        return server, f"http://127.0.0.1:{server.port}"

    yield start
    for server in servers:
        server.close()


def _run(url, techniques=(CASE,), **kwargs):
    session = requests.Session()
    signature = sig.run_signature_test(url, [SQL_PLUGIN], session, timeout=5)
    return evasion.run_evasion(url, signature, [SQL_PLUGIN], list(techniques), session, timeout=5, **kwargs)


def test_variants_go_to_the_redirected_address_and_never_through_a_redirect(serve):
    """/app redirects to /app/: variants are sent to /app/ exactly, so no hop is rewritten."""
    def handler(request):
        path, _, query = request["target"].partition("?")
        if path == "/app":
            return answer(301, extra=f"Location: /app/?{query}\r\n")
        return answer(403 if plain_sql(request) else 200)

    server, base = serve(handler)
    result = _run(base + "/app", techniques=[ENCODINGS])
    variants = [r for r in server.log if "%u" in r["target"] or "%25" in r["target"]]
    assert variants and all(r["target"].startswith("/app/?") for r in variants)
    assert "%u0027" in "".join(r["target"] for r in variants)  # never rewritten to %25u0027
    assert all(row["result"] == evasion.GOT_THROUGH for row in result["rows"] if row["variant_id"] == "percent_u")


def test_variants_are_never_sent_to_another_host_the_normal_request_is_redirected_to(serve):
    """The site sends its normal request on to a login page on another host (here the same server
    under another name): neither phase sends anything more, and that host never receives a payload
    or a variant."""
    def handler(request):
        host = request["headers"].get("host", "")
        if host.startswith("localhost"):
            return answer(200)
        if plain_sql(request):
            return answer(403)
        return answer(302, extra=f"Location: http://localhost:{host.rsplit(':', 1)[1]}/login\r\n")

    server, base = serve(handler)
    result = _run(base + "/t")
    assert "another host (localhost)" in result["not_run"] and result["rows"] == []
    elsewhere = [r for r in server.log if r["headers"].get("host", "").startswith("localhost")]
    assert elsewhere and all(r["target"] == "/login" for r in elsewhere)  # only the redirected normal request


def test_the_named_site_with_or_without_www_is_the_same_site():
    assert evasion._same_site("example.com", "www.example.com")
    assert evasion._same_site("www.example.com", "example.com")
    assert evasion._same_site("Example.com", "example.com.")
    assert not evasion._same_site("example.com", "login.example.com")
    assert not evasion._same_site("example.com", "example.com.evil.test")
    assert not evasion._same_site("example.com", "wwwexample.com")
    assert not evasion._same_site("", "")


def test_a_variant_that_still_gets_a_redirect_answered_differently(serve):
    def handler(request):
        if plain_sql(request):
            return answer(403)
        if "Or" in urllib.parse.unquote_plus(request["target"]):
            return answer(302, extra="Location: /login\r\n")
        return answer(200)

    server, base = serve(handler)
    row = _run(base + "/t")["rows"][0]
    assert row["status"] == sig.ERROR and "answered differently" in row["reason"] and row["result"] is None


def test_a_body_cut_short_is_an_error_not_a_drop(serve):
    def handler(request):
        if plain_sql(request):
            return answer(403)
        if "Or" in urllib.parse.unquote_plus(request["target"]):
            return b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort"
        return answer(200)

    _, base = serve(handler)
    row = _run(base + "/t")["rows"][0]
    assert row["status"] == sig.ERROR and not row["dropped"] and row["result"] is None


def test_another_error_status_than_the_normal_one_is_answered_differently(serve):
    """The page normally answers 404; a strict origin answers a variant 400: not got through."""
    def handler(request):
        return answer(403 if plain_sql(request) else 400 if "%u" in request["target"] else 404)

    _, base = serve(handler)
    rows = {r["variant_id"]: r for r in _run(base + "/t", techniques=[ENCODINGS])["rows"]}
    assert rows["percent_u"]["result"] is None and "answered differently" in rows["percent_u"]["reason"]


def test_a_client_blocked_near_the_end_turns_the_last_held_results_into_errors(serve):
    state = {"banned": False}

    def handler(request):
        if state["banned"]:
            return answer(403)
        if plain_sql(request):
            return answer(403)
        if "Or" in urllib.parse.unquote_plus(request["target"]):
            state["banned"] = True  # the WAF bans the client after the first variant
            return answer(403)
        return answer(200)

    _, base = serve(handler)
    result = _run(base + "/t")
    assert result["rows"] and all(r["result"] is None for r in result["rows"])
    assert result["stopped"].startswith("After the last variant") and result["summary"]["held"] == 0


def test_url_credentials_never_reach_the_host_header(serve):
    server, base = serve(lambda request: answer(403 if plain_sql(request) else 200))
    _run(base.replace("http://", "http://user:s3cret@") + "/t")
    assert server.log and all("@" not in r["headers"]["host"] and "s3cret" not in r["headers"]["host"]
                              for r in server.log)


def test_a_ca_folder_is_accepted_and_an_unreadable_one_is_an_error(tmp_path):
    adapter = exact_send.ExactAdapter(requests.adapters.HTTPAdapter())
    request = requests.Request("GET", "https://127.0.0.1:9/").prepare()
    exact_send.mark_exact(request)
    with pytest.raises(requests.RequestException):  # nothing listens on port 9: refused, not a crash
        adapter.send(request, timeout=1, verify=str(tmp_path))
    with pytest.raises(requests.RequestException) as caught:
        adapter.send(request, timeout=1, verify=str(tmp_path / "missing.pem"))
    assert not isinstance(caught.value, requests.ConnectionError)  # an error, never a "drop"


def test_path_payloads_are_not_reshaped():
    plugin = {"name": "Path_Traversal", "id": "path-traversal", "request": {"location": "path"},
              "payloads": [{"id": "etc", "payload": "../../etc/passwd"}]}
    row = {"status": sig.BLOCKED, "basis": "status", "category": "Path_Traversal", "placement": "query",
           "plugin_id": "path-traversal", "id": "etc"}
    result = {"skipped_variants": []}
    any_case = technique("ANY_CASE", "syntax", [("upper", [{"case": "upper"}])], applies_to="any")
    assert evasion._plan([row], [plugin], [any_case], {}, result) == []
    assert "URL path" in result["skipped_variants"][0]["reason"]


def test_transform_limits_hold_at_every_step():
    bomb = [{"replace": {"1": "1" * 256}}] * 8
    started = time.monotonic()
    with pytest.raises(et.TransformError, match="KB once transformed"):
        et.render(SQL, bomb, "query")
    assert time.monotonic() - started < 1
    with pytest.raises(et.TransformError, match="over the 128 KB"):
        et.render(SQL, [{"placement": "form"}, {"pad_body": {"bytes": 256 * 1024}}], "query")
    et.render(SQL, [{"placement": "form"}, {"pad_body": {"bytes": 128 * 1024}}], "query")  # the cap itself is fine


@pytest.mark.parametrize("placement", ["cookie", "header"])
def test_tabs_in_a_cookie_or_header_are_not_sent(placement):
    with pytest.raises(et.TransformError, match="cookie or header"):
        et.render(SQL, [{"replace": {" ": "\t"}}], placement)
    et.render(SQL, [{"case": "upper"}], placement)  # other text changes still fit


def test_the_bound_shown_before_the_run_is_never_lower_than_what_is_planned(serve):
    """Only the second payload is blocked, and the first gets no variant: the bound still counts it."""
    plugin = {"name": "SQL_Injection", "id": "sql-injection", "version": "1.0.0", "_source": "bundled",
              "payloads": [{"id": "digits", "payload": "1;--"}, {"id": "boolean_true", "payload": SQL}]}
    _, base = serve(lambda request: answer(403 if plain_sql(request) else 200))
    session = requests.Session()
    signature = sig.run_signature_test(base + "/t", [plugin], session, timeout=5)
    bound = evasion.upper_bound([plugin], [CASE], ["query"])
    result = evasion.run_evasion(base + "/t", signature, [plugin], [CASE], session, timeout=5, max_requests=bound)
    assert result["not_run"] is None and result["planned_requests"] <= bound
