"""Response bodies are read up to a limit, never to their end (body_limit.py)."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from wafmap import body_limit, exact_send, rate_limiter, signature_tests
from wafmap.body_limit import bounded_bodies

MEGABYTE = 1024 * 1024


@pytest.fixture
def big_site():
    """A local site whose pages are as large as the path says: /4 answers with 4 MB, /endless never stops."""
    sent = {"bytes": 0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            parts = urlsplit(self.path)
            q = parse_qs(parts.query).get("q", [""])[0]
            if parts.path == "/hop":  # a redirect whose own body is large too
                self.send_response(302)
                self.send_header("Location", "/1")
                return self._body(3 * MEGABYTE)
            if q == "sql-early":
                return self._page(b"You have an error in your SQL syntax" + b"." * (3 * MEGABYTE))
            if q == "sql-late":
                return self._page(b"." * (3 * MEGABYTE) + b"You have an error in your SQL syntax")
            self.send_response(403 if "<script>" in q else 200)
            if parts.path == "/endless":
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                block = b"x" * 65536
                try:
                    while True:
                        self.wfile.write(b"10000\r\n" + block + b"\r\n")
                        sent["bytes"] += len(block)
                except OSError:
                    return  # the client stopped reading and closed the connection
            self._body(int(parts.path.strip("/") or 0) * MEGABYTE)

        def _page(self, body):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def _body(self, size):
            self.send_header("Content-Length", str(size))
            self.end_headers()
            try:
                self.wfile.write(b"x" * size)
                sent["bytes"] += size
            except OSError:
                pass

        def log_message(self, *args):
            pass

    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # the client closing a connection it stopped reading is what these tests are about

    server = QuietServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", sent
    server.shutdown()


def _session():
    session = requests.Session()
    session.trust_env = False
    return session


def test_a_large_body_is_read_only_up_to_the_limit(big_site):
    base, _ = big_site
    session = _session()
    with bounded_bodies(session, limit=100_000):
        cut = session.get(base + "/4", timeout=5)
        small = session.get(base + "/0", timeout=5)
    whole = session.get(base + "/2", timeout=5)

    assert len(cut.content) == 100_000 and cut.wafmap_truncated is True and cut.status_code == 200
    assert small.content == b"" and not hasattr(small, "wafmap_truncated")
    assert len(whole.content) == 2 * MEGABYTE       # outside the block the session is as it was
    assert session.hooks["response"] == []


def test_an_endless_body_does_not_hang_the_run(big_site):
    base, sent = big_site
    session = _session()
    with bounded_bodies(session):
        response = session.get(base + "/endless", timeout=5)

    assert len(response.content) == body_limit.MAX_READ_BYTES
    assert sent["bytes"] < 20 * MEGABYTE            # the server was cut off soon after the limit


def test_a_redirect_with_a_large_body_is_bounded_too(big_site):
    base, _ = big_site
    session = _session()
    with bounded_bodies(session, limit=50_000):
        response = session.get(base + "/hop", timeout=5)

    assert response.url.endswith("/1") and len(response.content) == 50_000
    assert len(response.history[0].content) == 50_000


def test_a_body_the_caller_streams_itself_is_left_alone(big_site):
    base, _ = big_site
    session = _session()
    with bounded_bodies(session, limit=1000):
        response = session.get(base + "/1", timeout=5, stream=True)
        first = next(response.iter_content(4096))
        response.close()

    assert len(first) == 4096 and not hasattr(response, "wafmap_truncated")


def test_a_session_without_hooks_is_left_alone():
    class Double:
        pass

    with bounded_bodies(Double()):
        pass


def test_signature_run_keeps_its_verdicts_on_a_site_with_endless_pages(big_site):
    base, _ = big_site
    plugin = {"name": "XSS", "match_criteria": {"error_signatures": ["error in your SQL syntax"]},
              "payloads": [{"id": "xss", "payload": "<script>alert(1)</script>"},
                           {"id": "plain", "payload": "plain"},
                           {"id": "early", "payload": "sql-early"},
                           {"id": "late", "payload": "sql-late"}]}
    session = _session()

    run = signature_tests.run_signature_test(base + "/endless", [plugin], session, timeout=5)

    rows = {row["id"]: row for row in run["rows"]}
    assert run["baseline"]["error"] is None and not run["stopped"]
    assert rows["xss"]["status"] == "BLOCKED" and rows["plain"]["status"] == "PASSED"
    assert rows["early"]["reached_app"] is True
    assert rows["late"]["reached_app"] is False     # an error text past the first megabyte isn't read
    assert session.hooks["response"] == []


def test_rate_limit_run_reads_bounded_bodies(big_site, monkeypatch):
    base, sent = big_site
    monkeypatch.setattr(body_limit, "MAX_READ_BYTES", 10_000)
    monkeypatch.setattr(rate_limiter, "bounded_bodies", lambda s: bounded_bodies(s, 10_000))
    session = _session()

    summary = rate_limiter.test_rate_limiter(base + "/endless", rps=2, window=1, timeout=5, session=session)

    assert summary["error"] is None and summary["responses_received"] == 2
    assert summary["statuses"] == {"200": 2} and session.hooks["response"] == []
    assert sent["bytes"] < 20 * MEGABYTE


def test_a_request_sent_exactly_reads_a_bounded_body_too(big_site, monkeypatch):
    base, sent = big_site
    monkeypatch.setattr(body_limit, "MAX_READ_BYTES", 10_000)
    monkeypatch.setattr(body_limit.read_bounded, "__defaults__", (10_000,))
    session = _session()
    with exact_send.exact_sending(session):
        request = exact_send.mark_exact(session.prepare_request(requests.Request("GET", base + "/endless")))
        response = session.send(request, timeout=5, allow_redirects=False)

    assert response.status_code == 200 and len(response.content) == 10_000
    assert sent["bytes"] < 20 * MEGABYTE
