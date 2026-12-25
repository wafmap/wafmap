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
    monkeypatch.setattr(body_limit.read_bounded, "__defaults__", (10_000, None))
    session = _session()
    with exact_send.exact_sending(session):
        request = exact_send.mark_exact(session.prepare_request(requests.Request("GET", base + "/endless")))
        response = session.send(request, timeout=5, allow_redirects=False)

    assert response.status_code == 200 and len(response.content) == 10_000
    assert sent["bytes"] < 20 * MEGABYTE


# ---- a body that is slow instead of large ----------------------------------------------------------

import gzip  # noqa: E402
import time  # noqa: E402

from wafmap import discovery, updates  # noqa: E402

# The time limit needs the body as it arrives, which urllib3 offers from 2.1 on.
needs_read1 = pytest.mark.skipif(not hasattr(requests.packages.urllib3.response.HTTPResponse, "read1"),
                                 reason="this urllib3 can't read a body as it arrives")
PAGE = b"<html><body>" + b"a small page. " * 300 + b"</body></html>"


@pytest.fixture
def slow_site():
    """A local site that sends /drip and /dripchunked a byte every 0.05 s for 3 s, /gzip a compressed
    page in 7-byte chunks, and anything else a small page. It counts the connections it gets."""
    seen = {"connections": 0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            seen["connections"] += 1
            super().setup()

        def do_GET(self):
            path = urlsplit(self.path).path
            try:
                self.send_response(200)
                if path == "/drip":
                    self.send_header("Content-Length", "60")
                    self.end_headers()
                    for _ in range(60):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.05)
                elif path == "/dripchunked":
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for _ in range(60):
                        self.wfile.write(b"1\r\nx\r\n")
                        self.wfile.flush()
                        time.sleep(0.05)
                    self.wfile.write(b"0\r\n\r\n")
                elif path == "/gzip":
                    data = gzip.compress(PAGE)
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for at in range(0, len(data), 7):
                        piece = data[at:at + 7]
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                    self.wfile.write(b"0\r\n\r\n")
                else:
                    self.send_header("Content-Length", str(len(PAGE)))
                    self.end_headers()
                    self.wfile.write(PAGE)
            except OSError:
                pass  # the client stopped reading and closed the connection

        def log_message(self, *args):
            pass

    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass

    server = QuietServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


@needs_read1
@pytest.mark.parametrize("path", ["/drip", "/dripchunked"])
def test_a_body_sent_a_byte_at_a_time_is_cut_at_the_timeout(slow_site, path):
    # Each byte comes well inside the timeout, so the timeout alone never ends this read.
    base, _ = slow_site
    session = _session()
    with bounded_bodies(session):
        start = time.monotonic()
        response = session.get(base + path, timeout=0.4)
        took = time.monotonic() - start

    assert response.status_code == 200
    assert took < 1.5  # the whole body takes 3 s
    assert 0 < len(response.content) < 60 and set(response.content) == {ord("x")}  # what arrived is kept
    assert response.wafmap_slow is True and response.wafmap_truncated is True


@needs_read1
def test_the_session_goes_on_after_a_body_was_cut_and_reuses_connections_otherwise(slow_site):
    base, seen = slow_site
    session = _session()
    with bounded_bodies(session):
        pages = [session.get(base + path, timeout=0.4) for path in ("/", "/gzip", "/", "/drip", "/", "/")]

    assert [len(p.content) for p in pages[:3]] == [len(PAGE)] * 3 and pages[1].content == PAGE  # gzip is unpacked
    assert [p.content for p in pages[4:]] == [PAGE, PAGE]
    assert not any(getattr(p, "wafmap_truncated", False) for p in pages[:3] + pages[4:])
    assert seen["connections"] == 2  # one, and a new one after the body that was cut


def test_a_body_read_to_its_end_is_not_marked(slow_site):
    base, _ = slow_site
    session = _session()
    with bounded_bodies(session):
        response = session.get(base + "/gzip", timeout=5)
    assert response.content == PAGE and not hasattr(response, "wafmap_slow")


@needs_read1
def test_discover_reads_a_slow_page_for_as_long_as_its_timeout(slow_site):
    base, _ = slow_site
    start = time.monotonic()
    found = discovery.fetch(base + "/drip", timeout=0.4)
    assert time.monotonic() - start < 1.5
    assert found.status_code == 200 and 0 < len(found.body) < 60
    assert discovery.fetch(base + "/gzip", timeout=5).body == PAGE.decode()


@pytest.mark.parametrize("timeout, seconds", [(5, 5.0), (2.5, 2.5), ((3, 7), 7.0), (None, None), (0, None),
                                              (True, None), ("5", None), ((1, None), None)])
def test_the_time_a_body_gets_comes_from_the_requests_timeout(timeout, seconds):
    assert body_limit.body_seconds(timeout) == seconds


# ---- the body of a redirect, when the caller streams the answer it ends on ------------------------

@pytest.fixture
def redirecting_site():
    """A local site whose redirects to /page carry a body of their own: /endless one that never stops,
    /bomb a small gzip body that unpacks to 200 MB, /broken one that isn't the gzip it says it is,
    /drip a byte every 0.05 s for 3 s, /small a short one. It counts bytes sent and connections."""
    seen = {"bytes": 0, "connections": 0}
    bomb = gzip.compress(b"\0" * (200 * MEGABYTE), 9)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            seen["connections"] += 1
            super().setup()

        def do_GET(self):
            path = urlsplit(self.path).path
            try:
                if path == "/page":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(PAGE)))
                    self.end_headers()
                    self.wfile.write(PAGE)
                    return
                self.send_response(302)
                self.send_header("Location", "/page")
                self.send_header("Set-Cookie", "hop=1")
                if path == "/endless":
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    while seen["bytes"] < 100 * MEGABYTE:  # enough to show it; a real one goes on
                        self.wfile.write(b"10000\r\n" + b"x" * 65536 + b"\r\n")
                        seen["bytes"] += 65536
                    self.wfile.write(b"0\r\n\r\n")
                elif path == "/drip":
                    self.send_header("Content-Length", "60")
                    self.end_headers()
                    for _ in range(60):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.05)
                else:
                    body = {"/bomb": bomb, "/broken": b"not gzip at all"}.get(path, b"Moved.")
                    if path in ("/bomb", "/broken"):
                        self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            except OSError:
                pass  # the client stopped reading and closed the connection

        def log_message(self, *args):
            pass

    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass

    server = QuietServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def _kept(monkeypatch):
    """How many bytes of each redirect's body were kept, filled in while requests are sent."""
    sizes = []
    follow = requests.Session.get_redirect_target

    def spy(self, response):
        target = follow(self, response)
        if target:
            sizes.append(response)
        return target

    monkeypatch.setattr(requests.Session, "get_redirect_target", spy)
    return lambda: [len(r.content) for r in sizes]


@pytest.mark.parametrize("path", ["/endless", "/bomb"])
def test_discover_does_not_read_a_redirects_body_to_its_end(redirecting_site, monkeypatch, path):
    base, seen = redirecting_site
    kept = _kept(monkeypatch)
    session = _session()

    found = discovery.fetch(base + path, session=session, timeout=5)

    assert found.status_code == 200 and found.body == PAGE.decode()
    assert found.redirects == [base + path] and found.cookies == ["hop"]  # what the redirect said is kept
    assert max(kept()) <= discovery.MAX_BODY_BYTES
    assert seen["bytes"] < 20 * MEGABYTE
    assert session.hooks["response"] == []


@needs_read1
def test_discover_does_not_wait_for_a_redirects_slow_body(redirecting_site):
    base, _ = redirecting_site
    start = time.monotonic()
    found = discovery.fetch(base + "/drip", session=_session(), timeout=0.4)
    assert time.monotonic() - start < 1.5  # the whole body takes 3 s
    assert found.status_code == 200 and found.body == PAGE.decode()


def test_a_redirect_with_a_broken_body_is_still_followed(redirecting_site):
    base, _ = redirecting_site
    found = discovery.fetch(base + "/broken", session=_session(), timeout=5)
    assert found.status_code == 200 and found.redirects == [base + "/broken"]


def test_a_redirect_with_a_small_body_keeps_its_connection(redirecting_site):
    base, seen = redirecting_site
    found = discovery.fetch(base + "/small", session=_session(), timeout=5)
    assert found.status_code == 200 and seen["connections"] == 1


def test_an_update_does_not_read_a_redirects_body_to_its_end(redirecting_site, monkeypatch):
    base, seen = redirecting_site
    kept = _kept(monkeypatch)
    monkeypatch.setattr(updates, "HUB", base)
    with pytest.raises(updates.UpdateError, match="HTTP 302"):
        updates.Fetcher(session=_session()).get("endless", 10_000)
    assert max(kept()) <= 10_000 and seen["bytes"] < 20 * MEGABYTE


# ---- compressed bodies are unpacked here, a piece at a time ---------------------------------------

import tracemalloc  # noqa: E402
import zlib  # noqa: E402


def _raw_deflate(data):
    packer = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    return packer.compress(data) + packer.flush()


PACKED = {
    "/gzip": ("gzip", gzip.compress(PAGE)),
    "/deflate": ("deflate", zlib.compress(PAGE)),
    "/rawdeflate": ("deflate", _raw_deflate(PAGE)),
    "/members": ("gzip", gzip.compress(PAGE[:100]) + gzip.compress(PAGE[100:])),
    "/trailing": ("gzip", gzip.compress(PAGE) + b"something after the end"),
    "/both": ("deflate, gzip", gzip.compress(zlib.compress(PAGE))),
    "/upper": ("GZIP", gzip.compress(PAGE)),
    "/twice": ("gzip, gzip", gzip.compress(gzip.compress(b"\0" * (64 * MEGABYTE), 9), 9)),
    "/sixtimes": (", ".join(["gzip"] * 6), b"never read"),
    "/notgzip": ("gzip", b"not gzip at all"),
}
# The same 64 MB, with one more layer under a name that is no coding: an HTTP library that reads
# an unknown name as deflate would unpack all three layers at once.
PACKED["/unknownlast"] = ("gzip, gzip, x-custom", zlib.compress(PACKED["/twice"][1], 9))
PACKED["/unknownfirst"] = ("x-custom, gzip, gzip", gzip.compress(gzip.compress(zlib.compress(b"\0" * (64 * MEGABYTE), 9), 9), 9))
PACKED["/withbr"] = ("gzip, br", PACKED["/twice"][1])
PACKED["/sixmixed"] = (", ".join(["gzip"] * 5 + ["x-custom"]), b"never read")
# One coding left to the HTTP library, with items after or before it that name nothing: the HTTP
# library counts those as codings too, and reads each as deflate.
_THREE_DEFLATES = zlib.compress(zlib.compress(zlib.compress(b"\0" * (64 * MEGABYTE), 9), 9), 9)
PACKED["/fillers"] = ("br, identity, identity", _THREE_DEFLATES)
PACKED["/empties"] = ("br, ,", _THREE_DEFLATES)
PACKED["/fillerfirst"] = ("identity, br", _THREE_DEFLATES)
PACKED["/gzipfiller"] = ("gzip, identity", gzip.compress(PAGE))


@pytest.fixture
def packed_site():
    """A local site that answers each path in PACKED with that body and Content-Encoding, /blocks
    with a gzip body of empty blocks sent every 0.05 s for 3 s, and /stall with the start of a
    page and then nothing."""
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            path = urlsplit(self.path).path
            try:
                self.send_response(200)
                if path == "/blocks":
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03")
                    for _ in range(60):
                        self.wfile.write(b"\x00\x00\x00\xff\xff")  # a block with nothing in it
                        self.wfile.flush()
                        time.sleep(0.05)
                elif path == "/stall":
                    self.send_header("Content-Length", "1000")
                    self.end_headers()
                    self.wfile.write(b"the start of a page")
                    self.wfile.flush()
                    time.sleep(3)
                else:
                    coding, body = PACKED[path]
                    self.send_header("Content-Encoding", coding)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            except OSError:
                pass  # the client stopped reading and closed the connection

        def log_message(self, *args):
            pass

    class QuietServer(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass

    server = QuietServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.mark.parametrize("path", ["/gzip", "/deflate", "/rawdeflate", "/members", "/trailing", "/both", "/upper"])
def test_a_compressed_page_is_unpacked_whatever_way_it_was_packed(packed_site, path):
    session = _session()
    with bounded_bodies(session):
        response = session.get(packed_site + path, timeout=5)
    assert response.content == PAGE and not getattr(response, "wafmap_truncated", False)


def test_a_body_compressed_twice_is_cut_at_the_limit_and_never_unpacked_whole(packed_site):
    # A few hundred bytes that unpack to 64 MB: each layer is taken off a piece at a time.
    session = _session()
    tracemalloc.start()
    try:
        with bounded_bodies(session):
            response = session.get(packed_site + "/twice", timeout=5)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(response.content) == MEGABYTE and response.wafmap_truncated is True
    assert peak < 16 * MEGABYTE


def test_one_piece_of_a_compressed_body_never_unpacks_to_more_than_a_piece():
    bomb = gzip.compress(gzip.compress(b"\0" * (64 * MEGABYTE), 9), 9)
    pieces = body_limit._unpacked(body_limit._unpacked(iter([bomb]), "gzip", 4096), "gzip", 4096)
    assert all(len(piece) <= 4096 for piece, _ in zip(pieces, range(200)))
    pieces.close()


def test_a_body_compressed_too_many_times_over_is_not_read(packed_site):
    session = _session()
    with bounded_bodies(session), pytest.raises(requests.exceptions.ContentDecodingError):
        session.get(packed_site + "/sixtimes", timeout=5)


@pytest.mark.parametrize("path", ["/unknownlast", "/unknownfirst", "/withbr"])
def test_a_body_with_a_coding_wafmap_does_not_unpack_among_several_is_kept_as_sent(packed_site, path):
    # Never handed to the HTTP library, whose older versions would unpack every layer at once.
    session = _session()
    tracemalloc.start()
    try:
        with bounded_bodies(session):
            response = session.get(packed_site + path, timeout=5)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert response.content == PACKED[path][1] and not getattr(response, "wafmap_truncated", False)
    assert peak < 16 * MEGABYTE


@pytest.mark.parametrize("path", ["/fillers", "/empties", "/fillerfirst"])
def test_a_coding_left_to_the_http_library_is_left_only_when_it_stands_alone(packed_site, monkeypatch, path):
    import urllib3
    # As if a br decoder were installed (without one, the HTTP library reads "br" as deflate too).
    known = list(urllib3.response.HTTPResponse.CONTENT_DECODERS) + ["br"]
    monkeypatch.setattr(urllib3.response.HTTPResponse, "CONTENT_DECODERS", known)
    session = _session()
    tracemalloc.start()
    try:
        with bounded_bodies(session):
            response = session.get(packed_site + path, timeout=5)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert response.content == _THREE_DEFLATES and not getattr(response, "wafmap_truncated", False)
    assert peak < 16 * MEGABYTE


def test_a_gzip_body_listed_with_identity_is_still_unpacked(packed_site):
    session = _session()
    with bounded_bodies(session):
        response = session.get(packed_site + "/gzipfiller", timeout=5)
    assert response.content == PAGE


def test_too_many_codings_are_refused_whatever_they_are(packed_site):
    session = _session()
    with bounded_bodies(session), pytest.raises(requests.exceptions.ContentDecodingError):
        session.get(packed_site + "/sixmixed", timeout=5)


def test_one_coding_wafmap_does_not_unpack_is_left_to_the_http_library(packed_site, monkeypatch):
    # A name that is no coding, alone: the body comes back as it was sent, as it always did.
    monkeypatch.setitem(PACKED, "/alone", ("x-custom", PAGE))
    session = _session()
    with bounded_bodies(session):
        response = session.get(packed_site + "/alone", timeout=5)
    assert response.content == PAGE


def test_a_body_that_is_not_the_gzip_it_says_it_is_fails_as_before(packed_site):
    session = _session()
    with bounded_bodies(session), pytest.raises(requests.exceptions.ContentDecodingError):
        session.get(packed_site + "/notgzip", timeout=5)


@needs_read1
def test_a_compressed_body_that_never_unpacks_to_anything_is_cut_at_the_timeout(packed_site):
    # Bytes keep arriving, so the timeout never ends the read, and none of them is page text.
    session = _session()
    with bounded_bodies(session):
        start = time.monotonic()
        response = session.get(packed_site + "/blocks", timeout=0.4)
        took = time.monotonic() - start
    assert took < 1.5  # the whole body takes 3 s
    assert response.status_code == 200 and response.content == b""
    assert response.wafmap_slow is True and response.wafmap_truncated is True


@needs_read1
def test_a_body_that_stops_arriving_is_a_timeout(packed_site):
    session = _session()
    with bounded_bodies(session), pytest.raises(requests.exceptions.Timeout):
        session.get(packed_site + "/stall", timeout=0.3)


# ---- the body as text ----------------------------------------------------------------------------

class _Page:
    def __init__(self, content, encoding):
        self.content, self.encoding = content, encoding

    @property
    def text(self):
        return str(self.content, self.encoding, errors="replace")


@pytest.mark.parametrize("encoding", ["undefined", "idna", "no-such-charset"])
def test_a_character_set_that_is_not_a_text_encoding_is_read_as_utf8(encoding):
    assert body_limit.text(_Page("Accès refusé".encode(), encoding)) == "Accès refusé"


def test_a_character_set_that_gives_half_a_character_does_not_reach_the_output():
    # unicode_escape turns the six characters \ud800 into an unpaired surrogate, which no file takes.
    text = body_limit.text(_Page(b"Access denied. Incident \\ud800 id", "unicode_escape"))
    assert text == "Access denied. Incident \ufffd id"
    text.encode("utf-8")
    assert body_limit.clean_text("plain") == "plain"
