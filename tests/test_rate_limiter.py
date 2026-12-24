import time
from threading import Lock

import pytest
import requests
import urllib3

import wafmap.rate_limiter as rate_limiter

REAL_SLEEP = time.sleep  # The autouse fixture below replaces time.sleep for the whole module.


class _FakeResponse:
    def __init__(self, status_code, headers=None, url="https://example.com", text="", history=()):
        self.status_code = status_code
        self.headers = headers or {}
        self.url = url
        self.text = text
        self.history = list(history)


class _FakeSession:
    """
    The first request (allow_redirects=True) gets `first`; the burst cycles
    through `statuses`. A status can be an exception class to raise.
    """

    def __init__(self, statuses, first=200, first_url="https://example.com", headers=None):
        self._statuses = list(statuses)
        self._first, self._first_url = first, first_url
        self._headers = headers
        self._idx = 0
        self._lock = Lock()
        self.headers = {}
        self.calls = []

    def mount(self, prefix, adapter):
        pass

    def request(self, method, url, timeout=5, allow_redirects=True):
        with self._lock:
            self.calls.append((method, url, allow_redirects))
            if allow_redirects:
                if isinstance(self._first, type) and issubclass(self._first, Exception):
                    raise self._first("boom")
                history = [object()] if self._first_url != url else []
                return _FakeResponse(self._first, url=self._first_url, history=history)
            n = self._idx
            self._idx += 1
        status = self._statuses[n % len(self._statuses)]
        if isinstance(status, type) and issubclass(status, Exception):
            raise status("boom")
        headers = self._headers(n) if self._headers else ({"Retry-After": "1"} if status == 429 else {})
        return _FakeResponse(status, headers=headers, url=url)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(rate_limiter.time, "sleep", lambda _: None)


def _run(monkeypatch, session, **kwargs):
    monkeypatch.setattr(rate_limiter.requests, "Session", lambda: session)
    options = {"rps": 10, "window": 1, "concurrency": 1, **kwargs}
    return rate_limiter.test_rate_limiter("https://example.com", **options)


def test_rate_limiter_counts_429_and_reports_headers(monkeypatch):
    session = _FakeSession([200, 429, 200, 503])
    summary = _run(monkeypatch, session, rps=4, timeout=7, concurrency=2)

    assert summary["total_requests"] == 4
    assert summary["responses_received"] == 4
    assert summary["statuses"]["429"] == 1
    assert summary["rate_limited_requests"] == 2  # The 429, and a 503 the first request did not get.
    assert summary["limited_by"] == {"HTTP 429": 1, "HTTP 503": 1}
    assert summary["rate_limit_detected"] is True
    assert summary["advertised_limits"]["retry-after"] == {"first": "1", "last": "1"}
    assert summary["status_families"] == {"2xx": 2, "3xx": 0, "4xx": 1, "5xx": 1, "err": 0}
    assert summary["timeout_seconds"] == 7
    assert summary["worker_threads"] == 2
    assert session.headers["User-Agent"] == rate_limiter.RATE_LIMIT_USER_AGENT
    assert rate_limiter.RATE_LIMIT_USER_AGENT.startswith("wafmap/")
    assert summary["requests_sent"] == 4
    assert summary["first_status"] == 200


def test_rate_limiter_rejects_invalid_method():
    with pytest.raises(ValueError, match="Unsupported method"):
        rate_limiter.test_rate_limiter("https://example.com", method="PUT")


def test_rate_limiter_rejects_window_over_limit():
    with pytest.raises(ValueError, match="between 1 and 60 seconds"):
        rate_limiter.test_rate_limiter("https://example.com", window=61)


def test_rate_limiter_rejects_rps_over_limit():
    with pytest.raises(ValueError, match="between 1 and 50"):
        rate_limiter.test_rate_limiter("https://example.com", rps=51)


@pytest.mark.parametrize("limit_status", [429, 503, 403])
def test_rate_limiter_detects_limiting_by_429_503_or_403_and_when_it_started(monkeypatch, limit_status):
    session = _FakeSession([200] * 8 + [limit_status] * 40)
    summary = _run(monkeypatch, session, rps=50, window=1)

    assert summary["rate_limit_detected"] is True
    assert summary["limited_from_request"] == 9
    assert summary["limited_first_by"] == f"HTTP {limit_status}"
    assert summary["stopped_after_rate_limiting"] is True
    assert summary["requests_sent"] == 13  # 8 fine, then 5 limited in a row.


def test_rate_limiter_treats_a_status_the_first_request_also_got_as_normal(monkeypatch):
    summary = _run(monkeypatch, _FakeSession([404], first=404))

    assert summary["error"] is None
    assert summary["rate_limit_detected"] is False


def test_rate_limiter_recognises_block_pages(monkeypatch):
    page = "The requested URL was rejected. Please consult with your administrator."

    class BlockPageSession(_FakeSession):
        def request(self, method, url, timeout=5, allow_redirects=True):
            resp = super().request(method, url, timeout, allow_redirects)
            if not allow_redirects and self._idx > 3:
                resp.text = page
            return resp

    summary = _run(monkeypatch, BlockPageSession([200]))
    assert summary["limited_by"] == {"F5 BIG-IP ASM block page": 5}
    assert summary["limited_from_request"] == 4


def test_rate_limiter_headers_alone_are_not_detection(monkeypatch):
    session = _FakeSession([200], headers=lambda n: {"X-RateLimit-Limit": "5000",
                                                     "X-RateLimit-Remaining": str(5000 - n)})
    summary = _run(monkeypatch, session)

    assert summary["rate_limit_detected"] is False
    assert summary["advertised_limits"]["x-ratelimit-remaining"] == {"first": "5000", "last": "4991"}


@pytest.mark.parametrize("first", [403, 429, 503])
def test_rate_limiter_stops_when_the_first_request_is_refused(monkeypatch, first):
    session = _FakeSession([200], first=first)
    summary = _run(monkeypatch, session)

    assert summary["error"].startswith(f"The first request was already refused (HTTP {first})")
    assert summary["requests_sent"] == 0
    assert len(session.calls) == 1


def test_rate_limiter_stops_when_the_first_request_fails(monkeypatch):
    session = _FakeSession([200], first=requests.ConnectionError)
    summary = _run(monkeypatch, session)

    assert summary["error"].startswith("The first request failed")
    assert len(session.calls) == 1


def test_rate_limiter_tests_the_redirect_target_without_following_redirects(monkeypatch):
    session = _FakeSession([200], first_url="https://www.example.com/home")
    summary = _run(monkeypatch, session, rps=3)

    assert summary["redirected"] is True
    assert summary["tested_url"] == "https://www.example.com/home"
    assert session.calls[1:] == [("GET", "https://www.example.com/home", False)] * 3


def test_rate_limiter_reports_when_everything_failed(monkeypatch):
    summary = _run(monkeypatch, _FakeSession([requests.ConnectionError]))

    assert summary["all_failed"] is True
    assert summary["rate_limit_detected"] is False


def test_rate_limiter_reports_when_requests_start_failing(monkeypatch):
    summary = _run(monkeypatch, _FakeSession([200] * 6 + [requests.ConnectionError] * 10))

    assert summary["all_failed"] is False
    assert summary["errors_from_request"] == 7


def test_rate_limiter_stops_at_time_limit_even_if_target_is_slow(monkeypatch):
    class SlowSession(_FakeSession):
        def request(self, method, url, timeout=5, allow_redirects=True):
            if not allow_redirects:
                REAL_SLEEP(1.0)
            return super().request(method, url, timeout, allow_redirects)

    monkeypatch.setattr(rate_limiter, "MAX_RUNTIME_SECONDS", 1)
    started = time.monotonic()
    summary = _run(monkeypatch, SlowSession([200]), rps=20)
    elapsed = time.monotonic() - started

    assert elapsed < 1.6
    assert summary["stopped_at_time_limit"] is True
    assert summary["responses_received"] < summary["requests_sent"] <= summary["total_requests"]


def test_rate_limiter_limited_run_resets_on_other_status(monkeypatch):
    summary = _run(monkeypatch, _FakeSession([429, 429, 429, 429, 200]))

    assert summary["stopped_after_rate_limiting"] is False
    assert summary["requests_sent"] == 10


def test_rate_limiter_reports_progress_and_prints_nothing(monkeypatch, capsys):
    seen = []
    _run(monkeypatch, _FakeSession([200]), rps=4,
         on_progress=lambda sent, statuses: seen.append((sent, dict(statuses))))

    assert seen and seen[-1] == (4, {"200": 4})
    assert capsys.readouterr().out == ""


def test_rate_limiter_keeps_to_the_schedule(monkeypatch):
    monkeypatch.setattr(rate_limiter.time, "sleep", REAL_SLEEP)
    summary = _run(monkeypatch, _FakeSession([200]), rps=50, window=1, concurrency=10)

    assert 45 <= summary["throughput_rps"] <= 55
    assert summary["below_target_rate"] is False and summary["rate_note"] is None


def test_the_rate_is_timed_as_requests_leave_not_as_they_are_queued(monkeypatch):
    class SlowSession(_FakeSession):
        def request(self, method, url, timeout=5, allow_redirects=True):
            if not allow_redirects:
                REAL_SLEEP(0.05)
            return super().request(method, url, timeout, allow_redirects)

    monkeypatch.setattr(rate_limiter.time, "sleep", REAL_SLEEP)
    summary = _run(monkeypatch, SlowSession([200]), rps=40, window=1, concurrency=1)

    # One worker and 0.05 s an answer: about 20 a second leave, however fast they were queued.
    assert summary["throughput_rps"] < 30
    assert summary["below_target_rate"] is True
    assert "not the 40 asked for" in summary["rate_note"] and "for 1 worker to keep up" in summary["rate_note"]
    assert summary["rate_limit_detected"] is False and summary["requests_sent"] == 40


class _RedirectedAsGet(_FakeSession):
    """The first request is redirected with a 302, so the client asked the final address with GET.
    The next request without redirects is the check with the run's own method and gets `recheck`."""

    def __init__(self, statuses, recheck):
        super().__init__(statuses, first_url="https://example.com/form")
        self._recheck, self._rechecked = recheck, False

    def request(self, method, url, timeout=5, allow_redirects=True):
        if allow_redirects:
            response = super().request(method, url, timeout, allow_redirects)
            response.request = type("Sent", (), {"method": "GET"})()
            return response
        with self._lock:
            first_check = not self._rechecked
            self._rechecked = True
            if first_check:
                self.calls.append((method, url, allow_redirects))
        if first_check:
            return _FakeResponse(self._recheck, url=url)
        return super().request(method, url, timeout, allow_redirects)


def test_a_post_run_checks_post_at_the_address_a_redirect_led_to(monkeypatch):
    session = _RedirectedAsGet([405], recheck=405)
    summary = _run(monkeypatch, session, method="POST")

    assert "HTTP 405" in summary["error"] and "doesn't accept POST requests" in summary["error"]
    assert session.calls == [("POST", "https://example.com", True), ("POST", "https://example.com/form", False)]
    assert summary["requests_sent"] == 0


def test_a_post_run_goes_on_when_the_redirected_address_takes_post(monkeypatch):
    session = _RedirectedAsGet([200], recheck=200)
    summary = _run(monkeypatch, session, method="POST", rps=3)

    assert summary["error"] is None and summary["first_status"] == 200 and summary["requests_sent"] == 3
    assert session.calls[1:] == [("POST", "https://example.com/form", False)] * 4  # the check, then the burst


@pytest.mark.parametrize("error", [ValueError, urllib3.exceptions.LocationParseError, UnicodeError])
def test_an_address_the_client_cannot_read_is_an_error_not_a_crash(monkeypatch, error):
    # What requests and urllib3 raise for a redirect to "http://[::1" or "http://a..b/": not a RequestException.
    session = _FakeSession([200], first=error)
    summary = _run(monkeypatch, session)

    assert summary["error"].startswith("The first request failed") and len(session.calls) == 1


def test_a_response_the_client_cannot_read_mid_burst_counts_as_no_answer(monkeypatch):
    summary = _run(monkeypatch, _FakeSession([200, 200, ValueError]), rps=9)

    assert summary["error"] is None
    assert summary["statuses"] == {"200": 6, "ERR": 3}


def _names_no_usable_character_set(status, body=b"Access denied"):
    """A real response whose Content-Type names a character set no text can be decoded with."""
    resp = requests.Response()
    resp.status_code, resp._content, resp.url = status, body, "https://example.com"
    resp.headers["Content-Type"] = "text/html; charset=undefined"
    resp.encoding = "undefined"  # as the HTTP library sets it from that header
    return resp


def test_a_response_naming_an_unusable_character_set_is_still_counted(monkeypatch):
    class OddCharset(_FakeSession):
        def request(self, method, url, timeout=5, allow_redirects=True):
            fake = super().request(method, url, timeout, allow_redirects)
            return _names_no_usable_character_set(fake.status_code)

    with pytest.raises(ValueError):
        _names_no_usable_character_set(200).text  # what reading it the usual way does

    summary = _run(monkeypatch, OddCharset([200, 200, 403]), rps=50)
    assert summary["error"] is None and summary["first_status"] == 200
    assert summary["statuses"].get("ERR") is None  # every answer was read: none was lost as "no answer"
    assert summary["limited_from_request"] == 3 and summary["limited_first_by"] == "HTTP 403"


def test_rate_limiter_stops_when_asked(monkeypatch):
    session = _FakeSession([200])
    asked = {"n": 0}

    def should_stop():
        asked["n"] += 1
        return asked["n"] > 4

    summary = _run(monkeypatch, session, rps=10, should_stop=should_stop)

    assert summary["stopped_by_user"] is True
    # At most the 4 scheduled before the stop; ones still queued are dropped, not sent.
    assert 1 <= summary["requests_sent"] <= 4
    assert len(session.calls) == 1 + summary["requests_sent"]


def test_estimate_limit_reads_the_burst_and_retry_after():
    from wafmap.rate_limiter import estimate_limit

    limited = {"rate_limit_detected": True, "limited_from_request": 5, "limited_after_seconds": 0.46}
    def with_retry(value):
        return estimate_limit({**limited, "advertised_limits": {"retry-after": {"first": value, "last": value}}})

    assert with_retry("10") == ("About 5 requests per 10 s (about 0.5 requests/s), "
                                "if the limit resets in the 10 s the site's Retry-After gives")
    assert "(about 1.7 requests/s)" in with_retry("3")
    assert "About 5 requests per 5 s (about 1 request/s), " in with_retry("5")  # one is "request", not "requests"
    assert "(about 2.5 requests/s)" in with_retry("2")
    assert "(about 0.083 requests/s)" in with_retry("60")
    # No Retry-After in seconds (missing, an HTTP date, or made up): no rate, only what was allowed.
    no_rate = "At least 5 requests in 0.5 s were allowed; the rate can't be measured from one burst"
    assert estimate_limit(limited) == no_rate
    for odd in ("Wed, 21 Oct 2026 07:28:00 GMT", "\u00b2", "1e3", "99999999999", "-5", " 7 x", "0"):
        assert with_retry(odd) == no_rate, odd
    assert estimate_limit({"rate_limit_detected": False, "limited_from_request": None}) is None


def test_estimate_note_is_hidden_once_the_run_was_already_slowest():
    from wafmap.rate_limiter import ESTIMATE_NOTE, estimate_note

    limited = {"rate_limit_detected": True, "limited_from_request": 5, "limited_after_seconds": 4.0,
               "advertised_limits": {"retry-after": {"first": "10", "last": "6"}}}
    assert estimate_note({**limited, "rps": 10}) == ESTIMATE_NOTE
    assert estimate_note({**limited, "rps": 1}) is None  # already the slower run it would suggest
    assert estimate_note({"rate_limit_detected": False, "rps": 10}) is None


def test_rate_limiter_never_sends_the_burst_to_another_host(monkeypatch):
    # The first request ends on a login page elsewhere: that host must not get a burst.
    session = _FakeSession([200], first_url="https://login.example.net/signin")
    summary = _run(monkeypatch, session, rps=5)

    assert "another host (login.example.net)" in summary["error"] and "Nothing else was sent" in summary["error"]
    assert summary["requests_sent"] == 0 and len(session.calls) == 1
    assert summary["redirected"] is True and summary["rate_limit_detected"] is False


def test_rate_limiter_stops_when_the_address_does_not_take_the_method(monkeypatch):
    session = _FakeSession([405], first=405)
    summary = _run(monkeypatch, session, method="POST")

    assert "HTTP 405" in summary["error"] and "doesn't accept POST requests" in summary["error"]
    assert summary["requests_sent"] == 0 and len(session.calls) == 1


def test_a_503_with_no_rate_limit_header_is_flagged_as_a_possible_overload(monkeypatch):
    summary = _run(monkeypatch, _FakeSession([200, 200, 503], headers=lambda n: {}), rps=6)

    assert summary["rate_limit_detected"] is True and set(summary["limited_by"]) == {"HTTP 503"}
    assert summary["limited_note"] == rate_limiter.OVERLOAD_NOTE


@pytest.mark.parametrize("statuses, headers", [
    ([200, 429], lambda n: {}),                       # a 429 says "rate limit" by itself
    ([200, 503], lambda n: {"Retry-After": "5"}),     # the 503 came with a rate-limit header
    ([200, 200], lambda n: {}),                       # nothing limited
])
def test_other_rate_limit_results_carry_no_overload_note(monkeypatch, statuses, headers):
    summary = _run(monkeypatch, _FakeSession(statuses, headers=headers), rps=4)

    assert summary["limited_note"] is None
