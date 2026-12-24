# ---------- wafmap/rate_limiter.py ----------
"""
Rate-limit probe. One first request, then a paced burst.

The first request follows redirects to find the real address, and must not
already be blocked, failing, or answered with HTTP 405 (the address doesn't
take that method): otherwise nothing can be measured and the run stops there. A
redirect can turn a POST into a GET, so a POST run then asks the final address
once more, with POST, before the burst. It also stops when that address is on another host than the one
named (other than the same name with or without "www."; see scope.py): the
burst is only ever sent to the site that was named. The burst then goes
straight to that address, redirects not followed, so the target gets exactly
the confirmed rate.

A response counts as limited when it is HTTP 429, a known block page, or a
403 or 503 the first request did not get (nginx answers 503 by default, AWS
WAF rate rules 403). A 503 is also what an overloaded site sends, so when it
is the only evidence and no rate-limit header came with it, the summary's
`limited_note` says the result may be an overload instead. Rate-limit headers
are reported as information: a site can advertise a limit without enforcing
it at the tested rate.

`throughput_rps` is the rate requests really left at, timed as each one is
sent. When the workers are all waiting for slow responses the burst falls
behind its schedule: `below_target_rate` is then set and `rate_note` says so,
because a result at 3 requests per second says nothing about 10.

This module prints nothing: progress goes to on_progress.
"""

import re
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from threading import Event, Lock
from typing import Any, Callable, Dict, List, Optional

import requests

from . import body_limit, scope
from .body_limit import bounded_bodies
from .discovery import REQUEST_ERRORS, FetchResult, block_page_matcher, describe_request_error

# Guard-rails (see README, "wafmap rate-limit"):
# a run never lasts longer than this, however slow the target is,
MAX_RUNTIME_SECONDS = 60
# never sends faster than this (so at most 3,000 requests per run),
MAX_RPS = 50
# and stops once the target has clearly started limiting.
STOP_AFTER_CONSECUTIVE_LIMITED = 5
STOP_AFTER_CONSECUTIVE_429 = STOP_AFTER_CONSECUTIVE_LIMITED  # Older name.

# Statuses that mean "limited" when the first request did not get them.
LIMIT_STATUSES = {403, 503}
# A first response with one of these means the run cannot measure anything.
UNUSABLE_FIRST = {401, 403, 406, 429, 451}
# Below this share of the rate asked for, the result is reported for the rate that was reached.
TARGET_RATE_SHARE = 0.9

TRACKED_HEADERS = (
    "retry-after",
    "ratelimit", "ratelimit-policy", "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset",
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "x-rate-limit-limit", "x-rate-limit-remaining", "x-rate-limit-reset",
)
MAX_BODY_CHARS = 64 * 1024


ESTIMATE_NOTE = ("An estimate from one burst: the site may count over a longer period. A slower, longer run "
                 "(for example 1 request per second for 30 s) shows whether it does.")


OVERLOAD_NOTE = ("The only sign of a limit was HTTP 503, which a site also sends when it is overloaded or down, "
                 "and no Retry-After or rate-limit header came with it. This may be the site failing under the "
                 "burst and not a rate limit: a slower run tells them apart.")


def limited_note(summary: dict) -> Optional[str]:
    """OVERLOAD_NOTE when a 503 with no rate-limit header is all the evidence of a limit; else None."""
    kinds = set(summary.get("limited_by") or {})
    if kinds != {"HTTP 503"} or summary.get("advertised_limits") or summary.get("rate_limit_headers"):
        return None
    return OVERLOAD_NOTE


def rate_note(summary: dict) -> Optional[str]:
    """Why the result is for a lower rate than the one asked for; None when the burst kept to its rate."""
    if not summary.get("below_target_rate"):
        return None
    workers = summary.get("worker_threads")
    return (f"Requests went out at {_rate(float(summary.get('throughput_rps') or 0))} per second, not the "
            f"{summary.get('rps')} asked for: responses came back too slowly for {workers} "
            f"worker{'' if workers == 1 else 's'} to keep up. The result is for the lower rate. "
            "More workers, or a lower rate, give a run that keeps to its rate.")


def estimate_note(summary: dict) -> Optional[str]:
    """ESTIMATE_NOTE for a run that could still go slower; None at 1 request per second, wafmap's slowest."""
    if not estimate_limit(summary):
        return None
    try:
        slowest = float(summary.get("rps") or 0) <= 1
    except (TypeError, ValueError):
        slowest = False
    return None if slowest else ESTIMATE_NOTE


def estimate_limit(summary: dict) -> Optional[str]:
    """A plain estimate of the site's limit, or None when nothing was limited.

    The burst shows how many requests got through before the first limited one; Retry-After, when the
    site sends it in seconds, says how long the block lasts. The period the site counts over can't be
    measured from one burst, so this is an estimate and ESTIMATE_NOTE says so.
    """
    allowed = summary.get("limited_from_request")
    if not summary.get("rate_limit_detected") or not allowed:
        return None
    # The site counts the first request too, so `allowed` requests got through in all.
    requests_word = "request" if allowed == 1 else "requests"
    retry = str(((summary.get("advertised_limits") or {}).get("retry-after") or {}).get("first", "")).strip()
    # ASCII digits only: str.isdigit() also accepts characters like "²" that int() rejects.
    if re.fullmatch(r"[0-9]{1,9}", retry) and int(retry) > 0:
        period = int(retry)
        rate = _rate(allowed / period)
        per_second = "request/s" if rate == "1" else "requests/s"
        return (f"About {allowed} {requests_word} per {period} s (about {rate} {per_second}), "
                f"if the limit resets in the {period} s the site's Retry-After gives")
    seconds = float(summary.get("limited_after_seconds") or 0)
    return (f"At least {allowed} {requests_word} in {seconds:.1f} s were allowed; "
            "the rate can't be measured from one burst")


def _rate(value: float) -> str:
    """Requests per second, readable at any size: 12, 1.7, 0.5, 0.017."""
    if value >= 10:
        return str(round(value))
    if value >= 1:
        return f"{value:.1f}".rstrip("0").rstrip(".")
    return f"{value:.2g}"


def _identifying_user_agent() -> str:
    from . import user_agent

    return user_agent()


# Always sent, so the target's operators can tell what the traffic was. Not configurable.
RATE_LIMIT_USER_AGENT = _identifying_user_agent()


def _fetch_result(resp) -> FetchResult:
    headers = getattr(resp, "headers", None) or {}
    try:
        body = body_limit.text(resp)  # whatever character set the site names
    except AttributeError:  # a test double without a body
        body = ""
    return FetchResult(url=str(getattr(resp, "url", "") or ""), status_code=resp.status_code,
                       headers=headers, header_chain=[headers], body=body[:MAX_BODY_CHARS])


def _first_request(session, url: str, method: str, timeout: int, match_block) -> dict:
    """Follow redirects once; return the address to test, or why nothing can be measured."""
    def failed(exc) -> dict:
        return {"error": f"The first request failed: {describe_request_error(exc, url, timeout)} "
                         "Nothing else was sent.", "status_code": None, "final_url": url}

    try:
        resp = session.request(method, url, timeout=timeout, allow_redirects=True)
    except REQUEST_ERRORS as exc:
        return failed(exc)
    code = resp.status_code
    final_url = str(getattr(resp, "url", "") or url)
    other = scope.elsewhere(url, final_url)
    if other:
        # The burst goes to the address the first request ends at, so that must be the site named.
        return {"error": scope.elsewhere_note(other, "the burst") + " Nothing else was sent.",
                "status_code": code, "final_url": final_url, "redirected": True}
    redirected = bool(getattr(resp, "history", None)) and final_url != url
    if redirected and method != "GET" and getattr(getattr(resp, "request", None), "method", method) != method:
        # A 301, 302 or 303 made the client ask the final address with GET, so the answer above says
        # nothing about this method there. Ask once more, as the burst will: same method, no redirects.
        try:
            resp = session.request(method, final_url, timeout=timeout, allow_redirects=False)
        except REQUEST_ERRORS as exc:
            return failed(exc)
        code = resp.status_code
    block = match_block(_fetch_result(resp))
    error = None
    if code == 405 and not block:
        error = (f"The first request got HTTP 405: this address doesn't accept {method} requests, so rate "
                 "limiting can't be measured. Nothing else was sent. Try the other method (GET or POST).")
    elif block or code in UNUSABLE_FIRST or code >= 500:
        why = f"{block[0]} block page" if block else f"HTTP {code}"
        error = (f"The first request was already refused ({why}), so rate limiting can't be measured. "
                 "Nothing else was sent. The site may be blocking this User-Agent or your network, "
                 "or it may be down.")
    return {"error": error, "status_code": code, "final_url": final_url, "redirected": redirected}


def test_rate_limiter(
    url: str,
    method: str = "GET",
    rps: int = 10,
    window: int = 5,
    timeout: int = 5,
    concurrency: Optional[int] = None,
    on_progress: Optional[Callable[[int, Dict[str, int]], None]] = None,
    session: Optional[requests.Session] = None,
    should_stop: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """
    Send one first request, then rps requests per second for window seconds.

    Returns a summary dict. If the first request fails or is refused, the
    summary has "error" set and nothing else was sent. on_progress is called
    with (requests sent so far, status counts). Requests always carry
    RATE_LIMIT_USER_AGENT. The run stops after STOP_AFTER_CONSECUTIVE_LIMITED
    limited responses in a row, or at MAX_RUNTIME_SECONDS. should_stop is
    checked before each request; once it returns True nothing more is sent
    and the summary has "stopped_by_user" set. No response body is read past
    body_limit.MAX_READ_BYTES.
    """
    session = session or requests.Session()
    with bounded_bodies(session):
        return _measure(url, method, rps, window, timeout, concurrency, on_progress, session, should_stop)


def _measure(url, method, rps, window, timeout, concurrency, on_progress, session, should_stop) -> Dict[str, Any]:
    method = method.upper()
    if method not in {"GET", "POST"}:
        raise ValueError(f"Unsupported method: {method}")
    if not 1 <= window <= MAX_RUNTIME_SECONDS:
        raise ValueError(f"window must be between 1 and {MAX_RUNTIME_SECONDS} seconds")
    if not 1 <= rps <= MAX_RPS:
        raise ValueError(f"rps must be between 1 and {MAX_RPS}")

    total_requests = rps * window
    interval = 1 / rps
    max_workers = concurrency if concurrency is not None else max(1, rps * 2)
    session.headers.update({"User-Agent": RATE_LIMIT_USER_AGENT})
    if hasattr(session, "mount"):
        # One pooled connection per worker, so workers don't keep reopening connections.
        adapter = requests.adapters.HTTPAdapter(pool_connections=1, pool_maxsize=max_workers)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
    match_block = block_page_matcher()

    base = {
        "target_url": url, "method": method, "rps": rps, "window_seconds": window,
        "timeout_seconds": timeout, "worker_threads": max_workers, "total_requests": total_requests,
        "user_agent": RATE_LIMIT_USER_AGENT, "max_runtime_seconds": MAX_RUNTIME_SECONDS,
        "stop_after_consecutive_limited": STOP_AFTER_CONSECUTIVE_LIMITED,
        "stop_after_consecutive_429": STOP_AFTER_CONSECUTIVE_LIMITED,
    }
    first = _first_request(session, url, method, timeout, match_block)
    base.update({"first_status": first["status_code"], "tested_url": first["final_url"],
                 "redirected": bool(first.get("redirected"))})
    if first["error"]:
        return {**base, "error": first["error"], "statuses": {}, "requests_sent": 0, "responses_received": 0,
                "rate_limit_detected": False, "rate_limited_requests": 0, "rate_limited_percentage": 0.0,
                "rate_limit_headers": {}, "advertised_limits": {}, "duration_seconds": 0.0,
                "throughput_rps": 0.0, "below_target_rate": False, "rate_note": None,
                "stopped_at_time_limit": False, "stopped_after_rate_limiting": False, "stopped_by_user": False}
    target = first["final_url"]
    first_status = first["status_code"]

    lock = Lock()
    limited_event = Event()
    user_stop = Event()
    statuses: Dict[str, int] = defaultdict(int)
    limited_by: Dict[str, int] = defaultdict(int)
    headers_seen: Dict[str, Dict[str, str]] = {}
    sent_at: List[float] = []  # when each request left, for the rate that was really reached
    state = {"sent": 0, "in_a_row": 0, "limited_from": None, "limited_at": None, "limited_how": None,
             "ok_seen": False, "errors_from": None}
    start = time.monotonic()
    deadline = start + MAX_RUNTIME_SECONDS

    def limited_reason(resp) -> Optional[str]:
        code = resp.status_code
        if code == 429:
            return "HTTP 429"
        block = match_block(_fetch_result(resp))
        if block:
            return f"{block[0]} block page"
        if code in LIMIT_STATUSES and code != first_status:
            return f"HTTP {code}"
        return None

    def send(seq: int) -> None:
        if limited_event.is_set() or user_stop.is_set():
            return
        with lock:
            state["sent"] += 1
            sent_at.append(time.monotonic())
        try:
            resp = session.request(method, target, timeout=timeout, allow_redirects=False)
        except REQUEST_ERRORS:  # a response the client can't read (a malformed Location) counts as no answer
            with lock:
                statuses["ERR"] += 1
                state["in_a_row"] = 0
                if state["ok_seen"] and state["errors_from"] is None:
                    state["errors_from"] = seq
            return
        reason = limited_reason(resp)
        with lock:
            statuses[str(resp.status_code)] += 1
            for name, value in resp.headers.items():
                lowered = name.lower()
                if lowered in TRACKED_HEADERS:
                    seen = headers_seen.setdefault(lowered, {"first": value, "last": value})
                    seen["last"] = value
            if reason:
                limited_by[reason] += 1
                state["in_a_row"] += 1
                if state["limited_from"] is None or seq < state["limited_from"]:
                    state["limited_from"], state["limited_how"] = seq, reason
                    state["limited_at"] = time.monotonic() - start
                if state["in_a_row"] >= STOP_AFTER_CONSECUTIVE_LIMITED:
                    limited_event.set()
            else:
                state["in_a_row"] = 0
                state["ok_seen"] = True

    def report() -> None:
        if on_progress:
            with lock:
                done = state["sent"]
                snapshot = dict(statuses)
            on_progress(done, snapshot)

    stopped_at_limit = False
    futures = []
    executor = ThreadPoolExecutor(max_workers=max_workers)
    try:
        for seq in range(1, total_requests + 1):
            if limited_event.is_set():
                break
            if should_stop and should_stop():
                user_stop.set()
                break
            # A fixed schedule, so the rate does not drift below rps.
            pause = start + (seq - 1) * interval - time.monotonic()
            if pause > 0:
                time.sleep(pause)
            if time.monotonic() >= deadline:
                stopped_at_limit = True
                break
            futures.append(executor.submit(send, seq))
            report()
        try:
            for future in as_completed(futures, timeout=max(0.0, deadline - time.monotonic())):
                future.result()
                report()
                if should_stop and not user_stop.is_set() and should_stop():
                    user_stop.set()
                    break  # Don't wait for requests still in flight.
        except FuturesTimeout:
            stopped_at_limit = True
    finally:
        # At the time limit, drop requests still queued; ones in flight end at their timeout.
        executor.shutdown(wait=False, cancel_futures=True)

    duration = time.monotonic() - start
    with lock:
        final = dict(statuses)
        limited_counts = dict(limited_by)
        sent = state["sent"]
        left = sorted(sent_at)
    received = sum(final.values())
    # n requests span n - 1 intervals. Requests that all left in the same instant give no rate.
    throughput = round((len(left) - 1) / (left[-1] - left[0]), 2) if len(left) > 1 and left[-1] > left[0] else 0.0
    limited = sum(limited_counts.values())
    errors = final.get("ERR", 0)

    def family(prefix: str) -> int:
        return sum(n for code, n in final.items() if code.startswith(prefix))

    result = {
        **base,
        "error": None,
        "statuses": dict(sorted(final.items(), key=lambda i: int(i[0]) if re.fullmatch(r"[0-9]{1,9}", i[0]) else 10_000)),
        "duration_seconds": round(duration, 4),
        "requests_sent": sent,
        "responses_received": received,
        "stopped_at_time_limit": stopped_at_limit,
        "stopped_after_rate_limiting": limited_event.is_set(),
        "stopped_by_user": user_stop.is_set(),
        "status_families": {"2xx": family("2"), "3xx": family("3"), "4xx": family("4"),
                            "5xx": family("5"), "err": errors},
        "rate_limit_detected": limited > 0,
        "rate_limited_requests": limited,
        "rate_limited_percentage": round(limited / received * 100, 1) if received else 0.0,
        "limited_by": limited_counts,
        "limited_from_request": state["limited_from"],
        "limited_after_seconds": round(state["limited_at"], 2) if state["limited_at"] is not None else None,
        "limited_first_by": state["limited_how"],
        "errors_from_request": state["errors_from"],
        "all_failed": received > 0 and errors == received,
        "advertised_limits": dict(sorted(headers_seen.items())),
        # First value of each header, as before.
        "rate_limit_headers": {name: seen["first"] for name, seen in sorted(headers_seen.items())},
        # The rate requests left at, timed as each one was sent (not as it was queued).
        "throughput_rps": throughput,
        "below_target_rate": 0 < throughput < rps * TARGET_RATE_SHARE,
    }
    result["rate_note"] = rate_note(result)
    result["estimated_limit"] = estimate_limit(result)
    result["estimate_note"] = estimate_note(result)
    result["limited_note"] = limited_note(result)
    return result
