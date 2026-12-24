# wafmap/signature_tests.py
"""
The signature-gap test, shared by the CLI and the web UI.

run_signature_test() first sends one normal request. If that is already
blocked, payload results would mean nothing, so the run stops. Otherwise it
sends each payload and classifies the response:

- BLOCKED: a known block page (from the detection plugins' block_page), or a
  blocking status (401, 403, 406, 451, plus the plugin's own) that the normal
  request did not get.
- PASSED: anything else that came back. If the response holds an app error
  from the plugin's error_signatures (e.g. a SQL error), the payload reached
  the application: it is marked reached_app.
- A connection the site closes or resets without answering is how some WAFs
  and IPSes block. wafmap sends the normal request again right after: if the
  site answers it, the payload counts as BLOCKED with basis "dropped" (a
  possible block, kept out of the confirmed figures); if it doesn't, the site
  itself stopped responding, the row is ERROR, and after STOP_AFTER_SITE_DOWN
  in a row the run stops. If the site refuses that normal request (a block
  page, a blocking status, a 429 that doesn't clear), it is refusing the client
  and the row is ERROR too.
  Every BLOCKED row has a basis: "block_page", "status" or "dropped".
  summarize() reports blocked (all three, as in 1.0) and confirmed_blocked
  (block page or status only), with coverage and confirmed_coverage.
- RATE_LIMITED: HTTP 429 that is not a known block page. When the site says how
  long to wait (Retry-After, up to MAX_RETRY_WAIT seconds), the payload is sent
  again after that wait, up to RETRIES_PER_PAYLOAD times; only a payload still
  refused counts as rate limited. After STOP_AFTER_RATE_LIMITED in a row the run
  stops.
- ERROR: a timeout (also a body that stops arriving after the status line), a
  request that could not be sent, a 5xx, or HTTP 405 where
  the normal request got 405 too (the address doesn't take that kind of
  request, whatever it carries). A site whose normal request gets a server
  error or 405 can still be tested: what it blocks counts, the rest are errors.

The client check: after many attack payloads some WAFs refuse the client as a
whole, by IP or session, and every later payload would then look blocked. After
RECHECK_AFTER_BLOCKED confirmed blocks in a row, and once more after the last
payload, the normal request is sent again. If the site refuses that too, the
blocks since the last good answer say nothing about their payloads: they become
ERROR and the run stops.

Placement: a payload that goes in a query parameter (most of them) can also be
sent in a form body, a JSON body, a cookie and the Referer header, each as its
own row. Each extra placement gets its own normal request first: a placement
whose normal request is already refused, or that the site doesn't accept at
all (HTTP 405, a server error), is skipped, and the others are judged against
their own normal request. Payloads whose plugin fixes where they go
(a header such as User-Agent, the path, a POST body) are sent once, as defined.

Scope: a payload is never sent to another site (see scope.py). If the normal
request ends on another host than the one named (other than the same name with
or without "www."), nothing more is sent and baseline["error"] says so. A
payload's own redirects are followed only within the named site; any other
redirect ends there and the payload counts as ERROR. Plugins can't set Host or
the headers that frame a request.

This module prints nothing.
"""

import re
import ssl
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

import requests
import urllib3

from . import body_limit, plugin_schema, scope
from .body_limit import bounded_bodies
from .discovery import REQUEST_ERRORS, FetchResult, block_page_matcher, match_block_page
from .request_options import shown_address
from .scope import redirects_within  # noqa: F401  (used here, and by evasion.py through this module)

BLOCKED = "BLOCKED"
PASSED = "PASSED"
ERROR = "ERROR"
RATE_LIMITED = "RATE_LIMITED"

BLOCK_STATUSES = {401, 403, 406, 451}
DEFAULT_PARAM = "q"
BASELINE_VALUE = "wafmap"
STOP_AFTER_RATE_LIMITED = 3
STOP_AFTER_SITE_DOWN = 3  # Drops in a row whose normal request failed too: the site is down, stop.
RECHECK_AFTER_BLOCKED = 10  # Confirmed blocks in a row before the normal request is sent again.
MAX_RETRY_WAIT = 30      # Longest Retry-After wafmap waits out before sending a payload again.
RETRIES_PER_PAYLOAD = 2  # How often one payload is sent again after a 429.
MAX_DELAY = 10           # Longest pause allowed between payloads (--delay).
RATE_LIMIT_HINT = "Add a delay between payloads to stay under the site's rate limit."
_sleep = time.sleep      # Replaced in tests.
MAX_BODY_CHARS = 64 * 1024
MAX_PAYLOAD_DISPLAY_LENGTH = 32

# Where a movable payload can go. "query" is where it goes by default.
PLACEMENTS = ("query", "form", "json", "cookie", "header")
PLACEMENT_HEADER = "Referer"
PLACEMENT_NAMES = {
    "query": "Query string", "form": "Form body", "json": "JSON body",
    "cookie": "Cookie", "header": f"{PLACEMENT_HEADER} header", "path": "URL path", "multipart": "Multipart upload",
}


def placement_name(placement: str) -> str:
    """'JSON body' for "json"; a plugin's own header ("header:User-Agent") reads 'User-Agent header'."""
    if placement.startswith("header:"):
        return placement.split(":", 1)[1] + " header"
    return PLACEMENT_NAMES.get(placement, placement)


def parse_placements(text: Any) -> List[str]:
    """'query,json' or 'all' (or a list) -> placements in the standard order. Raises ValueError."""
    items = text if isinstance(text, (list, tuple)) else str(text or "").split(",")
    wanted = {str(i).strip().lower() for i in items if str(i).strip()}
    if not wanted:
        return ["query"]
    if "all" in wanted:
        return list(PLACEMENTS)
    unknown = sorted(wanted - set(PLACEMENTS))
    if unknown:
        raise ValueError(f"Unknown placement{'s' if len(unknown) > 1 else ''}: {', '.join(unknown)}. "
                         f"Choose from: {', '.join(PLACEMENTS)} or all.")
    return [pl for pl in PLACEMENTS if pl in wanted]


def movable(plugin: dict) -> bool:
    """A payload sent as a query parameter (the default) can be moved; one in a header, the path or a POST can't."""
    request = plugin.get("request") or {}
    return (not request.get("header") and request.get("location") != "path"
            and str(request.get("method", "GET")).upper() == "GET")


def own_placement(plugin: dict) -> str:
    """Where a plugin sends its payloads by itself."""
    request = plugin.get("request") or {}
    if request.get("header"):
        return f"header:{request['header']}"
    if request.get("multipart"):
        return "multipart"
    if str(request.get("method", "GET")).upper() == "POST":
        return "form"
    if request.get("location") == "path":
        return "path"
    return "query"


def placements_for(plugin: dict, placements: List[str]) -> List[str]:
    return list(placements) if movable(plugin) else [own_placement(plugin)]


# Headers a plugin may not set: the HTTP client sets them from the request itself, and
# overriding them breaks or smuggles requests (Host would send the payload to another
# site behind the same server or CDN).
from wafmap.plugin_schema import REFUSED_PLUGIN_HEADERS  # noqa: E402  (kept importable from here)


def refused_header(request: Any) -> Optional[str]:
    """The header a plugin's `request` settings may not send, if they name one."""
    name = request.get("header") if isinstance(request, dict) else None
    if name and str(name).strip().lower() in REFUSED_PLUGIN_HEADERS:
        return str(name).strip()
    return None


def _header_safe(value: str, also: str = "") -> str:
    """Percent-encode what can't travel in a header (control characters, non-Latin-1, and `also`)."""
    return "".join(f"%{ord(ch):02X}" if ord(ch) < 32 or ord(ch) == 127 or ch in also
                   else (ch if ord(ch) < 256 else "".join(f"%{b:02X}" for b in ch.encode("utf-8")))
                   for ch in value)

# Kept for callers that import it; 400 is no longer counted as blocked.
DEFAULT_BLOCKED_STATUSES = BLOCK_STATUSES


def _load_attack_plugins() -> List[dict]:
    from wafmap.plugins import load_attack_plugins

    return load_attack_plugins() or []


def _normalize_statuses(values: Any) -> Set[int]:
    statuses: Set[int] = set()
    for value in values if isinstance(values, list) else []:
        if isinstance(value, int):
            statuses.add(value)
        elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,9}", value):  # not "²", which int() rejects
            statuses.add(int(value))
    return statuses


def _app_error(text: str, signatures: Any) -> Optional[str]:
    body = (text or "").lower()
    for sig in signatures if isinstance(signatures, list) else []:
        if sig and str(sig).lower() in body:
            return str(sig)
    return None


def prepare_plugins(raw_plugins: List[Any]) -> Tuple[List[dict], List[str]]:
    """Drop malformed plugins and payloads; return (plugins, warnings)."""
    prepared: List[dict] = []
    warnings: List[str] = []
    for plugin in raw_plugins:
        if not isinstance(plugin, dict):
            warnings.append("Skipping invalid plugin entry (not an object).")
            continue
        name = str(plugin.get("name", "")).strip() or "<unknown>"
        payloads = plugin.get("payloads")
        if not isinstance(payloads, list) or not payloads:
            warnings.append(f"Skipping plugin '{name}': missing payloads list.")
            continue
        refused = refused_header(plugin.get("request"))
        if refused:
            warnings.append(f"Skipping plugin '{name}': it sets the {refused} header, which wafmap "
                            "sets itself from the target.")
            continue
        valid = [p for p in payloads if isinstance(p, dict) and p.get("id")]
        unsafe = [p for p in valid if refused_header(p.get("request"))]
        for p in unsafe:
            warnings.append(f"Plugin '{name}': skipping payload '{p['id']}': it sets the "
                            f"{refused_header(p.get('request'))} header, which wafmap sets itself from the target.")
        valid = [p for p in valid if p not in unsafe]
        if not valid:
            warnings.append(f"Skipping plugin '{name}': no valid payload IDs.")
            continue
        invalid = len(payloads) - len(valid) - len(unsafe)
        if invalid:
            warnings.append(f"Plugin '{name}': ignored {invalid} invalid payload(s).")
        prepared.append({**plugin, "payloads": valid})
    return prepared, warnings


def select_plugins(plugins: List[dict], only: str) -> Tuple[List[dict], List[str]]:
    """Filter by a comma-separated list of names (case-insensitive); return (selected, unknown names)."""
    wanted = [name.strip() for name in (only or "").split(",") if name.strip()]
    if not wanted:
        return plugins, []
    key = plugin_schema.name_key
    by_name = {key(p.get("name", "")): p for p in plugins if isinstance(p, dict)}
    unknown = [name for name in wanted if key(name) not in by_name]
    keep = {key(name) for name in wanted}
    return [p for p in plugins if isinstance(p, dict) and key(p.get("name", "")) in keep], unknown


def plugin_names(plugins: List[dict]) -> List[str]:
    return sorted(str(p.get("name")) for p in plugins if isinstance(p, dict) and p.get("name"))


def payload_plugin(plugin: dict, payload: dict) -> dict:
    """The plugin as one payload sends it: a payload's own `request` settings override the plugin's."""
    own = payload.get("request")
    if not isinstance(own, dict) or not own:
        return plugin
    return {**plugin, "request": {**(plugin.get("request") or {}), **own}}


def count_requests(plugins: List[dict], placements: List[str]) -> int:
    """How many payload requests a run sends: each payload once per placement it can go in."""
    return sum(len(placements_for(payload_plugin(p, pa), placements))
               for p in plugins for pa in p.get("payloads") or [])


def _multipart(spec: dict, value: str) -> list:
    """Form fields and an optional file part for a multipart POST; "{payload}" in any of them is the payload."""
    put = lambda text: str(text).replace("{payload}", value)
    parts = [(put(name), (None, put(field))) for name, field in (spec.get("fields") or {}).items()]
    upload = spec.get("file")
    if isinstance(upload, dict):
        parts.append((put(upload.get("field", "file")),
                      (put(upload.get("filename", "wafmap.txt")), put(upload.get("content", "wafmap")).encode("utf-8"),
                       str(upload.get("type", "text/plain")))))
    return parts


def _send(session, url: str, plugin: dict, value: str, timeout: int):
    """Send one payload where the plugin says: a query parameter (default), a header, the path or a POST body."""
    request = plugin.get("request") or {}
    method = str(request.get("method", "GET")).upper()
    param = request.get("param")
    cookies = {str(k): str(v).replace("{payload}", value) for k, v in (request.get("cookies") or {}).items()} or None
    if request.get("multipart"):
        if method != "POST":
            raise ValueError("multipart requests are sent with POST")
        return session.post(url, files=_multipart(request["multipart"], value), cookies=cookies, timeout=timeout)
    if cookies:
        raise ValueError("request cookies are only supported with multipart")
    if request.get("header"):
        if refused_header(request):
            raise ValueError(f"plugins can't set the {refused_header(request)} header")
        return session.get(url, headers={str(request["header"]): value}, timeout=timeout)
    if method == "POST":
        if param:
            return session.post(url, data={param: value}, timeout=timeout)
        return session.post(url, data=value, timeout=timeout)
    if method != "GET":
        raise ValueError(f"unsupported method {method}")
    if request.get("location") == "path":
        return session.get(url.rstrip("/") + "/" + value.lstrip("/"), timeout=timeout)
    return session.get(url, params={param or DEFAULT_PARAM: value}, timeout=timeout)


def _send_placed(session, url: str, plugin: dict, value: str, timeout: int, placement: str):
    """Send one payload in `placement`; a payload that can't be moved goes where its plugin says."""
    if not movable(plugin) or placement == "query":
        return _send(session, url, plugin, value, timeout)
    param = (plugin.get("request") or {}).get("param") or DEFAULT_PARAM
    if placement == "form":
        return session.post(url, data={param: value}, timeout=timeout)
    if placement == "json":
        return session.post(url, json={param: value}, timeout=timeout)
    if placement == "cookie":
        return session.get(url, headers={"Cookie": f"{param}={_header_safe(value, ';,')}"}, timeout=timeout)
    if placement == "header":
        return session.get(url, headers={PLACEMENT_HEADER: _header_safe(value)}, timeout=timeout)
    raise ValueError(f"unknown placement {placement}")


def placement_baseline(session, url: str, placement: str, timeout: int) -> dict:
    """The normal request for an extra placement: the harmless value sent the same way."""
    try:
        resp = _send_placed(session, url, {}, BASELINE_VALUE, timeout, placement)
    except REQUEST_ERRORS as exc:  # also an address the client can't read, such as a malformed redirect
        return {"status_code": None, "skip": f"its normal request failed: {_no_response_reason(exc, timeout)}"}
    block = match_block_page(_as_fetch_result(resp))
    code = resp.status_code
    if block:
        return {"status_code": code, "skip": f"its normal request was already blocked ({block[0]} block page)"}
    if code == 429:
        return {"status_code": code, "skip": "its normal request was rate limited (HTTP 429)"}
    if code in BLOCK_STATUSES:
        return {"status_code": code, "skip": f"its normal request was already refused (HTTP {code})"}
    if code == 405:  # the site doesn't take POST here: a payload's 405 would say nothing about the payload
        return {"status_code": code, "skip": "the site doesn't accept this kind of request here (HTTP 405)"}
    if 500 <= code < 600:  # every payload would only be an error
        return {"status_code": code, "skip": f"its normal request got a server error (HTTP {code})"}
    return {"status_code": code, "skip": None}


def _body_text(resp) -> str:
    """The response's body as text, whatever character set the site names (body_limit.text)."""
    try:
        return body_limit.text(resp)
    except AttributeError:  # a test double without a body
        return ""


def _as_fetch_result(resp) -> FetchResult:
    headers = getattr(resp, "headers", None) or {}
    return FetchResult(url=str(getattr(resp, "url", "") or ""), status_code=resp.status_code,
                       headers=headers, header_chain=[headers], body=_body_text(resp)[:MAX_BODY_CHARS])


def _certificate_rejected(exc: BaseException) -> bool:
    """Did the request fail because this machine doesn't trust the certificate it was shown? That
    is a problem on wafmap's side of the connection (an expired or self-signed certificate, an
    intercepting proxy whose CA isn't trusted), never a WAF dropping a payload."""
    return any(isinstance(item, ssl.SSLCertVerificationError) or "certificate verify failed" in str(item).lower()
               for item in _chain(exc))


def _chain(exc: BaseException) -> Iterable[BaseException]:
    """The exception and every exception it wraps: its cause, its context, its `reason` and its arguments."""
    seen = set()
    stack = [exc]
    while stack:
        item = stack.pop()
        if not isinstance(item, BaseException) or id(item) in seen:
            continue
        seen.add(id(item))
        yield item
        stack.extend([item.__cause__, item.__context__, getattr(item, "reason", None), *item.args])


def _timed_out(exc: BaseException) -> bool:
    """Did the request fail because the site stopped sending: no answer in time, or a body that broke
    off after the status line? The HTTP library reports the second as a connection error with the
    timeout inside it, so the whole chain is looked at. A connection the site closed or reset has none."""
    return any(isinstance(item, (requests.Timeout, urllib3.exceptions.ReadTimeoutError, TimeoutError))
               for item in _chain(exc))


CERTIFICATE_REASON = ("the site's certificate was not accepted (expired, self-signed, or an intercepting "
                      "proxy whose certificate this machine doesn't trust)")


def _no_response_reason(exc: Exception, timeout: int) -> str:
    if _timed_out(exc):
        return f"no response within {timeout} s"
    if _certificate_rejected(exc):
        return CERTIFICATE_REASON
    if isinstance(exc, requests.ConnectionError):
        return "connection failed or was reset (some WAFs block this way)"
    return "request failed"


def classify_no_response(exc: Exception, timeout: int) -> dict:
    """
    A payload that got no response. A connection the site closed or reset is how
    some WAFs and IPSes block (ModSecurity's drop action, F5, Fortinet): that
    counts as blocked, marked dropped, until recheck_site() says the site itself
    went down. A timeout says nothing either way, so it stays an error (also when
    the status line came and the body then stopped arriving), and so does a
    certificate this machine didn't accept: the request never left.
    """
    if isinstance(exc, requests.exceptions.ProxyError):  # the proxy failed, not the site
        return {"status": ERROR, "reason": "the proxy failed", "vendor": None, "reached_app": False}
    if _certificate_rejected(exc):  # this machine refused the certificate: the payload was never sent
        return {"status": ERROR, "reason": CERTIFICATE_REASON, "vendor": None, "reached_app": False}
    if isinstance(exc, requests.ConnectionError) and not _timed_out(exc):
        return {"status": BLOCKED, "reason": "connection closed or reset without a response (dropped)",
                "vendor": None, "reached_app": False, "dropped": True, "basis": "dropped"}
    return {"status": ERROR, "reason": _no_response_reason(exc, timeout), "vendor": None, "reached_app": False}


def _normal_request(session, url: str, timeout: int, placement: str = "query"):
    """The harmless normal request once more: the placement's own for an extra placement (form,
    JSON, cookie, Referer), otherwise the query string one."""
    if placement in PLACEMENTS and placement != "query":
        return _send_placed(session, url, {}, BASELINE_VALUE, timeout, placement)
    return session.get(url, params={DEFAULT_PARAM: BASELINE_VALUE}, timeout=timeout)


def recheck_site(session, url: str, placement: str, timeout: int, normal_status: Optional[int] = None) -> Optional[str]:
    """
    After a dropped payload, send the harmless normal request again: the placement's own
    for an extra placement (form, JSON, cookie, Referer), otherwise the query string one.
    None if the site answered it (the drop was the payload's); else why the site looks down.
    A server error counts as down only when the normal request at the start didn't get one.
    """
    return _recheck(session, url, placement, timeout, normal_status)[0]


def _recheck(session, url: str, placement: str, timeout: int,
             normal_status: Optional[int]) -> Tuple[Optional[str], Any]:
    """recheck_site(), and the answer the normal request got (None when it got none)."""
    try:
        resp = _normal_request(session, url, timeout, placement)
    except REQUEST_ERRORS as exc:  # also an address the client can't read, such as a malformed redirect
        return (f"no response, and the normal request sent after it got none either "
                f"({_no_response_reason(exc, timeout)})"), None
    if 500 <= resp.status_code < 600 and not (normal_status and 500 <= normal_status < 600):
        return f"no response, and the normal request sent after it got HTTP {resp.status_code}", resp
    return None, resp


CHECK_STOPPED = "stopped"  # client_refused(): should_stop() became true while waiting out a 429.


def client_refused(session, url: str, timeout: int, result: dict, match_block=None,
                   on_wait: Optional[Callable[[float], None]] = None,
                   should_stop: Optional[Callable[[], bool]] = None,
                   placement: str = "query", answer=None) -> Optional[str]:
    """
    Send the normal request again, to tell a WAF that blocks payloads from one that now refuses
    this client whatever it sends. None when the site still answers it; else what it got instead
    ("HTTP 403", "Cloudflare block page", "no answer"). A 429 is waited out and sent again by the
    one rule for 429s (wait_out_rate_limit); still limited, it counts as refused. CHECK_STOPPED
    if should_stop() became true during such a wait.

    `placement` picks an extra placement's own normal request. `answer` is an answer to that
    request already in hand (the one sent after a dropped payload): it is judged before anything
    is sent again.
    """
    match_block = match_block or match_block_page
    retries = 0
    while True:
        resp, answer = answer, None
        if resp is None:
            try:
                resp = _normal_request(session, url, timeout, placement)
            except REQUEST_ERRORS:  # also an address the client can't read, such as a malformed redirect
                return "no answer"
        block = match_block(_as_fetch_result(resp))
        if block:
            return f"{block[0]} block page"
        if resp.status_code == 429:
            action, _ = wait_out_rate_limit(resp, retries, result, on_wait, should_stop)
            if action == WAIT_STOPPED:
                return CHECK_STOPPED
            if action == WAITED:
                retries += 1
                continue
            return "HTTP 429"
        if resp.status_code in BLOCK_STATUSES:
            return f"HTTP {resp.status_code}"
        return None


def refusal_note(refused: str) -> str:
    """What a refused normal request says about the site, given what it got instead (client_refused()).
    Which way the site recognises the client (address or session) isn't known, so it isn't said."""
    if refused == "HTTP 429":
        return "It limits this client's requests. " + RATE_LIMIT_HINT
    if refused == "no answer":
        return "Either it now drops everything this client sends, or it is down."
    return "It seems to block the whole client after attack payloads, not only the requests that carry them."


REFUSED_TOO = "but the site then refused wafmap's normal request too"


def _not_the_payload(rows: List[dict]) -> None:
    """Blocks answered while the site was refusing the client: errors, since they say nothing about the payload."""
    for row in rows:
        row.update(status=ERROR, basis=None, reason=f"{row['reason']}, {REFUSED_TOO}")


def baseline_request(session, url: str, timeout: int, hosts: Optional[Set[str]] = None) -> dict:
    """One normal request, so payload results can be compared with it. `hosts` gets the hosts of the
    named site it reached (the name given, with or without "www."). If it ended on another host,
    "error" says so and "elsewhere" names that host: payloads are only sent to the site named."""
    try:
        resp = session.get(url, params={DEFAULT_PARAM: BASELINE_VALUE}, timeout=timeout)
    except REQUEST_ERRORS as exc:  # also an address the client can't read, such as a malformed redirect
        return {"status_code": None, "blocked": False,
                "error": f"The normal request to {shown_address(url) or 'the site'} failed: "
                         f"{_no_response_reason(exc, timeout)}."}
    if hosts is not None:
        reached = _hosts([url] + [getattr(r, "url", "") for r in getattr(resp, "history", None) or []]
                         + [getattr(resp, "url", "")])
        hosts.update(h for h in reached if scope.same_site(_host(url), h))
    final_url = str(getattr(resp, "url", "") or url)
    elsewhere = scope.elsewhere(url, final_url)
    if elsewhere:
        return {"status_code": resp.status_code, "blocked": False, "vendor": None, "elsewhere": elsewhere,
                "error": scope.elsewhere_note(elsewhere, "payloads"),
                "final_url": _without_baseline_param(final_url)}
    block = match_block_page(_as_fetch_result(resp))
    code = resp.status_code
    blocked = bool(block) or code in BLOCK_STATUSES or code == 429
    reason = f"{block[0]} block page" if block else f"HTTP {code}"
    error = None
    if blocked and code == 429 and not block:
        error = ("The normal request was rate limited (HTTP 429), so payload results would mean nothing. "
                 "Wait for the site's limit to reset, then run again with a delay between payloads.")
    elif blocked:
        error = (f"The normal request was already blocked ({reason}), so payload results would mean "
                 "nothing. The site may be blocking this User-Agent or your network: try the "
                 "User-Agent \"random\" for a real browser one, or check that you can reach the site.")
    return {"status_code": code, "blocked": blocked, "vendor": block[0] if block else None, "error": error,
            "final_url": _without_baseline_param(final_url)}


def _without_baseline_param(url: str) -> str:
    """The URL a normal request ended at (after redirects), without the ?q=wafmap it carried."""
    parts = urlsplit(url)
    pairs = [p for p in parts.query.split("&") if p and p != f"{DEFAULT_PARAM}={BASELINE_VALUE}"]
    return parts._replace(query="&".join(pairs)).geturl()


# The host helpers live in scope.py; these names are kept for the modules that use them from here.
_host = scope.host
_client_url = scope.client_url
_client_host = scope.client_host
_hosts = scope.hosts


def classify(resp, plugin: dict, baseline_status: Optional[int], match_block=None) -> dict:
    """Turn one response into status, reason, vendor and reached_app."""
    match_block = match_block or match_block_page
    code = resp.status_code
    # A known block page first: Kasada and Cloudflare, for instance, block with a 429.
    block = match_block(_as_fetch_result(resp))
    if block:
        return {"status": BLOCKED, "reason": f"{block[0]} block page", "vendor": block[0], "reached_app": False,
                "basis": "block_page"}
    if code == 429:
        return {"status": RATE_LIMITED, "reason": "HTTP 429", "vendor": None, "reached_app": False}
    offsite = getattr(resp, "wafmap_offsite", None)
    if offsite:
        return {"status": ERROR, "reason": f"HTTP {code}: redirected to {_host(offsite) or offsite}, another site; "
                "not followed", "vendor": None, "reached_app": False}
    match = plugin.get("match_criteria") or {}
    statuses = (BLOCK_STATUSES | _normalize_statuses(match.get("blocked_statuses"))) - {baseline_status}
    if code in statuses:
        return {"status": BLOCKED, "reason": f"HTTP {code}", "vendor": None, "reached_app": False,
                "basis": "status"}
    if code == 405 and baseline_status == 405:
        # The address refuses this kind of request for everyone: not the perimeter letting a payload pass.
        return {"status": ERROR, "reason": "HTTP 405, as for the normal request: the site doesn't accept this "
                "kind of request here", "vendor": None, "reached_app": False}
    app_error = _app_error(_body_text(resp), match.get("error_signatures"))
    if app_error:
        return {"status": PASSED, "reason": f'response contains "{app_error}"',
                "vendor": None, "reached_app": True}
    if 500 <= code < 600:
        return {"status": ERROR, "reason": f"HTTP {code} server error", "vendor": None, "reached_app": False}
    return {"status": PASSED, "reason": f"HTTP {code}", "vendor": None, "reached_app": False}


def retry_after(resp) -> Optional[float]:
    """Seconds the response asks the client to wait (Retry-After: seconds or an HTTP date), or None."""
    value = str((getattr(resp, "headers", None) or {}).get("Retry-After", "")).strip()
    if not value:
        return None
    if re.fullmatch(r"[0-9]{1,9}", value):  # ASCII only: the site controls this header
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def _pause(seconds: float, should_stop: Optional[Callable[[], bool]]) -> bool:
    """Wait `seconds`, checking should_stop as it goes. False if it asked to stop."""
    deadline = time.monotonic() + seconds
    while True:
        if should_stop and should_stop():
            return False
        left = deadline - time.monotonic()
        if left <= 0:
            return True
        _sleep(min(0.2, left))


WAITED, WAIT_GAVE_UP, WAIT_STOPPED = "waited", "gave_up", "stopped"


def wait_out_rate_limit(resp, retries: int, result: dict, on_wait: Optional[Callable[[float], None]],
                        should_stop: Optional[Callable[[], bool]]) -> Tuple[str, Optional[str]]:
    """
    The one rule for an HTTP 429, whatever was sent: a payload, an Evasion variant, or one of
    Evasion's own harmless checks. `retries` is how often this request was already sent again.

    (WAITED, None): the wait the site asked for is over, so send the request again. The wait is
    added to result["waits"] and result["waited_seconds"], and on_wait(seconds) is called when it
    starts and on_wait(0) when it ends.
    (WAIT_GAVE_UP, why): no more waiting. `why` is None when the site named no wait (no usable
    Retry-After), else the reason to report: a wait over MAX_RETRY_WAIT seconds, or 429 again
    after RETRIES_PER_PAYLOAD waits.
    (WAIT_STOPPED, None): should_stop() became true during the wait.
    """
    wait = retry_after(resp)
    if wait is None:
        return WAIT_GAVE_UP, None
    if wait > MAX_RETRY_WAIT:
        return WAIT_GAVE_UP, (f"HTTP 429, and the site asked to wait {wait:.0f} s "
                              f"(wafmap waits at most {MAX_RETRY_WAIT} s)")
    if retries >= RETRIES_PER_PAYLOAD:
        return WAIT_GAVE_UP, f"HTTP 429 again after waiting {retries} times"
    wait = max(wait, 1.0)
    if on_wait:
        on_wait(wait)
    paused = _pause(wait, should_stop)
    if on_wait:
        on_wait(0)
    result["waits"] += 1
    result["waited_seconds"] = round(result["waited_seconds"] + wait, 1)
    return (WAITED if paused else WAIT_STOPPED), None


def cve_ids(plugin: dict, payload: Optional[dict] = None) -> List[str]:
    """The CVE IDs a payload tests: its own `cve:` or else the category's (a string or a list)."""
    value = (payload or {}).get("cve") or plugin.get("cve") or []
    items = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    return [str(item).strip().upper() for item in items if str(item).strip()]


def _row(plugin: dict, payload: dict, http_code: Any, verdict: dict, placement: str = "query") -> dict:
    raw = str(payload.get("payload", ""))
    shown = raw if len(raw) <= MAX_PAYLOAD_DISPLAY_LENGTH else raw[:MAX_PAYLOAD_DISPLAY_LENGTH] + "..."
    shown = shown or "(empty)"  # e.g. an empty User-Agent: a blank cell would read as missing data
    return {
        "category": str(plugin.get("name", "")),
        "cwe": str(plugin.get("cwe", "N/A")),
        "cve": ", ".join(cve_ids(plugin, payload)),
        "id": str(payload.get("id", "")),
        "payload_display": shown,
        "payload_raw": raw,
        "status": verdict["status"],
        "http_code": http_code,
        "reason": verdict["reason"],
        "vendor": verdict["vendor"],
        "reached_app": verdict["reached_app"],
        # True when the block was a dropped connection rather than a response.
        "dropped": bool(verdict.get("dropped")),
        # Older name for reached_app, kept for report readers.
        "error_signature_matched": verdict["reached_app"],
        "placement": placement,
        # Why a BLOCKED row counts as blocked: "block_page", "status" or "dropped"; None otherwise.
        "basis": verdict.get("basis") if verdict["status"] == BLOCKED else None,
        "plugin_id": plugin_id(plugin),
        "plugin_version": str(plugin["version"]) if plugin.get("version") not in (None, "") else None,
        # Where the plugin came from: bundled, official, community or local (see plugins.SOURCE_KEY).
        "plugin_source": str(plugin.get("_source") or "local"),
    }


def plugin_id(plugin: dict) -> str:
    """A plugin's `id`, or its name lowercased when it has none."""
    value = plugin.get("id")
    return str(value) if value not in (None, "") else str(plugin.get("name", "")).lower()


def run_signature_test(
    url: str,
    plugins: List[dict],
    session,
    timeout: int = 5,
    on_progress: Optional[Callable[[int, str], None]] = None,
    should_stop: Optional[Callable[[], bool]] = None,
    delay: float = 0.0,
    on_wait: Optional[Callable[[float], None]] = None,
    placements: Optional[List[str]] = None,
    on_planned: Optional[Callable[[int], None]] = None,
) -> dict:
    """
    Send the baseline, then every payload, `delay` seconds apart. With
    placements beyond "query", each movable payload is sent once per placement
    (see the module docstring); "skipped_placements" says which were skipped.
    on_planned(n) gets the number of payload requests planned, again if a
    skipped placement lowers it. should_stop is
    checked before each payload and during waits; once it returns True nothing
    more is sent. A 429 that says how long to wait (Retry-After, up to
    MAX_RETRY_WAIT s) is waited out and the payload sent again; on_wait(seconds)
    is called when such a wait starts and on_wait(0) when it ends. Returns
    {"baseline": {...}, "rows": [...], "stopped": reason or None, "planned": n,
     "delay": s, "waits": n, "waited_seconds": s, "placements": [...],
     "skipped_placements": {placement: reason}}.
    If the baseline is blocked or fails, rows is empty and baseline["error"] says why.
    """
    with bounded_bodies(session):  # no response body is read past body_limit.MAX_READ_BYTES
        return _run(url, plugins, session, timeout, on_progress, should_stop, delay, on_wait, placements,
                    on_planned)


def _run(url, plugins, session, timeout, on_progress, should_stop, delay, on_wait, placements, on_planned) -> dict:
    placements = list(placements or ["query"])
    delay = max(0.0, min(float(delay or 0), MAX_DELAY))
    hosts: Set[str] = set()
    baseline = baseline_request(session, url, timeout, hosts)
    planned = count_requests(plugins, placements)
    result = {"baseline": baseline, "rows": [], "stopped": None, "planned": planned,
              "delay": delay, "waits": 0, "waited_seconds": 0.0, "placements": placements,
              "skipped_placements": {}}
    if on_planned:
        on_planned(planned)
    if baseline["error"]:
        return result
    with redirects_within(session, hosts):
        return _send_payloads(session, url, plugins, timeout, placements, baseline, result, planned,
                              on_progress, should_stop, delay, on_wait, on_planned)


def _send_payloads(session, url, plugins, timeout, placements, baseline, result, planned,
                   on_progress, should_stop, delay, on_wait, on_planned) -> dict:
    """run_signature_test() after a usable normal request: extra placements' checks, then every payload."""
    normal_status = {"query": baseline["status_code"]}
    if any(movable(p) for p in plugins):
        for placement in placements:
            if placement == "query":
                continue
            check = placement_baseline(session, url, placement, timeout)
            normal_status[placement] = check["status_code"]
            if check["skip"]:
                result["skipped_placements"][placement] = check["skip"]
    skipped = result["skipped_placements"]
    if skipped:
        placements = [pl for pl in placements if pl not in skipped]
        result["planned"] = planned = count_requests(plugins, placements)
        if on_planned:
            on_planned(planned)
        if not placements:
            return result

    def stopped_by_user() -> dict:
        result["stopped"] = f"Stopped by you: sent {len(result['rows'])} of {planned} payloads."
        return result

    in_a_row = 0
    down_in_a_row = 0
    since_check: List[dict] = []  # confirmed blocks since the site last answered something else
    match_block = block_page_matcher()

    def refused_now() -> Optional[str]:
        return client_refused(session, url, timeout, result, match_block, on_wait, should_stop)
    for plugin, payload, placement in [(payload_plugin(pl, pa), pa, where) for pl in plugins
                                       for pa in pl.get("payloads") or []
                                       for where in placements_for(payload_plugin(pl, pa), placements)]:
        if should_stop and should_stop():
            return stopped_by_user()
        if delay and not _pause(delay, should_stop):
            return stopped_by_user()
        retries = 0
        while True:
            resp = None
            try:
                resp = _send_placed(session, url, plugin, str(payload.get("payload", "")), timeout, placement)
                verdict = classify(resp, plugin, normal_status.get(placement, baseline["status_code"]),
                                   match_block)
                code: Any = resp.status_code
            except ValueError as exc:
                verdict = {"status": ERROR, "reason": str(exc), "vendor": None, "reached_app": False}
                code = "N/A"
            except requests.RequestException as exc:
                verdict = classify_no_response(exc, timeout)
                code = "ERR"
                if verdict.get("dropped"):
                    down, answer = _recheck(session, url, placement, timeout,
                                            normal_status.get(placement, baseline["status_code"]))
                    if down:
                        verdict = {"status": ERROR, "reason": f"site stopped responding: {down}",
                                   "vendor": None, "reached_app": False, "site_down": True}
                    else:
                        # The site answered, but is it refusing this client? Then the drop says nothing
                        # about the payload. Judged by a normal request the site accepted at the start:
                        # the one just answered if it is one, otherwise the query string one.
                        known = placement not in PLACEMENTS or (placement in normal_status
                                                                and placement not in skipped)
                        refused = client_refused(session, url, timeout, result, match_block, on_wait, should_stop,
                                                 placement if known else "query", answer if known else None)
                        if refused == CHECK_STOPPED:
                            return stopped_by_user()
                        if refused:
                            verdict = {"status": ERROR, "reason": f"{verdict['reason']}, {REFUSED_TOO}",
                                       "vendor": None, "reached_app": False}
            if verdict["status"] != RATE_LIMITED:
                break
            action, why = wait_out_rate_limit(resp, retries, result, on_wait, should_stop)
            if action == WAIT_STOPPED:
                return stopped_by_user()
            if action == WAIT_GAVE_UP:
                if why:
                    verdict["reason"] = why
                break
            retries += 1
        result["rows"].append(_row(plugin, payload, code, verdict, placement))
        if on_progress:
            on_progress(len(result["rows"]), str(plugin.get("name", "")))
        in_a_row = in_a_row + 1 if verdict["status"] == RATE_LIMITED else 0
        down_in_a_row = down_in_a_row + 1 if verdict.get("site_down") else 0
        if down_in_a_row >= STOP_AFTER_SITE_DOWN:
            result["stopped"] = (f"Stopped early: the site stopped responding. {STOP_AFTER_SITE_DOWN} payloads in a "
                                 "row got no response, and neither did the normal request sent after each. "
                                 f"Sent {len(result['rows'])} of {planned} payloads.")
            return result
        if in_a_row >= STOP_AFTER_RATE_LIMITED:
            result["stopped"] = (f"Stopped early: {STOP_AFTER_RATE_LIMITED} responses in a row were "
                                 f"HTTP 429. Sent {len(result['rows'])} of {planned} payloads. "
                                 + RATE_LIMIT_HINT)
            return result
        # A payload that got through, or a drop whose normal request was answered, shows the client
        # isn't refused. Errors and 429s show nothing either way, and neither does a drop whose
        # normal request was refused: the blocks before it still wait for the next check.
        if verdict["status"] == BLOCKED and not verdict.get("dropped"):
            since_check.append(result["rows"][-1])
        elif verdict["status"] == PASSED or verdict.get("dropped"):
            since_check = []
        if len(since_check) >= RECHECK_AFTER_BLOCKED:
            refused = refused_now()
            if refused == CHECK_STOPPED:
                return stopped_by_user()
            if refused:
                _not_the_payload(since_check)
                result["stopped"] = (f"Stopped early: the site now refuses wafmap's normal request too ({refused}). "
                                     f"{refusal_note(refused)} The last {len(since_check)} blocked results "
                                     "can't be told from that, so they are errors. "
                                     f"Sent {len(result['rows'])} of {planned} payloads.")
                return result
            since_check = []
    # Blocks since the last check, at the end of the run: one more check, so a client refused near
    # the end isn't reported as a WAF that blocked.
    if since_check:
        refused = refused_now()
        if refused and refused != CHECK_STOPPED:
            _not_the_payload(since_check)
            one = len(since_check) == 1
            result["stopped"] = (f"After the last payload, the site refused wafmap's normal request too ({refused}). "
                                 f"{refusal_note(refused)} "
                                 f"The last {'blocked result' if one else f'{len(since_check)} blocked results'} "
                                 f"can't be told from that, so {'it is an error' if one else 'they are errors'}.")
    return result


def _coverage_level(pct: float, usable: int) -> Optional[str]:
    if not usable:
        return None
    return "HIGH" if pct >= 80 else "MEDIUM" if pct >= 50 else "LOW"


def summarize(rows: List[dict], planned: Optional[int] = None) -> dict:
    """
    Counts plus coverage: the share of payloads with a usable answer (blocked or
    got through) that were blocked. No usable answers means no coverage (None).
    blocked, blocked_pct and coverage count dropped connections as blocked, as in
    1.0; confirmed_blocked, confirmed_pct and confirmed_coverage count only block
    pages and blocking statuses (same denominator). People see the confirmed ones.
    """
    count = lambda status: sum(1 for row in rows if row["status"] == status)  # noqa: E731
    blocked, passed = count(BLOCKED), count(PASSED)
    confirmed = sum(1 for row in rows if row["status"] == BLOCKED and not row.get("dropped"))
    usable = blocked + passed
    blocked_pct = blocked / usable * 100 if usable else 0.0
    confirmed_pct = confirmed / usable * 100 if usable else 0.0
    coverage = _coverage_level(blocked_pct, usable)
    return {
        "total": len(rows),
        "planned": planned if planned is not None else len(rows),
        "blocked": blocked,
        "passed": passed,
        "errors": count(ERROR),
        "rate_limited": count(RATE_LIMITED),
        "reached_app": sum(1 for row in rows if row.get("reached_app")),
        "dropped": sum(1 for row in rows if row.get("dropped")),
        "usable": usable,
        "blocked_pct": round(blocked_pct, 1),
        "passed_pct": round(passed / usable * 100 if usable else 0.0, 1),
        "coverage": coverage,
        "confirmed_blocked": confirmed,
        "confirmed_pct": round(confirmed_pct, 1),
        "confirmed_coverage": _coverage_level(confirmed_pct, usable),
        **({"by_placement": _by_placement(rows)} if len({r.get("placement", "query") for r in rows}) > 1 else {}),
    }


def _by_placement(rows: List[dict]) -> Dict[str, dict]:
    """
    Blocked and got-through counts per placement, in placement_order(). `blocked` and
    `blocked_pct` count dropped connections, as in 1.0; `confirmed` and `confirmed_pct` don't.
    """
    out: Dict[str, dict] = {}
    for row in rows:
        entry = out.setdefault(row.get("placement", "query"), {"blocked": 0, "passed": 0, "other": 0, "confirmed": 0})
        key = {BLOCKED: "blocked", PASSED: "passed"}.get(row["status"], "other")
        entry[key] += 1
        if row["status"] == BLOCKED and not row.get("dropped"):
            entry["confirmed"] += 1
    for entry in out.values():
        usable = entry["blocked"] + entry["passed"]
        entry["usable"] = usable
        entry["blocked_pct"] = round(entry["blocked"] / usable * 100, 1) if usable else None
        entry["confirmed_pct"] = round(entry["confirmed"] / usable * 100, 1) if usable else None
    return dict(sorted(out.items(), key=lambda item: placement_order(item[0])))


def placement_order(placement: str) -> Tuple[int, str]:
    """Query, form, JSON, cookie, Referer, then placements a plugin fixes, by name."""
    return (PLACEMENTS.index(placement) if placement in PLACEMENTS else len(PLACEMENTS), placement)


COVERAGE_MEANING = {
    "HIGH": "80% or more of the payloads were blocked",
    "MEDIUM": "50-79% of the payloads were blocked",
    "LOW": "under 50% of the payloads were blocked",
}


CONFIRMED_COVERAGE_MEANING = {
    "HIGH": "80% or more of the payloads were confirmed blocked",
    "MEDIUM": "50-79% of the payloads were confirmed blocked",
    "LOW": "under 50% of the payloads were confirmed blocked",
}


def shown_coverage(summary: dict) -> Tuple[Optional[str], str]:
    """
    (level, meaning) to show people: confirmed coverage, which leaves dropped connections
    out. An export from 1.0.0 has no confirmed figures, so it shows its coverage.
    """
    if "confirmed_coverage" in summary:
        level = summary["confirmed_coverage"]
        # With no drops the two are the same, and "blocked" says it plainly.
        meanings = CONFIRMED_COVERAGE_MEANING if summary.get("dropped") else COVERAGE_MEANING
        return level, (meanings[level] if level else "")
    level = summary.get("coverage")
    return level, (COVERAGE_MEANING[level] if level else "")


def placement_share(entry: dict) -> Tuple[Optional[float], str]:
    """(share to show, "X of Y" text) for one by_placement entry: confirmed blocks, as the headline uses."""
    blocked, usable = entry.get("blocked", 0), entry.get("usable", 0)
    if "confirmed_pct" not in entry:  # an export from 1.0.x
        return entry.get("blocked_pct"), f"{blocked} of {usable}"
    possibly = blocked - entry.get("confirmed", 0)
    return entry["confirmed_pct"], (f"{entry.get('confirmed', 0)} of {usable}"
                                    + (f" (+{possibly} possibly)" if possibly else ""))


def dropped_note(summary: dict) -> str:
    """The sentence about dropped connections, or "" when there were none."""
    dropped = summary.get("dropped") or 0
    if not dropped:
        return ""
    one = dropped == 1
    if "confirmed_blocked" not in summary:
        # An export from 1.0.0, which counted every drop as blocked and never checked the site afterwards.
        return (f"{dropped} of the blocked payloads got no response: the connection was closed or reset. "
                "Some WAFs and IPSes block this way, but a site that is down does too. This report comes from "
                f"wafmap 1.0.0, which didn't check the site afterwards, so coverage counts {'it' if one else 'them'}.")
    return (f"{dropped} of the blocked payloads got no response: the connection was closed or reset, while the site "
            "still answered a normal request. Some WAFs and IPSes block this way, so "
            f"{'it counts' if one else 'they count'} as possibly blocked, not confirmed, and coverage leaves "
            f"{'it' if one else 'them'} out.")


def summary_headline(summary: dict) -> Tuple[str, str]:
    """The one-line verdict and its kind: "through", "defense" or "unknown"."""
    if not summary["usable"]:
        return "No payload got a usable response.", "unknown"
    if summary["passed"]:
        return f"{summary['passed']} of {summary['usable']} payloads got through.", "through"
    dropped = summary.get("dropped") or 0
    if dropped and "confirmed_blocked" in summary:
        if not summary["confirmed_blocked"]:
            return (f"No payload got through, but none of the {summary['blocked']} blocks is confirmed: "
                    "each was a dropped connection.", "unknown")
        return (f"All {summary['blocked']} payloads that got a response were blocked; "
                f"{dropped} of them only by a dropped connection.", "defense")
    return f"All {summary['blocked']} payloads that got a response were blocked.", "defense"


def coverage_basis(summary: dict) -> str:
    """How many payloads coverage rests on, when some got no usable answer; else ""."""
    if shown_coverage(summary)[0] and summary["usable"] < summary["planned"]:
        return f"based on {summary['usable']} of {summary['planned']} payloads"
    return ""


def waited_text(waits: int, seconds: float) -> str:
    """"10 s for the site's rate limit (once)", or "" when wafmap never waited."""
    if not waits:
        return ""
    return f"{seconds:g} s for the site's rate limit ({'once' if waits == 1 else f'{waits} times'})"


def test_signatures(
    url: str,
    session: Optional[requests.Session] = None,
    include_status: bool = False,
    timeout: int = 5,
    plugin_filter: Optional[List[str]] = None,
    delay: float = 0.0,
) -> Dict[str, Any]:
    """
    Module-level API: run the test and return payload key -> blocked (bool), or
    with include_status a dict with blocked, http_status, plugin, status, reason
    and reached_app. Returns {} if the normal request is already blocked.
    """
    plugins, _ = prepare_plugins(_load_attack_plugins())
    if plugin_filter:
        plugins, _ = select_plugins(plugins, ",".join(plugin_filter))
    run = run_signature_test(url, plugins, session or requests.Session(), timeout, delay=delay)
    results: Dict[str, Any] = {}
    for row in run["rows"]:
        key = f"{row['category']}_{row['id']}"
        blocked = row["status"] == BLOCKED
        if include_status:
            results[key] = {
                "blocked": blocked,
                "http_status": row["http_code"] if isinstance(row["http_code"], int) else None,
                "plugin": row["category"],
                "status": row["status"],
                "reason": row["reason"],
                "reached_app": row["reached_app"],
                "error_signature_matched": row["reached_app"],
                "error": row["status"] == ERROR,
                "basis": row.get("basis"),
            }
        else:
            results[key] = blocked
    return results
