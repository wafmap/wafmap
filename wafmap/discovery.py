# wafmap/discovery.py

import html
import ipaddress
import json
import re
import socket
import time
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

import requests
import urllib3

from wafmap import body_limit, plugin_schema, scope
from wafmap.request_options import shown_address

# What sending a request can raise: requests' own errors, and the ValueErrors the URL parser and the
# HTTP client raise for an address they can't read. A redirect's Location is the site's own text, so
# the site decides whether these happen.
REQUEST_ERRORS = (requests.RequestException, urllib3.exceptions.HTTPError, ValueError)

MAX_BODY_BYTES = 64 * 1024

STRONG = "strong"
WEAK = "weak"
CONFIRMED = "confirmed"
POSSIBLE = "possible"

# Vendor roles, from each plugin's `type`.
CDN, WAF, BOT, OTHER = "cdn", "waf", "bot", "other"
TYPES = (CDN, WAF, BOT, OTHER)

# Outcomes of the WAF check (see assess_waf).
BLOCKED = "blocked"
NOT_BLOCKED = "not_blocked"
INCONCLUSIVE = "inconclusive"
NOT_RUN = "not_run"

# Sent once, only with probe=True: strings any WAF ruleset should flag.
PROBE_PARAMS = {
    "wafmap_xss": "<script>alert(1)</script>",
    "wafmap_sqli": "1' OR '1'='1' -- ",
    "wafmap_lfi": "../../../../etc/passwd",
}
# Statuses that mean "blocked" when no vendor block page is recognised.
# 400 is left out: applications often return it for bad input themselves.
GENERIC_BLOCK_STATUSES = {403, 406, 501}
# Statuses that mean the normal request itself was refused by something in front of, or in,
# the application: a WAF or bot protection wafmap can't name from the response alone.
REFUSED_STATUSES = GENERIC_BLOCK_STATUSES | {401, 429, 451}
# The test request got one of these without a known block page: a gateway or the site failing, or
# a WAF that blocks this way. It can't be told which, so the verdict is inconclusive.
UNAVAILABLE_STATUSES = {502, 503, 504}

HeaderSets = Union[Mapping[str, str], Sequence[Mapping[str, str]]]


@dataclass
class FetchResult:
    """Everything one GET (including its redirect chain) tells us."""

    url: str
    status_code: int
    headers: Mapping[str, str]
    # Headers of every response, final response first, then redirects newest-first.
    header_chain: List[Mapping[str, str]] = field(default_factory=list)
    # Set-Cookie names seen anywhere in the chain.
    cookies: List[str] = field(default_factory=list)
    redirects: List[str] = field(default_factory=list)
    # URL of each response in header_chain (same order).
    chain_urls: List[str] = field(default_factory=list)
    # Cookie name -> host of the response that first set it.
    cookie_hosts: Dict[str, str] = field(default_factory=dict)
    # First MAX_BODY_BYTES of the final body (for block-page fingerprints).
    body: str = ""


@dataclass
class DnsResult:
    """What the system resolver says about the target host(s)."""

    cnames: List[str] = field(default_factory=list)
    addresses: List[str] = field(default_factory=list)
    # host -> {"cnames": [...], "addresses": [...]} for every host looked up.
    by_host: Dict[str, dict] = field(default_factory=dict)
    # host -> why the lookup failed (after one retry).
    failed: Dict[str, str] = field(default_factory=dict)


@dataclass
class Discovery:
    """Combined result of one discovery run."""

    target: str
    http: Optional[FetchResult]
    dns: DnsResult
    evidence: Dict[str, dict]
    error: Optional[str] = None
    # The underlying exception text, for --debug.
    error_detail: Optional[str] = None
    waf: dict = field(default_factory=lambda: _verdict(NOT_RUN, "not tested"))


def _load_detection_plugins() -> List[dict]:
    # Lazy import avoids hard dependency on PyYAML at module import time.
    from wafmap.plugins import load_detection_plugins

    return load_detection_plugins() or []


def _normalize_pattern(pattern: dict) -> Tuple[str, Optional[str]]:
    """
    Normalize pattern schema:
    - Preferred: {"header": "server", "contains": "cloudflare"}
    - Legacy: {"header": "server: cloudflare"}
    """
    header = str(pattern.get("header", "")).strip().lower()
    contains = pattern.get("contains")

    if contains is None and "regex" not in pattern and ":" in header:
        maybe_key, maybe_contains = header.split(":", 1)
        if maybe_key.strip() and maybe_contains.strip():
            header = maybe_key.strip()
            contains = maybe_contains.strip()

    if contains is None:
        return header, None
    return header, str(contains).strip().lower()


def _weight(pattern: Union[dict, str]) -> str:
    if isinstance(pattern, dict) and str(pattern.get("weight", "")).lower() == WEAK:
        return WEAK
    return STRONG


def _iter_header_matches(
    lower_headers: Mapping[str, Tuple[str, str]], header_pattern: str
) -> Iterable[Tuple[str, str]]:
    """Yield (original_name, value) for headers matching the name pattern."""
    if not header_pattern:
        return []

    # Support explicit wildcard and common prefix pattern style (e.g. x-amzn-waf-).
    if header_pattern.endswith("*") or header_pattern.endswith("-"):
        prefix = header_pattern.rstrip("*")
        return [v for k, v in lower_headers.items() if k.startswith(prefix)]

    if header_pattern in lower_headers:
        return [lower_headers[header_pattern]]
    return []


def _value_matches(value: str, contains: Optional[str], regex: Optional[str]) -> bool:
    if contains is not None and (not isinstance(contains, str) or contains not in value.lower()):
        return False
    if regex is not None:
        if not isinstance(regex, str):  # a plugin value that isn't text matches nothing
            return False
        try:
            return re.search(regex, value[:plugin_schema.MAX_REGEX_HEADER], re.IGNORECASE) is not None
        except re.error:
            return False
    return True


def _match_header(
    pattern: dict, header_chain: List[Mapping[str, Tuple[str, str]]]
) -> Optional[dict]:
    header_pattern, contains = _normalize_pattern(pattern)
    regex = pattern.get("regex")
    for lower_headers in header_chain:
        for name, value in _iter_header_matches(lower_headers, header_pattern):
            if _value_matches(value, contains, regex):
                return {
                    "source": "header",
                    "header": name,
                    "value": value,
                    "pattern": str(pattern.get("header", "")),
                    "weight": _weight(pattern),
                }
    return None


def _match_cookie(pattern: Union[dict, str], cookies: Mapping[str, str]) -> Optional[dict]:
    raw = pattern.get("name", "") if isinstance(pattern, dict) else pattern
    wanted = str(raw).strip().lower()
    if not wanted:
        return None
    if wanted.endswith("*"):
        hits = [c for low, c in cookies.items() if low.startswith(wanted[:-1])]
    else:
        hits = [cookies[wanted]] if wanted in cookies else []
    if not hits:
        return None
    return {
        "source": "cookie",
        "header": "Set-Cookie",
        "value": hits[0],
        "pattern": str(raw),
        "weight": _weight(pattern),
    }


def _match_cname(pattern: Union[dict, str], cnames: Sequence[str]) -> Optional[dict]:
    raw = pattern.get("suffix", "") if isinstance(pattern, dict) else pattern
    suffix = str(raw).strip().lower().strip(".")
    if not suffix:
        return None
    for name in cnames:
        if name == suffix or name.endswith("." + suffix):
            return {
                "source": "dns",
                "header": "CNAME",
                "value": name,
                "pattern": str(raw),
                "weight": _weight(pattern),
            }
    return None


@lru_cache(maxsize=256)
def _networks(cidrs: Tuple[str, ...]) -> Tuple:
    """A plugin's ip_ranges, parsed once. Entries that aren't networks are ignored (the loader
    already refuses plugins with bad ranges)."""
    nets = []
    for cidr in cidrs:
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def plugin_networks(plugin: dict) -> Tuple:
    ranges = plugin.get("ip_ranges")
    if not isinstance(ranges, list):
        return ()
    return _networks(tuple(str(r) for r in ranges))


def _match_ip(networks: Sequence, addresses: Sequence) -> Optional[dict]:
    for address in addresses:
        for net in networks:
            if address.version == net.version and address in net:
                return {
                    "source": "ip",
                    "header": "IP",
                    "value": str(address),
                    "pattern": str(net),
                    "weight": STRONG,
                }
    return None


def detect_waf_with_evidence(
    headers: HeaderSets,
    cookies: Iterable[str] = (),
    cnames: Iterable[str] = (),
    addresses: Iterable[str] = (),
) -> Dict[str, dict]:
    """
    Match detection plugins against HTTP and DNS evidence.

    `headers` is one header mapping or a list of them (e.g. a redirect chain).
    `cnames` and `addresses` come from resolve(); addresses are checked
    against each plugin's ip_ranges (the vendor's published edge networks).
    Every matching signal is kept. A vendor is "confirmed" when at least one
    strong signal matched, or two different weak signals did; otherwise it is
    only "possible".

    Returns:
        {
          "Vendor Name": {
            "header": "Server", "value": "cloudflare", "pattern": "server",
            "confidence": "confirmed",
            "evidence": [{"source": "header", "header": ..., "value": ...,
                          "pattern": ..., "weight": "strong"}, ...],
          }
        }
    The top-level header/value/pattern describe the strongest piece of evidence.
    """
    header_sets = [headers] if isinstance(headers, Mapping) else list(headers)
    chain = [{str(k).lower(): (str(k), str(v)) for k, v in h.items()} for h in header_sets]
    cookie_names = {str(c).lower(): str(c) for c in cookies}
    cname_list = [str(c).lower().rstrip(".") for c in cnames]
    ips = []
    for address in addresses:
        try:
            ips.append(ipaddress.ip_address(str(address)))
        except ValueError:
            continue
    results: Dict[str, dict] = {}

    for plugin in _load_detection_plugins():
        if not plugin or not plugin.get("name"):
            continue

        evidence = []
        for pattern in plugin.get("patterns") or []:
            hit = _match_header(pattern, chain)
            if hit:
                evidence.append(hit)
        for pattern in plugin.get("cookies") or []:
            hit = _match_cookie(pattern, cookie_names)
            if hit:
                evidence.append(hit)
        for pattern in plugin.get("cname") or []:
            hit = _match_cname(pattern, cname_list)
            if hit:
                evidence.append(hit)
                break
        hit = _match_ip(plugin_networks(plugin), ips) if ips else None
        if hit:
            evidence.append(hit)
        if not evidence:
            continue

        strong = [e for e in evidence if e["weight"] == STRONG]
        # One header is one signal, whatever it says: X-Cache reading HIT on one redirect hop and
        # MISS on the next is still only X-Cache. Cookies, CNAMEs and addresses count by value.
        distinct = {(e["source"], e["header"].lower(), None if e["source"] == "header" else e["value"])
                    for e in evidence}
        confidence = CONFIRMED if strong or len(distinct) >= 2 else POSSIBLE
        best = (strong or evidence)[0]
        vendor_type = str(plugin.get("type", OTHER)).lower()
        vendor_type = vendor_type if vendor_type in TYPES else OTHER
        results[plugin["name"]] = {
            "type": vendor_type,
            "header": best["header"],
            "value": best["value"],
            "pattern": best["pattern"],
            "confidence": confidence,
            "evidence": evidence,
        }
        if plugin.get("_source") in ("community", "local"):
            results[plugin["name"]]["source"] = plugin["_source"]  # not maintained by wafmap: say so
        if plugin.get("edge") is True and vendor_type != CDN:
            # A cloud WAF that is also the site's edge network (it proxies and caches).
            results[plugin["name"]]["edge"] = True

    return dict(sorted(results.items()))


def attach_hosts(evidence: Dict[str, dict], http: Optional[FetchResult], dns: DnsResult,
                 final_host: str) -> None:
    """
    Record on each evidence item the host it was seen on, and on each vendor
    its hosts and whether it was only seen on redirect hops (not the final host).
    """
    header_hosts = []
    if http:
        urls = http.chain_urls or [http.url] * len(http.header_chain)
        header_hosts = list(zip([_host(u) for u in urls], http.header_chain))
    for info in evidence.values():
        hosts = []
        for item in info.get("evidence", []):
            host = _evidence_host(item, header_hosts, http, dns, final_host)
            if host:
                item["host"] = host
                if host not in hosts:
                    hosts.append(host)
        info["hosts"] = hosts
        info["redirect_only"] = bool(hosts) and final_host not in hosts


def vendor_label(name: str, info: Optional[Mapping]) -> str:
    """Vendor name, noting when it was only seen on a redirect hop."""
    if info and info.get("redirect_only") and info.get("hosts"):
        return f"{name} (only on redirect from {', '.join(info['hosts'])})"
    return name


def dns_failure_note(dns: DnsResult) -> Optional[str]:
    """One sentence about failed DNS lookups, or None."""
    if not dns.failed:
        return None
    hosts = ", ".join(f"{h} ({why})" for h, why in dns.failed.items())
    return (f"DNS lookup failed for {hosts}. Vendors that only show in DNS or IP evidence "
            "(Akamai often does) may be missing; run again to retry.")


def dns_summary(dns: DnsResult) -> dict:
    return {"cnames": dns.cnames, "addresses": dns.addresses, "by_host": dns.by_host, "failed": dns.failed}


def _evidence_host(item: dict, header_hosts, http: Optional[FetchResult], dns: DnsResult,
                   final_host: str = "") -> Optional[str]:
    source, value = item.get("source"), item.get("value")
    if source == "header":
        wanted = str(item.get("header", "")).lower()
        for host, headers in header_hosts:
            if any(str(k).lower() == wanted and str(v) == value for k, v in headers.items()):
                return host
    elif source == "cookie" and http:
        return http.cookie_hosts.get(value)
    elif source in ("dns", "ip"):
        key = "cnames" if source == "dns" else "addresses"
        hosts = [host for host, answer in dns.by_host.items() if value in answer.get(key, [])]
        # Several hosts can share an address or a CNAME: the final host counts when it is one of them.
        return final_host if final_host in hosts else (hosts[0] if hosts else None)
    return None


def split_by_confidence(evidence: Mapping[str, dict]) -> Tuple[List[str], List[str]]:
    """Return (confirmed, possible) vendor names, each sorted."""
    confirmed = sorted(n for n, e in evidence.items() if e.get("confidence", CONFIRMED) == CONFIRMED)
    possible = sorted(n for n, e in evidence.items() if e.get("confidence") == POSSIBLE)
    return confirmed, possible


def detect_waf(headers: HeaderSets, cookies: Iterable[str] = ()) -> List[str]:
    """Returns a sorted list of confirmed WAF/CDN vendor names."""
    return split_by_confidence(detect_waf_with_evidence(headers, cookies))[0]


def _set_cookie_names(response: requests.Response) -> List[str]:
    """Cookie names from raw Set-Cookie headers (not filtered by cookie policy)."""
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    values = raw_headers.getlist("Set-Cookie") if hasattr(raw_headers, "getlist") else []
    names = [v.split("=", 1)[0].strip() for v in values if "=" in v]
    if not names:
        names = [c.name for c in getattr(response, "cookies", None) or []]
    return names


def _read_capped_body(response: requests.Response, timeout=None) -> str:
    """The start of the body: at most MAX_BODY_BYTES, and what arrived within the request's
    timeout, so a site that sends its page a byte at a time doesn't hold the run."""
    chunks, size = [], 0
    seconds = body_limit.body_seconds(timeout)
    deadline = time.monotonic() + seconds if seconds else None
    pieces = body_limit.arriving(response, 8192)
    try:
        for chunk in pieces:
            chunks.append(chunk)
            size += len(chunk)
            if size >= MAX_BODY_BYTES or (deadline is not None and time.monotonic() >= deadline):
                break
    except requests.RequestException:
        pass  # Headers are still usable even if the body is broken.
    finally:
        pieces.close()
    data = b"".join(chunks)[:MAX_BODY_BYTES]
    try:
        text = data.decode(response.encoding or "utf-8", errors="replace")
    except (LookupError, ValueError):  # a character set that doesn't exist, or isn't a text encoding
        text = data.decode("utf-8", errors="replace")
    return body_limit.clean_text(text)


def fetch(
    url: str,
    session: Optional[requests.Session] = None,
    timeout: int = 5,
    params: Optional[Mapping[str, str]] = None,
) -> FetchResult:
    """
    Fetch the target with a single GET, following redirects.

    Keeps headers and cookies from every hop, since a CDN may only front the
    first hop, and reads at most MAX_BODY_BYTES of the final body and of each
    redirect's own body.
    """
    session = session or requests.Session()
    with body_limit.bounded_bodies(session, MAX_BODY_BYTES):
        response = session.get(url, params=params, allow_redirects=True, timeout=timeout, stream=True)
    try:
        body = _read_capped_body(response, timeout)
    finally:
        response.close()

    responses = [response] + list(reversed(response.history or []))
    cookies: List[str] = []
    cookie_hosts: Dict[str, str] = {}
    for r in responses:
        for name in _set_cookie_names(r):
            if name not in cookies:
                cookies.append(name)
                cookie_hosts[name] = _host(r.url or url)

    return FetchResult(
        url=response.url or url,
        status_code=response.status_code,
        headers=response.headers,
        header_chain=[r.headers for r in responses],
        cookies=cookies,
        redirects=[r.url for r in (response.history or [])],
        body=body,
        chain_urls=[r.url or url for r in responses],
        cookie_hosts=cookie_hosts,
    )


def _host(url: str) -> str:
    return scope.host(url).rstrip(".")


def sendable(url: str) -> bool:
    """Can the HTTP client send to this URL's host? Not when the URL can't be parsed, or a label of
    the host name is empty or longer than 63 characters."""
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return False
    return bool(host) and all(0 < len(label) <= 63 for label in host.rstrip(".").split("."))


def _preparable(url: str) -> bool:
    """Does the HTTP client take this address as an http(s) request? It refuses, before sending,
    one with a port out of range or a scheme it has no connection for."""
    if not url or not sendable(url):
        return False
    # A host name with a space or another character no host has: newer versions of the HTTP client
    # refuse it when the request is prepared, older ones only when it is sent.
    if re.search(r'[\x00-\x20\x7f<>"\\^`{|}]', urlparse(url).hostname or ""):
        return False
    try:
        prepared = requests.Request("GET", url).prepare()
    except (requests.RequestException, ValueError):
        return False
    return str(prepared.url).lower().startswith(("http://", "https://"))


def _lower_headers(headers: Mapping[str, str]) -> Dict[str, Tuple[str, str]]:
    return {str(k).lower(): (str(k), str(v)) for k, v in headers.items()}


def _block_page_reason(block: dict, result: FetchResult) -> Optional[str]:
    """Why `result` looks like this vendor's block/challenge page, or None."""
    statuses = {int(s) for s in block.get("status") or []}
    if statuses and result.status_code not in statuses:
        return None
    chain = [_lower_headers(result.headers)]
    for pattern in block.get("headers") or []:
        hit = _match_header(pattern, chain)
        if hit:
            return f"HTTP {result.status_code}, {hit['header']}: {hit['value']}"
    # Some vendors write block pages with HTML character references (Akamai: "errors&#46;edgesuite").
    body = html.unescape(result.body)
    lowered = body.lower()
    for text in block.get("body") or []:
        if str(text).lower() in lowered:
            return f'HTTP {result.status_code}, page contains "{text}"'
    # For IDs and texts with a vendor-specific shape (Akamai's "Reference #18.1234abcd.1700000000.5678ef").
    for pattern in block.get("body_regex") or []:
        try:
            match = re.search(str(pattern), body[:plugin_schema.MAX_REGEX_BODY], re.IGNORECASE)
        except re.error:
            continue
        if match:
            return f'HTTP {result.status_code}, page contains "{match.group(0)}"'
    return None


def block_page_matcher() -> Callable[[FetchResult], Optional[Tuple[str, str]]]:
    """
    A match_block_page that loads the plugins once: use it when checking many
    responses (signatures, rate-limit) instead of re-reading the YAML each time.
    """
    blocks = [(plugin["name"], plugin["block_page"]) for plugin in _load_detection_plugins()
              if plugin and plugin.get("name") and isinstance(plugin.get("block_page"), dict)]

    def match(result: FetchResult) -> Optional[Tuple[str, str]]:
        for name, block in blocks:
            reason = _block_page_reason(block, result)
            if reason:
                return name, reason
        return None

    return match


def match_block_page(result: FetchResult) -> Optional[Tuple[str, str]]:
    """Return (vendor, reason) if the response is a known block page."""
    return block_page_matcher()(result)


def _plugin_type(name: Optional[str]) -> Optional[str]:
    for plugin in _load_detection_plugins():
        if plugin and plugin.get("name") == name:
            vendor_type = str(plugin.get("type", OTHER)).lower()
            return vendor_type if vendor_type in TYPES else OTHER
    return None


TEST_BODY_TEXT_CHARS = 1500  # Readable text kept from the test response's body.
TEST_BODY_START_CHARS = 2000  # Raw start of the body, for IDs hidden in the markup.
_HIDDEN_MARKUP = re.compile(r"(?is)<(script|style)\b.*?</\1\s*>|<!--.*?-->")


def readable_text(markup: str, limit: int = TEST_BODY_TEXT_CHARS) -> str:
    """The visible text of an HTML page (or plain text), whitespace collapsed, cut at `limit`."""
    text = _HIDDEN_MARKUP.sub(" ", markup or "")
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit].rstrip() + "..."


def response_summary(result: "FetchResult") -> dict:
    """What a block page says about itself: status, headers and the start of its body."""
    return {
        "url": result.url,
        "status_code": result.status_code,
        "headers": dict(result.headers),
        "body_text": readable_text(result.body),
        "body_start": (result.body or "")[:TEST_BODY_START_CHARS],
        "body_chars": len(result.body or ""),
    }


# nginx's built-in error page (src/http/ngx_http_special_response.c): the status line in the title
# and heading, then a footer naming the server ("nginx", "nginx/1.25.3", "openresty") unless the
# build or configuration removes it.
_NGINX_ERROR_PAGE = re.compile(
    r"\A\s*<html>\r?\n<head><title>(\d{3}) ([^<]*)</title></head>\r?\n<body>\r?\n"
    r"<center><h1>\1 \2</h1></center>\r?\n(?:<hr><center>([^<]*)</center>)?")


def server_error_page(result: "FetchResult") -> Optional[dict]:
    """{"server": "nginx", "footer": ...} if the body is nginx's built-in error page, else None."""
    match = _NGINX_ERROR_PAGE.match(result.body or "")
    if not match or match.group(1) != str(result.status_code):
        return None
    return {"server": "nginx", "footer": (match.group(3) or "").strip() or None}


def _verdict(state: str, detail: str, vendor: Optional[str] = None,
             status_code: Optional[int] = None) -> dict:
    # probe_sent: whether the extra request with PROBE_PARAMS went out (reports count requests by it).
    return {"state": state, "vendor": vendor, "vendor_type": _plugin_type(vendor) if vendor else None,
            "detail": detail, "status_code": status_code, "probe_sent": False}


def _refused_verdict(baseline: "FetchResult", probe: bool) -> dict:
    """The normal request got a refusing status that no known block page explains."""
    code = baseline.status_code
    page = server_error_page(baseline)
    if page:
        detail = (f"normal request was refused with HTTP {code}. The page is nginx's built-in error page, so "
                  "nginx answered: a filtering module running in it (such as ModSecurity or NAXSI), its own "
                  "rules, or a server behind it whose error it replaced. The product can't be identified "
                  "from outside")
    elif code == 429:
        detail = (f"normal request was refused with HTTP {code}: the site is rate limiting this client, so "
                  "nothing can be told about a WAF")
    else:
        detail = (f"normal request was refused with HTTP {code} by a product wafmap can't identify. Something "
                  "in front of the site (a WAF or bot protection) or the site itself blocks this client, "
                  "its User-Agent or its network")
    if not probe:
        detail += ". No test request was sent"
    verdict = _verdict(INCONCLUSIVE, detail, status_code=code)
    if page:
        verdict["blocked_by_server"] = page["server"]
    # Kept so the unrecognised page can be read (discover -d, exports).
    verdict["response"] = response_summary(baseline)
    verdict["response_of"] = "normal"
    return verdict


def assess_waf(
    baseline: Optional[FetchResult],
    session: Optional[requests.Session] = None,
    timeout: int = 5,
    probe: bool = False,
) -> dict:
    """
    Decide whether a WAF is actively blocking, without guessing.

    Passive: a known block/challenge page on the normal request proves it. A
    refusing status (REFUSED_STATUSES) with no known page is reported as
    inconclusive, with the response kept, rather than as "nothing seen".
    With probe=True, one more GET carrying PROBE_PARAMS is compared with the
    normal request. It goes to the address the normal request ended at, so that
    must be the site that was named (scope.py): if the site redirected to another
    host, no test request is sent and the verdict says so. A detected CDN alone
    never counts as a WAF.
    """
    if baseline is None:
        return _verdict(INCONCLUSIVE if probe else NOT_RUN, "normal request failed")

    hit = match_block_page(baseline)
    if hit:
        return _verdict(BLOCKED, f"normal request was blocked or challenged ({hit[1]})",
                        hit[0], baseline.status_code)
    if baseline.status_code in REFUSED_STATUSES:
        return _refused_verdict(baseline, probe)
    if not probe:
        return _verdict(NOT_RUN, "not tested")

    named = baseline.redirects[0] if baseline.redirects else baseline.url
    other = scope.elsewhere(named, baseline.url)
    if other:
        note = scope.elsewhere_note(other, "the test request")
        return _verdict(INCONCLUSIVE, "no test request was sent: " + note[0].lower() + note[1:].rstrip("."))
    session = session or requests.Session()
    allowed = {h for h in scope.hosts([named, baseline.url, *baseline.redirects])
               if scope.same_site(scope.host(named), h)}
    try:
        with scope.redirects_within(session, allowed):  # the attack strings never follow a redirect elsewhere
            test = fetch(baseline.url, session=session, timeout=timeout, params=PROBE_PARAMS)
    except REQUEST_ERRORS as exc:
        verdict = _verdict(INCONCLUSIVE, f"test request failed ({type(exc).__name__}); "
                           "a WAF may have dropped it, but that is not confirmed")
        verdict["probe_sent"] = True
        return verdict

    hit = match_block_page(test)
    if hit:
        verdict = _verdict(BLOCKED, f"test request was blocked ({hit[1]})", hit[0], test.status_code)
    elif test.status_code == 429:
        # Rate limiting, not a WAF rule: the normal request just before it was fine.
        verdict = _verdict(INCONCLUSIVE, f"test request returned HTTP {test.status_code}, normal request "
                           f"HTTP {baseline.status_code}: the site rate-limited this client, so whether a WAF "
                           "would have blocked the attack strings can't be told", status_code=test.status_code)
    elif test.status_code in UNAVAILABLE_STATUSES:
        # Some WAFs answer a block this way, but so does a site that is failing: not proof either way.
        same = " too" if baseline.status_code == test.status_code else ""
        verdict = _verdict(INCONCLUSIVE, f"test request returned HTTP {test.status_code}, normal request "
                           f"HTTP {baseline.status_code}{same}: the site, or something in front of it, was unavailable "
                           "or overloaded, so whether a WAF blocked the attack strings can't be told. Try again later",
                           status_code=test.status_code)
    elif test.status_code in GENERIC_BLOCK_STATUSES:
        page = server_error_page(test)
        if page:
            footer = page["footer"]
            named = f" (its footer reads \"{footer}\")" if footer and footer.split("/")[0].lower() != "nginx" else ""
            verdict = _verdict(BLOCKED, f"test request returned HTTP {test.status_code}, normal request "
                               f"HTTP {baseline.status_code}. The block page is nginx's built-in error page{named}, "
                               "so nginx answered: a filtering module running in it (such as ModSecurity or NAXSI), "
                               "its own rules, or a server behind it whose error it replaced. The product can't be "
                               "identified from outside", status_code=test.status_code)
            verdict["blocked_by_server"] = page["server"]
        else:
            verdict = _verdict(BLOCKED, f"test request returned HTTP {test.status_code}, normal request "
                               f"HTTP {baseline.status_code}; vendor not identified", status_code=test.status_code)
    else:
        verdict = _verdict(NOT_BLOCKED, f"test request returned HTTP {test.status_code}",
                           status_code=test.status_code)
    verdict["probe_sent"] = True
    # Kept so a block page wafmap doesn't recognise can still be read (discover -d, exports).
    verdict["response"] = response_summary(test)
    verdict["response_of"] = "test"
    return verdict


def group_vendors(found: "Discovery") -> Dict[str, List[str]]:
    """
    Confirmed vendors by role. A vendor that blocked a request is listed as a
    WAF, unless it is a bot-protection product (then it stays under bot). A
    cloud WAF whose plugin sets `edge: true` is also listed under CDN.
    """
    groups: Dict[str, List[str]] = {t: [] for t in TYPES}
    confirmed, _ = split_by_confidence(found.evidence)
    for name in confirmed:
        vendor_type = found.evidence[name].get("type", OTHER)
        groups[vendor_type if vendor_type in groups else OTHER].append(name)
        if found.evidence[name].get("edge") and name not in groups[CDN]:
            groups[CDN].append(name)
    vendor = found.waf.get("vendor") if found.waf.get("state") == BLOCKED else None
    if vendor:
        target = BOT if found.waf.get("vendor_type") == BOT else WAF
        if vendor not in groups[target]:
            groups[target].append(vendor)
    return groups


def resolve(hosts: Iterable[str]) -> DnsResult:
    """
    Resolve hosts with the system resolver (standard library only).

    gethostbyname_ex returns the whole CNAME chain as aliases plus the
    canonical name, and the IPv4 addresses at the end of it.
    """
    queried = list(dict.fromkeys(h.lower().rstrip(".") for h in hosts if h))
    result = DnsResult()
    for host in queried:
        answer = _lookup(host)
        if isinstance(answer, str):
            result.failed[host] = answer
            continue
        canonical, aliases, ips = answer
        chain = []
        for name in list(aliases) + [canonical]:
            name = name.lower().rstrip(".")
            if name not in queried and name not in chain:
                chain.append(name)
        result.by_host[host] = {"cnames": chain, "addresses": list(dict.fromkeys(ips))}
        result.cnames.extend(c for c in chain if c not in result.cnames)
        result.addresses.extend(ip for ip in ips if ip not in result.addresses)
    return result


DNS_RETRY_DELAY = 0.5


def _lookup(host: str):
    """gethostbyname_ex answer, or a short reason if it failed twice (or the name does not exist)."""
    for attempt in (1, 2):
        try:
            return socket.gethostbyname_ex(host)
        except socket.gaierror as exc:
            if exc.errno == socket.EAI_NONAME:
                return "name not found"
            reason = exc.strerror or str(exc)
        except (OSError, UnicodeError) as exc:
            reason = str(exc) or type(exc).__name__
        if attempt == 1:
            time.sleep(DNS_RETRY_DELAY)
    return reason


_DNS_FAILURE_TEXT = ("NameResolutionError", "Failed to resolve", "Name or service not known",
                     "nodename nor servname", "getaddrinfo failed", "No address associated")


def describe_request_error(exc: BaseException, url: str = "", timeout: Optional[float] = None) -> str:
    """One plain sentence saying why a request failed, instead of the raw exception. When the
    request that failed is one the site redirected to, the sentence names that host and port, and
    says the site named redirects there."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname or url or "the target"
    except ValueError:  # an address urlparse refuses, such as http://[::1
        parsed, host = None, url
    named = host
    moved = False  # the request that failed went to another host than the one named
    failed = getattr(getattr(exc, "request", None), "url", None)
    if parsed is not None and isinstance(failed, str) and scope.host(failed):
        if scope.host(failed) != scope.host(url):
            host, moved = scope.host(failed), True
        try:
            parsed = urlparse(failed)  # its port and scheme are the ones the failure is about
        except ValueError:
            pass
    try:
        port = parsed.port or (80 if parsed.scheme == "http" else 443)
    except (AttributeError, ValueError):
        port = None
    within = f" within {timeout:g} s" if timeout else ""
    text = str(exc)

    def say(what: str, hint: str = "", own_hint: str = "") -> str:
        """`<host> <what>.` about the site named, or about the host it redirected to. own_hint is
        advice about the address the user typed, so it is left out for a host they didn't type."""
        if moved:
            return f"{named} redirects to {host}, which {what}." + (f" {hint}" if hint else "")
        return f"{host} {what}." + "".join(f" {extra}" for extra in (hint, own_hint) if extra)
    if isinstance(exc, (requests.exceptions.InvalidURL, requests.exceptions.MissingSchema,
                        requests.exceptions.InvalidSchema)):
        if _preparable(url):
            # The address named is one the HTTP client takes, so the one it redirects to is the problem.
            return f"{named} answered with a redirect wafmap can't follow: the address it gives isn't valid."
        return f"{shown_address(url) or 'The target'} is not a valid URL or hostname."
    if not isinstance(exc, requests.RequestException) and isinstance(exc, (ValueError, urllib3.exceptions.HTTPError)):
        # Raised by the URL parser or the HTTP client itself: the address named, or one the site
        # redirected to, can't be read.
        if not sendable(url):
            return f"{shown_address(url) or 'The target'} is not a valid URL or hostname."
        return f"{host} answered with a redirect wafmap can't follow: the address it gives isn't valid."
    if isinstance(exc, requests.exceptions.SSLError):
        if moved:
            return (f"{named} redirects to {host}, where the TLS handshake failed (certificate or protocol "
                    "problem).")
        return (f"The TLS handshake with {host} failed (certificate or protocol problem). "
                f"Try http://{host} if the site does not serve HTTPS.")
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return say(f"did not accept a connection{within}", "It may be down or dropping traffic.")
    if isinstance(exc, requests.exceptions.ReadTimeout):
        return say(f"accepted the connection but did not respond{within}")
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return f"{named} redirected too many times."
    if isinstance(exc, requests.exceptions.ProxyError):
        return "The proxy could not be reached or refused the request. Check that it is running and its address."
    if isinstance(exc, requests.ConnectionError):
        if any(marker in text for marker in _DNS_FAILURE_TEXT):
            return say("was not found in DNS", own_hint="Check the hostname for typos.")
        lowered = text.lower()
        if "refused" in lowered:
            where = f" on port {port}" if port else ""
            return say(f"refused the connection{where}")
        if "reset" in lowered or "aborted" in lowered or "remotedisconnected" in lowered:
            return say("closed the connection without responding", "A firewall may have dropped the request.")
        return say("could not be connected to") if moved else f"Could not connect to {host}."
    if moved:
        return f"{named} redirects to {host}, where the request failed ({type(exc).__name__})."
    return f"The request to {host} failed ({type(exc).__name__})."


def run_discovery(
    url: str, session: Optional[requests.Session] = None, timeout: int = 5, probe: bool = False
) -> Discovery:
    """
    One GET plus a DNS lookup of every host the request touched, and with
    probe=True one extra GET to check for active WAF blocking.

    An HTTP failure is recorded in `error` rather than raised, so DNS and IP
    evidence is still reported for targets that refuse or drop the request.
    """
    http, error, error_detail = None, None, None
    try:
        http = fetch(url, session=session, timeout=timeout)
    except REQUEST_ERRORS as exc:
        error = describe_request_error(exc, url, timeout)
        error_detail = str(exc)

    urls = [url] + ((http.redirects + [http.url]) if http else [])
    dns = resolve(scope.host(u) or None for u in urls)
    evidence = detect_waf_with_evidence(
        http.header_chain if http else [],
        http.cookies if http else (),
        cnames=dns.cnames,
        addresses=dns.addresses,
    )
    attach_hosts(evidence, http, dns, _host(http.url if http else url))
    waf = assess_waf(http, session=session, timeout=timeout, probe=probe)
    return Discovery(target=url, http=http, dns=dns, evidence=evidence, error=error,
                     error_detail=error_detail, waf=waf)


def detect_vendors(
    url: str, session: Optional[requests.Session] = None, timeout: int = 5
) -> List[str]:
    """Run discovery and return confirmed vendor names."""
    return split_by_confidence(run_discovery(url, session=session, timeout=timeout).evidence)[0]
