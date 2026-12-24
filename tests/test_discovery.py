import pytest
import ipaddress
import re
import socket
from pathlib import Path

import requests

from wafmap import discovery
from wafmap.discovery import (
    MAX_BODY_BYTES,
    PROBE_PARAMS,
    DnsResult,
    Discovery,
    FetchResult,
    assess_waf,
    group_vendors,
    match_block_page,
    detect_waf,
    detect_waf_with_evidence,
    fetch,
    resolve,
    run_discovery,
    split_by_confidence,
)
from wafmap.plugins import load_detection_plugins
from wafmap.report import generate_html_report


def test_detect_waf_matches_contains_and_legacy_inline_value(monkeypatch):
    plugins = [
        {"name": "CloudflareA", "patterns": [{"header": "server", "contains": "cloudflare"}]},
        {"name": "CloudflareB", "patterns": [{"header": "server: cloudflare"}]},
    ]
    monkeypatch.setattr("wafmap.discovery._load_detection_plugins", lambda: plugins)

    vendors = detect_waf({"Server": "cloudflare"})
    assert vendors == ["CloudflareA", "CloudflareB"]


def test_detect_waf_matches_prefix_headers(monkeypatch):
    plugins = [{"name": "AWS WAF", "patterns": [{"header": "x-amzn-waf-"}]}]
    monkeypatch.setattr("wafmap.discovery._load_detection_plugins", lambda: plugins)

    vendors = detect_waf({"X-Amzn-Waf-Action": "BLOCK"})
    assert vendors == ["AWS WAF"]


def test_detect_waf_with_evidence_uses_original_header_name(monkeypatch):
    plugins = [{"name": "Cloudflare", "patterns": [{"header": "cf-ray"}]}]
    monkeypatch.setattr("wafmap.discovery._load_detection_plugins", lambda: plugins)

    evidence = detect_waf_with_evidence({"CF-Ray": "123"})
    assert evidence["Cloudflare"]["header"] == "CF-Ray"
    assert evidence["Cloudflare"]["value"] == "123"


def test_detect_waf_matches_server_timing_akamai_signal(monkeypatch):
    plugins = [
        {
            "name": "Akamai",
            "patterns": [{"header": "server-timing", "contains": "ak_"}],
        }
    ]
    monkeypatch.setattr("wafmap.discovery._load_detection_plugins", lambda: plugins)

    evidence = detect_waf_with_evidence(
        {"Server-Timing": 'ak_p; desc="foo";dur=1, cache;desc="hit"'}
    )

    assert "Akamai" in evidence
    assert evidence["Akamai"]["header"] == "Server-Timing"


def _use_plugins(monkeypatch, plugins):
    monkeypatch.setattr("wafmap.discovery._load_detection_plugins", lambda: plugins)


def test_all_evidence_is_kept_and_strongest_is_reported(monkeypatch):
    _use_plugins(monkeypatch, [{
        "name": "Fastly",
        "patterns": [
            {"header": "x-served-by", "weight": "weak"},
            {"header": "x-fastly-request-id"},
        ],
    }])

    result = detect_waf_with_evidence({"X-Served-By": "cache-lhr1-LHR", "X-Fastly-Request-Id": "abc"})

    assert result["Fastly"]["confidence"] == "confirmed"
    assert result["Fastly"]["header"] == "X-Fastly-Request-Id"
    assert [e["header"] for e in result["Fastly"]["evidence"]] == ["X-Served-By", "X-Fastly-Request-Id"]


def test_single_weak_signal_is_only_possible(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "Varnish", "patterns": [{"header": "x-varnish", "weight": "weak"}]}])

    evidence = detect_waf_with_evidence({"X-Varnish": "123"})

    assert evidence["Varnish"]["confidence"] == "possible"
    assert split_by_confidence(evidence) == ([], ["Varnish"])
    assert detect_waf({"X-Varnish": "123"}) == []


def test_two_distinct_weak_signals_confirm(monkeypatch):
    _use_plugins(monkeypatch, [{
        "name": "Fastly",
        "patterns": [
            {"header": "x-served-by", "weight": "weak"},
            {"header": "x-timer", "weight": "weak"},
        ],
    }])

    assert detect_waf({"X-Served-By": "cache-x", "X-Timer": "S1"}) == ["Fastly"]


def test_regex_pattern_must_match_value(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "BunnyCDN", "patterns": [{"header": "server", "regex": "^bunnycdn"}]}])

    assert detect_waf({"Server": "BunnyCDN-DE1-1234"}) == ["BunnyCDN"]
    assert detect_waf({"Server": "nginx (not bunnycdn)"}) == []


def test_invalid_regex_does_not_crash(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "Broken", "patterns": [{"header": "server", "regex": "("}]}])

    assert detect_waf({"Server": "anything"}) == []


def test_cookie_exact_and_prefix_matching(monkeypatch):
    _use_plugins(monkeypatch, [
        {"name": "Cloudflare", "cookies": ["__cf_bm"]},
        {"name": "Imperva", "cookies": ["incap_ses_*"]},
        {"name": "F5 BIG-IP", "cookies": [{"name": "BIGipServer*", "weight": "weak"}]},
    ])

    evidence = detect_waf_with_evidence({}, cookies=["__CF_BM", "incap_ses_123_456", "BIGipServerpool"])

    assert evidence["Cloudflare"]["value"] == "__CF_BM"
    assert evidence["Imperva"]["header"] == "Set-Cookie"
    assert evidence["Imperva"]["value"] == "incap_ses_123_456"
    assert evidence["F5 BIG-IP"]["confidence"] == "possible"


def test_headers_from_redirect_hops_are_matched(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "Cloudflare", "patterns": [{"header": "cf-ray"}]}])

    chain = [{"Server": "nginx"}, {"CF-Ray": "abc", "Location": "https://www.example.com/"}]

    assert detect_waf(chain) == ["Cloudflare"]


# --- Regression checks against the bundled plugins ---------------------------

def test_bundled_plugins_ignore_generic_cache_headers():
    headers = {"X-Cache": "HIT", "X-Cache-Status": "HIT", "X-Amzn-Trace-Id": "Root=1",
               "X-Dispatcher": "dispatcher1", "X-Vhost": "publish"}

    assert detect_waf_with_evidence(headers) == {}


def test_bundled_plugins_do_not_confirm_varnish_on_fastly():
    headers = {"Via": "1.1 varnish", "X-Varnish": "123", "X-Served-By": "cache-lhr7345-LHR",
               "X-Timer": "S1700000000.123456,VS0,VE12"}

    confirmed, possible = split_by_confidence(detect_waf_with_evidence(headers))

    assert confirmed == ["Fastly"]
    assert possible == ["Varnish"]


def test_bundled_plugins_detect_imperva_once_from_cookie():
    evidence = detect_waf_with_evidence({}, cookies=["visid_incap_123"])

    assert list(evidence) == ["Imperva"]


def test_bundled_cloudfront_via_header_format():
    via = "1.1 0123456789abcdef.cloudfront.net (CloudFront)"

    assert detect_waf({"Via": via}) == ["AWS CloudFront"]


# --- fetch() ----------------------------------------------------------------

class _FakeRaw:
    def __init__(self, set_cookies):
        self._set_cookies = set_cookies

    def getlist(self, name):
        return list(self._set_cookies) if name.lower() == "set-cookie" else []


class _FakeResponse:
    def __init__(self, url, status_code, headers, set_cookies=(), body=b"", history=()):
        self.url = url
        self.status_code = status_code
        self.headers = headers
        self.raw = type("R", (), {"headers": _FakeRaw(set_cookies)})()
        self.cookies = []
        self.encoding = "utf-8"
        self.history = list(history)
        self._body = body
        self.closed = False

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def close(self):
        self.closed = True


class _FakeSession:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return self.response

    def head(self, url, **kwargs):  # pragma: no cover - must not be used
        raise AssertionError("fetch() should not send HEAD")


def test_fetch_uses_one_streamed_get_and_keeps_redirect_chain():
    hop = _FakeResponse("https://example.com/", 301, {"CF-Ray": "abc"}, set_cookies=["__cf_bm=x; Path=/"])
    final = _FakeResponse(
        "https://www.example.com/", 200, {"Server": "nginx"},
        set_cookies=["session=1; HttpOnly", "__cf_bm=y"],
        body=b"a" * (MAX_BODY_BYTES * 2),
        history=[hop],
    )
    session = _FakeSession(final)

    result = fetch("https://example.com", session=session)

    assert len(session.calls) == 1
    assert session.calls[0][2]["stream"] is True
    assert session.calls[0][2]["allow_redirects"] is True
    assert final.closed
    assert result.url == "https://www.example.com/"
    assert result.status_code == 200
    assert result.redirects == ["https://example.com/"]
    assert result.header_chain == [{"Server": "nginx"}, {"CF-Ray": "abc"}]
    assert result.cookies == ["session", "__cf_bm"]
    assert len(result.body) == MAX_BODY_BYTES


# --- DNS / IP ---------------------------------------------------------------

def _fake_dns(table):
    def lookup(host):
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, "not found")
        return table[host]
    return lookup


@pytest.fixture(autouse=True)
def _no_dns_retry_delay(monkeypatch):
    monkeypatch.setattr(discovery, "DNS_RETRY_DELAY", 0)


def test_resolve_returns_cname_chain_without_queried_hosts(monkeypatch):
    monkeypatch.setattr(discovery.socket, "gethostbyname_ex", _fake_dns({
        "www.example.com": ("e1.akamaiedge.net", ["www.example.com", "www.example.com.edgekey.net"], ["23.1.1.1"]),
        "example.com": ("example.com", [], ["23.1.1.1", "23.1.1.2"]),
    }))

    result = resolve(["www.example.com", "example.com", "missing.example", None, "www.example.com"])

    assert result.cnames == ["www.example.com.edgekey.net", "e1.akamaiedge.net"]
    assert result.addresses == ["23.1.1.1", "23.1.1.2"]


def test_cname_suffix_match_respects_label_boundary(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "AWS CloudFront", "cname": [".cloudfront.net"]}])

    hit = detect_waf_with_evidence({}, cnames=["d123.cloudfront.net."])
    assert hit["AWS CloudFront"]["header"] == "CNAME"
    assert hit["AWS CloudFront"]["value"] == "d123.cloudfront.net"
    assert detect_waf_with_evidence({}, cnames=["evilcloudfront.net"]) == {}


def test_ip_range_match_is_strong_evidence(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "Cloudflare", "ip_ranges": ["104.16.0.0/13"]}])

    evidence = detect_waf_with_evidence({}, addresses=["10.0.0.1", "not-an-ip", "104.16.124.96"])

    assert evidence["Cloudflare"]["confidence"] == "confirmed"
    assert evidence["Cloudflare"]["value"] == "104.16.124.96"
    assert evidence["Cloudflare"]["pattern"] == "104.16.0.0/13"


def test_run_discovery_keeps_dns_evidence_when_http_fails(monkeypatch):
    def failing_fetch(url, session=None, timeout=5):
        raise requests.ConnectTimeout("timed out")

    monkeypatch.setattr(discovery, "fetch", failing_fetch)
    monkeypatch.setattr(discovery.socket, "gethostbyname_ex", _fake_dns({
        "www.example.com": ("d1.cloudfront.net", ["www.example.com"], ["203.0.113.5"]),
    }))
    _use_plugins(monkeypatch, [{"name": "AWS CloudFront", "cname": ["cloudfront.net"]}])

    found = run_discovery("https://www.example.com")

    assert found.http is None
    assert found.error == "www.example.com did not accept a connection within 5 s. It may be down or dropping traffic."
    assert found.error_detail == "timed out"
    assert list(found.evidence) == ["AWS CloudFront"]


def test_describe_request_error_gives_plain_sentences():
    url = "https://www.example.com"
    dns = requests.ConnectionError(
        "HTTPSConnectionPool(host='www.example.com', port=443): Max retries exceeded with url: / "
        "(Caused by NameResolutionError(\"<urllib3.connection.HTTPSConnection object at 0x1>: "
        "Failed to resolve 'www.example.com' ([Errno 8] nodename nor servname provided, or not known)\"))")
    cases = [
        (dns, "www.example.com was not found in DNS. Check the hostname for typos."),
        (requests.ConnectionError("[Errno 61] Connection refused"),
         "www.example.com refused the connection on port 443."),
        (requests.ConnectionError("Connection reset by peer"),
         "www.example.com closed the connection without responding. A firewall may have dropped the request."),
        (requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED"),
         "The TLS handshake with www.example.com failed (certificate or protocol problem). "
         "Try http://www.example.com if the site does not serve HTTPS."),
        (requests.ReadTimeout("read timed out"),
         "www.example.com accepted the connection but did not respond within 5 s."),
        (requests.TooManyRedirects("30 redirects"), "www.example.com redirected too many times."),
        (requests.ConnectionError("something else"), "Could not connect to www.example.com."),
        (requests.RequestException("odd"), "The request to www.example.com failed (RequestException)."),
    ]
    for exc, message in cases:
        assert discovery.describe_request_error(exc, url, 5) == message
    assert discovery.describe_request_error(requests.exceptions.InvalidURL("bad"), "https://a b") == \
        "https://a b is not a valid URL or hostname."


def test_run_discovery_resolves_every_host_in_redirect_chain(monkeypatch):
    queried = []
    monkeypatch.setattr(discovery, "fetch", lambda url, session=None, timeout=5: FetchResult(
        url="https://www.example.com/home", status_code=200, headers={},
        redirects=["https://example.com/"],
    ))

    def lookup(host):
        queried.append(host)
        raise socket.gaierror(socket.EAI_NONAME, "nx")

    monkeypatch.setattr(discovery.socket, "gethostbyname_ex", lookup)
    _use_plugins(monkeypatch, [])

    found = run_discovery("https://example.com")

    assert found.error is None
    assert queried == ["example.com", "www.example.com"]


def test_bundled_ip_ranges_parse_and_are_public():
    with_ranges = [p for p in load_detection_plugins() if p.get("ip_ranges")]

    assert len(with_ranges) >= 9, "the vendors' IP ranges are missing from the plugins"
    for plugin in with_ranges:
        for cidr in plugin["ip_ranges"]:
            net = ipaddress.ip_network(cidr)
            assert net.version == 4 and net.is_global, (plugin["name"], cidr)


def test_bundled_data_detects_cloudflare_by_ip_and_cname():
    evidence = detect_waf_with_evidence(
        {}, cnames=["www.example.com.cdn.cloudflare.net"], addresses=["104.16.124.96"]
    )

    assert evidence["Cloudflare"]["confidence"] == "confirmed"
    assert {e["source"] for e in evidence["Cloudflare"]["evidence"]} == {"dns", "ip"}


# --- Block pages and WAF test -------------------------------------------------

def _page(status, body="", headers=None, url="https://www.example.com/"):
    return FetchResult(url=url, status_code=status, headers=headers or {}, body=body)


_BLOCK_PLUGINS = [
    {"name": "Cloudflare", "type": "cdn", "block_page": {
        "status": [403, 503], "headers": [{"header": "cf-mitigated"}], "body": ["Attention Required!"]}},
    {"name": "F5 BIG-IP ASM", "type": "waf", "block_page": {"body": ["The requested URL was rejected"]}},
]


def test_block_page_needs_listed_status(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    assert match_block_page(_page(200, "<title>Attention Required!</title>")) is None
    vendor, reason = match_block_page(_page(403, headers={"cf-mitigated": "challenge"}))
    assert vendor == "Cloudflare"
    assert "cf-mitigated: challenge" in reason


def test_block_page_without_status_matches_any_status(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    assert match_block_page(_page(200, "The requested URL was rejected. Please consult"))[0] == "F5 BIG-IP ASM"


class _ProbeSession:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.calls = response, error, []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error:
            raise self.error
        return self.response


def _probe_response(status, body=b"", headers=None):
    return _FakeResponse("https://www.example.com/?x", status, headers or {}, body=body)


def test_waf_not_tested_without_probe_flag(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession()

    verdict = assess_waf(_page(200), session=session, probe=False)

    assert verdict["state"] == "not_run"
    assert session.calls == []


def test_blocked_normal_request_proves_waf_without_probe(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    verdict = assess_waf(_page(403, headers={"CF-Mitigated": "challenge"}), probe=False)

    assert verdict["state"] == "blocked"
    assert verdict["vendor"] == "Cloudflare"


def test_probe_sends_one_request_and_identifies_vendor(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession(_probe_response(403, b"<title>Attention Required! | Cloudflare</title>"))

    verdict = assess_waf(_page(200), session=session, probe=True)

    assert len(session.calls) == 1
    assert session.calls[0][1]["params"] == PROBE_PARAMS
    assert verdict["state"] == "blocked"
    assert verdict["vendor"] == "Cloudflare"
    assert verdict["status_code"] == 403


def test_probe_generic_block_reports_unknown_vendor(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    verdict = assess_waf(_page(200), session=_ProbeSession(_probe_response(406)), probe=True)

    assert verdict["state"] == "blocked"
    assert verdict["vendor"] is None


def test_probe_not_blocked_is_not_reported_as_no_waf(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    verdict = assess_waf(_page(200), session=_ProbeSession(_probe_response(400)), probe=True)

    assert verdict["state"] == "not_blocked"
    assert verdict["detail"] == "test request returned HTTP 400"


def test_probe_inconclusive_when_normal_request_already_blocked(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession()

    verdict = assess_waf(_page(403), session=session, probe=True)

    assert verdict["state"] == "inconclusive"
    assert session.calls == []


def test_probe_inconclusive_when_test_request_fails(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    verdict = assess_waf(_page(200), session=_ProbeSession(error=requests.ConnectionError("reset")), probe=True)

    assert verdict["state"] == "inconclusive"
    assert "not confirmed" in verdict["detail"]


def test_group_vendors_separates_cdn_from_waf():
    found = Discovery(
        target="https://example.com", http=None, dns=DnsResult(),
        evidence={
            "Cloudflare": {"type": "cdn", "confidence": "confirmed"},
            "AWS WAF": {"type": "waf", "confidence": "confirmed"},
            "Varnish": {"type": "other", "confidence": "possible"},
        },
        waf={"state": "blocked", "vendor": "Cloudflare", "detail": "", "status_code": 403},
    )

    assert group_vendors(found) == {"cdn": ["Cloudflare"], "waf": ["AWS WAF", "Cloudflare"], "bot": [], "other": []}


def test_cloud_waf_that_is_the_edge_is_listed_under_cdn_too():
    found = Discovery(target="t", http=None, dns=DnsResult(), evidence={
        "Imperva": {"type": "waf", "edge": True, "confidence": "confirmed"},
        "AWS WAF": {"type": "waf", "confidence": "confirmed"},  # not an edge network
        "Amazon API Gateway": {"type": "other", "confidence": "confirmed"},
    })
    assert group_vendors(found) == {"cdn": ["Imperva"], "waf": ["AWS WAF", "Imperva"], "bot": [],
                                    "other": ["Amazon API Gateway"]}


def test_bundled_edge_flag_marks_imperva_and_sucuri():
    edge = {p["name"] for p in load_detection_plugins() if p.get("edge")}
    assert edge == {"Alibaba Cloud WAF", "Imperva", "Sucuri"}
    for plugin in load_detection_plugins():
        assert plugin.get("edge", False) in (True, False), plugin["name"]
    # The evidence carries it, so every view can place the vendor in both columns.
    evidence = detect_waf_with_evidence({"X-CDN": "Imperva"}, cookies=["visid_incap_2909577"])
    assert evidence["Imperva"]["edge"] is True
    assert "edge" not in detect_waf_with_evidence({"Server": "cloudflare"})["Cloudflare"]


def test_api_gateway_is_not_confirmed_by_headers_other_aws_services_send():
    # The 403 from a real site: Imperva in front of an API Gateway REST API.
    headers = {"x-amzn-RequestId": "f91479fa-8f10-4598-a752-69db940bd763",
               "x-amzn-ErrorType": "MissingAuthenticationTokenException"}
    assert "Amazon API Gateway" not in detect_waf_with_evidence(headers)
    headers["x-amz-apigw-id"] = "ITyGIHvsCfMFrTQ="
    assert detect_waf_with_evidence(headers)["Amazon API Gateway"]["confidence"] == "confirmed"


def test_cdn_alone_is_not_listed_as_waf():
    found = Discovery(target="t", http=None, dns=DnsResult(),
                      evidence={"Cloudflare": {"type": "cdn", "confidence": "confirmed"}})

    assert group_vendors(found)["waf"] == []


def test_every_bundled_plugin_has_a_valid_type():
    for plugin in load_detection_plugins():
        assert plugin.get("type") in discovery.TYPES, plugin.get("name")


def test_bundled_f5_asm_cookie_is_a_waf_but_ltm_cookie_is_not():
    evidence = detect_waf_with_evidence({}, cookies=["TS01866a89", "BIGipServerpool"])

    assert evidence["F5 BIG-IP ASM"]["type"] == "waf"
    assert evidence["F5 BIG-IP"]["type"] == "other"


def test_bundled_cloudflare_challenge_on_200_is_not_a_block():
    page = _page(200, '<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>')

    assert match_block_page(page) is None


def test_bundled_plugin_names_are_unique():
    names = [p["name"] for p in load_detection_plugins()]

    assert len(names) == len(set(names))


def test_bundled_new_vendors_detected_from_headers_and_cookies():
    cases = [
        ({"X-Azure-Ref": "20261212T000000Z-abc"}, [], "Azure Front Door", "cdn"),
        ({"Server": "Microsoft-Azure-Application-Gateway/v2"}, [], "Azure Application Gateway", "other"),
        ({"Server": "awselb/2.0"}, ["AWSALB"], "AWS Elastic Load Balancing", "other"),
        ({"X-Vercel-Id": "fra1::abc", "Server": "Vercel"}, [], "Vercel", "cdn"),
        ({"Fly-Request-Id": "01ABC", "Server": "Fly/abc (2026-01-01)"}, [], "Fly.io", "other"),
        ({"EO-LOG-UUID": "123", "EO-Cache-Status": "MISS"}, [], "Tencent EdgeOne", "cdn"),
        ({"X-Swift-CacheTime": "3600"}, [], "Alibaba Cloud CDN", "cdn"),
        ({"Server": "ddos-guard"}, [], "DDoS-Guard", "cdn"),
        ({"X-DataDome": "protected"}, ["datadome"], "DataDome", "bot"),
        ({}, ["_pxhd"], "HUMAN (PerimeterX)", "bot"),
        ({}, ["_abck", "bm_sz"], "Akamai Bot Manager", "bot"),
        ({"x-amz-apigw-id": "ITyGIHvsCfMFrTQ="}, [], "Amazon API Gateway", "other"),
        ({"apigw-requestid": "b5i0ig3WIAMEVOQ="}, [], "Amazon API Gateway", "other"),
    ]
    for headers, cookies, vendor, vendor_type in cases:
        evidence = detect_waf_with_evidence(headers, cookies=cookies)
        assert evidence.get(vendor, {}).get("confidence") == "confirmed", vendor
        assert evidence[vendor]["type"] == vendor_type, vendor


def test_bundled_akamai_bot_cookies_no_longer_claim_akamai_cdn():
    evidence = detect_waf_with_evidence({}, cookies=["_abck"])

    assert list(evidence) == ["Akamai Bot Manager"]


def test_bundled_new_cnames():
    for cname, vendor in [("x.azurefd.net", "Azure Front Door"), ("cname.vercel-dns.com", "Vercel"),
                          ("app-1.eu-west-1.elb.amazonaws.com", "AWS Elastic Load Balancing"),
                          ("app.fly.dev", "Fly.io")]:
        assert vendor in detect_waf_with_evidence({}, cnames=[cname]), cname


def test_bundled_new_block_pages():
    cases = [
        (_page(403, headers={"x-vercel-mitigated": "challenge"}), "Vercel"),
        (_page(403, "<title>Vercel Security Checkpoint</title>"), "Vercel"),
        (_page(403, "The request is blocked."), "Azure Front Door"),
        (_page(403, "<center>Microsoft-Azure-Application-Gateway/v2</center>"), "Azure Application Gateway"),
        (_page(403, "Generated by Wordfence at Sat, 12 Dec 2026"), "Wordfence"),
        (_page(403, '<script src="https://ct.captcha-delivery.com/c.js">'), "DataDome"),
        (_page(403, '<div id="px-captcha"></div>'), "HUMAN (PerimeterX)"),
    ]
    for page, vendor in cases:
        assert match_block_page(page)[0] == vendor, vendor
    # Same texts on a normal 200 page are not blocks.
    assert match_block_page(_page(200, "The request is blocked. Generated by Wordfence px-captcha")) is None


def test_bundled_sourced_vendor_fingerprints():
    cases = [
        ({"Server": "Protected by COMODO WAF"}, "Comodo WAF", "waf"),
        ({"Server": "NSFocus"}, "NSFOCUS WAF", "waf"),
        ({"X-SL-CompState": "1"}, "Radware", "waf"),
        ({"Server": "SonicWALL"}, "SonicWall", "other"),
        ({"X-QC-Pop": "eu-de-fra-01"}, "QUIC.cloud", "cdn"),
        ({"Server": "CDN77-Turbo", "X-77-Cache": "HIT"}, "CDN77", "cdn"),
        ({"Powered-By-ChinaCache": "HIT from CHN-SH"}, "ChinaCache", "cdn"),
        ({"BestCDN": "Cachefly"}, "CacheFly", "cdn"),
        ({"Server": "Apache/2.4 (Unix) mod_security/2.9"}, "ModSecurity", "waf"),
        ({"X-Zen-Fury": "abc"}, "Oracle WAF", "waf"),
    ]
    for headers, vendor, vendor_type in cases:
        evidence = detect_waf_with_evidence(headers)
        assert evidence.get(vendor, {}).get("confidence") == "confirmed", vendor
        assert evidence[vendor]["type"] == vendor_type, vendor

    assert match_block_page(_page(403, "SiteLock incident ID: 123"))[0] == "SiteLock"
    assert match_block_page(_page(403, "<title>Unauthorized Request Blocked</title>"))[0] == "Radware"
    assert match_block_page(_page(403, headers={"x-sucuri-block": "1"}))[0] == "Sucuri"
    assert "Barracuda WAF" in detect_waf_with_evidence({}, cookies=["BNES_session"])


def test_unsourced_vendor_headers_are_not_detected():
    headers = {"X-Radware-Waf": "1", "X-Sonicwall": "1", "X-Zscaler": "1", "X-A10": "1",
               "X-Apple-Server": "1", "X-Facebook-Cdn": "1", "X-Rackspace-Cdn-Status": "1",
               "X-Barracuda": "1", "X-Fortigate": "1", "X-Imperva-Waf": "1", "X-Modsec": "1",
               "X-Oracle-Waf": "1", "X-Keycdn-Cache-Status": "1", "X-Cdn77-Cache-Status": "1",
               "Cf-Worker-Request-Id": "1", "X-Goog-Cdn-Loop": "1", "X-Hw": "1"}

    assert detect_waf_with_evidence(headers) == {}


def test_bot_vendor_block_is_grouped_as_bot_not_waf(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "DataDome", "type": "bot",
                                "block_page": {"status": [403], "body": ["captcha-delivery.com"]}}])

    verdict = assess_waf(_page(403, "captcha-delivery.com"), probe=False)
    found = Discovery(target="t", http=None, dns=DnsResult(), evidence={}, waf=verdict)

    assert verdict["vendor_type"] == "bot"
    assert group_vendors(found)["bot"] == ["DataDome"]
    assert group_vendors(found)["waf"] == []


# --- report -----------------------------------------------------------------

def test_html_report_escapes_target_controlled_values(tmp_path):
    out = tmp_path / "r.html"
    payload = "<script>alert(1)</script>"
    generate_html_report({
        "command": "discover",
        "target": "https://example.com",
        "detected": ["Cloudflare"],
        "evidence": {"Cloudflare": {"header": "Server", "value": payload, "confidence": "confirmed"}},
        "debug": {"headers": {"X-Evil": payload}},
    }, str(out))

    html = out.read_text(encoding="utf-8")
    assert payload not in html
    assert "&lt;script&gt;" in html


# --- Block pages, hosts and DNS failures (audit fixes) -------------------------

def _block_result(status, body="", headers=None):
    return FetchResult(url="https://example.com/", status_code=status, headers=headers or {}, body=body)


def test_akamai_deny_pages_are_recognised():
    escaped = ('<H1>Access Denied</H1> Reference&#32;&#35;18&#46;8aa2 <P>https&#58;&#47;&#47;'
               'errors&#46;edgesuite&#46;net&#47;18&#46;8aa2</P>')
    assert discovery.match_block_page(_block_result(403, escaped))[0] == "Akamai"
    custom = _block_result(403, "<title>Technical Difficulties</title>", {"Server": "AkamaiGHost"})
    assert discovery.match_block_page(custom)[0] == "Akamai"
    # An origin 403 passed through Akamai keeps the origin's Server header.
    assert discovery.match_block_page(_block_result(403, "Forbidden", {"Server": "nginx"})) is None
    assert discovery.match_block_page(_block_result(200, "", {"Server": "AkamaiGHost"})) is None


def test_datadome_javascript_challenge_on_401_is_recognised():
    page = "<script>var dd={'rt':'c'}</script><script src='https://ct.captcha-delivery.com/c.js'></script>"
    assert discovery.match_block_page(_block_result(401, page))[0] == "DataDome"


def test_aws_waf_challenge_page_is_recognised():
    page = "<script>window.awsWafCookieDomainList = ['example.com']; AwsWafIntegration.saveReferrer();</script>"
    assert discovery.match_block_page(_block_result(202, page))[0] == "AWS WAF"
    assert discovery.match_block_page(_block_result(200, page)) is None


def test_evidence_records_host_and_flags_redirect_only_vendors(monkeypatch):
    monkeypatch.setattr(discovery, "fetch", lambda url, session=None, timeout=5: FetchResult(
        url="https://www.example.com/", status_code=200,
        headers={"Server": "AkamaiGHost"},
        header_chain=[{"Server": "AkamaiGHost"}, {"x-azure-ref": "abc", "Location": "https://www.example.com/"}],
        chain_urls=["https://www.example.com/", "https://example.com/"],
        redirects=["https://example.com/"],
        cookies=["__cf_bm"], cookie_hosts={"__cf_bm": "example.com"},
    ))
    monkeypatch.setattr(discovery.socket, "gethostbyname_ex", _fake_dns({
        "www.example.com": ("e1.akamaiedge.net", ["www.example.com"], ["192.0.2.1"]),
    }))

    found = run_discovery("https://example.com")
    ev = found.evidence

    assert ev["Akamai"]["redirect_only"] is False
    assert {i["host"] for i in ev["Akamai"]["evidence"]} == {"www.example.com"}
    assert ev["Azure Front Door"]["redirect_only"] is True
    assert ev["Azure Front Door"]["hosts"] == ["example.com"]
    assert ev["Cloudflare"]["evidence"][0]["host"] == "example.com"
    assert found.dns.failed == {"example.com": "name not found"}


def test_dns_lookup_is_retried_once_then_reported(monkeypatch):
    calls = []

    def flaky(host):
        calls.append(host)
        if len(calls) == 1:
            raise socket.gaierror(socket.EAI_AGAIN, "temporary failure")
        return ("e1.akamaiedge.net", [host], ["192.0.2.1"])

    monkeypatch.setattr(discovery.socket, "gethostbyname_ex", flaky)
    result = discovery.resolve(["www.example.com"])
    assert calls == ["www.example.com", "www.example.com"]
    assert result.cnames == ["e1.akamaiedge.net"] and not result.failed

    monkeypatch.setattr(discovery.socket, "gethostbyname_ex",
                        lambda host: (_ for _ in ()).throw(socket.gaierror(socket.EAI_AGAIN, "temporary failure")))
    assert discovery.resolve(["www.example.com"]).failed == {"www.example.com": "temporary failure"}


def test_google_cloud_load_balancer_is_detected():
    found = discovery.detect_waf_with_evidence({"Via": "1.1 google"})
    assert found["Google Cloud Load Balancing"]["confidence"] == "confirmed"
    assert discovery.detect_waf_with_evidence({"Via": "1.1 varnish"}).get("Google Cloud Load Balancing") is None


def test_cli_labels_redirect_only_vendors_and_warns_on_dns_failure(monkeypatch):
    from importlib import metadata
    from click.testing import CliRunner

    monkeypatch.setattr(metadata, "version", lambda name: "0.0.0")
    import wafmap.cli as cli_module

    def fake_run(url, session=None, timeout=5, probe=False):
        http = FetchResult(url="https://www.example.com/", status_code=200, headers={})
        dns = discovery.DnsResult(failed={"www.example.com": "temporary failure"})
        evidence = {
            "Akamai": {"type": "cdn", "confidence": "confirmed", "hosts": ["www.example.com"], "redirect_only": False,
                       "evidence": [{"source": "header", "header": "Server", "value": "AkamaiGHost",
                                     "weight": "strong", "host": "www.example.com"}]},
            "Azure Front Door": {"type": "cdn", "confidence": "confirmed", "hosts": ["example.com"], "redirect_only": True,
                                 "evidence": [{"source": "header", "header": "x-azure-ref", "value": "abc",
                                               "weight": "strong", "host": "example.com"}]},
        }
        return discovery.Discovery(target=url, http=http, dns=dns, evidence=evidence)

    monkeypatch.setattr(cli_module, "run_discovery", fake_run)
    result = CliRunner().invoke(cli_module.cli, ["discover", "example.com", "-v"])

    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert any("CDN / edge" in l and l.endswith("Akamai, Azure Front Door (only on redirect from example.com)")
               for l in lines)
    azure = next(l for l in lines if "x-azure-ref" in l)
    assert azure.split()[-3:] == ["abc", "on", "example.com"]
    akamai = next(l for l in lines if "AkamaiGHost" in l)
    assert akamai.rstrip().endswith("AkamaiGHost")
    assert "DNS lookup failed for www.example.com (temporary failure)" in result.output


def test_cli_strips_terminal_escapes_from_target_controlled_values(monkeypatch):
    """A hostile server must not be able to send escape sequences to the user's terminal."""
    from importlib import metadata
    from click.testing import CliRunner

    monkeypatch.setattr(metadata, "version", lambda name: "0.0.0")
    import wafmap.cli as cli_module

    hostile = ["\x1b]0;pwned\x07", "\x1b[2J", "\x9b2J", "\x1b[31m"]
    evil = "x" + "".join(hostile) + "y"

    def fake_run(url, session=None, timeout=5, probe=False):
        http = FetchResult(url=f"https://www.example.com/{evil}", status_code=403,
                           headers={"Server": f"AkamaiGHost{evil}", f"X-{evil}": evil},
                           cookies=[f"c{evil}"], redirects=[f"https://example.com/{evil}"])
        dns = discovery.DnsResult(cnames=[f"a{evil}.edgekey.net"], addresses=["192.0.2.1"])
        evidence = {"Akamai": {"type": "cdn", "confidence": "confirmed", "hosts": [f"h{evil}"], "redirect_only": True,
                               "evidence": [{"source": "header", "header": f"Server{evil}", "value": evil,
                                             "weight": "strong", "host": f"h{evil}"}]}}
        waf = {"state": discovery.BLOCKED, "vendor": "Akamai", "detail": f"normal request was blocked ({evil})"}
        return discovery.Discovery(target=url, http=http, dns=dns, evidence=evidence, waf=waf,
                                   error_detail=f"boom {evil}")

    monkeypatch.setattr(cli_module, "run_discovery", fake_run)
    result = CliRunner().invoke(cli_module.cli, ["discover", "example.com", "-v", "--debug"], color=True)

    assert result.exit_code == 0, result.output
    # The values still print, minus the control characters.
    assert "AkamaiGHostx]0;pwned[2J2J[31my" in result.output
    for seq in hostile:
        assert seq not in result.output
    assert "\x07" not in result.output and "\x9b" not in result.output


_UNKNOWN_BLOCK_PAGE = (b"<html><head><title>Request Rejected</title><style>body{color:red}</style>"
                       b"<script>var x = 1;</script></head><body><!-- node 7 -->"
                       b"<h1>Request Rejected</h1><p>Your support ID is: 1234&nbsp;5678</p></body></html>")


def test_probe_keeps_the_test_response_for_reading(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession(_probe_response(403, _UNKNOWN_BLOCK_PAGE, {"Server": "Secure Web Server"}))

    verdict = assess_waf(_page(200), session=session, probe=True)
    test = verdict["response"]

    assert verdict["vendor"] is None
    assert test["status_code"] == 403 and test["headers"] == {"Server": "Secure Web Server"}
    # Visible text only: no script, style or comment, entities decoded.
    assert test["body_text"] == "Request Rejected Request Rejected Your support ID is: 1234 5678"
    assert "<!-- node 7 -->" in test["body_start"] and test["body_chars"] == len(_UNKNOWN_BLOCK_PAGE)


def test_probe_keeps_the_test_response_when_not_blocked(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    verdict = assess_waf(_page(200), session=_ProbeSession(_probe_response(200, b"hello")), probe=True)
    assert verdict["state"] == "not_blocked" and verdict["response"]["body_text"] == "hello"


def test_readable_text_cuts_long_pages():
    text = discovery.readable_text("<p>" + "word " * 1000 + "</p>", limit=20)
    assert text == "word word word word..."


def test_discover_debug_prints_the_test_response(monkeypatch):
    from click.testing import CliRunner
    import wafmap.cli as cli_module

    def fake_run(url, session=None, timeout=5, probe=False):
        http = FetchResult(url="https://www.example.com/", status_code=200, headers={"Server": "Secure Web Server"})
        test = discovery.response_summary(FetchResult(url="https://www.example.com/?x", status_code=403,
                                                      headers={"X-Block": "yes\x1b[2J"},
                                                      body=_UNKNOWN_BLOCK_PAGE.decode()))
        waf = {"state": discovery.BLOCKED, "vendor": None, "vendor_type": None, "status_code": 403,
               "detail": "test request returned HTTP 403, normal request HTTP 200; vendor not identified",
               "response": test}
        return discovery.Discovery(target=url, http=http, dns=discovery.DnsResult(), evidence={}, waf=waf)

    monkeypatch.setattr(cli_module, "run_discovery", fake_run)
    with_debug = CliRunner().invoke(cli_module.cli, ["discover", "example.com", "--probe", "-d"]).output
    without = CliRunner().invoke(cli_module.cli, ["discover", "example.com", "--probe"]).output
    flat = " ".join(with_debug.split())

    assert "Test request response" in with_debug
    assert "Status 403" in flat and "X-Block yes[2J" in flat
    assert "Your support ID is: 1234" in flat and "var x" not in flat
    assert "Test request response" not in without


def test_html_report_includes_the_test_response(tmp_path):
    from wafmap.report import render_html_report

    test = discovery.response_summary(FetchResult(url="u", status_code=403, headers={"X-Id": "<b>"},
                                                  body=_UNKNOWN_BLOCK_PAGE.decode()))
    page = render_html_report({"detected": [], "target": "https://example.com",
                               "waf_test": {"state": "blocked", "detail": "", "response": test}})

    assert "Test request response" in page and "Your support ID is: 1234" in page
    assert "&lt;b&gt;" in page and "<b>" not in page.split("Test request response")[1].split("<table>")[1][:200]


_NGINX_403 = b"<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n"


@pytest.mark.parametrize("tail, footer_note", [
    (b"\r\n", None),                                                      # Footer removed (102 bytes).
    (b"<hr><center>nginx/1.25.3</center>\r\n</body>\r\n</html>\r\n", None),  # Stock page, version shown.
    (b"<hr><center>openresty</center>\r\n</body>\r\n</html>\r\n", '"openresty"'),
])
def test_probe_recognises_nginx_built_in_error_page(monkeypatch, tail, footer_note):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    verdict = assess_waf(_page(200), session=_ProbeSession(_probe_response(403, _NGINX_403 + tail)), probe=True)

    assert verdict["state"] == "blocked" and verdict["vendor"] is None
    assert verdict["blocked_by_server"] == "nginx"
    assert "nginx's built-in error page" in verdict["detail"]
    assert ("footer reads" in verdict["detail"]) == bool(footer_note)
    if footer_note:
        assert footer_note in verdict["detail"]


def test_nginx_page_size_matches_the_footerless_variant():
    assert len(_NGINX_403 + b"\r\n") == 102


@pytest.mark.parametrize("status, body", [
    (403, b"Forbidden"),                                      # Some other server's page.
    (406, _NGINX_403),                                        # Title doesn't match the status.
    (403, b"<html><body>" + _NGINX_403 + b"</body></html>"),  # Not the built-in page.
])
def test_probe_does_not_claim_nginx_without_its_page(monkeypatch, status, body):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    verdict = assess_waf(_page(200), session=_ProbeSession(_probe_response(status, body)), probe=True)

    assert verdict["state"] == "blocked" and "blocked_by_server" not in verdict
    assert verdict["detail"].endswith("vendor not identified")


def test_discover_says_blocked_at_the_web_server(monkeypatch):
    from click.testing import CliRunner
    import wafmap.cli as cli_module

    def fake_run(url, session=None, timeout=5, probe=False):
        http = FetchResult(url="https://www.example.com/", status_code=200, headers={})
        waf = {"state": discovery.BLOCKED, "vendor": None, "vendor_type": None, "status_code": 403,
               "blocked_by_server": "nginx", "detail": "test request returned HTTP 403, normal request HTTP 200. "
               "The block page is nginx's built-in error page"}
        return discovery.Discovery(target=url, http=http, dns=discovery.DnsResult(), evidence={}, waf=waf)

    monkeypatch.setattr(cli_module, "run_discovery", fake_run)
    out = CliRunner().invoke(cli_module.cli, ["discover", "example.com", "--probe"]).output

    assert "Blocked at the web server (nginx)" in out
    assert "unidentified WAF" not in out


def test_every_bundled_detection_plugin_has_a_signal():
    for plugin in load_detection_plugins():
        assert plugin.get("name"), plugin
        assert any(plugin.get(key) for key in ("patterns", "cookies", "cname", "block_page")), plugin["name"]
        for pattern in plugin.get("patterns") or []:
            assert isinstance(pattern, dict) and pattern.get("header"), plugin["name"]
            assert str(pattern.get("weight", "strong")).lower() in {"strong", "weak"}, plugin["name"]


def test_html_report_for_signatures_shows_the_summary():
    from wafmap.report import render_html_report

    data = {
        "command": "signatures", "target": "https://site.test",
        "summary": {"total": 7, "planned": 19, "blocked": 0, "passed": 4, "errors": 0, "rate_limited": 3,
                    "reached_app": 1, "usable": 4, "blocked_pct": 0.0, "passed_pct": 100.0, "coverage": "LOW"},
        "baseline": {"status_code": 200}, "error": None,
        "stopped": "Stopped early: 3 responses in a row were HTTP 429. Sent 7 of 19 payloads.",
        "rate_limit_waits": {"count": 2, "seconds": 20.0}, "debug": {"delay": 1.5},
        "results": [["SQL_Injection", "SQL Injection (CWE-89)", "p1", "<x>", "PASSED", 200,
                     'response contains "SQL syntax"']],
    }
    page = render_html_report(data)

    assert '<h1 class="headline through">4 of 4 payloads got through.</h1>' in page
    assert "1 of them reached the app" in page
    assert "Stopped early: 3 responses in a row were HTTP 429." in page
    assert "under 50% of the payloads were blocked (based on 4 of 19 payloads)" in page
    for row in ("<dt>Rate limited</dt><dd>3</dd>", "<dt>Not sent</dt><dd>12</dd>",
                "<dt>Waited</dt><dd>20 s for the site&#x27;s rate limit (2 times)</dd>",
                "<dt>Delay</dt><dd>1.5 s between payloads</dd>"):
        assert row in page
    assert "<code>&lt;x&gt;</code>" in page
    assert "response contains &quot;SQL syntax&quot;" in page


def test_html_report_for_signatures_shows_why_nothing_ran():
    from wafmap.report import render_html_report

    page = render_html_report({"command": "signatures", "target": "https://site.test", "summary": {},
                               "error": "The normal request was already blocked (HTTP 403).", "results": []})

    assert '<span class="error">The normal request was already blocked (HTTP 403).</span>' in page
    assert "Results</h2>" not in page



def test_html_report_is_utf8_and_says_so(tmp_path):
    # Windows often defaults to a legacy code page: the report is written as UTF-8 whatever the
    # locale. (Run the suite with LC_ALL=en_US.ISO8859-1 PYTHONUTF8=0 to check that for real.)
    out = tmp_path / "r.html"
    generate_html_report({
        "command": "discover",
        "target": "https://example.com",
        "detected": ["Cloudflare"],
        "evidence": {"Cloudflare": {"header": "Server", "value": "café … ✓", "confidence": "confirmed"}},
    }, str(out))

    html = out.read_bytes().decode("utf-8")  # raises if it was written in another encoding
    assert '<meta charset="utf-8">' in html
    assert "café … ✓" in html


# ---- Vendors added from cited sources (vendor docs, wafw00f, Wappalyzer definitions, Heritrix) ----

def test_bundled_added_vendor_fingerprints():
    cases = [
        ({"X-ID": "fra1-hw-edge-gc17"}, [], "Gcore", "cdn"),
        ({"Server": "rhino-core-shield"}, [], "Link11 WAAP", "waf"),
        ({"Server": "Reblaze Secure Web Gateway"}, [], "Link11 WAAP", "waf"),
        ({}, ["waap_id"], "Link11 WAAP", "waf"),
        ({}, ["rbzid"], "Link11 WAAP", "waf"),
        ({"Server": "HuaweiCloudWAF"}, [], "Huawei Cloud WAF", "waf"),
        ({}, ["HWWAFSESID", "HWWAFSESTIME"], "Huawei Cloud WAF", "waf"),
        ({"Server": "nginx-wallarm"}, [], "Wallarm", "waf"),
        ({"Via": "1.1 NS-CACHE-10.0: 12"}, [], "NetScaler ADC", "other"),
        ({}, ["NSC_tmAA2bc9"], "NetScaler ADC", "other"),
        ({}, ["citrix_ns_id"], "NetScaler Web App Firewall", "waf"),
        ({"Server": "volt-adc"}, [], "F5 Distributed Cloud", "other"),
        ({"x-volterra-location": "pa4-par"}, [], "F5 Distributed Cloud", "other"),
        ({"x-kpsdk-ct": "0ab1"}, [], "Kasada", "bot"),
        ({}, ["KP_UIDz"], "Kasada", "bot"),
    ]
    for headers, cookies, vendor, vendor_type in cases:
        evidence = detect_waf_with_evidence(headers, cookies=cookies)
        assert evidence.get(vendor, {}).get("confidence") == "confirmed", (vendor, headers, cookies)
        assert evidence[vendor]["type"] == vendor_type, vendor


def test_bundled_added_vendor_cnames():
    for cname, vendor in [("cl-12ab34cd.gcdn.co", "Gcore"), ("a1724431.l11cdn.net", "Link11 Secure CDN"),
                          ("x1dc1b71f718f233caf77.waf.huaweicloud.com", "Huawei Cloud WAF")]:
        assert vendor in detect_waf_with_evidence({}, cnames=[cname]), cname


def test_bundled_added_vendors_ignore_lookalikes():
    # Generic header names with other values, and names that only resemble the vendors'.
    evidence = detect_waf_with_evidence(
        {"X-ID": "12345", "Server": "volt-gateway", "Via": "1.1 google"},
        cookies=["NSCOOKIE", "rbz", "HWWAF"], cnames=["example.gcdn.com"])
    for vendor in ["Gcore", "F5 Distributed Cloud", "NetScaler ADC", "Link11 WAAP", "Huawei Cloud WAF"]:
        assert vendor not in evidence, vendor


def test_bundled_netscaler_adc_cookie_is_not_a_waf():
    evidence = detect_waf_with_evidence({}, cookies=["NSC_tmAA2bc9"])
    assert "NetScaler ADC" in evidence and "NetScaler Web App Firewall" not in evidence


def test_bundled_added_block_pages():
    cases = [
        (_page(418, "Contact hws_security@huawei.com with this event ID"), "Huawei Cloud WAF"),
        (_page(429, headers={"x-kpsdk-ct": "0ab1"}), "Kasada"),
        (_page(403, "<div>Your request is blocked since it was identified as a malicious one.</div>"), "Wallarm"),
        (_page(200, "AppFW Session ID: 1a2b3c"), "NetScaler Web App Firewall"),
    ]
    for page, vendor in cases:
        assert match_block_page(page)[0] == vendor, vendor
    # Without the vendor's status these are not blocks.
    assert match_block_page(_page(200, "Contact hws_security@huawei.com")) is None
    assert match_block_page(_page(200, headers={"x-kpsdk-ct": "0ab1"})) is None
    assert match_block_page(_page(200, "identified as a malicious one")) is None


def test_html_report_is_self_contained_with_the_logo_inline():
    from wafmap.report import render_html_report

    page = render_html_report({"command": "discover", "target": "https://example.com", "detected": []})

    assert '<svg role="img" aria-label="wafmap"' in page
    assert not re.search(r'\ssrc=|<link\b|@import|url\(', page)  # nothing is fetched when the report opens
    assert re.findall(r'\shref="([^"]*)"', page) == ["https://wafmap.com"]  # the one link: the footer's


def test_html_report_lists_payloads_that_got_through_first_and_shows_line_breaks():
    from wafmap.report import render_html_report

    page = render_html_report({
        "command": "signatures", "target": "https://site.test",
        "summary": {"total": 2, "planned": 2, "blocked": 1, "passed": 1, "errors": 0, "usable": 2,
                    "blocked_pct": 50.0, "passed_pct": 50.0, "coverage": "MEDIUM"},
        "baseline": {"status_code": 200},
        "results": [["XSS_INLINE", "Cross-site Scripting (CWE-79)", "a", "<script>", "BLOCKED", 403, "HTTP 403"],
                    ["HTTP_RESPONSE_SPLITTING", "CWE-113", "b", "x\r\nSet-Cookie: y", "PASSED", 200, ""]],
    })

    assert page.index("Got through</span>") < page.index("Blocked</span>")
    assert "x\\r\\nSet-Cookie: y" in page
    assert "HTTP response splitting" in page and "XSS inline" in page and "CWE-79" in page


def _limited_summary(**extra):
    summary = {"rate_limit_detected": True, "limited_from_request": 3, "requests_sent": 5,
               "rate_limited_requests": 3, "responses_received": 5, "limited_by": {"HTTP 429": 3},
               "statuses": {"200": 2, "429": 3}, "first_status": 200, "rps": 10, "total_requests": 50}
    summary.update(extra)
    return summary


def test_html_rate_limit_report_draws_requests_only_when_each_is_known():
    from wafmap.report import render_html_report

    page = render_html_report({"command": "rate-limit", "target": "https://site.test", "summary": _limited_summary()})
    assert "Requests 1 to 2 answered, 3 to 5 limited" in page
    assert page.count('<div class="limited"><i></i>') == 3

    # One limited response among answered ones: the order of the rest isn't known, so no strip.
    mixed = render_html_report({"command": "rate-limit", "target": "https://site.test",
                                "summary": _limited_summary(rate_limited_requests=1, statuses={"200": 4, "429": 1},
                                                            limited_by={"HTTP 429": 1})})
    assert "Requests in order" not in mixed


# --- Audit fixes: anchored NetScaler match, refused normal requests, body_regex, new vendors --------

def test_bundled_netscaler_cache_via_is_anchored():
    # Alibaba's edge: "Via: ens-cache21.sg38[14,0,ER]" contains "ns-cache" but is not NetScaler.
    assert "NetScaler ADC" not in detect_waf_with_evidence({"Via": "ens-cache21.sg38[14,0,ER], ens-cache25.sg38[15,0]"})
    assert "NetScaler ADC" in detect_waf_with_evidence({"Via": "NS-CACHE-10.0: 10.1.2.3"})
    assert "NetScaler ADC" in detect_waf_with_evidence({"Via": "1.1 proxy, NS-CACHE-10.0: 10.1.2.3"})


@pytest.mark.parametrize("status", [401, 403, 406, 451])
def test_refused_normal_request_is_inconclusive_not_none_seen(monkeypatch, status):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession()
    page = _page(status, '{"response":"block"}', headers={"tm-bl": "1"})

    verdict = assess_waf(page, session=session, probe=False)

    assert verdict["state"] == "inconclusive"
    assert verdict["status_code"] == status
    assert verdict["probe_sent"] is False
    assert f"refused with HTTP {status}" in verdict["detail"]
    assert "can't identify" in verdict["detail"] and "No test request was sent" in verdict["detail"]
    # The unrecognised page is kept, labelled as the normal request's response.
    assert verdict["response"]["status_code"] == status
    assert verdict["response"]["headers"] == {"tm-bl": "1"}
    assert verdict["response_of"] == "normal"
    assert session.calls == []


def test_refused_normal_request_with_probe_sends_nothing_and_keeps_the_page(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession()

    verdict = assess_waf(_page(403, "<h1>Service Unavailable</h1>"), session=session, probe=True)

    assert verdict["state"] == "inconclusive"
    assert "No test request was sent" not in verdict["detail"]
    assert verdict["probe_sent"] is False
    assert verdict["response_of"] == "normal"
    assert session.calls == []


def test_rate_limited_normal_request_is_not_called_a_waf(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    verdict = assess_waf(_page(429), probe=False)

    assert verdict["state"] == "inconclusive"
    assert "rate limiting" in verdict["detail"]


def test_refused_normal_request_names_nginx_when_its_page_is_served(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    body = "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>"

    verdict = assess_waf(_page(403, body), probe=False)

    assert verdict["state"] == "inconclusive"
    assert verdict["blocked_by_server"] == "nginx"
    assert "nginx's built-in error page" in verdict["detail"]


def test_probe_sent_flag_marks_only_runs_that_sent_the_test_request(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    assert assess_waf(_page(200), probe=False)["probe_sent"] is False
    assert assess_waf(_page(403, headers={"CF-Mitigated": "challenge"}), probe=False)["probe_sent"] is False
    probed = assess_waf(_page(200), session=_ProbeSession(_probe_response(406)), probe=True)
    assert probed["probe_sent"] is True and probed["response_of"] == "test"
    failed = assess_waf(_page(200), session=_ProbeSession(error=requests.ConnectionError("reset")), probe=True)
    assert failed["probe_sent"] is True


def test_html_report_counts_requests_by_probe_sent():
    from wafmap.report import render_html_report

    base = {"command": "discover", "target": "https://example.com", "detected": []}
    passive = render_html_report({**base, "waf_test": {"state": "inconclusive", "detail": "refused",
                                                      "probe_sent": False, "response_of": "normal",
                                                      "response": {"status_code": 403, "headers": {"Server": "x"},
                                                                   "body_text": "Forbidden", "body_start": "<h1>"}}})
    assert "No attack strings were sent" in passive
    assert "1 ordinary GET<" in passive and "plus 1 test request" not in passive
    assert "Normal request response" in passive
    probed = render_html_report({**base, "waf_test": {"state": "not_blocked", "detail": "", "probe_sent": True}})
    assert "plus 1 test request" in probed


def test_block_page_body_regex(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "Akamai", "type": "cdn", "block_page": {
        "status": [403], "body_regex": ["Reference #\\d+\\.[0-9a-f]+\\.\\d{10}\\.[0-9a-f]+", "[invalid("]}}])
    branded = ("<title>Service Unavailable</title><p>HTTP Error 403. The service is unavailable.</p>"
               "<p>Reference #0.5e283417.1797144886.3297abcd</p>")

    vendor, reason = match_block_page(_page(403, branded))

    assert vendor == "Akamai"
    assert reason == 'HTTP 403, page contains "Reference #0.5e283417.1797144886.3297abcd"'
    assert match_block_page(_page(200, branded)) is None  # status still applies
    assert match_block_page(_page(403, "Your order reference #12345 has shipped")) is None
    # A pattern that fails to compile is skipped, not an error.
    assert match_block_page(_page(403, "nothing here")) is None


def test_bundled_akamai_branded_deny_page_without_server_header():
    # Seen live on zara.com: a 403 with no Server header, Akamai-Cache-Status, and the reference string.
    page = _page(403, "Service Unavailable HTTP Error 403. The service is unavailable. "
                      "Reference #0.5e283417.1797144886.3297abcd", headers={"Akamai-Cache-Status": "Miss from child"})
    assert match_block_page(page)[0] == "Akamai"
    assert "Akamai" in detect_waf_with_evidence(page.headers)
    assert match_block_page(_page(403, "<a href='http://errors.edgesuite.net/18.1.2.3'>errors.edgesuite.net</a>"))[0] == "Akamai"
    assert match_block_page(_page(403, "Reference #12345 is your ticket")) is None


def test_bundled_akamai_edge_cookies_and_bot_manager_cookies():
    assert "Akamai" in detect_waf_with_evidence({}, cookies=["akaalb_prod_dual"])
    assert "Akamai" in detect_waf_with_evidence({}, cookies=["akacd_usbeta"])
    for cookie in ["bm_sv", "bm_mi", "bm_s", "bm_so", "bm_ss", "bm_lso", "_abck"]:
        evidence = detect_waf_with_evidence({}, cookies=[cookie])
        assert evidence.get("Akamai Bot Manager", {}).get("type") == "bot", cookie
    assert "Akamai Bot Manager" not in detect_waf_with_evidence({}, cookies=["bm_other"])


def test_bundled_qrator_and_alibaba_cloud_waf():
    qrator = detect_waf_with_evidence({"Server": "QRATOR"}, cookies=["qrator_jsr"])
    assert qrator["Qrator Labs"]["confidence"] == "confirmed" and qrator["Qrator Labs"]["type"] == "cdn"
    challenge = _page(401, '<script src="/__qrator/qauth.js" charset="utf-8"></script>')
    assert match_block_page(challenge)[0] == "Qrator Labs"
    assert match_block_page(_page(200, '<script src="/__qrator/qauth.js"></script>')) is None

    alibaba = detect_waf_with_evidence({"Server": "ESA", "EagleId": "2b6d7cad1797145105246"}, cookies=["acw_tc"])
    assert alibaba["Alibaba Cloud WAF"]["confidence"] == "confirmed" and alibaba["Alibaba Cloud WAF"]["edge"] is True
    assert alibaba["Alibaba Cloud CDN"]["confidence"] == "confirmed"
    assert "Alibaba Cloud WAF" not in detect_waf_with_evidence({"Server": "Mesa/1.0"})
    assert match_block_page(_page(405, '<a href="https://errors.aliyun.com/images/TB1Kj3UAQL7gK0jSZFBXXXZZpXa-1200-500.png">'))[0] == "Alibaba Cloud WAF"
    assert match_block_page(_page(200, "errors.aliyun.com")) is None


def test_probe_429_is_rate_limiting_not_a_block(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    verdict = assess_waf(_page(200), session=_ProbeSession(_probe_response(429)), probe=True)

    assert verdict["state"] == "inconclusive"
    assert "rate-limited" in verdict["detail"]
    assert verdict["probe_sent"] is True and verdict["status_code"] == 429
    # A bot product that challenges with a 429 (Kasada) still names the vendor.
    _use_plugins(monkeypatch, [{"name": "Kasada", "type": "bot", "block_page": {
        "status": [429], "headers": [{"header": "x-kpsdk-ct"}]}}])
    blocked = assess_waf(_page(200), session=_ProbeSession(_probe_response(429, headers={"x-kpsdk-ct": "1"})), probe=True)
    assert blocked["state"] == "blocked" and blocked["vendor"] == "Kasada"


def test_bundled_body_only_block_pages_now_need_the_default_status():
    for body, vendor in [("Incapsula incident ID: 123", "Imperva"), ("SiteLock incident ID: 1", "SiteLock"),
                         ("<title>Unauthorized Request Blocked</title>", "Radware"),
                         ("Sucuri WebSite Firewall - Access Denied", "Sucuri")]:
        assert match_block_page(_page(403, body))[0] == vendor, vendor
        assert match_block_page(_page(200, body)) is None, vendor  # a page that quotes the text is not a block
    # F5 ASM keeps matching on 200: its default blocking page is served with that status.
    assert match_block_page(_page(200, "The requested URL was rejected. Please consult with your administrator."))[0] == "F5 BIG-IP ASM"


def test_bundled_ip_ranges_cover_the_added_vendors():
    with_ranges = {p["name"] for p in load_detection_plugins() if p.get("ip_ranges")}
    assert {"Gcore", "Sucuri", "Vercel", "Netlify"} <= with_ranges
    assert "Sucuri" in detect_waf_with_evidence({}, addresses=["192.88.134.10"])
    assert "Vercel" in detect_waf_with_evidence({}, addresses=["76.76.21.21"])
    assert "Netlify" in detect_waf_with_evidence({}, addresses=["75.2.60.5"])
    assert "StackPath" not in {p["name"] for p in load_detection_plugins()}


# ---- README vendor list --------------------------------------------------------

_README_TYPES = (("cdn", "CDN / edge"), ("waf", "WAF"), ("bot", "Bot protection"), ("other", "Other infrastructure"))


def readme_vendor_block() -> str:
    """The README's collapsible list of detected vendors, built from the bundled plugins."""
    plugins = load_detection_plugins()
    rows = []
    for key, label in _README_TYPES:
        names = sorted((p["name"] for p in plugins if p.get("type") == key), key=str.lower)
        rows.append(f"| {label} | {', '.join(names)} |")
    edge = sorted((p["name"] for p in plugins if p.get("edge")), key=str.lower)
    edge_note = (f"\n{', '.join(edge[:-1])} and {edge[-1]} are cloud WAFs that are also the site's edge, "
                 "so wafmap lists them under both.\n" if len(edge) > 1 else "")
    return ("<!-- vendors:start (generated from wafmap/plugins/detection; tests/test_discovery.py checks it) -->\n"
            "<details>\n"
            f"<summary><b>Detected vendors ({len(plugins)})</b>: CDNs, WAFs, bot protection and other "
            "infrastructure</summary>\n\n"
            "| Type | Vendors |\n|---|---|\n" + "\n".join(rows) + "\n" + edge_note +
            "\n</details>\n<!-- vendors:end -->")


def test_readme_lists_every_bundled_vendor():
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    start, end = readme.index("<!-- vendors:start"), readme.index("<!-- vendors:end -->") + len("<!-- vendors:end -->")
    assert readme[start:end] == readme_vendor_block(), (
        "The README's vendor list is out of date. Replace it with:\n\n" + readme_vendor_block())


_CLOUDFLARE_1015 = ('<title>Access denied | example.com used Cloudflare to restrict access</title>'
                    '<div id="cf-error-details"><h1>Error 1015</h1><h2>You are being rate limited</h2></div>')


def test_cloudflare_rate_limit_page_is_never_a_waf_block():
    # Bundled plugins: Cloudflare's 1015 page is a 429 with the markup of its block pages.
    headers = {"Server": "cloudflare", "Retry-After": "10"}
    probe = assess_waf(_page(200), session=_ProbeSession(_probe_response(429, _CLOUDFLARE_1015.encode(), headers)),
                       probe=True)
    assert probe["state"] == "inconclusive" and probe["vendor"] is None and "rate-limited" in probe["detail"]
    normal = assess_waf(_page(429, _CLOUDFLARE_1015, headers))
    assert normal["state"] == "inconclusive" and normal["vendor"] is None and "rate limiting" in normal["detail"]


def test_report_timestamps_carry_their_timezone():
    from datetime import datetime
    from wafmap import report

    stamp = report.now_timestamp()
    assert datetime.fromisoformat(stamp).utcoffset() is not None
    assert report._when("2026-12-13T18:07:42+08:00") == "13 Dec 2026, 18:07 UTC+08:00"
    assert report._when("2026-12-13T18:07:42+00:00") == "13 Dec 2026, 18:07 UTC"
    assert report._when("2026-12-13T10:07:42-05:30") == "13 Dec 2026, 10:07 UTC-05:30"
    # Older reports have no offset: shown as local time, with this machine's zone.
    assert report._when("2026-12-13T18:07:42").startswith("13 Dec 2026, 18:07 UTC")
    # Shown in the report header.
    html = report.render_html_report({"command": "discover", "target": "https://example.com",
                                      "timestamp": stamp, "detected": [], "possible": []})
    assert report._when(stamp) in html


def test_signature_report_shows_placements():
    from wafmap import report

    data = {"command": "signatures", "target": "https://site.test", "timestamp": "2026-12-13T18:00:00+08:00",
            "baseline": {"status_code": 200}, "placements": ["query", "json", "form"],
            "skipped_placements": {"form": "its normal request was already refused (HTTP 403)"},
            "summary": {"total": 2, "planned": 2, "blocked": 1, "passed": 1, "errors": 0, "rate_limited": 0,
                        "reached_app": 0, "dropped": 0, "usable": 2, "blocked_pct": 50.0, "passed_pct": 50.0,
                        "coverage": "MEDIUM",
                        "by_placement": {"query": {"blocked": 1, "passed": 0, "other": 0, "usable": 1, "blocked_pct": 100.0},
                                         "json": {"blocked": 0, "passed": 1, "other": 0, "usable": 1, "blocked_pct": 0.0}}},
            "results": [["SQL_Injection", "CWE-89", "a", "' OR 1=1", "BLOCKED", 403, "HTTP 403", "query"],
                        ["SQL_Injection", "CWE-89", "a", "' OR 1=1", "PASSED", 200, "HTTP 200", "json"]]}
    html = report.render_html_report(data)
    assert "By placement" in html and '>Sent in</th>' in html and "JSON body" in html
    assert "already refused (HTTP 403)" in html
    # An older export with seven columns still renders, without the placement column.
    old = {**data, "placements": None, "skipped_placements": None,
           "summary": {k: v for k, v in data["summary"].items() if k != "by_placement"},
           "results": [r[:7] for r in data["results"]]}
    assert ">Sent in</th>" not in report.render_html_report(old)


def test_signature_report_shortens_long_payloads_and_fixes_column_widths():
    from wafmap import report

    long_payload = "(X(a))/" + "b" * 300
    data = {"command": "signatures", "target": "https://site.test", "timestamp": "2026-12-13T18:00:00+08:00",
            "baseline": {"status_code": 200}, "summary": {"total": 1, "planned": 1, "blocked": 1, "passed": 0,
                                                         "errors": 0, "rate_limited": 0, "usable": 1},
            "results": [["X", "CWE-94", "a", long_payload, "BLOCKED", 403, "HTTP 403", "path"],
                        ["Y", "CWE-79", "b", "<b>", "PASSED", 200, "HTTP 200", "query"]]}
    html = report.render_html_report(data)
    assert '<table class="fixed">' in html
    assert "307 characters; the JSON export has the whole string" in html
    assert "b" * 200 not in html.replace(f'title="{long_payload}"', "")  # shown shortened; whole only in the tooltip


def test_report_footer_links_to_the_project():
    from wafmap import WEBSITE_URL, report

    html = report.render_html_report({"command": "discover", "target": "https://site.test", "detected": []})
    assert f'<a href="{WEBSITE_URL}">wafmap.com</a>' in html


def test_signature_report_lists_each_cve_under_the_category():
    from wafmap import report

    data = {"command": "signatures", "target": "https://site.test",
            "summary": {"total": 1, "planned": 1, "blocked": 1, "passed": 0, "errors": 0, "rate_limited": 0, "usable": 1},
            "results": [["EXAMPLE_CATEGORY", "CWE-416", "a", "x", "BLOCKED", 403, "HTTP 403", "multipart",
                         "CVE-2026-109618, CVE-2026-109619"]]}
    html = report.render_html_report(data)
    assert '<div class="small cve">CVE-2026-109618</div><div class="small cve">CVE-2026-109619</div>' in html


def test_by_placement_is_only_shown_when_payloads_were_moved():
    from wafmap import report

    summary = {"total": 2, "planned": 2, "blocked": 1, "passed": 1, "errors": 0, "rate_limited": 0, "usable": 2,
               "by_placement": {"path": {"blocked": 0, "usable": 1, "blocked_pct": 0.0},
                                "multipart": {"blocked": 1, "usable": 1, "blocked_pct": 100.0}}}
    base = {"command": "signatures", "target": "https://site.test", "summary": summary, "results": []}
    assert "By placement" not in report.render_html_report({**base, "placements": ["query"]})
    assert "By placement" in report.render_html_report({**base, "placements": ["query", "form"]})


def test_probe_is_not_sent_when_the_site_redirected_to_another_host(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession(_probe_response(403))
    baseline = FetchResult(url="https://login.example.net/signin", status_code=200, headers={},
                           redirects=["https://example.com/"])

    verdict = assess_waf(baseline, session=session, probe=True)

    assert session.calls == [] and verdict["probe_sent"] is False
    assert verdict["state"] == "inconclusive"
    assert "no test request was sent" in verdict["detail"] and "another host (login.example.net)" in verdict["detail"]


def test_probe_is_sent_when_the_site_only_added_or_dropped_www(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession(_probe_response(403, b"<title>Attention Required! | Cloudflare</title>"))
    baseline = FetchResult(url="https://www.example.com/", status_code=200, headers={},
                           redirects=["https://example.com/"])

    verdict = assess_waf(baseline, session=session, probe=True)

    assert len(session.calls) == 1 and verdict["state"] == "blocked"


@pytest.mark.parametrize("status", [502, 503, 504])
def test_probe_answered_with_an_unavailable_status_is_inconclusive(monkeypatch, status):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    verdict = assess_waf(_page(200), session=_ProbeSession(_probe_response(status)), probe=True)

    assert verdict["state"] == "inconclusive" and verdict["status_code"] == status
    assert "unavailable or overloaded" in verdict["detail"] and verdict["probe_sent"] is True


def test_probe_answered_with_a_known_block_page_on_503_is_still_blocked(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)
    session = _ProbeSession(_probe_response(503, b"<title>Attention Required! | Cloudflare</title>"))

    assert assess_waf(_page(200), session=session, probe=True)["vendor"] == "Cloudflare"


def test_probe_answered_with_an_application_error_is_not_blocked(monkeypatch):
    _use_plugins(monkeypatch, _BLOCK_PLUGINS)

    assert assess_waf(_page(200), session=_ProbeSession(_probe_response(500)), probe=True)["state"] == "not_blocked"


# ---- addresses the HTTP client can't read ---------------------------------------------------------

@pytest.mark.parametrize("raised", [
    ValueError("Invalid IPv6 URL"),                                   # a redirect to http://[::1
    __import__("urllib3").exceptions.LocationParseError("a..b.invalid"),  # a redirect to http://a..b.invalid/
    UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),     # a Location that isn't UTF-8
])
def test_a_redirect_to_an_address_that_cannot_be_read_is_an_error_not_a_crash(monkeypatch, raised):
    def fetch(*args, **kwargs):
        raise raised

    monkeypatch.setattr(discovery, "fetch", fetch)
    monkeypatch.setattr(discovery, "resolve", lambda hosts: DnsResult())

    found = run_discovery("https://example.com/")

    assert found.http is None
    assert found.error == "example.com answered with a redirect wafmap can't follow: the address it gives isn't valid."


@pytest.mark.parametrize("url", ["http://[::1", "http://a..b.invalid/", "http://" + "a" * 70 + ".invalid/"])
def test_an_address_that_cannot_be_sent_to_is_named_as_invalid(monkeypatch, url):
    monkeypatch.setattr(discovery, "fetch", lambda *a, **k: (_ for _ in ()).throw(ValueError("bad address")))
    looked_up = []
    monkeypatch.setattr(discovery, "resolve", lambda hosts: looked_up.extend(h for h in hosts if h) or DnsResult())

    found = run_discovery(url)

    assert found.error == f"{url} is not a valid URL or hostname."
    assert discovery.describe_request_error(ValueError("x"), url) == found.error
    assert "[::1" not in looked_up  # and nothing was looked up for an address with no host


def test_a_test_request_redirected_to_an_unreadable_address_is_inconclusive(monkeypatch):
    def fetch(*args, **kwargs):
        raise ValueError("Invalid IPv6 URL")

    monkeypatch.setattr(discovery, "fetch", fetch)
    baseline = FetchResult(url="https://example.com/", status_code=200, headers={})

    verdict = assess_waf(baseline, session=requests.Session(), probe=True)

    assert verdict["state"] == "inconclusive" and verdict["probe_sent"] is True


def test_html_report_gives_the_reason_when_the_normal_request_was_refused():
    from wafmap.report import render_html_report

    base = {"command": "discover", "target": "https://example.com", "detected": []}
    reason = "normal request was refused with HTTP 403 by a product wafmap can't identify"
    refused = render_html_report({**base, "waf_test": {"state": "inconclusive", "detail": reason, "probe_sent": False,
                                                      "response_of": "normal"}})
    # --probe was given and deliberately not sent: the report says why, and doesn't suggest --probe.
    assert "Normal request was refused with HTTP 403" in refused
    assert "run discover with the test request" not in refused
    passive = render_html_report({**base, "waf_test": {"state": "not_run", "detail": "not tested"}})
    assert "run discover with the test request" in passive and "Not tested." not in passive


def test_html_report_names_the_rate_that_was_reached():
    from wafmap.report import render_html_report

    summary = {"rps": 10, "window_seconds": 2, "total_requests": 20, "requests_sent": 20, "responses_received": 20,
               "statuses": {"200": 20}, "rate_limit_detected": False, "throughput_rps": 3.2, "below_target_rate": True,
               "worker_threads": 1, "first_status": 200, "method": "GET", "duration_seconds": 6.3}
    summary["rate_note"] = __import__("wafmap.rate_limiter", fromlist=["rate_note"]).rate_note(summary)
    page = render_html_report({"command": "rate-limit", "target": "https://example.com", "summary": summary})

    assert "No rate limiting at 3.2 requests per second." in page
    assert "No rate limiting at 10 requests per second" not in page
    assert "not the 10 asked for" in page


# ---- a failure at a host the site redirected to ---------------------------------------------------

def _failed_at(kind, url, text="boom"):
    """The exception requests raises when the request to `url` fails: it carries that request."""
    return kind(text, request=requests.Request("GET", url).prepare())


@pytest.mark.parametrize("kind, text, failed_at, message", [
    (requests.ConnectionError, "Failed to resolve 'login.example.net' ([Errno 8] nodename nor servname provided)",
     "https://login.example.net/start",
     "www.example.com redirects to login.example.net, which was not found in DNS."),
    (requests.ConnectionError, "[Errno 61] Connection refused", "http://login.example.net:8080/",
     "www.example.com redirects to login.example.net, which refused the connection on port 8080."),
    (requests.ConnectionError, "Connection reset by peer", "https://login.example.net/",
     "www.example.com redirects to login.example.net, which closed the connection without responding. "
     "A firewall may have dropped the request."),
    (requests.ConnectionError, "something else", "https://login.example.net/",
     "www.example.com redirects to login.example.net, which could not be connected to."),
    (requests.exceptions.ConnectTimeout, "timed out", "https://login.example.net/",
     "www.example.com redirects to login.example.net, which did not accept a connection within 5 s. "
     "It may be down or dropping traffic."),
    (requests.exceptions.ReadTimeout, "timed out", "https://login.example.net/",
     "www.example.com redirects to login.example.net, which accepted the connection but did not respond within 5 s."),
    (requests.exceptions.SSLError, "certificate verify failed", "https://login.example.net/",
     "www.example.com redirects to login.example.net, where the TLS handshake failed (certificate or protocol problem)."),
    # The same host on another port or scheme: no "redirects to", but the port is the one that failed.
    (requests.ConnectionError, "[Errno 61] Connection refused", "http://www.example.com:8080/",
     "www.example.com refused the connection on port 8080."),
    (requests.ConnectionError, "[Errno 61] Connection refused", "http://www.example.com/",
     "www.example.com refused the connection on port 80."),
    # The request that failed is the one that was named: the wording is the one it always had.
    (requests.ConnectionError, "[Errno 61] Connection refused", "https://www.example.com/",
     "www.example.com refused the connection on port 443."),
    (requests.ConnectionError, "Name or service not known", "https://www.example.com/",
     "www.example.com was not found in DNS. Check the hostname for typos."),
    (requests.exceptions.TooManyRedirects, "Exceeded 30 redirects.", "https://login.example.net/loop",
     "www.example.com redirected too many times."),
])
def test_a_failure_after_a_redirect_names_the_host_that_failed(kind, text, failed_at, message):
    assert discovery.describe_request_error(_failed_at(kind, failed_at, text), "https://www.example.com/", 5) == message


def test_a_failure_without_its_request_is_about_the_site_named():
    assert discovery.describe_request_error(requests.ConnectionError("Connection refused"), "https://www.example.com", 5) \
        == "www.example.com refused the connection on port 443."


# --- a redirect the HTTP client refuses before sending ----------------------------------------------

@pytest.mark.parametrize("kind, text", [
    (requests.exceptions.InvalidSchema, "No connection adapters were found for 'tel:123'"),
    (requests.exceptions.InvalidSchema, "No connection adapters were found for 'ftp://files.example.com/x'"),
    (requests.exceptions.InvalidURL, "Failed to parse: http://www.example.com:99999/"),
    (requests.exceptions.MissingSchema, "Invalid URL '//': No scheme supplied."),
])
def test_a_redirect_to_an_address_the_client_refuses_is_not_blamed_on_the_address_typed(kind, text):
    assert discovery.describe_request_error(kind(text), "https://www.example.com/", 5) \
        == "www.example.com answered with a redirect wafmap can't follow: the address it gives isn't valid."


@pytest.mark.parametrize("typed", ["http://www.example.com:99999/", "ftp://www.example.com/", "http://a..b/", ""])
def test_an_address_the_client_refuses_is_still_called_invalid_when_it_is_the_one_typed(typed):
    message = discovery.describe_request_error(requests.exceptions.InvalidURL("refused"), typed, 5)
    assert message == f"{typed or 'The target'} is not a valid URL or hostname."


# --- a body in a character set that is not one -------------------------------------------------------

@pytest.mark.parametrize("encoding", ["undefined", "idna", "no-such-charset"])
def test_a_page_in_a_character_set_that_is_not_a_text_encoding_is_still_read(encoding):
    page = _FakeResponse("https://www.example.com/", 200, {"Server": "cloudflare", "CF-Ray": "abc"},
                         body="Accès refusé".encode())
    page.encoding = encoding

    found = fetch("https://www.example.com", session=_FakeSession(page))

    assert found.status_code == 200 and found.body == "Accès refusé"
    assert found.headers["CF-Ray"] == "abc"  # the headers are what vendors are found in


def test_a_page_that_decodes_to_half_a_character_can_be_printed_and_saved():
    page = _FakeResponse("https://www.example.com/", 403, {}, body=b"Access denied. Incident \\ud800 id")
    page.encoding = "unicode_escape"

    body = fetch("https://www.example.com", session=_FakeSession(page)).body

    assert body == "Access denied. Incident \ufffd id"
    body.encode("utf-8")


# --- what counts as two signals, and which host a shared address belongs to --------------------------

def test_one_weak_header_with_another_value_on_a_redirect_hop_is_still_one_signal(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "Edge Cache", "patterns": [
        {"header": "x-cache", "contains": "hit", "weight": "weak"},
        {"header": "x-cache", "contains": "miss", "weight": "weak"},
    ]}])

    found = detect_waf_with_evidence([{"X-Cache": "MISS"}, {"X-Cache": "HIT"}])

    assert found["Edge Cache"]["confidence"] == "possible"
    assert len(found["Edge Cache"]["evidence"]) == 2  # both are still listed


def test_two_weak_cookies_are_still_two_signals(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "Edge Cache", "cookies": [
        {"name": "edge_a", "weight": "weak"}, {"name": "edge_b", "weight": "weak"}]}])

    found = detect_waf_with_evidence({}, cookies=["edge_a", "edge_b"])

    assert found["Edge Cache"]["confidence"] == "confirmed"


def test_a_matcher_value_that_is_not_text_matches_nothing(monkeypatch):
    _use_plugins(monkeypatch, [{"name": "Number", "patterns": [{"header": "x-num", "regex": 123}]},
                               {"name": "List", "patterns": [{"header": "x-num", "contains": ["1"]}]}])

    assert detect_waf({"X-Num": "123"}) == []


def test_a_vendor_found_by_an_address_the_final_host_shares_is_not_called_redirect_only(monkeypatch):
    monkeypatch.setattr(discovery, "fetch", lambda url, session=None, timeout=5: FetchResult(
        url="https://www.example.com/", status_code=200, headers={}, header_chain=[{}, {}],
        chain_urls=["https://www.example.com/", "https://example.com/"], redirects=["https://example.com/"],
    ))
    monkeypatch.setattr(discovery.socket, "gethostbyname_ex", _fake_dns({
        "example.com": ("example.com", [], ["104.16.1.1"]),
        "www.example.com": ("www.example.com", [], ["104.16.1.1"]),
    }))

    found = run_discovery("https://example.com").evidence["Cloudflare"]

    assert found["redirect_only"] is False and found["hosts"] == ["www.example.com"]
    assert discovery.vendor_label("Cloudflare", found) == "Cloudflare"
