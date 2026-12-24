"""The evasion phase (1.4.0): controls, planning, exact sending, checks and results, against a fake WAF."""
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from wafmap import evasion, exact_send
from wafmap import evasion_transforms as et
from wafmap import signature_tests as sig
from wafmap.request_options import build as build_options

SQL = "' OR '1'='1' -- "
SQL_PLUGIN = {"name": "SQL_Injection", "id": "sql-injection", "version": "1.0.0", "_source": "bundled",
              "payloads": [{"id": "boolean_true", "payload": SQL}]}
UA_PLUGIN = {"name": "Bad_UA", "id": "bad-ua", "request": {"header": "User-Agent"},
             "payloads": [{"id": "sqlmap", "payload": "sqlmap/1.0 ' OR '1'='1"}]}


def technique(name, family, variants, applies_to=None):
    return {"name": name, "id": name.lower().replace("_", "-"), "version": "1.0.0", "family": family,
            "_source": "local", "applies_to": applies_to or {"categories": ["SQL_Injection", "Bad_UA"]},
            "variants": [{"id": vid, "transforms": transforms} for vid, transforms in variants]}


CASE = technique("CASE_ALTERNATION", "syntax", [("alternate", [{"case": "alternate"}])])
ENCODINGS = technique("ENCODINGS", "encoding", [
    ("percent_all", [{"percent_encode": {}}]),
    ("double", [{"double_percent_encode": {"chars": "special"}}]),
    ("percent_u", [{"percent_u": None}]),
])
BODY = technique("BODY_LIMIT", "request", [
    ("form_8k", [{"placement": "form"}, {"pad_body": {"bytes": 8192}}]),
    ("form_128k", [{"placement": "form"}, {"pad_body": {"bytes": 131072}}]),
], applies_to="any")


class FakeWaf(BaseHTTPRequestHandler):
    """Decodes the request once, then blocks a case-sensitive SQL pattern. Bodies over 100 KB get 400
    (like ModSecurity's body limit); a target with %u gets 400 (a strict server, in front of the WAF);
    block_all blocks everything else (a WAF that blocks the client as a whole); refuse_json answers 403
    to every request labelled application/json, whatever it carries; limit_posts names the POST requests,
    counted from 1, that get HTTP 429 (with Retry-After when retry_after is set)."""
    protocol_version = "HTTP/1.1"
    seen = []
    state = {"block_all": False}

    def _answer(self, body: bytes):
        raw_target = self.path
        self.seen.append({"method": self.command, "target": raw_target, "body": body,
                          "headers": dict(self.headers)})
        if "%u" in raw_target:
            return self._send(400, b"bad request")
        if self.state["block_all"]:
            return self._send(403, b"blocked")
        if self.state.get("refuse_json") and self.headers.get("Content-Type") == "application/json":
            return self._send(403, b"no JSON here")
        if self.command == "POST":
            self.state["posts"] = self.state.get("posts", 0) + 1
            if self.state["posts"] in self.state.get("limit_posts", ()):
                wait = self.state.get("retry_after")
                return self._send(429, b"slow down", {"Retry-After": wait} if wait else {})
        if len(body) > 100 * 1024:
            return self._send(400, b"request body too large")
        seen = " ".join([urllib.parse.unquote_plus(raw_target), urllib.parse.unquote_plus(body.decode("latin-1")),
                         self.headers.get("Cookie", ""), self.headers.get("Referer", ""),
                         self.headers.get("User-Agent", "")])
        if "OR '1'='1" in seen:
            return self._send(403, b"blocked")
        if self.state.get("drop_variants") and "'1'='1" in urllib.parse.unquote_plus(seen).lower():
            self.close_connection = True  # a WAF that resets the connection on what it decodes as an attack
            self.connection.shutdown(socket.SHUT_RDWR)
            return None
        return self._send(200, b"ok")

    def _send(self, code, body, headers=None):
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._answer(b"")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._answer(self.rfile.read(length))

    def log_message(self, *args):
        pass


@pytest.fixture
def waf():
    FakeWaf.seen = []
    FakeWaf.state = {"block_all": False, "drop_variants": False, "refuse_json": False, "posts": 0,
                     "limit_posts": (), "retry_after": "7"}
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeWaf)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/t", FakeWaf
    server.shutdown()


def _signature(url, plugins, session, placements=None):
    return sig.run_signature_test(url, plugins, session, timeout=5, placements=placements)


def _by_variant(result):
    return {r["variant_id"]: r for r in result["rows"]}


# ---- a whole run ----

def test_a_run_reports_held_and_got_through(waf):
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    assert [r["status"] for r in signature["rows"]] == [sig.BLOCKED]
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [CASE, ENCODINGS, BODY], session)
    assert result["not_run"] is None and result["stopped"] is None
    rows = _by_variant(result)
    assert rows["alternate"]["result"] == evasion.GOT_THROUGH  # the WAF matches case-sensitively
    assert rows["alternate"]["got_through_transformed"] is True
    assert rows["double"]["result"] == evasion.GOT_THROUGH  # it decodes only once
    assert rows["percent_all"]["result"] == evasion.HELD
    assert rows["form_8k"]["result"] == evasion.HELD and rows["form_8k"]["placement"] == "form"
    # %u: the server answers 400 where the normal request got 200: neither held nor got through
    assert rows["percent_u"]["status"] == sig.ERROR and rows["percent_u"]["result"] is None
    assert "answered differently from the normal request" in rows["percent_u"]["reason"]
    # 128 KB: the site refuses even a harmless padded body, so the variant is skipped, not held
    skipped = {s["variant_id"]: s["reason"] for s in result["skipped_variants"]}
    assert "refuses this request shape even with a harmless value (HTTP 400)" in skipped["form_128k"]
    summary = result["summary"]
    assert (summary["held"], summary["got_through"], summary["errors"]) == (2, 2, 1)
    assert summary["resilience_pct"] == 50.0 and summary["judged"] is False and summary["resilience"] is None
    assert summary["controls"] == 1 and summary["skipped_variants"] == 1
    assert result["sent_requests"] <= result["planned_requests"]
    # signature rows are untouched
    assert [r["status"] for r in signature["rows"]] == [sig.BLOCKED]


def test_variants_reach_the_site_byte_for_byte(waf):
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    server.seen.clear()
    evasion.run_evasion(url, signature, [SQL_PLUGIN], [ENCODINGS], session)
    targets = [s["target"] for s in server.seen]
    assert "/t?q=" + et.render(SQL, [{"percent_u": None}], "query").wire in targets
    assert "/t?q=%27%20%4F%52%20%27%31%27%3D%27%31%27%20%2D%2D%20" in targets
    assert "/t?q=%2527%2520OR%2520%25271%2527%253D%25271%2527%2520--%2520" in targets


def test_row_fields(waf):
    url, _ = waf
    session = requests.Session()
    result = evasion.run_evasion(url, _signature(url, [SQL_PLUGIN], session), [SQL_PLUGIN], [CASE], session)
    row = result["rows"][0]
    assert row["category"] == "SQL_Injection" and row["id"] == "boolean_true"
    assert (row["technique"], row["technique_id"], row["technique_version"], row["technique_source"]) == (
        "CASE_ALTERNATION", "case-alternation", "1.0.0", "local")
    assert (row["family"], row["variant_id"], row["transforms"]) == ("syntax", "alternate", ["case"])
    assert row["control_id"] == "sql-injection/boolean_true@query" and row["control_basis"] == "status"
    assert row["wire_value"] == et.normal_wire("query", et.render(SQL, [{"case": "alternate"}], "query").value)
    assert result["techniques"][0] == {"name": "CASE_ALTERNATION", "id": "case-alternation", "version": "1.0.0",
                                       "source": "local", "family": "syntax", "description": ""}


def test_each_technique_is_listed_with_its_description_on_one_line(waf):
    url, _ = waf
    session = requests.Session()
    described = {**CASE, "description": "Mixes upper and\n  lower case, letter by letter.\n"}
    result = evasion.run_evasion(url, _signature(url, [SQL_PLUGIN], session), [SQL_PLUGIN], [described, ENCODINGS],
                                 session)
    listed = evasion.export(result, {})["techniques"]
    assert [t["description"] for t in listed] == ["Mixes upper and lower case, letter by letter.", ""]


def test_a_header_payload_gets_text_changes_only(waf):
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [UA_PLUGIN], session)
    assert signature["rows"][0]["status"] == sig.BLOCKED
    result = evasion.run_evasion(url, signature, [UA_PLUGIN], [CASE, ENCODINGS, BODY], session)
    assert [r["variant_id"] for r in result["rows"]] == ["alternate"]
    assert server.seen[-1]["headers"]["User-Agent"] == et.render(UA_PLUGIN["payloads"][0]["payload"],
                                                                 [{"case": "alternate"}], "header").value


# ---- when it doesn't run ----

def test_only_confirmed_blocks_become_controls():
    rows = [{"status": sig.BLOCKED, "basis": "dropped", "category": "A", "placement": "query"},
            {"status": sig.PASSED, "basis": None, "category": "A", "placement": "query"},
            {"status": sig.BLOCKED, "basis": "status", "category": "A", "placement": "query", "id": "1"},
            {"status": sig.BLOCKED, "basis": "block_page", "category": "A", "placement": "query", "id": "2"},
            {"status": sig.BLOCKED, "basis": "status", "category": "A", "placement": "form", "id": "3"}]
    assert [r["id"] for r in evasion.pick_controls({"rows": rows}, "first")] == ["1", "3"]
    assert [r["id"] for r in evasion.pick_controls({"rows": rows}, "all")] == ["1", "2", "3"]


@pytest.mark.parametrize("signature, reason", [
    ({"baseline": {"error": "x"}, "rows": []}, "normal request failed"),
    ({"baseline": {}, "stopped": "Stopped early: 3 responses in a row were HTTP 429.", "rows": []}, "stopped early"),
    ({"baseline": {}, "stopped": None, "rows": [{"status": sig.PASSED}]}, "confirmed no blocks"),
])
def test_no_phase_without_a_usable_signature_run(signature, reason):
    session = requests.Session()
    result = evasion.run_evasion("http://wafmap.invalid/", signature, [SQL_PLUGIN], [CASE], session)
    assert reason in result["not_run"] and result["rows"] == [] and result["sent_requests"] == 0


def test_over_budget_nothing_is_sent(waf):
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    server.seen.clear()
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [CASE, ENCODINGS, BODY], session, max_requests=3)
    assert "more than the limit of 3" in result["not_run"] and server.seen == [] and result["sent_requests"] == 0
    assert result["planned_requests"] > 3


def test_a_variant_that_moves_the_payload_is_planned_once(waf):
    """With every placement, a variant with `placement: form` sends the same request whichever
    placement the control came from: it is sent once, not once per placement."""
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session, placements=["query", "json", "cookie"])
    assert len(evasion.pick_controls(signature)) == 3
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [BODY], session)
    form_8k = [r for r in result["rows"] if r["variant_id"] == "form_8k"]
    assert len(form_8k) == 1
    bodies = [s for s in server.seen if s["method"] == "POST" and len(s["body"]) > 8000 and b"OR" in s["body"]]
    assert len(bodies) == 1


def test_the_request_limit_is_a_hard_cap(waf):
    """Each dropped connection costs one more request (the shape's normal request after it): the
    limit still holds, the count is exact, and the phase stops with what it has."""
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    server.state["drop_variants"] = True
    planned = evasion.run_evasion(url, signature, [SQL_PLUGIN], [CASE, ENCODINGS], session,
                                  max_requests=1)["planned_requests"]
    server.seen.clear()
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [CASE, ENCODINGS], session, max_requests=planned)
    assert len(server.seen) == result["sent_requests"] <= planned
    assert result["stopped"].startswith(f"Stopped at the request limit of {planned}")
    assert result["summary"]


def test_a_dropped_connection_is_only_possibly_held(waf):
    """A WAF that resets the connection on a variant: the row is a possible block, never counted as
    held (a backend that crashes on encoded input would otherwise look like a strong WAF)."""
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    server.state["drop_variants"] = True
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [CASE], session)
    row = _by_variant(result)["alternate"]
    assert row["dropped"] and row["result"] is None and not row["got_through_transformed"]
    summary = result["summary"]
    assert summary["held"] == 0 and summary["dropped"] == 1 and summary["resilience"] is None
    text, kind = evasion.headline(summary)
    assert "possibly held" in text and kind == "unknown"


def test_a_client_blocked_after_the_signature_run_stops_it(waf):
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    server.state["block_all"] = True
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [CASE, ENCODINGS], session)
    assert result["rows"] == [] and "refuses wafmap's normal request too" in result["not_run"]
    assert "seems to block the whole client after attack payloads" in result["not_run"] and "delay" not in result["not_run"]


def test_a_client_blocked_mid_run_turns_held_rows_into_errors(waf):
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    many = technique("MANY", "syntax", [(f"v{i}", [{"replace": {" ": " " * (i + 2)}}]) for i in range(14)])

    answered = []

    def progress(done, _name):
        answered.append(done)
        if len(answered) == 2:
            server.state["block_all"] = True  # from the third variant on, everything is refused

    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [many], session, on_progress=progress)
    assert result["stopped"].startswith("Stopped early: the site now refuses wafmap's normal request too")
    assert "seems to block the whole client after attack payloads" in result["stopped"] and "delay" not in result["stopped"]
    statuses = [r["status"] for r in result["rows"]]
    assert len(statuses) == 2 + evasion.RECHECK_AFTER_HELD
    assert all(s == sig.ERROR for s in statuses[2:])
    assert all(r["reason"] == "the site was refusing every request from wafmap" for r in result["rows"][2:])
    assert result["summary"]["held"] == sum(1 for r in result["rows"][:2] if r["result"] == evasion.HELD)


def test_an_error_after_held_rows_leaves_them_waiting_for_the_client_check(waf):
    """The site starts refusing the client, and the last variant ends in an error. The check after
    the last variant still runs, and the rows that looked held before the error become errors."""
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    comments = technique("COMMENTS", "syntax", [(f"v{i}", [{"replace": {"-- ": "#" * (i + 1)}}]) for i in range(3)])
    percent_u = technique("PERCENT_U", "syntax", [("percent_u", [{"percent_u": None}])])

    answered = []

    def progress(done, _name):
        answered.append(done)
        if len(answered) == 1:
            server.state["block_all"] = True  # from the second variant on, the client is refused

    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [comments, percent_u], session, on_progress=progress)
    assert [r["variant_id"] for r in result["rows"]] == ["v0", "v1", "v2", "percent_u"]
    assert [r["status"] for r in result["rows"]] == [sig.ERROR] * 4
    assert all(r["reason"] == "the site was refusing every request from wafmap" for r in result["rows"][:3])
    assert "answered differently from the normal request" in result["rows"][3]["reason"]
    assert result["stopped"].startswith("After the last variant, the site now refuses wafmap's normal request too")
    assert "The last 3 held results are errors" in result["stopped"]
    assert result["summary"]["held"] == 0 and result["summary"]["errors"] == 4
    assert result["sent_requests"] <= result["planned_requests"]


def test_a_placement_the_site_refuses_whatever_it_carries_gives_no_control_there(waf):
    """The site answers 403 to every JSON request, harmless or not. The plain payload's 403 in a JSON
    body is then not a block, so a variant that relabels the JSON body has nothing to be compared with:
    it is skipped, not reported as got through."""
    url, server = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    server.state["refuse_json"] = True
    relabelled = technique("JSON_AS_TEXT", "request", [
        ("json_as_text", [{"case": "alternate"}, {"placement": "json"}, {"content_type": "text/plain"}])])
    server.seen.clear()
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [relabelled], session)
    assert result["rows"] == [] and result["summary"]["got_through"] == 0
    assert [s["reason"] for s in result["skipped_variants"]] == [
        "JSON body: the site refuses this request shape even with a harmless value (HTTP 403)"]
    # Nothing attack-like went out as JSON: the relabelled harmless request, then the plain one, refused.
    posts = [s for s in server.seen if s["method"] == "POST"]
    assert [s["headers"]["Content-Type"] for s in posts] == ["text/plain", "application/json"]
    assert all(b"1'='1" not in s["body"].lower() for s in posts)
    assert result["sent_requests"] == len(server.seen) <= result["planned_requests"]


def test_the_plain_shape_of_a_moved_payload_is_planned_and_counted(waf):
    result, server, _ = _padded_run(waf, None, limit_posts=())
    assert [r["result"] for r in result["rows"]] == [evasion.HELD]
    # The client check, the padded form's harmless request, the plain form's harmless request, the
    # plain payload in a form, the variant, and the client check after the last held variant.
    assert result["planned_requests"] == result["sent_requests"] == len(server.seen) == 6
    assert evasion.upper_bound([SQL_PLUGIN], [PADDED], ["query"]) == 6


def test_a_variant_identical_to_the_plain_payload_is_not_sent(waf):
    url, _ = waf
    session = requests.Session()
    plugin = {"name": "SQL_Injection", "payloads": [{"id": "digits", "payload": "1' OR '1'='1"}]}
    upper = technique("UPPER", "syntax", [("upper", [{"case": "upper"}]), ("lower", [{"case": "lower"}])])
    plugin_signature = _signature(url, [plugin], session)
    result = evasion.run_evasion(url, plugin_signature, [plugin], [upper], session)
    assert [r["variant_id"] for r in result["rows"]] == ["lower"]  # "OR" is already upper case
    assert result["skipped_variants"] == [{"technique": "UPPER", "variant_id": "upper",
                                           "control_id": "sql_injection/digits@query",
                                           "reason": "same as the plain payload"}]


def test_techniques_apply_by_category_or_tag():
    assert evasion.applies({"applies_to": "any"}, SQL_PLUGIN)
    assert evasion.applies({"applies_to": {"categories": ["sql-injection"]}}, SQL_PLUGIN)
    assert not evasion.applies({"applies_to": {"categories": ["XSS"]}}, SQL_PLUGIN)
    assert evasion.applies({"applies_to": {"tags": ["sqli"]}}, {**SQL_PLUGIN, "tags": ["sqli"]})
    assert evasion.applies({"applies_to": {"sent_in": ["query"]}}, SQL_PLUGIN)
    assert not evasion.applies({"applies_to": None}, SQL_PLUGIN)


# ---- building requests ----

def _built(rendered, plugin=None, url="http://wafmap.invalid/t"):
    return evasion.build_request(requests.Session(), url, plugin or {}, rendered)


def test_build_request_per_placement():
    r = et.render("a b", [{"duplicate_param": "payload_last"}], "query")
    assert _built(r, url="http://wafmap.invalid/t?x=1#frag").url == "http://wafmap.invalid/t?x=1&q=wafmap&q=a+b"
    r = et.render("a b", [{"placement": "form"}, {"pad_body": 1024}, {"content_type": "text/plain"}], "query")
    p = _built(r)
    assert p.method == "POST" and p.body == ("wafmap_pad=" + "a" * 1024 + "&q=a+b").encode()
    assert p.headers["Content-Type"] == "text/plain" and p.headers["Content-Length"] == str(len(p.body))
    p = _built(et.render('a"b', [{"placement": "json"}, {"pad_body": 1024}], "query"))
    assert p.body == ('{"wafmap_pad": "' + "a" * 1024 + '", "q": "a\\"b"}').encode()
    assert p.headers["Content-Type"] == "application/json"
    assert _built(et.render("a;b", [{"case": "upper"}], "cookie")).headers["Cookie"] == "q=A%3BB"
    assert _built(et.render("x", [{"case": "upper"}], "header")).headers["Referer"] == "X"
    assert _built(et.render("x", [{"case": "upper"}], "header"), {"request": {"header": "User-Agent"}}
                  ).headers["User-Agent"] == "X"
    assert _built(et.render("../x", [{"percent_u": None}], "path")).url == "http://wafmap.invalid/t/..%u002Fx"
    p = _built(et.render("v", [{"placement": "multipart"}, {"pad_body": 1024}], "query"))
    assert p.body.index(b'name="wafmap_pad"') < p.body.index(b'name="q"')
    assert p.headers["Content-Type"].startswith("multipart/form-data; boundary=")
    p = _built(et.render("raw", [{"case": "upper"}], "body"), {"request": {"method": "POST"}})
    assert p.method == "POST" and p.body == b"RAW"
    assert getattr(p, exact_send.EXACT_ATTR) is True


# ---- exact sending ----

def test_exact_sending_keeps_marked_requests_and_restores_the_session(waf):
    url, server = waf
    session = requests.Session()
    before = dict(session.adapters)
    with exact_send.exact_sending(session):
        p = session.prepare_request(requests.Request("GET", url))
        p.url = url + "?q=%u0027%2e"
        session.send(exact_send.mark_exact(p), timeout=5)
        session.get(url + "?q=%u0027%2e", timeout=5)
    assert [s["target"] for s in server.seen] == ["/t?q=%u0027%2e", "/t?q=%25u0027%252E"]  # unmarked: requests re-encodes it
    assert session.adapters == before


def test_exact_sending_keeps_request_options(waf):
    url, server = waf
    session = requests.Session()
    build_options(headers=["X-Test: 1"], cookie="sid=abc").apply(session, url)
    with exact_send.exact_sending(session):
        p = session.prepare_request(requests.Request("GET", url, headers={"Cookie": "q=a "}))
        session.send(exact_send.mark_exact(p), timeout=5)
    headers = server.seen[-1]["headers"]
    assert headers["X-Test"] == "1" and headers["Cookie"] == "sid=abc; q=a "


def test_exact_sending_maps_errors_like_requests():
    session = requests.Session()
    with exact_send.exact_sending(session):
        p = exact_send.mark_exact(session.prepare_request(requests.Request("GET", "http://127.0.0.1:9/")))
        with pytest.raises(requests.ConnectionError) as caught:
            session.send(p, timeout=2)
    assert not isinstance(caught.value, requests.Timeout)


def test_an_https_proxy_sends_only_what_the_client_leaves_alone():
    assert exact_send.can_send_exactly("http://x/", {"http": "http://proxy:8080"})
    assert not exact_send.can_send_exactly("http://x/", {"http": "https://proxy:8443"})
    session = requests.Session()
    settings = {"exact": False, "proxies": {}, "verify": True, "cert": None}
    with pytest.raises(evasion._CantSendExactly, match="https:// proxy"):
        evasion._send_one(session, "http://wafmap.invalid/t", {}, et.render("'", [{"percent_u": None}], "query"),
                          1, settings)


def test_progress_counts_requests_against_the_planned_total(waf):
    url, _ = waf
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    planned, seen = [], []
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [CASE, ENCODINGS], session,
                                 on_planned=planned.append, on_progress=lambda done, _n: seen.append(done))
    assert seen and seen == sorted(seen) and seen[-1] <= planned[0]
    assert seen[-1] == min(result["sent_requests"], result["planned_requests"])


# ---- a rate limit on Evasion's own checks ----

PADDED = technique("PADDED_FORM", "request", [("form_8k", [{"placement": "form"}, {"pad_body": {"bytes": 8192}}])],
                   applies_to="any")


def _instant_waits(monkeypatch):
    """Waits take no time: _sleep moves a fake clock. Returns the seconds slept."""
    now, slept = [1000.0], []
    monkeypatch.setattr(sig.time, "monotonic", lambda: now[0])

    def sleep(seconds):
        slept.append(seconds)
        now[0] += seconds

    monkeypatch.setattr(sig, "_sleep", sleep)
    return slept


def _padded_run(waf, monkeypatch, limit_posts, retry_after="7", **kwargs):
    """A query-string control reshaped into a padded form body. Its POST requests are, in order:
    the padded form's harmless request, the plain form's harmless request, the plain payload in a
    form, then the variant. Without monkeypatch nothing is expected to wait."""
    url, server = waf
    slept = _instant_waits(monkeypatch) if monkeypatch else []
    session = requests.Session()
    signature = _signature(url, [SQL_PLUGIN], session)
    server.state.update(posts=0, limit_posts=limit_posts, retry_after=retry_after)
    server.seen.clear()
    result = evasion.run_evasion(url, signature, [SQL_PLUGIN], [PADDED], session, **kwargs)
    return result, server, slept


def test_a_rate_limited_shape_check_is_waited_out_and_sent_again(waf, monkeypatch):
    waited = []
    result, server, slept = _padded_run(waf, monkeypatch, limit_posts={1}, on_wait=waited.append)
    assert [r["result"] for r in result["rows"]] == [evasion.HELD] and result["skipped_variants"] == []
    assert (result["waits"], result["waited_seconds"]) == (1, 7.0) and round(sum(slept)) == 7
    assert waited == [7.0, 0]
    # The harmless request twice, the plain form's harmless request, then the plain payload, then the
    # variant; each one counted.
    posts = [s for s in server.seen if s["method"] == "POST"]
    assert len(posts) == 5 and b"OR" not in posts[0]["body"] + posts[1]["body"] + posts[2]["body"]
    assert result["sent_requests"] == len(server.seen)


def test_a_shape_still_rate_limited_after_the_waits_is_skipped(waf, monkeypatch):
    result, server, _ = _padded_run(waf, monkeypatch, limit_posts=set(range(1, 50)))
    assert result["rows"] == []
    assert [s["reason"] for s in result["skipped_variants"]] == [
        "Form body, 8 KB of padding: its normal request was rate limited "
        f"(HTTP 429 again after waiting {sig.RETRIES_PER_PAYLOAD} times)"]
    assert result["waits"] == sig.RETRIES_PER_PAYLOAD
    # Nothing attack-like went out in that shape.
    posts = [s for s in server.seen if s["method"] == "POST"]
    assert len(posts) == 1 + sig.RETRIES_PER_PAYLOAD and all(b"OR" not in s["body"] for s in posts)


@pytest.mark.parametrize("retry_after, why", [
    (None, "(HTTP 429)"), ("600", "(HTTP 429, and the site asked to wait 600 s; wafmap waits at most 30 s)")])
def test_a_shape_check_is_not_waited_for_without_a_usable_retry_after(waf, monkeypatch, retry_after, why):
    result, _, slept = _padded_run(waf, monkeypatch, limit_posts={1}, retry_after=retry_after)
    assert result["rows"] == [] and result["waits"] == 0 and slept == []
    reason = result["skipped_variants"][0]["reason"]
    assert reason == "Form body, 8 KB of padding: its normal request was rate limited " + why


@pytest.mark.parametrize("limited_post", [2, 3])  # the plain form's harmless request, the plain payload in it
def test_a_rate_limited_plain_payload_check_is_waited_out_too(waf, monkeypatch, limited_post):
    """The plain payload in the new placement is the control there: a 429 on it, or on the harmless
    request sent before it, is waited out, not read as "not blocked"."""
    result, _, _ = _padded_run(waf, monkeypatch, limit_posts={limited_post})
    assert [r["result"] for r in result["rows"]] == [evasion.HELD] and result["skipped_variants"] == []
    assert result["waits"] == 1


def test_stopping_during_a_shape_check_wait_stops_the_run(waf, monkeypatch):
    stop = []
    result, server, _ = _padded_run(waf, monkeypatch, limit_posts={1}, on_wait=lambda s: stop.append(s),
                                    should_stop=lambda: bool(stop))
    assert result["stopped"].startswith("Stopped by you") and result["rows"] == []
    assert len([s for s in server.seen if s["method"] == "POST"]) == 1


def test_skip_reasons_are_grouped_largest_first():
    skipped = [{"reason": "b"}, {"reason": "a"}, {"reason": "b"}, {"reason": "c"}, {}]
    assert evasion.skip_reasons(skipped) == [
        {"reason": "b", "count": 2}, {"reason": "a", "count": 1}, {"reason": "c", "count": 1},
        {"reason": "no reason recorded", "count": 1}]
    assert evasion.skip_reasons(None) == []
