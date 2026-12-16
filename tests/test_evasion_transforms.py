"""Evasion transforms (1.4.0): the two layers, each placement's normal encoding, parameters and fits."""
import json

import pytest
import requests

from wafmap import evasion_transforms as et
from wafmap.signature_tests import _header_safe

SQL = "' OR '1'='1' -- "
XSS = "<script>alert(1)</script>"
ODD = "a+b/c?d#e&f=g %zz é😀"


def _prepared(method="GET", **kwargs):
    return requests.Session().prepare_request(requests.Request(method, "http://wafmap.invalid/t", **kwargs))


# ---- normal encoding per placement: what the signature run sends for the plain payload ----

@pytest.mark.parametrize("value", [SQL, XSS, ODD, "plain"])
def test_query_and_form_normal_encoding_is_what_requests_sends(value):
    assert _prepared(params={"q": value}).url.split("?q=", 1)[1] == et.normal_wire("query", value)
    assert _prepared("POST", data={"q": value}).body == "q=" + et.normal_wire("form", value)


@pytest.mark.parametrize("value", ["/.git/config", "/a b", "x%zz", "é", "/?scan=true&payload={{%25%25eval%25%25}}"])
def test_path_normal_encoding_is_what_the_signature_run_sends(value):
    # requests (urllib3) also removes ".." segments and decodes %2e in a path, so a traversal payload in
    # the path is never sent as written on the normal path: evasion sends path variants exactly.
    url = "http://wafmap.invalid/t".rstrip("/") + "/" + value.lstrip("/")
    sent = requests.Session().prepare_request(requests.Request("GET", url)).path_url
    assert sent == "/t/" + et.normal_wire("path", value)


def test_json_cookie_and_header_normal_encoding():
    assert json.loads(_prepared("POST", json={"q": SQL}).body)["q"] == json.loads(et.normal_wire("json", SQL))
    assert et.normal_wire("cookie", "a;b,c\n") == _header_safe("a;b,c\n", ";,")
    assert et.normal_wire("header", "a\nb") == _header_safe("a\nb")
    assert et.normal_wire("multipart", SQL) == SQL and et.normal_wire("body", SQL) == SQL


# ---- the two layers ----

def test_value_transforms_keep_the_placements_normal_encoding():
    # Sent as written, "&#60;" would start the URL fragment at "#" and cut the query short.
    out = et.render("<b>", [{"html_entities": {"form": "decimal"}}], "query")
    assert out.value == "&#60;b&#62;"
    assert out.wire == "%26%2360%3Bb%26%2362%3B" and out.encoding == "normal"


def test_an_encoding_replaces_the_normal_encoding():
    assert et.render("' OR", [{"percent_encode": {}}], "query").wire == "%27%20%4F%52"
    assert et.render("' OR", [{"percent_encode": {"hex": "lower"}}], "query").wire == "%27%20%4f%52"
    assert et.render("'", [{"double_percent_encode": {"chars": "special"}}], "query").wire == "%2527"
    assert et.render("a'", [{"double_percent_encode": "all"}], "query").wire == "%2561%2527"
    out = et.render("a' b", [{"percent_u": None}], "query")
    assert out.wire == "a%u0027%u0020b" and out.encoding == "percent_u"


def test_percent_u_writes_utf16_code_units():
    assert et.render("é😀~", [{"percent_u": None}], "path").wire == "%u00E9%uD83D%uDE00~"


def test_value_transforms_run_before_the_encoding():
    out = et.render("a b", [{"replace": {" ": "/**/"}}, {"percent_encode": {}}], "query")
    assert out.value == "a/**/b" and out.wire == "%61%2F%2A%2A%2F%62"


# ---- value transforms ----

def test_case_modes():
    assert et.render("Select x", [{"case": "upper"}], "query").value == "SELECT X"
    assert et.render("Select x", [{"case": {"mode": "lower"}}], "query").value == "select x"
    assert et.render("select x1y", [{"case": "alternate"}], "query").value == "SeLeCt X1y"


def test_scrambled_case_is_the_same_for_the_same_seed():
    one = et.render("select from where union", [{"case": "scrambled"}], "query", seed="sql/boolean_true").value
    again = et.render("select from where union", [{"case": "scrambled"}], "query", seed="sql/boolean_true").value
    assert one == again and one.lower() == "select from where union"


def test_replace_is_literal_one_pass_longest_first():
    assert et.render("a  b c", [{"replace": {" ": "/**/", "  ": "\t"}}], "query").value == "a\tb/**/c"
    assert et.render("ab", [{"replace": {"a": "b", "b": "c"}}], "query").value == "bc"  # no chaining
    assert et.render("a.*b", [{"replace": {".*": "X"}}], "query").value == "aXb"  # not a regex


# ---- request transforms ----

def test_request_transforms_are_recorded_for_the_sender():
    out = et.render(SQL, [{"placement": "form"}, {"pad_body": {"bytes": 8192}}, {"content_type": "text/plain"}],
                    "query")
    assert (out.placement, out.pad_bytes, out.content_type) == ("form", 8192, "text/plain")
    assert out.wire == et.normal_wire("form", SQL)
    assert et.render(SQL, [{"duplicate_param": "payload_first"}], "query").duplicate == "payload_first"
    assert et.render(SQL, [{"pad_body": 2048}], "json").pad_bytes == 2048


def test_a_value_too_long_once_transformed_is_refused():
    with pytest.raises(et.TransformError, match="8 KB"):
        et.render("<" * 2000, [{"html_entities": None}], "query")


def test_a_variant_that_changes_nothing_is_the_plain_payload():
    assert et.same_as_plain(et.render("123", [{"case": "upper"}], "query"), "123", "query")
    assert not et.same_as_plain(et.render("abc", [{"case": "upper"}], "query"), "abc", "query")
    assert not et.same_as_plain(et.render("123", [{"placement": "form"}], "query"), "123", "query")
    assert not et.same_as_plain(et.render("123", [{"duplicate_param": None}], "query"), "123", "query")


# ---- parameters and pipelines ----

@pytest.mark.parametrize("transforms, message", [
    ([{"rot13": None}], "unknown transform"),
    ([{"case": "sideways"}], "mode must be one of"),
    ([{"case": None}], "needs mode"),
    ([{"replace": {}}], "mapping of literal text"),
    ([{"replace": {"": "x"}}], "1-64 characters"),
    ([{"replace": {"a": 1}}], "replacement must be text"),
    ([{"replace": {str(i): "x" for i in range(21)}}], "at most 20 pairs"),
    ([{"percent_encode": {"chars": "special"}}], "chars must be one of all"),
    ([{"percent_encode": {"spaces": "plus"}}], "has no setting"),
    ([{"percent_u": {"x": 1}}], "takes no settings"),
    ([{"placement": "header"}], "must be one of query, form, json, multipart"),
    ([{"content_type": "text/html; boundary=x"}], "must be one of"),
    ([{"pad_body": {"bytes": 512}}], "1024 to 1048576"),
    ([{"pad_body": 2 * 1024 * 1024}], "1024 to 1048576"),
    ([{"pad_body": True}], "1024 to 1048576"),
    ([{"case": "upper", "replace": {"a": "b"}}], "must be one transform"),
    (["case"], "must be one transform"),
    ([], "non-empty list"),
    ("case", "non-empty list"),
    ([{"case": "upper"}] * 9, "at most 8"),
    ([{"percent_encode": {}}, {"percent_u": None}], "at most one encoding"),
    ([{"percent_encode": {}}, {"case": "upper"}], "comes after the encoding"),
    ([{"placement": "form"}, {"placement": "json"}], "once per variant"),
    ([{"placement": "json"}, {"percent_encode": {}}], "fit no placement"),
    ([{"duplicate_param": None}, {"pad_body": 4096}, {"placement": "query"}], "fit no placement"),
])
def test_bad_pipelines_are_refused(transforms, message):
    problem = et.pipeline_problem(transforms)
    assert problem and message in problem


@pytest.mark.parametrize("transforms", [
    [{"case": "alternate"}],
    [{"replace": {" ": "/**/"}}, {"double_percent_encode": {"chars": "special"}}],
    [{"placement": "form"}, {"pad_body": {"bytes": 131072}}],
    [{"placement": "json"}, {"content_type": "text/plain"}],
    [{"duplicate_param": {"order": "payload_last"}}],
    [{"percent_u": None}],
    [{"html_entities": {"form": "hex"}}],
])
def test_good_pipelines_pass(transforms):
    assert et.pipeline_problem(transforms) is None


# ---- which payloads a variant fits ----

def test_a_payload_sent_in_a_header_gets_only_text_changes():
    for transforms, ok in (([{"case": "alternate"}], True), ([{"replace": {" ": "\t"}}], True),
                           ([{"percent_encode": {}}], False), ([{"duplicate_param": None}], False),
                           ([{"pad_body": 8192}], False), ([{"placement": "form"}], False)):
        assert et.fits(transforms, "header", can_move=False) is ok, transforms


def test_path_query_and_body_fits():
    assert et.fits([{"percent_u": None}], "path", can_move=False)
    assert not et.fits([{"duplicate_param": None}], "path", can_move=False)
    assert et.fits([{"duplicate_param": None}], "query", can_move=True)
    assert not et.fits([{"percent_u": None}], "form", can_move=True)
    assert et.fits([{"case": "upper"}], "body", can_move=False)
    assert not et.fits([{"percent_encode": {}}], "body", can_move=False)


def test_moving_needs_a_payload_that_can_move():
    moved = [{"placement": "json"}, {"pad_body": 8192}]
    assert et.fits(moved, "query", can_move=True)
    assert et.fits(moved, "cookie", can_move=True)
    assert not et.fits(moved, "query", can_move=False)


def test_sent_in_only_narrows():
    assert et.fits([{"case": "upper"}], "query", True, narrow_to=["query", "form"])
    assert not et.fits([{"case": "upper"}], "cookie", True, narrow_to=["query", "form"])
    assert not et.fits([{"percent_encode": {}}], "json", True, narrow_to=["json"])


def test_every_transform_has_a_layer_and_a_fit():
    assert set(et.LAYERS) == set(et.FITS) | {"placement"}
    assert all(fit <= set(et.PLACEMENTS) for fit in et.FITS.values())


@pytest.mark.parametrize("plugin, placement, expected", [
    ({}, "query", "query"),
    ({}, "form", "form"),
    ({}, "cookie", "cookie"),
    ({}, "header", "header"),
    ({"request": {"header": "User-Agent"}}, "form", "header"),
    ({"request": {"location": "path"}}, "json", "path"),
    ({"request": {"method": "POST", "param": "id"}}, "query", "form"),
    ({"request": {"method": "POST"}}, "query", "body"),
    ({"request": {"method": "POST", "multipart": {"file": {}}}}, "query", "multipart"),
])
def test_sent_in_follows_the_signature_run(plugin, placement, expected):
    assert et.sent_in(plugin, placement) == expected


def test_requests_rewrites_dot_segments_in_a_path():
    # Why path variants need exact sending: the normal path can't send "../" or "%2e%2e/" as written.
    def path(value):
        return requests.Session().prepare_request(requests.Request("GET", "http://wafmap.invalid/t/" + value)).path_url
    assert path("../../etc/passwd") == "/etc/passwd"
    assert path("%2e%2e/x") == "/t/../x"
