# wafmap/report.py
"""HTML and JSON reports. Each HTML report is one self-contained file: the logo is inline SVG,
the fonts are the reader's own, and nothing is fetched when it opens."""
import json
import os
import re
from datetime import datetime
from functools import lru_cache
from html import escape
from importlib import resources
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import WEBSITE_URL, __version__, tls_fingerprint
from .body_limit import clean_text
from .discovery import vendor_label
from .ui import INVISIBLE

_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; background: #EEF1F6; color: #080F26; line-height: 1.5;
       font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }
.page { padding: 40px 20px 64px; }
main { max-width: 1080px; margin: 0 auto; background: #fff; border: 1px solid #DCE1EA; border-radius: 12px; overflow: hidden; }
.brandbar { height: 4px; background: #00DABC; }
header { display: flex; flex-wrap: wrap; gap: 16px; align-items: center; justify-content: space-between;
         padding: 28px 48px; border-bottom: 1px solid #E4E8EF; }
header svg { height: 40px; width: auto; display: block; }
.kind { text-align: right; font-size: 14px; color: #4A5470; }
.kind b { display: block; color: #080F26; font-weight: 600; }
section { padding: 32px 48px 0; }
section.intro { padding-top: 40px; }
.label { font-size: 14px; color: #4A5470; }
.mono, code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.target { font-size: 17px; margin-top: 4px; word-break: break-all; }
h1 { margin: 24px 0 0; font-size: 34px; line-height: 1.2; letter-spacing: -0.01em; max-width: 820px; }
h1.headline { color: #080F26; }
h2 { margin: 0 0 16px; font-size: 22px; line-height: 1.3; }
h3 { margin: 0 0 12px; font-size: 18px; }
.lead { margin: 12px 0 0; font-size: 16px; color: #4A5470; max-width: 720px; }
.stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
.stat { padding: 18px 20px; border: 1px solid #E4E8EF; border-radius: 10px; min-width: 0;
        display: flex; flex-direction: column; }
.stats .value { margin-top: auto; padding-top: 4px; }
.stat .value { font-size: 32px; font-weight: 700; line-height: 1.2; }
.stat .value small { font-size: 16px; font-weight: 500; color: #4A5470; }
.stat .name { font-size: 20px; font-weight: 700; margin-top: 6px; overflow-wrap: anywhere; }
.stat .sub { font-size: 14px; margin-top: 2px; color: #4A5470; }
.stat.found { border-top: 3px solid #00A88F; }
.none { color: #5B6580; }
.split { display: flex; height: 10px; border-radius: 5px; overflow: hidden; margin-top: 16px; background: #E4E8EF; }
.split i { display: block; }
.note { display: flex; gap: 12px; align-items: flex-start; padding: 14px 16px; margin-top: 12px;
        border-radius: 8px; font-size: 15px; background: #FBF3E2; color: #5C3D00; }
.note.bad { background: #FBE9E5; color: #7A2414; }
.note svg { flex: none; margin-top: 3px; }
.estimate { display: flex; flex-wrap: wrap; gap: 16px 40px; align-items: center; padding: 24px 28px;
            border: 1px solid #C9D6F7; background: #F3F6FE; border-radius: 10px; }
.estimate > div { flex: 1 1 360px; min-width: 0; }
.estimate .big { font-size: 28px; font-weight: 700; margin-top: 6px; line-height: 1.25; }
.estimate p { flex: 1 1 300px; margin: 0; font-size: 14px; color: #4A5470; }
dl.facts { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px 24px; margin: 0; font-size: 15px; }
dl.facts dt { color: #4A5470; }
dl.facts dd { margin: 2px 0 0; overflow-wrap: anywhere; }
.table-wrap { overflow-x: auto; border: 1px solid #E4E8EF; border-radius: 10px; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { padding: 12px 16px; text-align: left; vertical-align: top; }
thead th { background: #F5F7FA; color: #4A5470; font-weight: 600; white-space: nowrap; }
tbody tr { border-top: 1px solid #E4E8EF; }
td code { font-size: 13px; overflow-wrap: anywhere; }
table.fixed { table-layout: fixed; }
table.fixed th, table.fixed td { padding-left: 10px; padding-right: 10px; }
table.fixed td code { font-size: 12px; }
.cve { white-space: nowrap; }
.small { color: #5B6580; font-size: 13px; }
.pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-weight: 600; white-space: nowrap; }
.pill.blocked { background: #E7EDFC; color: #2446AD; }
.pill.through { background: #FBE9E5; color: #9A2F1C; }
.pill.caution { background: #FBF1DC; color: #6E4700; }
.blocked { color: #2446AD; }
.through { color: #B23A24; }
.caution { color: #8A5A00; }
.error { color: #B23A24; }
.muted { color: #5B6580; }
.weak { margin-left: 8px; font-size: 12px; color: #8A5A00; }
.lists { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 24px; }
.lists table { font-size: 15px; }
.lists td { padding: 10px 0; }
.lists td + td { text-align: right; }
.lists tbody tr:last-child { border-bottom: 1px solid #E4E8EF; }
.strip { display: flex; flex-wrap: wrap; gap: 6px; }
.strip div { width: 64px; font-size: 13px; color: #4A5470; }
.strip i { display: block; height: 36px; border-radius: 6px; background: #E4E8EF; margin-bottom: 6px; }
.strip .limited i { background: #2F55C9; }
.strip b { display: block; color: #080F26; }
.legend { display: flex; gap: 20px; margin-top: 14px; font-size: 14px; color: #4A5470; }
.legend span { display: inline-flex; gap: 8px; align-items: center; }
.legend i { width: 12px; height: 12px; border-radius: 3px; background: #E4E8EF; }
.legend .limited i { background: #2F55C9; }
pre { background: #F5F7FA; padding: 14px 16px; border-radius: 8px; overflow-x: auto; font-size: 13px;
      white-space: pre-wrap; overflow-wrap: anywhere; }
footer { display: flex; flex-wrap: wrap; gap: 8px 24px; justify-content: space-between; padding: 28px 48px 32px;
         margin-top: 40px; border-top: 1px solid #E4E8EF; font-size: 13px; color: #5B6580; }
footer a { color: inherit; }
@media (max-width: 720px) {
  .page { padding: 0; } main { border-radius: 0; border-width: 0; }
  header, section, footer { padding-left: 20px; padding-right: 20px; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  dl.facts, .lists { grid-template-columns: minmax(0, 1fr); }
  h1 { font-size: 27px; } .kind { text-align: left; }
}
@media print {
  body, .page { background: #fff; padding: 0; } main { border: 0; max-width: none; }
  tr, .stat, .note, .estimate { break-inside: avoid; }
  h2, h2 + p { break-after: avoid; }
  footer { break-inside: avoid; margin-top: 20px; padding-top: 16px; padding-bottom: 0; }
}
"""

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{style}</style>
</head>
<body>
<div class="page">
<main>
<div class="brandbar"></div>
<header>
{logo}
<div class="kind"><b>{kind}</b>{timestamp}</div>
</header>
{content}
<footer>
<span>Made with wafmap {version} (<a href="{website_url}">{website_host}</a>). The JSON export has every field.</span>
<span>Only test sites you are authorised to test.</span>
</footer>
</main>
</div>
</body>
</html>
"""

_INFO_ICON = ('<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
              'stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"></circle>'
              '<path d="M12 8v5M12 16h.01"></path></svg>')


@lru_cache(maxsize=1)
def _logo() -> str:
    """The wafmap logo for light backgrounds, as inline SVG."""
    try:
        svg = resources.files("wafmap").joinpath("static/brand/wafmap-logo-light.svg").read_text(encoding="utf-8")
    except OSError:
        return '<b style="font-size:28px">wafmap</b>'
    # Size it with CSS: drop width and height from the opening tag only.
    opening, rest = svg.split(">", 1)
    opening = re.sub(r'\s(?:width|height)="[^"]*"', "", opening).replace("<svg ", '<svg role="img" aria-label="wafmap" ', 1)
    return opening + ">" + rest


def save_text(output_path: str, text: str) -> None:
    """Write a report's text as UTF-8. The whole text is ready before the file is opened, and a
    file that could only be written in part is taken away again, so a report that can't be saved
    never leaves an empty or cut-off file behind. The error is the caller's to report."""
    content = clean_text(text).encode("utf-8")
    opened = False
    try:
        with open(output_path, "wb") as fh:
            opened = True
            fh.write(content)
    except OSError:
        if opened and os.path.isfile(output_path) and not os.path.islink(output_path):
            try:
                os.remove(output_path)
            except OSError:
                pass
        raise


def generate_html_report(data: Dict[str, Any], output_path: str) -> None:
    """Write the HTML report for `data` to output_path."""
    save_text(output_path, render_html_report(data))


def render_html_report(data: Dict[str, Any]) -> str:
    """The HTML report for a discover, signatures or rate-limit result."""
    if "detected" in data:
        kind, content = "Discover report", _generate_discover_html(data)
    elif data.get("command") == "rate-limit":
        kind, content = "Rate-limit report", _generate_rate_limit_html(data)
    elif "results" in data:
        kind, content = "Signature test report", _generate_test_html(data)
    else:
        kind, content = "wafmap report", f'<section class="intro"><pre>{_e(json.dumps(data, indent=2))}</pre></section>'
    stamp = _when(data.get("timestamp"))
    title = f"wafmap {kind.lower()}: {data.get('target', '')}"
    # Half of a surrogate pair in the site's text can't be written to a file or sent to a browser.
    return clean_text(HTML_TEMPLATE.format(
        title=_e(title), style=_STYLE, logo=_logo(), kind=_e(kind), timestamp=_e(stamp), content=content,
        version=_e(__version__), website_url=_e(WEBSITE_URL), website_host=_e(WEBSITE_URL.split("://", 1)[1])))


def _e(value: Any) -> str:
    """HTML-escape a value; report data comes from untrusted target responses. Invisible characters
    that reorder or hide text are left out, as they are in the terminal."""
    return escape(INVISIBLE.sub("", str(value)))


def now_timestamp() -> str:
    """The time now, in local time with its UTC offset: '2026-12-13T18:07:42+08:00'."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _when(stamp: Any) -> str:
    """'13 Dec 2026, 14:05 UTC+08:00' from the run's ISO timestamp, else now.

    A timestamp without an offset (reports saved by older versions) is taken as local time.
    """
    moment = None
    if isinstance(stamp, str):
        try:
            moment = datetime.fromisoformat(stamp)
        except ValueError:
            moment = None
    moment = moment or datetime.now()
    if moment.tzinfo is None:  # keep the run's own offset; only a naive time is taken as local
        moment = moment.astimezone()
    offset = moment.utcoffset()
    minutes = int(offset.total_seconds() // 60) if offset is not None else 0
    zone = "UTC" if minutes == 0 else f"UTC{'+' if minutes > 0 else '-'}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"
    return f"{moment.day} {moment:%b %Y, %H:%M} {zone}"


def _intro(target: Any, headline: str, lead: str = "", headline_class: str = "") -> str:
    """Target, the one-line result and a line under it. headline and lead are already escaped."""
    cls = f' class="headline {headline_class}"' if headline_class else ' class="headline"'
    return (f'<section class="intro"><div class="label">Target</div>'
            f'<div class="mono target">{_e(target or "")}</div>'
            f"<h1{cls}>{headline}</h1>" + (f'<p class="lead">{lead}</p>' if lead else "") + "</section>")


def _note(text: str, bad: bool = False) -> str:
    """A callout; text is already escaped."""
    return f'<div class="note{" bad" if bad else ""}">{_INFO_ICON}<span>{text}</span></div>'


def _report_urls(data: dict) -> Iterable[Any]:
    """Every URL a report names, the one requests really went to first."""
    yield data.get("final_url")
    summary = data.get("summary")
    if isinstance(summary, dict):
        yield summary.get("tested_url")
    yield data.get("target")
    results = data.get("results")
    for item in results if isinstance(results, list) else []:  # discover -i FILE: one entry per site
        if isinstance(item, dict):
            yield item.get("final_url")
            yield item.get("target")


def client_ja4(data: dict) -> Optional[str]:
    """
    The JA4 of the TLS client hello this wafmap sends (tls_fingerprint), for a report's first https
    URL: what the site's WAF logged for the run. None for a plain http target. A value already in
    `data` is kept, so a result that carries one is reported as it was.
    """
    stored = data.get("client_ja4")
    if isinstance(stored, str) and stored:
        return stored
    for url in _report_urls(data):
        value = tls_fingerprint.client_ja4(url) if url else None
        if value:
            return value
    return None


def _whole_characters(value: Any) -> Any:
    """`value` with half surrogate pairs replaced in every text it holds. JSON would write one as an
    escape that many readers refuse."""
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, dict):
        return {_whole_characters(key): _whole_characters(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_whole_characters(item) for item in value]
    return value


def json_document(data: Dict[str, Any]) -> Dict[str, Any]:
    """A JSON report as a dict: `wafmap_version` first, the result, then `client_ja4` when there is one."""
    document = {"wafmap_version": __version__, **_whole_characters(data)}
    fingerprint = client_ja4(data)
    if fingerprint:
        document.pop("client_ja4", None)  # a result that already carries it: still the last key
        document["client_ja4"] = fingerprint
    return document


def _request_option_facts(data: dict) -> list:
    """How the run looked to the site beyond its User-Agent: wafmap's TLS fingerprint, then the extra
    headers, cookies and proxy it used (names and the proxy's address only, never values)."""
    facts = []
    fingerprint = client_ja4(data)
    if fingerprint:
        note = " (JA4)"
        if data.get("proxy"):
            note = " (JA4; a proxy that opens its own TLS connection shows the site its own)"
        facts.append(("TLS fingerprint", f'<span class="mono">{_e(fingerprint)}</span>{note}'))
    for key, label in (("extra_headers", "Extra headers"), ("cookies", "Cookies")):
        names = data.get(key)
        if isinstance(names, list) and names:
            facts.append((label, f'<span class="mono">{_e(", ".join(map(str, names)))}</span> (values not shown)'))
    if data.get("proxy"):
        facts.append(("Proxy", f'<span class="mono">{_e(data["proxy"])}</span>'))
    return facts


def _facts(pairs: Iterable[Tuple[str, str]]) -> str:
    """A grid of label/value pairs; values are already escaped."""
    items = "".join(f"<div><dt>{_e(k)}</dt><dd>{v}</dd></div>" for k, v in pairs)
    return f'<dl class="facts">{items}</dl>'


def _table(headers: List[str], rows: List[str], widths: List[str], fixed: bool = False) -> str:
    head = "".join(f'<th style="width:{w}">{_e(h)}</th>' if w else f"<th>{_e(h)}</th>"
                   for h, w in zip(headers, widths))
    table = '<table class="fixed">' if fixed else "<table>"
    return f'<div class="table-wrap">{table}<thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'


def _and(items: List[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


# ---- discover ---------------------------------------------------------------

_LANES = (("CDN / edge", "cdn"), ("WAF", "waf"), ("Bot protection", "bot"), ("Other", "other"))
_ROLE = {"cdn": "CDN/edge", "waf": "WAF", "bot": "bot protection", "other": "other infrastructure"}
_SOURCES = {"header": "Header", "cookie": "Cookie", "dns": "DNS", "ip": "IP range"}


def _waf_verdict(waf: Dict[str, Any]) -> Tuple[str, str]:
    bot = " (bot protection)" if waf.get("vendor_type") == "bot" else ""
    state = waf.get("state")
    if state == "blocked":
        if not waf.get("vendor") and waf.get("blocked_by_server"):
            return "blocked", f"Blocked at the web server ({waf['blocked_by_server']})"
        return "blocked", f"Blocked by {waf.get('vendor') or 'an unidentified WAF'}{bot}"
    if state == "not_blocked":
        return "through", "Test request got through"
    if state == "inconclusive":
        return "caution", "Inconclusive"
    return "caution", "Not tested"


def _discover_headline(data: Dict[str, Any]) -> str:
    """The web UI's headline, e.g. 'Found Imperva as CDN/edge and WAF, and Amazon API Gateway as ...'."""
    roles: Dict[str, List[str]] = {}
    for _, key in _LANES:
        for vendor in (data.get("groups") or {}).get(key) or []:
            roles.setdefault(vendor, []).append(_ROLE[key])
    if roles:
        by_role: Dict[str, List[str]] = {}
        for vendor, role in roles.items():
            by_role.setdefault(_and(role), []).append(vendor)
        parts = [f"{_and(vendors)} as {role}" for role, vendors in by_role.items()]
        if len(parts) > 1 and any(" and " in p for p in parts):  # a comma keeps the two "and"s apart
            return "Found " + ", ".join(parts[:-1]) + ", and " + parts[-1] + "."
        return "Found " + _and(parts) + "."
    if data.get("detected"):
        return "Found " + _and(list(data["detected"])) + "."
    if data.get("possible"):
        return "No vendor confirmed. Weak signals point to " + ", ".join(data["possible"]) + "."
    return "No CDN, WAF or bot-protection vendor identified."


def _generate_discover_html(data: Dict[str, Any]) -> str:
    evidence = data.get("evidence") or {}
    groups = data.get("groups") or {}
    waf = data.get("waf_test") or {}
    tested = bool(waf.get("probe_sent"))
    lead = ("From one ordinary request plus DNS and IP ranges, and one test request with attack strings."
            if tested else
            "From one ordinary request plus DNS and IP ranges. No attack strings were sent, so the WAF was not tested.")
    html = _intro(data.get("target"), _e(_discover_headline(data)), _e(lead))

    lanes: Dict[str, List[Tuple[str, bool]]] = {key: [(v, False) for v in groups.get(key) or []] for _, key in _LANES}
    if not groups:
        for vendor in data.get("detected") or []:
            info = evidence.get(vendor) or {}
            lanes[info.get("type") if info.get("type") in lanes else "other"].append((vendor, False))
    for vendor in data.get("possible") or []:
        info = evidence.get(vendor) or {}
        lane = info.get("type") if info.get("type") in lanes else "other"
        lanes[lane].append((vendor, True))
        if info.get("edge") and lane != "cdn":  # a cloud WAF that is also the edge
            lanes["cdn"].append((vendor, True))
    cards = []
    for label, key in _LANES:
        names = ""
        for vendor, weak in lanes[key]:
            info = evidence.get(vendor)
            names += f'<div class="name">{_e(vendor_label(vendor, info) if info else vendor)}</div>'
            names += ('<div class="sub caution">Possible, weak evidence only</div>' if weak
                      else '<div class="sub">Confirmed</div>')
            if info and info.get("redirect_only") and info.get("hosts"):
                names += f'<div class="sub">Only on redirect from {_e(", ".join(info["hosts"]))}</div>'
        if not names:
            names = '<div class="name none">None seen</div>'
        if key == "waf":
            cls, verdict = _waf_verdict(waf)
            names += f'<div class="sub {cls}">{_e(verdict)}</div>'
        found = any(not weak for _, weak in lanes[key])
        cards.append(f'<div class="stat{" found" if found else ""}"><div class="label">{label}</div>{names}</div>')
    html += f'<section><div class="stats">{"".join(cards)}</div>'
    if data.get("error"):
        html += _note(f"Request failed: {_e(data['error'])} Results come from DNS and IP evidence only.", bad=True)
    if waf.get("detail") and waf.get("state") != "not_run":
        # Also when the normal request was refused and no test request went: the reason is the result.
        detail = str(waf["detail"]).strip().rstrip(".")
        html += _note(_e(detail[:1].upper() + detail[1:] + "."))
    elif not tested:
        html += _note("To check whether a WAF blocks, run discover with the test request (--probe), "
                      "on a site you are authorised to test.")
    dns = data.get("dns") or {}
    if dns.get("failed") and data.get("status_code") is not None:
        failed = ", ".join(f"{h} ({why})" for h, why in dns["failed"].items())
        html += _note(f"DNS lookup failed: {_e(failed)}")
    html += "</section>"

    rows = []
    for vendor, info in evidence.items():
        items = info.get("evidence") or [info]
        for i, item in enumerate(items):
            first = ""
            if i == 0:
                detail = ", ".join(str(x) for x in (info.get("type"), info.get("confidence", "confirmed")) if x)
                first = f'<td rowspan="{len(items)}"><b>{_e(vendor)}</b><div class="small">{_e(detail)}</div></td>'
            weak = '<span class="weak">weak</span>' if item.get("weight") == "weak" else ""
            source = _SOURCES.get(item.get("source"), item.get("source") or "")
            rows.append(f"<tr>{first}<td>{_e(source)}</td><td>{_e(item.get('header', ''))}</td>"
                        f"<td><code>{_e(item.get('value', ''))}</code>{weak}</td>"
                        f'<td class="muted">{_e(item.get("host", ""))}</td></tr>')
    html += "<section><h2>Evidence</h2>"
    html += (_table(["Vendor", "Source", "Signal", "Value", "Seen on"], rows, ["190px", "110px", "150px", "", "180px"])
             if rows else '<p class="muted">No header, cookie, DNS or IP signal matched a known vendor.</p>')
    html += "</section>"

    status = data.get("status_code")
    facts = [("HTTP status", _e(status if status is not None else "no response"))]
    final = data.get("final_url")
    if final and str(final).rstrip("/") != str(data.get("target", "")).rstrip("/"):
        facts.append(("Final URL", f'<span class="mono">{_e(final)}</span>'))
    if data.get("redirects"):
        facts.append(("Redirects", _e("  >  ".join(data["redirects"]))))
    facts.append(("CNAME chain", _e("  >  ".join(dns.get("cnames") or []) or "none")))
    facts.append(("Addresses", f'<span class="mono">{_e(", ".join(dns.get("addresses") or []) or "none")}</span>'))
    facts.append(("Requests sent", _e("1 ordinary GET, plus 1 test request" if tested else "1 ordinary GET")))
    agent = (data.get("debug") or {}).get("user_agent")
    if agent:
        facts.append(("User-Agent", f'<span class="mono">{_e(agent)}</span>'))
    facts += _request_option_facts(data)
    html += f"<section><h2>Request</h2>{_facts(facts)}</section>"

    test = waf.get("response")
    if test:
        rows = [f"<tr><td>{_e(h)}</td><td><code>{_e(v)}</code></td></tr>" for h, v in (test.get("headers") or {}).items()]
        heading = "Normal request response" if waf.get("response_of") == "normal" else "Test request response"
        html += (f"<section><h2>{heading}</h2>"
                 f'<p class="lead" style="margin:0 0 16px">HTTP {_e(test.get("status_code"))}</p>'
                 + _table(["Header", "Value"], rows, ["260px", ""])
                 + f'<h3 style="margin-top:24px">Page text</h3><pre>{_e(test.get("body_text") or "(no text)")}</pre>'
                 + f'<h3 style="margin-top:24px">Start of the raw body</h3><pre>{_e(test.get("body_start") or "")}</pre>'
                 + "</section>")
    headers = (data.get("debug") or {}).get("headers")
    if headers:
        rows = [f"<tr><td>{_e(h)}</td><td><code>{_e(v)}</code></td></tr>" for h, v in headers.items()]
        html += "<section><h2>Response headers</h2>" + _table(["Header", "Value"], rows, ["260px", ""]) + "</section>"
    return html


# ---- signatures -------------------------------------------------------------

_RESULT_WORDS = {"BLOCKED": ("Blocked", "blocked"), "PASSED": ("Got through", "through"),
                 "RATE_LIMITED": ("Rate limited", "caution"), "ERROR": ("No answer", "caution")}
_RESULT_ORDER = {"PASSED": 0, "RATE_LIMITED": 1, "ERROR": 2, "BLOCKED": 3}
_COVERAGE_CLASS = {"HIGH": "blocked", "MEDIUM": "caution", "LOW": "through"}
_HEADLINE_CLASS = {"through": "through", "defense": "blocked", "unknown": "caution"}
_ACRONYMS = {"SQL": "SQL", "XSS": "XSS", "LDAP": "LDAP", "HTTP": "HTTP", "XPATH": "XPath", "LOG4SHELL": "Log4Shell"}


def _category_name(raw: Any) -> str:
    """SQL_Injection -> 'SQL injection', NON_BROWSER_CLIENT -> 'Non-browser client' (as the web UI words it)."""
    words = [_ACRONYMS.get(w.upper(), w.lower()) for w in str(raw or "").split("_") if w]
    text = " ".join(words)
    text = text[:1].upper() + text[1:]
    return re.sub(r"\b([Nn])on browser", r"\1on-browser", re.sub(r"\b([Ss])erver side", r"\1erver-side", text))


# Longer payloads are shown shortened in the HTML report; the JSON export keeps them whole.
MAX_SHOWN_PAYLOAD = 120


def _shown_payload(payload: Any) -> str:
    """The payload as the report shows it: visible line breaks, long ones cut in the middle."""
    text = _visible(payload)
    if len(text) <= MAX_SHOWN_PAYLOAD:
        return f"<code>{_e(text)}</code>"
    head, tail = text[:80], text[-30:]
    return (f'<code title="{_e(text)}">{_e(head)}…{_e(tail)}</code>'
            f'<div class="small">{len(text)} characters; the JSON export has the whole string</div>')


def _visible(payload: Any) -> str:
    """Line breaks and tabs in a payload shown as \\r \\n \\t, so they aren't lost as blank space."""
    return str(payload).replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")


def _cve_lines(cve: Any) -> str:
    """One line per CVE ID, never broken inside an ID."""
    ids = [part.strip() for part in str(cve or "").split(",") if part.strip()]
    return "".join(f'<div class="small cve">{_e(i)}</div>' for i in ids)


def _cwe_id(text: Any) -> str:
    match = re.search(r"CWE-\d+", str(text or ""))
    return match.group(0) if match else ("" if text in (None, "", "N/A") else str(text))


def _test_summary_html(data: Dict[str, Any]) -> str:
    """The same summary the terminal prints: verdict, notes and the counts."""
    from . import signature_tests as sigtest

    summary = data.get("summary") or {}
    if data.get("error"):
        return (_intro(data.get("target"), "Nothing was tested.")
                + f'<section>{_note(f"""<span class="error">{_e(data["error"])}</span>""", bad=True)}</section>')
    if "usable" not in summary:
        return _intro(data.get("target"), "Signature test results")  # An older export without a summary.
    text, kind = sigtest.summary_headline(summary)
    baseline = data.get("baseline") or {}
    lead = (f"The normal request got HTTP {_e(baseline.get('status_code'))}. A payload counts as blocked when "
            "it gets a block page, or a blocking status the normal request did not.")
    html = _intro(data.get("target"), _e(text), lead, _HEADLINE_CLASS[kind])

    blocked, passed = summary.get("blocked", 0), summary.get("passed", 0)
    unanswered = summary.get("errors", 0) + summary.get("rate_limited", 0)
    coverage, meaning = sigtest.shown_coverage(summary)
    cov_cls = _COVERAGE_CLASS.get(coverage, "")
    stats = [
        f'<div class="stat"><div class="label">Got through</div><div class="value through">{_e(passed)} '
        f'<small>{_e(summary.get("passed_pct", 0))}%</small></div></div>',
        f'<div class="stat"><div class="label">Blocked</div><div class="value blocked">{_e(blocked)} '
        f'<small>{_e(summary.get("blocked_pct", 0))}%</small></div>'
        + (f'<div class="small">{_e(summary["confirmed_blocked"])} confirmed, '
           f'{_e(summary["dropped"])} possibly (dropped)</div>'
           if summary.get("dropped") and "confirmed_blocked" in summary else "")
        + '</div>',
        f'<div class="stat"><div class="label">No answer or rate limited</div>'
        f'<div class="value{" caution" if unanswered else ""}">{_e(unanswered)}</div></div>',
        f'<div class="stat"><div class="label">Coverage</div><div class="value {cov_cls}">'
        f'{_e(coverage.capitalize() if coverage else "Not measured")}</div></div>',
    ]
    html += f'<section><div class="stats">{"".join(stats)}</div>'
    total = blocked + passed + unanswered
    if total:
        html += (f'<div class="split" role="img" aria-label="{_e(passed)} got through, {_e(blocked)} blocked, '
                 f'{_e(unanswered)} no answer or rate limited">'
                 f'<i style="width:{passed / total * 100:.2f}%;background:#D9573E"></i>'
                 f'<i style="width:{blocked / total * 100:.2f}%;background:#2F55C9"></i>'
                 f'<i style="width:{unanswered / total * 100:.2f}%;background:#E3B65B"></i></div>')

    if coverage:
        basis = sigtest.coverage_basis(summary)
        html += _note(f'Coverage is <b class="{cov_cls}">{_e(coverage.lower())}</b>: '
                      f'{_e(meaning)}{_e(f" ({basis})" if basis else "")}.')
    if summary.get("reached_app"):
        html += _note(f"{_e(summary['reached_app'])} of them reached the app and caused an error in the response. "
                      "The app may be vulnerable, not just unprotected.", bad=True)
    if summary.get("dropped"):
        html += _note(_e(sigtest.dropped_note(summary)))
    if data.get("stopped"):
        html += _note(_e(data["stopped"]))
    waits = data.get("rate_limit_waits") or {}
    if waits.get("count"):
        html += _note(_e("Waited " + sigtest.waited_text(waits["count"], waits.get("seconds", 0))
                         + ", then sent those payloads again."))

    facts = [("Normal request", _e(f"HTTP {baseline.get('status_code')}"))]
    if summary.get("rate_limited"):
        facts.append(("Rate limited", _e(summary["rate_limited"])))
    if summary.get("rate_limited"):  # the card adds the two together
        facts.append(("No answer", _e(summary.get("errors", 0))))
    planned, sent = summary.get("planned", 0), summary.get("total", 0)
    if planned > sent:
        facts.append(("Not sent", _e(planned - sent)))
    if waits.get("count"):
        facts.append(("Waited", _e(sigtest.waited_text(waits["count"], waits.get("seconds", 0)))))
    delay = data.get("delay", (data.get("debug") or {}).get("delay"))
    if delay:
        facts.append(("Delay", _e(f"{delay:g} s between payloads")))
    agent = (data.get("debug") or {}).get("user_agent") or data.get("user_agent")
    if agent:
        facts.append(("User-Agent", f'<span class="mono">{_e(agent)}</span>'))
    placements = data.get("placements") or []
    if len(placements) > 1 or placements[:1] not in ([], ["query"]):
        facts.append(("Sent in", _e(", ".join(sigtest.placement_name(p) for p in placements))))
    facts += _request_option_facts(data)
    html += f'<div style="margin-top:28px">{_facts(facts)}</div></section>'
    return html + _by_placement_html(summary, data.get("skipped_placements") or {}, placements)


def _by_placement_html(summary: Dict[str, Any], skipped: Dict[str, str], placements: List[str]) -> str:
    """Blocked share per placement: where the WAF looks, and where it doesn't."""
    from . import signature_tests as sigtest

    by = summary.get("by_placement") or {}
    # Only a comparison when the same payloads were sent in several places; otherwise each
    # category simply went where its plugin sends it.
    if len(placements) < 2 and not skipped:
        return ""
    rows = []
    for placement, entry in by.items():
        pct, count = sigtest.placement_share(entry)
        css = "" if pct is None else "blocked" if pct >= 80 else "caution" if pct >= 50 else "through"
        share = f'<span class="{css}">{_e(f"{pct:g}%")}</span>' if pct is not None else '<span class="muted">no answers</span>'
        rows.append(f"<tr><td>{_e(sigtest.placement_name(placement))}</td>"
                    f"<td>{_e(count)}</td><td>{share}</td></tr>")
    for placement, reason in skipped.items():
        rows.append(f'<tr><td>{_e(sigtest.placement_name(placement))}</td><td class="muted">skipped</td>'
                    f'<td class="muted">{_e(reason)}</td></tr>')
    return ('<section><h2 style="margin-bottom:4px">By placement</h2>'
            '<p class="muted" style="margin:0 0 16px">The same payloads, sent in different parts of the request. '
            'A lower share means the WAF looks less closely there.</p>'
            + _table(["Sent in", "Blocked", "Share"], rows, ["220px", "160px", ""]) + "</section>")


def _result_parts(row: List[Any]) -> Tuple[Any, Any, Any, Any, Any, Any, Any, Any]:
    """(category, cwe, payload, status, http code, reason, placement, cve) from a result row, old or new shape."""
    if len(row) >= 6:
        category, cwe, _id, payload, status, http_code = row[:6]
        return (category, cwe, payload, status, http_code, (row[6] if len(row) > 6 else ""),
                (row[7] if len(row) > 7 else "query"), (row[8] if len(row) > 8 else ""))
    category, _id, payload, status = row[:4]
    return category, "", payload, status, (row[4] if len(row) > 4 else "N/A"), "", "query", ""


def _generate_test_html(data: Dict[str, Any]) -> str:
    """The signatures report: the summary, then one row per payload, those that got through first."""
    html = _test_summary_html(data)
    results = [_result_parts(row) for row in data.get("results") or []]
    if not results:
        return html
    from . import signature_tests as sigtest

    placed = len({r[6] for r in results}) > 1
    rows = []
    for category, cwe, payload, status, http_code, reason, placement, cve in sorted(
            results, key=lambda r: _RESULT_ORDER.get(str(r[3]), 9)):
        word, css = _RESULT_WORDS.get(str(status), (str(status), ""))
        code = f"HTTP {http_code}" if str(http_code).isdigit() else str(http_code)
        shown = _shown_payload(payload) if payload != "" else '<span class="muted">(empty)</span>'
        why = f'<div class="small">{_e(reason)}</div>' if reason and str(reason) != code else ""
        where = f"<td>{_e(sigtest.placement_name(str(placement)))}</td>" if placed else ""
        rows.append(f'<tr><td><span class="pill {css}">{_e(word)}</span></td>'
                    f'<td>{_e(_category_name(category))}<div class="small">{_e(_cwe_id(cwe))}</div>{_cve_lines(cve)}</td>'
                    f"<td>{shown}</td>{where}<td>{_e(code)}{why}</td></tr>")
    headers = ["Result", "Category", "Payload"] + (["Sent in"] if placed else []) + ["Response"]
    # Fixed percentages, so a long payload can't squeeze its own column when printed.
    # Category is wide enough for a CVE ID (CVE-2026-109618) on one line.
    widths = (["17%", "21%", "32%", "13%", "17%"] if placed else ["17%", "22%", "42%", "19%"])
    return html + ('<section><h2 style="margin-bottom:4px">Results</h2>'
                   '<p class="muted" style="margin:0 0 16px">Payloads that got through are listed first.</p>'
                   + _table(headers, rows, widths, fixed=True) + "</section>") + _evasion_html(data.get("evasion"))


_EVASION_WORDS = {"held": ("Held", "blocked"), "got_through": ("Got through", "through")}


def _evasion_html(ev: Any) -> str:
    """The Evasion section (signatures --evasion): headline, counts, and how to reproduce each variant.
    Request option values never appear: only the variant's own placement, content type and wire value."""
    if not isinstance(ev, dict):
        return ""
    from . import evasion

    summary = ev.get("summary") or {}
    if ev.get("not_run"):
        return ('<section><h2 style="margin-bottom:4px">Evasion</h2>'
                + _note(_e(f"Not run: {ev['not_run']}")) + "</section>")
    text, kind = evasion.headline(summary)
    html = (f'<section><h2 style="margin-bottom:4px">Evasion</h2>'
            f'<p class="muted" style="margin:0 0 16px">Encoded and reshaped versions of payloads the WAF '
            f'confirmed blocking. Held: still blocked. Got through: the WAF let the reshaped version pass.</p>'
            f'<p class="{_HEADLINE_CLASS[kind]}" style="font-weight:600">{_e(text)}</p>')
    level = summary.get("resilience")
    stats = [
        f'<div class="stat"><div class="label">Got through</div><div class="value through">'
        f'{_e(summary.get("got_through", 0))}</div></div>',
        f'<div class="stat"><div class="label">Held</div><div class="value blocked">'
        f'{_e(summary.get("held", 0))}</div></div>',
        f'<div class="stat"><div class="label">No answer or rate limited</div><div class="value">'
        f'{_e(summary.get("errors", 0) + summary.get("rate_limited", 0))}</div></div>',
        f'<div class="stat"><div class="label">Resilience</div><div class="value {_COVERAGE_CLASS.get(level, "")}">'
        f'{_e(level.capitalize() if level else "Not judged")}</div></div>',
    ]
    html += f'<div class="stats">{"".join(stats)}</div>'
    resilience = evasion.resilience_text(summary)
    if resilience:
        html += _note(_e(resilience + ("" if summary.get("judged") else "; too few variants to judge") + "."))
    if summary.get("reached_app"):
        html += _note(f"{_e(summary['reached_app'])} of them reached the app and caused an error in the response.",
                      bad=True)
    if ev.get("stopped"):
        html += _note(_e(ev["stopped"]))
    rows = sorted(ev.get("rows") or [], key=lambda r: {"got_through": 0, None: 1, "held": 2}.get(r.get("result"), 1))
    body = []
    for row in rows:
        word, css = (("Possibly held", "blocked") if row.get("dropped") else
                     _EVASION_WORDS.get(row.get("result"), _RESULT_WORDS.get(str(row.get("status")), ("", ""))))
        code = row.get("http_code")
        response = f"HTTP {code}" if str(code).isdigit() else str(code)
        why = f'<div class="small">{_e(row.get("reason"))}</div>' if row.get("reason") and row.get("result") is None else ""
        body.append(f'<tr><td><span class="pill {css}">{_e(word)}</span></td>'
                    f'<td>{_e(_category_name(row.get("category")))}<div class="small">{_e(row.get("id"))}</div></td>'
                    f'<td style="overflow-wrap:anywhere">{_e(row.get("technique"))}'
                    f'<div class="small">{_e(row.get("variant_id"))}</div></td>'
                    f'<td>{_e(evasion.sent_as(row))}</td>'
                    f'<td>{_shown_payload(row.get("wire_value", ""))}</td><td>{_e(response)}{why}</td></tr>')
    if body:
        html += ('<h3 style="margin-top:28px">Variants</h3><p class="muted" style="margin:0 0 16px">'
                 'Those that got through are listed first. "Sent as" is the value exactly as it went on the wire.</p>'
                 + _table(["Result", "Category", "Technique", "Sent in", "Sent as", "Response"], body,
                          ["13%", "17%", "17%", "15%", "24%", "14%"], fixed=True))
    facts = [("Controls", _e(f"{summary.get('controls', 0)} blocked payloads")),
             ("Variants", _e(f"{summary.get('variants_sent', 0)} sent of {summary.get('variants_planned', 0)}")),
             ("Requests", _e(ev.get("sent_requests", 0)))]
    techniques = ev.get("techniques") or []
    if techniques:
        facts.append(("Techniques", _e(", ".join(f"{t.get('name')} {t.get('version') or ''}".strip()
                                                 for t in techniques))))
    waits = ev.get("rate_limit_waits") or {}
    if waits.get("count"):
        from . import signature_tests as sigtest
        facts.append(("Waited", _e(sigtest.waited_text(waits["count"], waits.get("seconds", 0)))))
    skipped = ""
    if ev.get("skipped_variants"):
        facts.append(("Skipped", _e(f"{len(ev['skipped_variants'])} variants")))
        skipped = ('<h3 style="margin-top:28px">Skipped variants</h3><p class="muted" style="margin:0 0 16px">'
                   'Not sent, and why. The JSON export lists each one.</p>'
                   + _table(["Variants", "Why"],
                            [f'<tr><td>{_e(group["count"])}</td><td>{_e(group["reason"])}</td></tr>'
                             for group in evasion.skip_reasons(ev["skipped_variants"])],
                            ["14%", "86%"], fixed=True))
    return html + f'<div style="margin-top:28px">{_facts(facts)}</div>{skipped}</section>'


# ---- rate limit -------------------------------------------------------------

def _rate_headline(summary: Dict[str, Any]) -> Tuple[str, str, str]:
    """(headline, its class, the line under it), worded as in the web UI."""
    limited_by = list((summary.get("limited_by") or {}).items())
    received = summary.get("responses_received", 0)
    if summary.get("all_failed"):
        return (f"Nothing measured. All {received} requests failed or timed out.", "caution",
                "Check the address, or try a longer timeout.")
    if summary.get("stopped_by_user") and not received:
        return ("Nothing measured. You stopped the run before any request of the burst was answered.", "caution",
                "Run it again to see whether the site limits this rate.")
    if summary.get("rate_limit_detected"):
        start = summary.get("limited_from_request")
        head = (f"Rate limited from request {start}, about {float(summary.get('limited_after_seconds') or 0):.1f} s in."
                if start else "Rate limiting detected.")
        kinds = (f", all {limited_by[0][0]}" if len(limited_by) == 1
                 else ": " + ", ".join(f"{n} x {k}" for k, n in limited_by)) if limited_by else ""
        limited = summary.get("rate_limited_requests", 0)
        return head, "blocked", f"{limited} of {received} responses {'was' if limited == 1 else 'were'} limited{kinds}."
    if summary.get("below_target_rate"):
        return (f"No rate limiting at {summary.get('throughput_rps')} requests per second.", "through",
                f"The {summary.get('rps')} requests per second asked for were not reached, so this says nothing "
                "about that rate.")
    if summary.get("stopped_by_user"):
        return (f"No rate limiting at {summary.get('rps')} requests per second in the "
                f"{float(summary.get('duration_seconds') or 0):.1f} s before you stopped.", "through",
                "The full run might have shown more.")
    return (f"No rate limiting at {summary.get('rps')} requests per second over {summary.get('window_seconds')} s.",
            "through", "A limit may still exist at a higher rate or over a longer time.")


def _request_strip(summary: Dict[str, Any]) -> str:
    """Every request in order, drawn only when the summary pins each one down: all answered before the
    first limited response, and every one limited from there on."""
    start, sent = summary.get("limited_from_request"), summary.get("requests_sent")
    limited = summary.get("rate_limited_requests", 0)
    if (not start or not sent or sent > 60 or limited != sent - start + 1
            or summary.get("errors_from_request") or summary.get("all_failed")):
        return ""
    kinds = list((summary.get("limited_by") or {}).keys())
    limited_code = kinds[0].replace("HTTP ", "") if len(kinds) == 1 else "limited"
    limited_codes = {k.replace("HTTP ", "") for k in kinds}
    others = [code for code in (summary.get("statuses") or {}) if str(code) not in limited_codes]
    answered = str(others[0]) if len(others) == 1 else "answered"
    cells = [f"<div><i></i>First<b>{_e(summary.get('first_status'))}</b></div>"]
    for n in range(1, sent + 1):
        cells.append(f'<div class="limited"><i></i>#{n}<b>{_e(limited_code)}</b></div>' if n >= start
                     else f"<div><i></i>#{n}<b>{_e(answered)}</b></div>")
    label = f"Requests 1 to {start - 1} answered, {start} to {sent} limited" if start > 1 else "Every request limited"
    return ('<section><h2 style="margin-bottom:4px">Requests in order</h2>'
            f'<p class="muted" style="margin:0 0 16px">The first request, then the burst at {_e(summary.get("rps"))} '
            "requests/s.</p>"
            f'<div class="strip" role="img" aria-label="{_e(label)}">{"".join(cells)}</div>'
            '<div class="legend"><span><i></i>Answered</span><span class="limited"><i></i>Limited</span></div>'
            "</section>")


def _generate_rate_limit_html(data: Dict[str, Any]) -> str:
    from .rate_limiter import estimate_limit, estimate_note, limited_note, rate_note

    summary = data.get("summary") or {}
    if summary.get("error"):
        return (_intro(data.get("target"), "Nothing was tested.")
                + f'<section>{_note(f"""<span class="error">{_e(summary["error"])}</span>""", bad=True)}</section>')
    head, cls, lead = _rate_headline(summary)
    total = summary.get("total_requests")
    sent = summary.get("requests_sent", total)
    notes = ""
    if summary.get("stopped_after_rate_limiting"):
        lead += (f" The run stopped early after {summary.get('stop_after_consecutive_limited', 'several')} limited "
                 f"responses in a row, so {sent} of {total} planned requests were sent.")
    elif summary.get("stopped_at_time_limit"):
        notes += _note(_e(f"Stopped at the {summary.get('max_runtime_seconds')} s time limit. Results cover the "
                          "responses received before the stop."))
    if summary.get("errors_from_request") and not summary.get("all_failed"):
        notes += _note(_e(f"Requests started failing from request {summary['errors_from_request']}. The site may be "
                          "dropping connections to limit you, or it is overloaded."))
    overload = summary["limited_note"] if "limited_note" in summary else limited_note(summary)
    if overload and summary.get("rate_limit_detected"):
        notes += _note(_e(overload))
    slow = summary["rate_note"] if "rate_note" in summary else rate_note(summary)
    if slow and not summary.get("all_failed"):
        notes += _note(_e(slow))
    html = _intro(data.get("target"), _e(head), _e(lead), cls)

    guess = summary.get("estimated_limit") or estimate_limit(summary)
    note = summary["estimate_note"] if "estimate_note" in summary else estimate_note(summary)
    if guess or notes:
        html += "<section>"
        if guess:
            # "About 9 requests per 10 s (about 0.9 requests/s), if the limit resets ...": the first
            # part is the large line; the rate in brackets and what follows it go underneath.
            main, _, rest = str(guess).partition(" (")
            inside, _, after = rest.partition(")")
            sub = (inside + after).rstrip(".")
            html += ('<div class="estimate"><div><div class="label blocked" style="font-weight:600">Estimated limit</div>'
                     f'<div class="big">{_e(main.rstrip("."))}</div>'
                     + (f'<div class="muted" style="margin-top:4px">{_e(sub[:1].upper() + sub[1:])}.</div>' if sub else "")
                     + "</div>" + (f"<p>{_e(note)}</p>" if note else "") + "</div>")
        html += notes + "</section>"
    html += _request_strip(summary)

    limited_codes = {k.split()[1] for k in (summary.get("limited_by") or {}) if k.startswith("HTTP ")}
    status_rows = [f"<tr><td>{'HTTP ' if str(code).isdigit() else ''}{_e(code)}</td>"
                   f'<td class="{"blocked" if str(code) in limited_codes else ""}">{_e(count)}</td></tr>'
                   for code, count in (summary.get("statuses") or {}).items()]
    header_rows = []
    for name, seen in (summary.get("advertised_limits") or {}).items():
        first, last = seen.get("first", ""), seen.get("last", "")
        value = _e(first) if first == last else f'{_e(first)} <span class="muted">then</span> {_e(last)}'
        header_rows.append(f'<tr><td class="mono">{_e(name)}</td><td>{value}</td></tr>')
    if not header_rows:
        header_rows = [f'<tr><td class="mono">{_e(k)}</td><td>{_e(v)}</td></tr>'
                       for k, v in (summary.get("rate_limit_headers") or {}).items()]
    html += '<section><div class="lists"><div><h3>Responses by status</h3>'
    html += (f"<table><tbody>{''.join(status_rows)}</tbody></table>" if status_rows
             else '<p class="muted">No responses.</p>')
    html += "</div><div><h3>Rate-limit headers</h3>"
    html += (f"<table><tbody>{''.join(header_rows)}</tbody></table>"
             '<p class="small" style="margin-top:10px">What the site advertises. A limit here is not proof it was '
             "enforced.</p>" if header_rows else '<p class="muted">The site sent none.</p>')
    html += "</div></div></section>"

    facts = []
    if summary.get("redirected"):
        facts.append(("Tested", f'<span class="mono">{_e(summary.get("tested_url", ""))}</span> (after a redirect)'))
    facts.append(("First request", _e(f"HTTP {summary.get('first_status')}")))
    if total is not None:
        facts.append(("Sent", _e(f"{sent} of {total} {summary.get('method', 'GET')} requests, plus the first")))
    facts.append(("Responses", _e(summary.get("responses_received", 0))))
    facts.append(("Rate", _e(f"{summary.get('throughput_rps', 0)} requests/s (target {summary.get('rps', 0)})")))
    facts.append(("Duration", _e(f"{float(summary.get('duration_seconds') or 0):.1f} s")))
    if summary.get("worker_threads"):
        facts.append(("Workers", _e(summary["worker_threads"])))
    if summary.get("user_agent"):
        facts.append(("User-Agent", f'<span class="mono">{_e(summary["user_agent"])}</span>'))
    facts += _request_option_facts(data)
    return html + f"<section><h3>Run</h3>{_facts(facts)}</section>"


def generate_json_report(data: Dict[str, Any], output_path: str) -> None:
    """Write a JSON report. `wafmap_version` (first key) says which wafmap wrote it."""
    save_text(output_path, json.dumps(json_document(data), indent=2))
