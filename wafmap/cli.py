"""WAFMap CLI tool for WAF/CDN detection and testing."""
import csv
import io
import json
import os
import sys
import random
import re
import signal
import textwrap
from contextlib import contextmanager
from importlib import resources, metadata
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Set, Optional, Any, Tuple
from urllib.parse import urlparse

import click
import requests

from .discovery import (
    BLOCKED,
    NOT_BLOCKED,
    NOT_RUN,
    Discovery,
    dns_failure_note,
    dns_summary,
    group_vendors,
    run_discovery,
    split_by_confidence,
    vendor_label,
)
from .rate_limiter import (
    estimate_limit,
    estimate_note,
    limited_note,
    rate_note,
    MAX_RPS,
    MAX_RUNTIME_SECONDS,
    RATE_LIMIT_USER_AGENT,
    STOP_AFTER_CONSECUTIVE_LIMITED,
    test_rate_limiter,
)
from .report import generate_html_report, generate_json_report, now_timestamp, save_text
from . import ui
from . import scope
from . import evasion
from . import tls_fingerprint
from . import signature_tests as sigtest
from . import user_agent as wafmap_user_agent
from .request_options import RequestOptionError, RequestOptions, build as build_request_options, check_user_agent


# Constants
__version__ = metadata.version("wafmap")
DEFAULT_USER_AGENT = wafmap_user_agent()
DEFAULT_TIMEOUT = 5
TAGLINE = "Map the CDN, WAF and bot protection in front of a site."
# Plain text of the banner; _banner() adds the colours.
WAFMAP_BANNER = f"wafmap {__version__}\n{TAGLINE}"
BRAND_TEAL = (0, 191, 166)  # #00BFA6, the brand teal
BRAND_TEAL_256 = 37  # Nearest xterm-256 colour, for terminals without 24-bit colour.
AUTHORISATION_NOTE = ("signatures, rate-limit and discover --probe send attack or load traffic. "
                      "Only run them against sites you are authorised to test.")

# Global session for connection pooling
_session = None


def _teal():
    truecolor = os.environ.get("COLORTERM", "").lower() in {"truecolor", "24bit"}
    return BRAND_TEAL if truecolor else BRAND_TEAL_256


def _banner() -> str:
    """"waf" in the terminal's text colour and "map" in teal, as in the logo; then the tagline."""
    return (click.style("waf", bold=True) + click.style("map", fg=_teal(), bold=True)
            + click.style(f" {__version__}", dim=True) + "\n" + click.style(TAGLINE, dim=True))


class HelpFormatter(click.HelpFormatter):
    """Bold section headings without colons, and option and command names in bold."""

    def write_usage(self, prog: str, args: str = "", prefix: Optional[str] = None) -> None:
        self.write(f"{'':>{self.current_indent}}{click.style('Usage', bold=True)}  {prog} {args}\n")

    def write_heading(self, heading: str) -> None:
        self.write(f"{'':>{self.current_indent}}{click.style(heading, bold=True)}\n")

    def write_dl(self, rows, col_max: int = 30, col_spacing: int = 2) -> None:
        super().write_dl([(click.style(term, bold=True), text) for term, text in rows], col_max, col_spacing)

    def write_styled_text(self, text: str, **style) -> None:
        """Wrap first, then colour each line, so escape codes never break the wrapping."""
        width = max(self.width - self.current_indent, 20)
        for line in textwrap.wrap(text, width):
            self.write(f"{'':>{self.current_indent}}{click.style(line, **style)}\n")


class Context(click.Context):
    formatter_class = HelpFormatter

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if os.environ.get("NO_COLOR"):  # https://no-color.org
            self.color = False


class BannerCommand(click.Command):
    """A command whose usage line reads `wafmap discover URL [OPTIONS]`.

    The banner itself is printed by the group callback, before the command runs or shows help.
    """

    context_class = Context

    def collect_usage_pieces(self, ctx: click.Context) -> List[str]:
        pieces = super().collect_usage_pieces(ctx)
        if pieces and pieces[0] == "[OPTIONS]":
            pieces = pieces[1:] + pieces[:1]
        # discover takes a URL or a file of targets (-i).
        return ["(URL | -i FILE)" if piece == "[URL]" else piece for piece in pieces]


class BannerGroup(click.Group):
    """Click group with a banner, command aliases and a task-oriented help page."""

    command_class = BannerCommand
    context_class = Context
    command_aliases = {
        "d": "discover",
        "disc": "discover",
        "sig": "signatures",
        "signature": "signatures",
        "rl": "rate-limit",
        "ratelimit": "rate-limit",
    }
    # Shortest alias shown next to each command in --help.
    help_aliases = {"discover": "d", "signatures": "sig", "rate-limit": "rl"}
    help_examples = [
        ("Find the CDN, WAF and bot protection", "wafmap discover testme.wafmap.com"),
        ("Also check whether a WAF blocks a test request", "wafmap discover testme.wafmap.com --probe"),
        ("Test one attack category", "wafmap signatures testme.wafmap.com --only SQL_Injection"),
        ("Send 200 requests over 10 seconds", "wafmap rate-limit testme.wafmap.com --rps 20 --window 10"),
    ]

    def get_help(self, ctx: click.Context) -> str:
        return f"{_banner()}\n\n{super().get_help(ctx)}"

    def get_command(self, ctx: click.Context, cmd_name: str) -> Optional[click.Command]:
        resolved = self.command_aliases.get(cmd_name, cmd_name)
        return super().get_command(ctx, resolved)

    def list_commands(self, ctx: click.Context) -> List[str]:
        return list(self.commands)  # Workflow order (as defined), not alphabetical.

    def format_help(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        formatter.write_usage(ctx.command_path, "COMMAND URL [OPTIONS]")
        rows = []
        for name in self.list_commands(ctx):
            cmd = self.get_command(ctx, name)
            if cmd is None or cmd.hidden:
                continue
            alias = self.help_aliases.get(name)
            term = click.style(name, bold=True) + (click.style(f", {alias}", dim=True) if alias else "")
            rows.append((term, (cmd.short_help or "").rstrip(".")))
        styled = isinstance(formatter, HelpFormatter)
        with formatter.section("Commands"):
            click.HelpFormatter.write_dl(formatter, rows)  # Terms are already styled.
        with formatter.section("Examples"):
            for i, (what, command) in enumerate(self.help_examples):
                if i:
                    formatter.write("\n")
                formatter.write(f"{'':>{formatter.current_indent}}{click.style(what, dim=True)}\n")
                formatter.write(f"{'':>{formatter.current_indent + 2}}{command}\n")
        formatter.write_paragraph()
        if styled:
            formatter.write_styled_text(AUTHORISATION_NOTE, fg="yellow")
        else:
            formatter.write_text(AUTHORISATION_NOTE)
        with formatter.section("More help"):
            click.HelpFormatter.write_dl(formatter, [
                ("wafmap COMMAND -h", "A command's options"),
                ("wafmap -V", "The version"),
            ])


def _print_banner() -> None:
    click.echo(_banner() + "\n")


def get_session() -> requests.Session:
    """Get or create a shared requests session."""
    global _session
    if _session is None:
        _session = requests.Session()
    return _session


def load_user_agents() -> List[str]:
    """Load a flattened list of User-Agents from config/useragents.json."""
    with resources.files("wafmap.config").joinpath("useragents.json").open(encoding="utf-8") as fh:
        data = json.load(fh)
    return [ua for group in data.values() for ua in group]


def normalize_url(url: str) -> str:
    """The address with a scheme: https:// when none is typed. A scheme typed in capitals
    (HTTP://, Https://) is the same scheme, written in lower case."""
    scheme, separator, rest = url.partition("://")
    if separator and scheme.lower() in ("http", "https"):
        return f"{scheme.lower()}://{rest}"
    return f"https://{url}"


def _status_sort_key(status: str) -> int:
    return {"BLOCKED": 0, "PASSED": 1, "RATE_LIMITED": 2, "ERROR": 3}.get(status, 99)


def _http_code_sort_key(http_code: Any) -> int:
    if isinstance(http_code, int):
        return http_code
    if isinstance(http_code, str) and re.fullmatch(r"[0-9]{1,9}", http_code):
        return int(http_code)
    return 999


def _sort_test_rows(rows: List[dict], sort_column: str) -> List[dict]:
    if sort_column == "category":
        return sorted(rows, key=lambda row: (row["category"], row["id"]))
    if sort_column == "id":
        return sorted(rows, key=lambda row: (row["id"], row["category"]))
    if sort_column == "status":
        return sorted(rows, key=lambda row: (_status_sort_key(row["status"]), row["id"]))
    return sorted(rows, key=lambda row: (_http_code_sort_key(row["http_code"]), row["id"]))


def get_user_agent(user_agent: Optional[str]) -> str:
    """Resolve the User-Agent string based on input."""
    if user_agent is None:
        return DEFAULT_USER_AGENT
    if user_agent.lower() == "random":
        uas = load_user_agents()
        return random.choice(uas) if uas else DEFAULT_USER_AGENT
    return user_agent


def load_attack_plugins() -> List[dict]:
    """Lazy loader to avoid importing plugin dependencies at CLI import time."""
    from wafmap.plugins import load_attack_plugins as _load_attack_plugins

    return _load_attack_plugins()


@click.group(context_settings={"help_option_names": ["-h", "--help"]}, cls=BannerGroup)
@click.version_option(__version__, "--version", "-V", message="wafmap %(version)s")
@click.pass_context
def cli(ctx: click.Context):
    """Map the CDN, WAF and bot protection in front of a site."""
    if ctx.invoked_subcommand:
        _print_banner()


def _discover_result(found: Discovery, debug: bool, verbose: bool, user_agent: str) -> dict:
    """The JSON/HTML report data for one discover run."""
    http, evidence = found.http, found.evidence
    confirmed, possible = split_by_confidence(evidence)
    result = {
        "command": "discover",
        "target": found.target,
        "final_url": http.url if http else None,
        "redirects": http.redirects if http else [],
        "status_code": http.status_code if http else None,
        "dns": dns_summary(found.dns),
        "detected": confirmed,
        "groups": group_vendors(found),
        "possible": possible,
        "waf_test": found.waf,
        "evidence": evidence,
        "timestamp": now_timestamp(),
        "debug": {
            "headers": dict(http.headers) if (debug and http) else None,
            "cookies": http.cookies if (debug and http) else None,
            "user_agent": user_agent,
        } if (debug or verbose) else None
    }
    if found.error:
        result["error"] = found.error
    return result


_LANES = (("CDN / edge", "cdn"), ("WAF", "waf"), ("Bot protection", "bot"), ("Other", "other"))
_SOURCES = {"header": "Header", "cookie": "Cookie", "dns": "DNS", "ip": "IP range"}


def _lane_of(info: dict) -> str:
    kind = info.get("type")
    return kind if kind in {key for _, key in _LANES} else "other"


def _vendor_text(name: str, info: Optional[dict], possible: bool = False) -> str:
    text = ui.bold(name)
    if possible:
        text += " " + click.style("possible", fg=ui.CAUTION) + ui.dim(", weak evidence only")
    if info and info.get("redirect_only") and info.get("hosts"):
        text += ui.dim(f" (only on redirect from {ui.clean(', '.join(info['hosts']))})")
    return text


def _sentence(text: str) -> str:
    text = (text or "").strip()
    if not text:
        return ""
    if text.startswith(("normal request", "test request")):
        text = "the " + text
    return text[0].upper() + text[1:] + ("" if text.endswith(".") else ".")


def _print_waf_test(waf: dict) -> None:
    state, detail = waf["state"], waf.get("detail", "")
    if state == NOT_RUN:
        headline = ui.dim("Not run. Add --probe to send one test request with attack strings.")
        detail = ""
    elif state == BLOCKED:
        kind = " (bot protection)" if waf.get("vendor_type") == "bot" else ""
        if waf.get("vendor"):
            text = f"Blocked by {waf['vendor']}{kind}"
        elif waf.get("blocked_by_server"):
            text = f"Blocked at the web server ({waf['blocked_by_server']})"
        else:
            text = "Blocked by an unidentified WAF"
        headline = click.style(text, fg=ui.DEFENSE, bold=True)
    elif state == NOT_BLOCKED:
        headline = click.style("Not blocked", fg=ui.THROUGH, bold=True)
    else:
        headline = click.style("Inconclusive", fg=ui.CAUTION, bold=True)
    ui.heading("WAF test")
    click.echo(ui.INDENT + headline)
    if detail:
        ui.paragraph(_sentence(detail))


def _print_evidence(found: Discovery, names: List[str]) -> None:
    http = found.http
    final_host = (urlparse(http.url).hostname or "") if http else ""
    ui.heading("Evidence")
    body = []
    for name in names:
        info = found.evidence[name]
        confidence = info.get("confidence", "confirmed")
        tag = ui.dim(confidence) if confidence == "confirmed" else click.style(confidence, fg=ui.CAUTION)
        for i, item in enumerate(info.get("evidence", [info])):
            value = str(item.get("value", ""))
            extras = []
            if i == 0 and info.get("source"):
                extras.append(f"{info['source']} plugin")
            if item.get("weight") == "weak":
                extras.append("weak")
            if item.get("host") and item["host"] != final_host:
                extras.append(f"on {ui.clean(item['host'])}")
            body.append([
                ui.bold(name) if i == 0 else "",
                tag if i == 0 else "",
                _SOURCES.get(item.get("source"), item.get("source", "")),
                ui.truncate(item.get("header", ""), 40),
                ui.truncate(value, 70) + (ui.dim("  " + ", ".join(extras)) if extras else ""),
            ])
    ui.table(["Vendor", "", "Source", "Signal", "Value"], body, shrink=4)


def _handle_discover_output(
    found: Discovery,
    verbose: bool,
    debug: bool,
    user_agent: str,
    html: Optional[str],
    json: Optional[str],
    request_options: Optional[dict] = None,
    csv_path: Optional[str] = None,
):
    """Print the discover result and write any reports."""
    http, evidence = found.http, found.evidence
    result = {**_discover_result(found, debug, verbose, user_agent), **(request_options or {})}
    confirmed, possible = result["detected"], result["possible"]
    groups = result["groups"]

    ui.heading("Vendors")
    lanes = []
    for label, key in _LANES:
        names = [_vendor_text(v, evidence.get(v)) for v in groups[key]]
        names += [_vendor_text(v, evidence.get(v), possible=True) for v in possible
                  if _lane_of(evidence[v]) == key or (key == "cdn" and evidence[v].get("edge"))]
        lanes.append((label, ", ".join(names) if names else ui.dim("none seen")))
    ui.rows(lanes)

    _print_waf_test(found.waf)

    if verbose and evidence:
        _print_evidence(found, confirmed + possible)
    elif evidence:
        click.echo()
        ui.note("Add -v to see the evidence behind each vendor.")

    _save_reports(result, html, json, csv_path)


def _check_outputs(**outputs: Optional[str]) -> None:
    """Refuse a report path that can't be written, before anything is sent: the run's results would
    otherwise be lost when it ends. Keyword names are the options (html, json, csv)."""
    seen: Dict[str, str] = {}
    for name, path in outputs.items():
        if not path:
            continue
        option = f"--{name}"
        folder = os.path.dirname(path) or "."
        if os.path.isdir(path):
            raise click.UsageError(f"{option} {path} is a folder. Give the report a file name.")
        if not os.path.isdir(folder):
            raise click.UsageError(f"{option} {path} can't be written: the folder {folder} doesn't exist.")
        if not os.access(path if os.path.exists(path) else folder, os.W_OK):
            raise click.UsageError(f"{option} {path} can't be written: permission denied.")
        if not os.path.exists(path) or os.path.isfile(path):
            real = os.path.realpath(path)
            if real in seen:
                raise click.UsageError(f"{seen[real]} and {option} name the same file ({path}). "
                                       "Give each report its own file.")
            seen[real] = option


def _save_reports(data: dict, html: Optional[str] = None, json: Optional[str] = None,
                  csv_path: Optional[str] = None, csv_rows: Optional[List[dict]] = None) -> None:
    """Write the reports asked for and say where they went. One that can't be written (the disk
    filled, the folder went away during the run, the result holds something its format can't take)
    is an error line, the others are still saved, and the command ends with status 1."""
    writers = (("HTML", html, lambda: generate_html_report(data, html)),
               ("JSON", json, lambda: generate_json_report(data, json)),
               ("CSV", csv_path, lambda: _write_csv([data] if csv_rows is None else csv_rows, csv_path)))
    saved, failed = [], []
    for kind, path, write in writers:
        if not path:
            continue
        try:
            write()
            saved.append((kind, path))
        except Exception as exc:  # whatever stopped this report must not cost the others
            why = getattr(exc, "strerror", None) or type(exc).__name__
            failed.append(f"The {kind} report couldn't be saved to {path} ({why}).")
    if saved or failed:
        click.echo()
    for kind, path in saved:
        ui.saved(kind, path)
    for message in failed:
        ui.error(message)
    if failed:
        raise SystemExit(1)


def _print_target(url: str, http, extra_rows: Optional[list] = None) -> None:
    pairs = [("Target", ui.clean(url))]
    if http:
        if http.url and http.url.rstrip("/") != url.rstrip("/"):
            pairs.append(("Final URL", ui.truncate(http.url, 300)))
        pairs.append(("Response", f"HTTP {http.status_code}"))
    ui.rows(pairs + (extra_rows or []), indent="")


def _print_discover_debug(found: Discovery) -> None:
    http = found.http
    ui.heading("Debug")
    pairs = []
    if http:
        pairs += [("Redirect", ui.truncate(hop, 300)) for hop in http.redirects]
        pairs += [("Final URL", ui.truncate(http.url, 300)), ("Status", str(http.status_code)),
                  ("Cookies set", ui.clean(", ".join(http.cookies)) or "none")]
    pairs += [("CNAME chain", ui.clean(" > ".join(found.dns.cnames)) or "none"),
              ("Addresses", ui.clean(", ".join(found.dns.addresses)) or "none")]
    if found.error_detail:
        pairs.append(("Request error", ui.clean(found.error_detail)))
    ui.rows(pairs)
    if http:
        ui.heading("Response headers")
        ui.rows([(ui.truncate(h, 60), ui.truncate(v, 200)) for h, v in http.headers.items()
                 if h.lower() not in {"authorization", "cookie"}])
    test = (found.waf or {}).get("response")
    if test:
        _print_test_response(test, (found.waf or {}).get("response_of", "test"))


def _print_test_response(test: dict, response_of: str = "test") -> None:
    """The --probe request's response (or the refused normal one), so a block page wafmap doesn't know can be read."""
    ui.heading("Normal request response" if response_of == "normal" else "Test request response")
    ui.rows([("Status", str(test.get("status_code")))]
            + [(ui.truncate(h, 60), ui.truncate(v, 200)) for h, v in (test.get("headers") or {}).items()])
    click.echo()
    chars = test.get("body_chars") or 0
    ui.paragraph(f"Page text ({chars:,} characters of body):", style={"dim": True})
    ui.paragraph(test.get("body_text") or "(no text)")
    ui.paragraph("Block pages often name the product or carry a support or incident ID. "
                 "The JSON export keeps the start of the raw body too.", style={"dim": True})


def _request_option_flags(func):
    """-H/--header, --cookie and --proxy, shared by every command."""
    func = click.option("--proxy", metavar="URL",
                        help="Send requests through an HTTP proxy, e.g. http://127.0.0.1:8080 for Burp or ZAP.")(func)
    func = click.option("--cookie", metavar="'NAME=VALUE; ...'",
                        help="Send these cookies with every request. Not saved in reports.")(func)
    func = click.option("-H", "--header", "headers", multiple=True, metavar="'NAME: VALUE'",
                        help="Add a header to every request (repeat for more). Values are not saved in reports.")(func)
    return func


def _request_options(headers, cookie, proxy, user_agent_hint: str, user_agent: Optional[str] = None) -> RequestOptions:
    try:
        check_user_agent(user_agent)
        return build_request_options(headers, cookie, proxy, user_agent_hint)
    except RequestOptionError as exc:
        raise click.UsageError(str(exc)) from None


def _tls_rows(*urls: Optional[str]) -> list:
    """wafmap's own TLS fingerprint (JA4) for the first https URL given: what the site's WAF logs
    for this run. No row for a plain http target."""
    for url in urls:
        fingerprint = tls_fingerprint.client_ja4(url) if url else None
        if fingerprint:
            return [("TLS fingerprint", f"{fingerprint} {ui.dim('(JA4)')}")]
    return []


def _request_option_rows(options: RequestOptions) -> list:
    shown = options.describe()
    rows = []
    for key, label in (("extra_headers", "Extra headers"), ("cookies", "Cookies")):
        if shown.get(key):
            rows.append((label, ui.clean(", ".join(shown[key])) + ui.dim("  (values not shown)")))
    if shown.get("proxy"):
        rows.append(("Proxy", ui.clean(shown["proxy"])))
    return rows


MAX_TARGETS = 1000       # Lines a -i file may hold.
DEFAULT_WORKERS = 5      # Sites checked at once with -i.
MAX_WORKERS = 20
_CSV_FIELDS = ("target", "final_url", "status_code", "cdn", "waf", "bot_protection", "other", "possible", "error")


def _read_targets(path: str) -> List[str]:
    """Targets from a file (or - for stdin): one per line, blank lines and # comments skipped, duplicates once."""
    try:
        with click.open_file(path, encoding="utf-8-sig") as stream:  # -sig: a byte-order mark is not part of line 1
            lines = stream.read().splitlines()
    except OSError as exc:
        raise click.UsageError(f"Can't read {path}: {exc.strerror or exc}.")
    except UnicodeDecodeError:
        raise click.UsageError(f"{path} isn't a UTF-8 text file.")
    targets: List[str] = []
    seen: Set[str] = set()
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if any(ch.isspace() for ch in line) or any(ord(ch) < 32 for ch in line):
            raise click.UsageError(f"Line {number} of {path} isn't a single URL or host name: {ui.truncate(line, 80)!r}.")
        url = normalize_url(line)
        if not scope.host(url):  # also an address that can't be parsed, such as http://[::1
            raise click.UsageError(f"Line {number} of {path} has no host name: {ui.truncate(line, 80)!r}.")
        if url not in seen:
            seen.add(url)
            targets.append(url)
    if not targets:
        raise click.UsageError(f"{path} lists no targets.")
    if len(targets) > MAX_TARGETS:
        raise click.UsageError(f"{path} lists {len(targets)} targets; the limit is {MAX_TARGETS}. Split the list.")
    return targets


def _discover_one(url: str, user_agent: str, options: RequestOptions) -> dict:
    """One site's discover result for -i, never raising: a failure becomes the row's error."""
    session = requests.Session()
    session.headers["User-Agent"] = user_agent
    try:
        options.apply(session, url)
        private = options.private(url)
        found = private.clean(run_discovery(url, session=session, timeout=DEFAULT_TIMEOUT))
        return _discover_result(found, False, False, user_agent)
    except Exception as exc:  # one broken site must not stop the list
        return {"command": "discover", "target": options.private(url).clean(url), "error": f"wafmap couldn't check this site ({type(exc).__name__}).",
                "groups": {}, "possible": [], "evidence": {}, "timestamp": now_timestamp()}
    finally:
        session.close()


def _possible_by_lane(result: dict) -> dict:
    lanes: dict = {key: [] for _, key in _LANES}
    for name in result.get("possible") or []:
        info = (result.get("evidence") or {}).get(name) or {}
        lanes[_lane_of(info)].append(name)
        if info.get("edge") and _lane_of(info) != "cdn":
            lanes["cdn"].append(name)
    return lanes


def _csv_cell(value: Any) -> str:
    """A spreadsheet-safe cell: text that would start a formula gets a leading quote."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _csv_row(result: dict) -> dict:
    groups = result.get("groups") or {}
    return {
        "target": result.get("target"), "final_url": result.get("final_url") or "",
        "status_code": result.get("status_code") or "",
        "cdn": "; ".join(groups.get("cdn", [])), "waf": "; ".join(groups.get("waf", [])),
        "bot_protection": "; ".join(groups.get("bot", [])), "other": "; ".join(groups.get("other", [])),
        "possible": "; ".join(result.get("possible") or []), "error": result.get("error") or "",
    }


def _write_csv(results: List[dict], path: str) -> None:
    text = io.StringIO(newline="")
    writer = csv.DictWriter(text, fieldnames=_CSV_FIELDS)
    writer.writeheader()
    for result in results:
        writer.writerow({k: _csv_cell(v) for k, v in _csv_row(result).items()})
    save_text(path, text.getvalue())


def _discover_list(targets: List[str], user_agent: str, options: RequestOptions, workers: int,
                   csv_path: Optional[str], json_path: Optional[str]) -> None:
    rows = [("Targets", str(len(targets))), ("Checked at once", str(min(workers, len(targets))))]
    ui.rows(rows + _tls_rows(*targets) + _request_option_rows(options), indent="")
    results: List[Optional[dict]] = [None] * len(targets)
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        with ui.progress(len(targets), "Checking") as update:
            futures = {pool.submit(_discover_one, url, user_agent, options): i for i, url in enumerate(targets)}
            for done, future in enumerate(as_completed(futures), 1):
                index = futures[future]
                results[index] = future.result()
                update(done, scope.host(targets[index]))
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)
        raise click.Abort()
    pool.shutdown()
    finished = [r for r in results if r is not None]

    ui.heading("Results")
    body = []
    for result in finished:
        groups, maybe = result.get("groups") or {}, _possible_by_lane(result)
        cells = []
        for _, key in _LANES:
            names = list(groups.get(key, [])) + [f"{n} {ui.dim('(possible)')}" for n in maybe[key]]
            cells.append(", ".join(names) if names else ui.dim("none"))
        code = result.get("status_code")
        answer = f"HTTP {code}" if code else click.style("no answer", fg=ui.CAUTION)
        body.append([ui.clean(scope.host(result["target"]) or result["target"]), answer] + cells)
    ui.table(["Site", "Response", "CDN / edge", "WAF", "Bot protection", "Other"], body, shrink=0)

    no_answer = [r for r in finished if not r.get("status_code")]
    bare = [r for r in finished if r.get("status_code")
            and not any((r.get("groups") or {}).get(k) for _, k in _LANES) and not r.get("possible")]
    summary = [("Checked", str(len(finished)))]
    for label, key in (("Behind a CDN", "cdn"), ("WAF seen", "waf"), ("Bot protection seen", "bot")):
        summary.append((label, str(sum(1 for r in finished if (r.get("groups") or {}).get(key)))))
    summary.append(("No vendor seen", str(len(bare))))
    summary.append(("No answer", str(len(no_answer))))
    ui.heading("Summary")
    ui.rows(summary)
    click.echo()
    ui.note("WAF seen counts WAFs that show themselves passively. Many only show when they block: "
            "run discover --probe on one site you're authorised to test.")
    if no_answer:
        ui.note("Sites with no answer may still show vendors from DNS and IP ranges. "
                "Run discover on one of them to see why.")

    _save_reports({"command": "discover", "mode": "list", "timestamp": now_timestamp(),
                   "user_agent": user_agent, "targets": len(finished), "results": finished,
                   **options.describe()}, json=json_path, csv_path=csv_path, csv_rows=finished)


@cli.command("discover", short_help="Find the CDN, WAF and bot protection in front of a site.")
@click.argument("url", required=False)
@click.option("-i", "--input", "input_file", metavar="FILE", type=click.Path(dir_okay=False, allow_dash=True),
             help="Check every site listed in FILE (one URL or host name per line, # for comments; "
                  "- reads standard input) and print one row per site.")
@click.option("--workers", type=click.IntRange(1, MAX_WORKERS), default=DEFAULT_WORKERS, show_default=True,
             help="With -i: how many sites to check at once.")
@click.option("-v", "--verbose", is_flag=True,
             help="Show every piece of evidence behind each vendor.")
@click.option("-d", "--debug", is_flag=True,
             help="Show the raw response headers, cookies and DNS answers.")
@click.option("-u", "--user-agent", "user_agent", metavar="UA", default=None,
             help="User-Agent to send. 'random' picks a real browser one.")
@click.option("-p", "--probe", is_flag=True,
             help="Send one extra request with test attack strings (XSS, SQLi, path "
                  "traversal) to check whether a WAF blocks it. Only use on sites "
                  "you are authorised to test.")
@click.option("--html", metavar="FILE", help="Also save the results as an HTML report.")
@click.option("--json", metavar="FILE", help="Also save the results as JSON.")
@click.option("--csv", "csv_path", metavar="FILE", help="Also save the results as CSV, one row per site.")
@_request_option_flags
def discover(url: Optional[str], verbose: bool, debug: bool, user_agent: Optional[str],
            probe: bool, html: Optional[str], json: Optional[str],
            headers: tuple = (), cookie: Optional[str] = None, proxy: Optional[str] = None,
            input_file: Optional[str] = None, workers: int = DEFAULT_WORKERS, csv_path: Optional[str] = None):
    """Find the CDN, WAF and bot protection in front of URL.

    Sends one normal GET request and looks up DNS, then matches headers,
    cookies, CNAMEs and IP ranges against known vendors. Nothing attack-like
    is sent unless you add --probe.

    With -i FILE, checks every site in the file the same way (one request
    each) and prints one row per site.
    """
    if bool(url) == bool(input_file):
        raise click.UsageError("Give a URL, or a file of targets with -i, not both." if url
                               else "Give a URL to check, or a file of targets with -i.")
    options = _request_options(headers, cookie, proxy, "Set the User-Agent with -u, not -H.", user_agent)
    _check_outputs(html=html, json=json, csv=csv_path)
    if input_file:
        if probe:
            raise click.UsageError("--probe sends attack strings, so it isn't available with -i. "
                                   "Probe one site you're authorised to test at a time.")
        if html:
            raise click.UsageError("An HTML report covers one site. With -i, use --csv or --json.")
        if verbose or debug:
            raise click.UsageError("-v and -d show one site's evidence. Run discover on that site.")
        _discover_list(_read_targets(input_file), get_user_agent(user_agent), options, workers, csv_path, json)
        return
    url = normalize_url(url)
    session = get_session()
    final_user_agent = get_user_agent(user_agent)
    session.headers.update({"User-Agent": final_user_agent})
    options.apply(session, url)

    private = options.private(url)
    found = private.clean(run_discovery(url, session=session, timeout=DEFAULT_TIMEOUT, probe=probe))
    url = private.clean(url)  # from here on only shown and saved

    _print_target(url, found.http,
                  _tls_rows(found.http.url if found.http else None, url) + _request_option_rows(options))
    if found.error:
        click.echo()
        ui.error(found.error)
        if not found.evidence:
            error_data = {
                "command": "discover",
                "target": url,
                "error": found.error,
                "error_detail": found.error_detail,
                "dns": dns_summary(found.dns),
                "timestamp": now_timestamp(),
                **options.describe(),
            }
            if debug:
                _print_discover_debug(found)
            _save_reports(error_data, html, json, csv_path)
            # Nothing was learnt about the site, so a script can tell: status 1, as signatures and
            # rate-limit give when their first request fails. Reports are saved first.
            raise SystemExit(1)
        ui.warning("Results below come from DNS and IP evidence only.")
    dns_note = dns_failure_note(found.dns) if found.http else None
    if dns_note:
        click.echo()
        ui.warning(dns_note)

    _handle_discover_output(found, verbose, debug, final_user_agent, html, json, options.describe(), csv_path)
    if debug:
        _print_discover_debug(found)


_COVERAGE_TEXT = {
    level: (level.lower(), colour)
    for level, colour in (("HIGH", ui.DEFENSE), ("MEDIUM", ui.CAUTION), ("LOW", ui.THROUGH))
}
_HEADLINE_COLOUR = {"through": ui.THROUGH, "defense": ui.DEFENSE, "unknown": ui.CAUTION}


def _cve_short(cve: str) -> str:
    """CVE IDs for the terminal table: "CVE-2026-1, CVE-2026-2" becomes "CVE-2026-1/2" to save width."""
    ids = [part.strip() for part in str(cve or "").split(",") if part.strip()]
    if len(ids) > 1 and all(i.count("-") == 2 and i.rsplit("-", 1)[0] == ids[0].rsplit("-", 1)[0] for i in ids):
        return ids[0] + "".join("/" + i.rsplit("-", 1)[1] for i in ids[1:])
    return ", ".join(ids)


def _cwe_short(cwe: str) -> str:
    match = re.search(r"CWE-\d+", str(cwe or ""))
    return match.group(0) if match else (cwe or "")


def _print_test_summary(summary: dict, baseline: dict, stopped: Optional[str], run: Optional[dict] = None) -> None:
    total, blocked, passed, usable = summary["total"], summary["blocked"], summary["passed"], summary["usable"]
    ui.heading("Summary")
    text, kind = sigtest.summary_headline(summary)
    click.echo(ui.INDENT + click.style(text, fg=_HEADLINE_COLOUR[kind], bold=True))
    if summary["reached_app"]:
        ui.paragraph(f"{summary['reached_app']} of them reached the app and caused an error in the response. "
                     "The app may be vulnerable, not just unprotected.", style={"fg": ui.THROUGH})
    if summary.get("dropped"):
        ui.paragraph(sigtest.dropped_note(summary), style={"fg": ui.CAUTION})
    if stopped:
        ui.paragraph(stopped, style={"fg": ui.CAUTION})

    level, meaning = sigtest.shown_coverage(summary)
    if level:
        word, colour = _COVERAGE_TEXT[level]
        coverage = click.style(word, fg=colour, bold=True) + ui.dim(f"  {meaning}")
        if sigtest.coverage_basis(summary):
            coverage += ui.dim(f" ({sigtest.coverage_basis(summary)})")
    else:
        coverage = ui.dim("not measured, no usable responses")
    pairs = [
        ("Normal request", f"HTTP {baseline.get('status_code')}"),
        ("Blocked", f"{blocked} ({summary['blocked_pct']}%)"),
    ]
    if summary.get("dropped"):
        pairs += [("  confirmed", f"{summary['confirmed_blocked']} ({summary['confirmed_pct']}%), block page or status"),
                  ("  possibly", f"{summary['dropped']}, connection dropped")]
    pairs += [
        ("Got through", f"{passed} ({summary['passed_pct']}%)"),
    ]
    if summary["rate_limited"]:
        pairs.append(("Rate limited", str(summary["rate_limited"])))
    pairs += [("No answer", str(summary["errors"])), ("Coverage", coverage)]
    if summary["planned"] > total:
        pairs.append(("Not sent", str(summary["planned"] - total)))
    if run and run.get("waits"):
        pairs.append(("Waited", sigtest.waited_text(run["waits"], run["waited_seconds"])))
    if run and run.get("delay"):
        pairs.append(("Delay", f"{run['delay']:g} s between payloads"))
    ui.rows(pairs)


def _parse_placements(ctx, param, value) -> List[str]:
    try:
        return sigtest.parse_placements(value)
    except ValueError as exc:
        raise click.BadParameter(str(exc))


def _print_by_placement(summary: dict, skipped: dict, placements: List[str]) -> None:
    """Blocked share per placement: where the WAF looks, and where it doesn't."""
    by = summary.get("by_placement") or {}
    # Only a comparison when the same payloads were sent in several places.
    if (len(placements) < 2 or not by) and not skipped:
        return
    ui.heading("By placement")
    body = []
    for placement, entry in by.items():
        pct, count = sigtest.placement_share(entry)
        share = (click.style(f"{pct:g}%", fg=ui.DEFENSE if pct >= 80 else ui.CAUTION if pct >= 50 else ui.THROUGH)
                 if pct is not None else ui.dim("no answers"))
        body.append([sigtest.placement_name(placement), count, share])
    for placement, reason in skipped.items():
        body.append([sigtest.placement_name(placement), ui.dim("skipped"), ui.dim(reason)])
    ui.table(["Sent in", "Blocked", "Share"], body)


def _render_test_results(url: str, rows: List[dict], verbose: bool) -> None:
    ui.heading("Results")
    placed = len({row.get("placement", "query") for row in rows}) > 1
    with_cve = any(row.get("cve") for row in rows)
    headers = (["Category", "CWE"] + (["CVE"] if with_cve else []) + ["Payload"]
               + (["Sent in"] if placed else []) + ["Result"] + (["HTTP", "Why"] if verbose else []))
    body = []
    for row in rows:
        result = ui.result_label(row["status"])
        if row.get("reached_app"):
            result += click.style(", reached app", fg=ui.THROUGH)
        elif row.get("vendor"):
            result += ui.dim(f", {ui.clean(row['vendor'])}")
        # Category, CWE and CVE come from plugin files (local ones too): cleaned.
        cells = ([ui.clean(row["category"]), ui.dim(ui.clean(_cwe_short(row["cwe"])))]
                 + ([ui.dim(ui.clean(_cve_short(row.get("cve", ""))))] if with_cve else [])
                 + [ui.truncate(row.get("payload_raw") or row["payload_display"], 48)])
        if placed:
            cells.append(sigtest.placement_name(row.get("placement", "query")))
        cells.append(result)
        if verbose:
            cells += [str(row["http_code"]), ui.dim(ui.truncate(row.get("reason", ""), 70))]
        body.append(cells)
    # With -v the reason column gives way first, so payloads stay readable.
    ui.table(headers, body, shrink=len(headers) - 1 if verbose else headers.index("Payload"))


@contextmanager
def _stop_on_interrupt():
    """Ctrl-C as a request to stop. While active, the first Ctrl-C only makes the function this
    yields answer True: the run ends after the request in flight, and what it found so far is shown
    and saved. A second Ctrl-C aborts, as Ctrl-C does everywhere else."""
    stop = [False]

    def on_interrupt(signum, frame) -> None:
        if stop[0]:
            raise KeyboardInterrupt
        stop[0] = True

    try:
        previous = signal.signal(signal.SIGINT, on_interrupt)
    except ValueError:  # not the main thread (an embedding program): leave Ctrl-C alone
        previous = None
    try:
        yield lambda: stop[0]
    finally:
        if previous is not None:
            signal.signal(signal.SIGINT, previous)


def _run_evasion(url, run, plugins, techniques, session, timeout, delay, controls, max_requests) -> dict:
    """The evasion phase after a signature run, with its own progress bar. The first Ctrl-C stops
    Evasion and keeps both parts; a second one aborts."""
    planned = [0]
    with _stop_on_interrupt() as should_stop:
        return _evasion_with_progress(url, run, plugins, techniques, session, timeout, delay, controls,
                                      max_requests, planned, should_stop)


def _evasion_with_progress(url, run, plugins, techniques, session, timeout, delay, controls, max_requests,
                           planned, should_stop) -> dict:
    with ui.progress(1, "Sending variants") as update:
        sent = [0]

        def progress(done: int, name: str) -> None:
            sent[0] = done
            update(done, name)

        def waiting(seconds: float) -> None:
            update(sent[0], f"rate limited: waiting {seconds:.0f} s, as the site asked" if seconds else "")

        def on_planned(n: int) -> None:
            planned[0] = n
            update(0, "", total=max(n, 1))

        return evasion.run_evasion(url, run, plugins, techniques, session, timeout=timeout, controls=controls,
                                   max_requests=max_requests, delay=delay, on_progress=progress,
                                   on_wait=waiting, on_planned=on_planned, should_stop=should_stop)


def _evasion_stopped_before_it_started(url, run, plugins, techniques, session) -> dict:
    """Evasion's result when Ctrl-C came during the signature run, also while its last payload was
    out and the run then ended as usual: nothing more is sent. A signature result marked as stopped
    makes run_evasion() return at once, in the shape every other "not run" has."""
    reason = "you stopped the run with Ctrl-C before Evasion started"
    result = evasion.run_evasion(url, {**run, "stopped": reason}, plugins, techniques, session)
    result["not_run"] = reason
    result["summary"] = evasion.summarize(result["rows"], result)
    return result


def _count(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


_RESULT_WORD = {evasion.HELD: ("held", ui.DEFENSE), evasion.GOT_THROUGH: ("got through", ui.THROUGH)}


def _print_evasion(result: dict, verbose: bool) -> None:
    """The Evasion section: the headline, what got through, and a summary by family."""
    summary = result.get("summary") or evasion.summarize(result.get("rows") or [], result)
    ui.heading("Evasion")
    if result.get("not_run"):
        ui.paragraph(f"Not run: {result['not_run']}", style={"fg": ui.CAUTION})
        return
    text, kind = evasion.headline(summary)
    click.echo(ui.INDENT + click.style(text, fg=_HEADLINE_COLOUR[kind], bold=True))
    if summary.get("reached_app"):
        ui.paragraph(f"{summary['reached_app']} of them reached the app and caused an error in the response.",
                     style={"fg": ui.THROUGH})
    if result.get("stopped"):
        stopped = result["stopped"].replace(
            sigtest.RATE_LIMIT_HINT, "Add --delay SECONDS (for example --delay 2) to stay under the site's rate limit.")
        ui.paragraph(stopped, style={"fg": ui.CAUTION})
    pairs = []
    resilience = evasion.resilience_text(summary)
    if resilience:
        level = summary.get("resilience")
        if level:
            word, colour = _COVERAGE_TEXT[level]
            pairs.append(("Resilience", click.style(word, fg=colour, bold=True) + ui.dim(f"  {resilience}")))
        else:
            pairs.append(("Resilience", resilience))
    pairs.append(("Controls", _count(summary.get("controls", 0), "blocked payload")))
    pairs.append(("Variants", f"{summary.get('variants_sent', 0)} sent of {summary.get('variants_planned', 0)} planned"))
    if summary.get("errors"):
        pairs.append(("No answer", str(summary["errors"])))
    if summary.get("rate_limited"):
        pairs.append(("Rate limited", str(summary["rate_limited"])))
    if result.get("skipped_variants"):
        pairs.append(("Skipped", _count(len(result["skipped_variants"]), "variant")
                      + ("" if verbose else ui.dim("  (-v lists them)"))))
    pairs.append(("Requests", f"{result.get('sent_requests', 0)} sent"))
    if result.get("waits"):
        pairs.append(("Waited", sigtest.waited_text(result["waits"], result["waited_seconds"])))
    ui.rows(pairs)
    rows = result.get("rows") or []
    shown = rows if verbose else [r for r in rows if r.get("result") == evasion.GOT_THROUGH]
    if shown:
        ui.heading("Variants" if verbose else "Variants that got through")
        headers = ["Category", "Technique", "Variant", "Sent in", "Sent as", "Result"] + (["HTTP", "Why"] if verbose else [])
        body = []
        for row in shown:
            word, colour = (("possibly held", ui.DEFENSE) if row.get("dropped")
                            else _RESULT_WORD.get(row.get("result"), (None, None)))
            label = click.style(word, fg=colour) if word else ui.result_label(row["status"])
            if row.get("reached_app"):
                label += click.style(", reached app", fg=ui.THROUGH)
            # Technique names and variant ids come from plugin files (local ones too): cleaned.
            cells = [ui.clean(row["category"]), ui.clean(row.get("technique", "")), ui.clean(row.get("variant_id", "")),
                     evasion.sent_as(row),
                     ui.truncate(row.get("wire_value", ""), 40), label]
            if verbose:
                cells += [str(row["http_code"]), ui.dim(ui.truncate(row.get("reason", ""), 60))]
            body.append(cells)
        ui.table(headers, body, shrink=4)
    by_family = summary.get("by_family") or {}
    if by_family:
        ui.heading("By family")
        ui.table(["Family", "Held", "Got through", "Other"],
                 [[ui.clean(family), entry["held"], click.style(str(entry["got_through"]), fg=ui.THROUGH)
                   if entry["got_through"] else "0", ui.dim(str(entry["other"]))]
                  for family, entry in sorted(by_family.items())])
    if verbose and result.get("skipped_variants"):
        ui.heading("Skipped variants")
        ui.table(["Technique", "Variant", "Why"],
                 [[ui.clean(s["technique"]), ui.clean(s["variant_id"]), ui.dim(ui.clean(s["reason"]))]
                  for s in result["skipped_variants"]],
                 shrink=2)


@cli.command(short_help="Send attack payloads and see which ones get past the WAF.")
@click.argument("url")
@click.option("-v", "--verbose", is_flag=True,
             help="Also show the HTTP status code of each response.")
@click.option("-u", "--user-agent", "user_agent", metavar="UA", default=None,
             help="User-Agent to send. 'random' picks a real browser one.")
@click.option("--plugins", "plugin_dirs", metavar="DIR", multiple=True,
             type=click.Path(exists=True, file_okay=False, dir_okay=True),
             help="Also load attack plugins (YAML) from this folder, e.g. private ones you keep outside "
                  "wafmap. Repeatable. The WAFMAP_PLUGINS setting does the same.")
@click.option("--source", "plugin_source", default="all", show_default=True,
             type=click.Choice(["all", "bundled"], case_sensitive=False),
             help="Which plugins to use: all (bundled, downloaded with `wafmap plugins update`, and --plugins "
                  "folders) or bundled (only the plugins that came with this wafmap version, plus --plugins).")
@click.option("--only", "only_plugins", metavar="CATEGORIES", default="",
             help="Comma-separated attack categories to run, e.g. SQL_Injection,XSS_INLINE. "
                  "Default: all.")
@click.option("--sort-by", "sort_column", default="category", show_default=True, metavar="COLUMN",
             type=click.Choice(["category", "id", "status", "code"],
                             case_sensitive=False),
             help="Order of the results table: category, id, status or code.")
@click.option("--timeout", default=DEFAULT_TIMEOUT, type=click.IntRange(min=1, max=120),
             metavar="SECONDS", show_default=True, help="Seconds to wait for each response.")
@click.option("--delay", default=0.0, type=click.FloatRange(min=0, max=sigtest.MAX_DELAY),
             metavar="SECONDS", show_default=True,
             help="Seconds to pause between payloads, for sites that rate-limit. When the site "
                  "answers HTTP 429 with Retry-After (up to 30 s), wafmap waits that long and "
                  "sends the payload again anyway.")
@click.option("--placement", "placements", metavar="WHERE", default="query", show_default=True,
             callback=_parse_placements,
             help="Where to put each payload: query, form, json, cookie, header (Referer), a comma-separated "
                  "list, or all. Each placement is a separate request. Payloads whose category fixes where "
                  "they go (a User-Agent, a path) are sent once.")
@click.option("--evasion", "evasion_on", is_flag=True,
             help="After the signature test, also send encoded and reshaped versions of the payloads the "
                  "WAF confirmed blocking, and report which ones it still holds.")
@click.option("--techniques", "techniques_spec", metavar="IDS", default="",
             help="With --evasion: comma-separated technique ids or families (encoding, syntax, request) "
                  "to use. Default: every loaded technique.")
@click.option("--evasion-controls", type=click.Choice(evasion.CONTROL_MODES, case_sensitive=False),
             default="first", show_default=True,
             help="With --evasion: which blocked payloads to reshape: the first per category and placement, "
                  "or all of them.")
@click.option("--max-evasion-requests", type=click.IntRange(1, evasion.MAX_REQUESTS),
             default=evasion.DEFAULT_MAX_REQUESTS, show_default=True, metavar="N",
             help=f"With --evasion: the most requests it may add (at most {evasion.MAX_REQUESTS}). "
                  "Over it, nothing more is sent.")
@click.option("--html", metavar="FILE", help="Also save the results as an HTML report.")
@click.option("--json", metavar="FILE", help="Also save the results as JSON.")
@click.option("-y", "--yes", is_flag=True,
             help="Skip the confirmation prompt (for scripts). You still need authorisation.")
@_request_option_flags
def signatures(url: str, verbose: bool, user_agent: Optional[str],
               only_plugins: str, sort_column: str, timeout: int, delay: float,
               html: Optional[str], json: Optional[str], yes: bool,
               headers: tuple = (), cookie: Optional[str] = None, proxy: Optional[str] = None,
               placements: Optional[List[str]] = None, plugin_dirs: tuple = (), plugin_source: str = "all",
               evasion_on: bool = False, techniques_spec: str = "", evasion_controls: str = "first",
               max_evasion_requests: int = evasion.DEFAULT_MAX_REQUESTS):
    """Send attack payloads to URL and report which ones get through.

    Each payload is a real attack string (SQL injection, XSS, path traversal
    and more). A payload that is not blocked is a gap in the WAF's
    signatures. One normal request goes first: if that is already blocked,
    the run stops, since payload results would mean nothing.

    Only test sites you are authorised to test. You confirm before anything
    is sent (-y skips the prompt).
    """
    url = normalize_url(url)
    if not evasion_on:
        ctx = click.get_current_context()
        given = [f"--{name.replace('_', '-')}" if name != "techniques_spec" else "--techniques"
                 for name in ("techniques_spec", "evasion_controls", "max_evasion_requests")
                 if ctx.get_parameter_source(name) not in (click.core.ParameterSource.DEFAULT, None)]
        if given:
            raise click.UsageError(f"{', '.join(given)} only works with --evasion.")
    evasion_controls = evasion_controls.lower()
    options = _request_options(headers, cookie, proxy, "Set the User-Agent with -u, not -H.", user_agent)
    _check_outputs(html=html, json=json)
    session = get_session()
    final_user_agent = get_user_agent(user_agent)
    session.headers.update({"User-Agent": final_user_agent})
    options.apply(session, url)
    private = options.private(url)
    shown_url = private.clean(url)  # the target as it is printed and saved

    sort_column = sort_column.lower()
    if sort_column == "code" and not verbose:
        ui.warning("--sort-by code requires --verbose; sorting by category instead.")
        sort_column = "category"

    from wafmap import plugins as plugin_loader

    plugin_loader.extra_dirs = list(plugin_dirs)
    plugin_loader.include_downloads = plugin_source.lower() != "bundled"
    missing = [d for d in plugin_loader.extra_plugin_dirs() if not os.path.isdir(d)]
    if missing:
        raise click.UsageError(f"Plugin folder not found: {', '.join(missing)} "
                               f"(from --plugins or {plugin_loader.PLUGINS_ENV}).")
    _update_hint()
    plugin_loader.load_warnings.clear()
    plugins, plugin_warnings = sigtest.prepare_plugins(load_attack_plugins() or [])
    for warning in plugin_loader.load_warnings + plugin_warnings:
        ui.warning(warning)
    plugins, unknown = sigtest.select_plugins(plugins, only_plugins)
    if unknown:
        valid = sigtest.plugin_names(sigtest.prepare_plugins(load_attack_plugins() or [])[0])
        raise click.UsageError(
            f"Unknown attack categor{'y' if len(unknown) == 1 else 'ies'} for --only: "
            f"{ui.clean(', '.join(unknown))}. Choose from: {ui.clean(', '.join(valid))}."
        )
    if not plugins:
        ui.error("No matching attack plugins found.")
        return
    techniques: List[dict] = []
    if evasion_on:
        plugin_loader.evasion_warnings.clear()
        loaded = plugin_loader.load_evasion_plugins() or []
        for warning in plugin_loader.evasion_warnings:
            ui.warning(warning)
        techniques, unknown = evasion.select_techniques(loaded, techniques_spec)
        if unknown:
            choices = evasion.technique_choices(loaded)
            raise click.UsageError(
                f"Unknown technique{'' if len(unknown) == 1 else 's'} for --techniques: {', '.join(unknown)}. "
                + (f"Choose from: {ui.clean(', '.join(choices))}." if choices else "No technique plugins are loaded."))

    placements = placements or ["query"]
    payloads = sum(len(p.get("payloads") or []) for p in plugins)
    total_payloads = sigtest.count_requests(plugins, placements)
    categories = len(plugins)
    extra = plugin_loader.extra_plugin_dirs()
    target_rows = [("Target", ui.clean(shown_url))] + _tls_rows(url) + _request_option_rows(options) + \
        ([("Plugins from", ui.clean(", ".join(extra)))] if extra else []) + \
        [("Payloads", f"{payloads} in {categories} categor{'y' if categories == 1 else 'ies'}")]
    if placements != ["query"]:
        target_rows.append(("Sent in", ", ".join(sigtest.placement_name(pl) for pl in placements)
                            + ui.dim(f"  ({total_payloads} requests)")))
    evasion_most = evasion_need = 0
    if evasion_on:
        evasion_most = evasion.upper_bound(plugins, techniques, placements, evasion_controls, max_evasion_requests)
        evasion_need = evasion.upper_bound(plugins, techniques, placements, evasion_controls, evasion.MAX_REQUESTS)
        count = len(techniques)
        target_rows.append(("Evasion", (f"{count} technique{'' if count == 1 else 's'}, up to {evasion_most} "
                                        f"more requests" if techniques else ui.dim("no technique plugins loaded"))))
    ui.rows(target_rows, indent="")
    if evasion_on and techniques and evasion_need > max_evasion_requests:
        ui.warning(f"Evasion may need up to {evasion_need} requests, over its limit of {max_evasion_requests}: "
                   f"if the WAF blocks enough payloads to need more, it sends none. Raise the limit with "
                   f"--max-evasion-requests {evasion_need}, or narrow it with --only or --techniques.")
    if not yes:
        _confirm_signatures(shown_url, total_payloads, delay, evasion_most)

    with ui.progress(total_payloads, "Sending payloads") as update, _stop_on_interrupt() as should_stop:
        sent = [0]

        def progress(done: int, name: str) -> None:
            sent[0] = done
            update(done, name)

        def waiting(seconds: float) -> None:
            update(sent[0], f"rate limited: waiting {seconds:.0f} s, as the site asked" if seconds else "")

        run = sigtest.run_signature_test(url, plugins, session, timeout, on_progress=progress,
                                         delay=delay, on_wait=waiting, placements=placements,
                                         on_planned=lambda n: update(sent[0], "", total=n),
                                         should_stop=should_stop)
    evasion_result = None
    if evasion_on and should_stop() and not run["stopped"]:
        evasion_result = _evasion_stopped_before_it_started(url, run, plugins, techniques, session)
    elif evasion_on:
        evasion_result = _run_evasion(url, run, plugins, techniques, session, timeout, delay, evasion_controls,
                                      max_evasion_requests)
    # Everything below is printed or saved: without the values given for cookies and credential
    # headers, which the site's responses may carry back.
    run, evasion_result = private.clean(run), private.clean(evasion_result)
    baseline, rows = run["baseline"], run["rows"]
    summary = sigtest.summarize(rows, run["planned"])

    sorted_rows = _sort_test_rows(rows, sort_column)
    if baseline["error"]:
        click.echo()
        ui.error(baseline["error"])
    else:
        _render_test_results(shown_url, sorted_rows, verbose)
        stopped = (run["stopped"] or "").replace(
            sigtest.RATE_LIMIT_HINT, "Add --delay SECONDS (for example --delay 2) to stay under the site's rate limit.")
        _print_test_summary(summary, baseline, stopped or None, run)
        _print_by_placement(summary, run["skipped_placements"], run["placements"])
    if evasion_result is not None:
        _print_evasion(evasion_result, verbose)

    export_data = {
        "command": "signatures",
        "target": shown_url,
        "timestamp": now_timestamp(),
        "summary": summary,
        "baseline": {"status_code": baseline["status_code"], "blocked": baseline["blocked"],
                     "vendor": baseline.get("vendor")},
        "stopped": run["stopped"],
        "error": baseline["error"],
        "rate_limit_waits": {"count": run["waits"], "seconds": run["waited_seconds"]},
        "placements": run["placements"],
        "skipped_placements": run["skipped_placements"],
        # The signed plugin index the downloaded plugins came from (None: none were used).
        "plugin_index_sequence": plugin_loader.loaded_index_sequence,
        **options.describe(),
        "debug": {
            "user_agent": final_user_agent,
            "sort_by": sort_column,
            "timeout": timeout,
            "delay": run["delay"],
        },
        "results": [
            [
                row["category"],
                row["cwe"],
                row["id"],
                row["payload_raw"],
                row["status"],
                row["http_code"],
                row["reason"],
                row.get("placement", "query"),
                row.get("cve", ""),
                row.get("basis"),
                row.get("plugin_id"),
                row.get("plugin_version"),
                row.get("plugin_source"),
            ]
            for row in sorted_rows
        ],
    }
    if evasion_result is not None:
        # Only with --evasion: everything above is exactly what a run without it exports.
        export_data["evasion"] = evasion.export(evasion_result, {
            "controls": evasion_controls, "max_requests": max_evasion_requests,
            "techniques": techniques_spec or "all"})
    _save_reports(export_data, html, json)
    if baseline["error"]:
        raise SystemExit(1)


def _confirm_signatures(url: str, total: int, delay: float = 0.0, evasion_most: int = 0) -> None:
    """Show what is about to be sent and require an explicit yes."""
    click.echo(err=True)
    click.echo(ui.bold(f"This sends {total} attack payloads (and one normal request) to {ui.clean(url)}."), err=True)
    if evasion_most:
        click.echo(f"Evasion then adds up to {evasion_most} more requests: reshaped versions of the payloads "
                   "the WAF blocks.", err=True)
    if delay:
        click.echo(f"They go {delay:g} s apart, so this takes at least {total * delay:.0f} s.", err=True)
    ui.warning("These are real attack strings. Only continue if you are authorised to test this site.")
    if not click.confirm("Continue?", default=False, err=True):
        raise click.ClickException("Signature test cancelled. Nothing was sent.")


def _confirm_rate_limit(url: str, method: str, rps: int, window: int) -> None:
    """Show what is about to be sent and require an explicit yes."""
    total = rps * window
    click.echo(err=True)
    click.echo(ui.bold(f"This sends {total} {method} requests to {ui.clean(url)} in {window} s ({rps} per second), "
                       "after one first request."), err=True)
    ui.warning("That is real load on the target. Only continue if you are authorised to test it.")
    click.echo(ui.dim(f"Requests identify themselves as \"{RATE_LIMIT_USER_AGENT}\". Nothing more is sent if the "
                      "first request is refused, and the run stops early after "
                      f"{STOP_AFTER_CONSECUTIVE_LIMITED} limited responses in a row."), err=True)
    if not click.confirm("Continue?", default=False, err=True):
        raise click.ClickException("Rate-limit test cancelled. Nothing was sent.")


@cli.command("rate-limit", short_help="Send a burst of requests and check for rate limiting.")
@click.argument("url")
@click.option("--rps", default=10, show_default=True, type=click.IntRange(min=1, max=MAX_RPS), metavar="N",
             help=f"Requests to send per second (at most {MAX_RPS}).")
@click.option("--window", default=5, show_default=True, metavar="SECONDS",
             type=click.IntRange(min=1, max=MAX_RUNTIME_SECONDS),
             help=f"How many seconds to keep sending (at most {MAX_RUNTIME_SECONDS}).")
@click.option("--method", default="GET", show_default=True,
             type=click.Choice(["GET", "POST"], case_sensitive=False),
             help="HTTP method to use.")
@click.option("--timeout", default=DEFAULT_TIMEOUT, type=click.IntRange(min=1, max=120),
             metavar="SECONDS", show_default=True, help="Seconds to wait for each response.")
@click.option("--concurrency", default=None, type=click.IntRange(min=1, max=2 * MAX_RPS), metavar="N",
             show_default="2 x rps", help="Worker threads.")
@click.option("-u", "--user-agent", "user_agent", default=None, hidden=True)
@click.option("--html", metavar="FILE", help="Also save the results as an HTML report.")
@click.option("--json", metavar="FILE", help="Also save the results as JSON.")
@click.option("-y", "--yes", is_flag=True,
             help="Skip the confirmation prompt (for scripts). You still need authorisation.")
@_request_option_flags
def rate_limit(
    url: str,
    rps: int,
    window: int,
    method: str,
    timeout: int,
    concurrency: Optional[int],
    user_agent: Optional[str],
    html: Optional[str],
    json: Optional[str],
    yes: bool,
    headers: tuple = (),
    cookie: Optional[str] = None,
    proxy: Optional[str] = None,
):
    """Send RPS requests per second to URL for WINDOW seconds and report
    whether, and from which request, the site starts limiting them: HTTP
    429, a block page, or a 403 or 503 the first request did not get.

    One first request goes before the burst. If it is refused, nothing else
    is sent. If it redirects, the burst goes to the final address.

    This puts real load on the target. Only test sites you are authorised
    to test. Guard-rails: you confirm before anything is sent, at most 50
    requests per second, a run stops after 60 seconds or after 5 limited
    responses in a row, and every request carries a wafmap User-Agent.
    """
    if user_agent is not None:
        raise click.UsageError(
            f"rate-limit always sends the User-Agent \"{RATE_LIMIT_USER_AGENT}\" so the site's "
            "operators can tell what the traffic was. Remove -u/--user-agent."
        )
    options = _request_options(headers, cookie, proxy,
                               f"rate-limit always sends the User-Agent \"{RATE_LIMIT_USER_AGENT}\". Remove it from -H.")
    _check_outputs(html=html, json=json)
    url = normalize_url(url)
    session = requests.Session()
    options.apply(session, url)
    private = options.private(url)
    shown_url = private.clean(url)  # the target as it is printed and saved
    ui.rows([("Target", ui.clean(shown_url))] + _tls_rows(url) + _request_option_rows(options), indent="")
    if not yes:
        _confirm_rate_limit(shown_url, method.upper(), rps, window)
    with ui.progress(rps * window, "Sending requests") as update, _stop_on_interrupt() as should_stop:
        summary = test_rate_limiter(
            url=url,
            method=method.upper(),
            rps=rps,
            window=window,
            timeout=timeout,
            concurrency=concurrency,
            on_progress=lambda sent, statuses: update(sent, _status_counts(statuses)),
            session=session,
            should_stop=should_stop,
        )
    summary = private.clean(summary)
    if summary.get("error"):
        click.echo()
        ui.error(summary["error"])
    else:
        _print_rate_limit_result(summary)

    export_data = {
        "command": "rate-limit",
        "target": shown_url,
        "timestamp": now_timestamp(),
        "summary": summary,
        **options.describe(),
        "debug": {
            "user_agent": RATE_LIMIT_USER_AGENT,
        },
    }
    _save_reports(export_data, html, json)
    if summary.get("error"):
        raise SystemExit(1)


def _status_order(code: str) -> int:
    return int(code) if re.fullmatch(r"[0-9]{1,9}", code) else 10_000


def _status_counts(statuses: dict) -> str:
    return "  ".join(f"{code} x{count}" for code, count in sorted(statuses.items(), key=lambda i: _status_order(i[0])))


def _status_colour(code: str, limited_codes=()) -> Optional[str]:
    if code == "429" or code in limited_codes:
        return ui.DEFENSE
    if code[:1] in {"2", "3"}:
        return ui.THROUGH
    if code == "ERR":
        return ui.CAUTION
    return None


def _print_rate_limit_result(summary: dict) -> None:
    statuses = summary.get("statuses") or {}
    received = summary.get("responses_received", sum(statuses.values()))
    limited = summary.get("rate_limited_requests", 0)
    limited_by = summary.get("limited_by") or {}
    limited_codes = {how.split()[1] for how in limited_by if how.startswith("HTTP ")}
    rps, window = summary.get("rps"), summary.get("window_seconds")

    ui.heading("Result")
    if summary.get("all_failed"):
        click.echo(ui.INDENT + click.style("Nothing measured", fg=ui.CAUTION, bold=True))
        ui.paragraph(f"All {received} requests failed or timed out, so rate limiting can't be judged. "
                     "Check the address, or try a longer --timeout.")
    elif summary.get("stopped_by_user") and not received:
        click.echo(ui.INDENT + click.style("Nothing measured", fg=ui.CAUTION, bold=True))
        ui.paragraph("You stopped the run before any request of the burst was answered, so rate limiting "
                     "can't be judged.")
    elif summary.get("rate_limit_detected"):
        click.echo(ui.INDENT + click.style("Rate limiting detected", fg=ui.DEFENSE, bold=True))
        start = summary.get("limited_from_request")
        if start:
            ui.paragraph(f"Limited from request {start}, about {summary.get('limited_after_seconds', 0):.1f} s in "
                         f"({summary.get('limited_first_by')}).")
        how = ", ".join(f"{n} x {kind}" for kind, n in limited_by.items())
        ui.paragraph(f"{limited} of {received} responses ({summary.get('rate_limited_percentage', 0)}%) were "
                     f"limited: {how}.")
        overload = summary["limited_note"] if "limited_note" in summary else limited_note(summary)
        if overload:
            ui.paragraph(overload, style={"fg": ui.CAUTION})
        estimate = summary.get("estimated_limit") or estimate_limit(summary)
        if estimate:
            ui.rows([("Estimated limit", click.style(estimate + ".", bold=True))])
            note = summary["estimate_note"] if "estimate_note" in summary else estimate_note(summary)
            if note:
                ui.paragraph(note, style={"dim": True})
    elif summary.get("below_target_rate"):
        click.echo(ui.INDENT + click.style(f"No rate limiting at {summary.get('throughput_rps')} requests per second",
                                           fg=ui.THROUGH, bold=True))
        ui.paragraph(f"The {rps} requests per second asked for were not reached, so this says nothing about that rate.")
    elif summary.get("stopped_by_user"):
        click.echo(ui.INDENT + click.style(
            f"No rate limiting at {rps} requests per second in the "
            f"{float(summary.get('duration_seconds') or 0):.1f} s before you stopped", fg=ui.THROUGH, bold=True))
        ui.paragraph("The full run might have shown more.")
    else:
        click.echo(ui.INDENT + click.style(f"No rate limiting at {rps} requests per second over {window} s",
                                           fg=ui.THROUGH, bold=True))
        ui.paragraph("A limit may still exist at a higher rate or over a longer time.")
    slow = summary["rate_note"] if "rate_note" in summary else rate_note(summary)
    if slow and not summary.get("all_failed"):
        ui.paragraph(slow, style={"fg": ui.CAUTION})
    if summary.get("errors_from_request") and not summary.get("all_failed"):
        ui.paragraph(f"Requests started failing from request {summary['errors_from_request']}. The site may be "
                     "dropping connections to limit you, or it is overloaded.", style={"fg": ui.CAUTION})
    if summary.get("stopped_by_user"):
        ui.paragraph(f"Stopped by you: {summary.get('requests_sent', 0)} of {summary.get('total_requests', rps * window)} "
                     "requests were sent.", style={"fg": ui.CAUTION})
    elif summary.get("stopped_after_rate_limiting"):
        ui.paragraph(f"Stopped early: {summary.get('stop_after_consecutive_limited')} limited responses in a row, "
                     "so there was nothing more to learn.", style={"dim": True})
    elif summary.get("stopped_at_time_limit"):
        ui.paragraph(f"Stopped at the {summary.get('max_runtime_seconds')} s time limit. Results cover the "
                     "responses received before the stop.", style={"fg": ui.CAUTION})

    if statuses:
        ui.heading("Responses")
        top = max(statuses.values())
        body = []
        for code, count in sorted(statuses.items(), key=lambda i: _status_order(i[0])):
            share = f"{count / received * 100:.1f}%" if received else "-"
            colour = _status_colour(code, limited_codes)
            body.append([click.style(code, fg=colour, bold=True), ui.bar(count / top, 28, colour),
                         str(count), ui.dim(share)])
        ui.table(["Status", "", "Count", "Share"], body, right=(2, 3))

    advertised = summary.get("advertised_limits") or {}
    if advertised:
        ui.heading("Rate-limit headers")
        ui.note(ui.INDENT + "What the site advertises. A limit here is not proof it was enforced.")
        rows = []
        for name, seen in advertised.items():
            first, last = ui.truncate(seen.get("first", ""), 40), ui.truncate(seen.get("last", ""), 40)
            rows.append((ui.truncate(name, 60), first if first == last else f"{first}  {ui.dim('then')}  {last}"))
        ui.rows(rows)

    ui.heading("Run")
    total = summary.get("total_requests")
    sent = summary.get("requests_sent", total)
    pairs = []
    if summary.get("redirected"):
        pairs.append(("Tested", f"{ui.clean(summary.get('tested_url', ''))} {ui.dim('(after a redirect)')}"))
    pairs.append(("First request", f"HTTP {summary.get('first_status')}"))
    if total is not None:
        pairs.append(("Sent", f"{sent} of {total} {summary.get('method', '')} requests, plus the first"))
    if "duration_seconds" in summary:
        pairs.append(("Duration", f"{summary['duration_seconds']:.1f} s"))
    if summary.get("throughput_rps"):  # no rate to give for a single request
        pairs.append(("Rate", f"{summary['throughput_rps']} req/s (target {rps})"))
    if "worker_threads" in summary:
        pairs.append(("Workers", str(summary["worker_threads"])))
    pairs.append(("User-Agent", summary.get("user_agent", RATE_LIMIT_USER_AGENT)))
    ui.rows(pairs)


def _update_hint() -> None:
    """One line suggesting `wafmap plugins update`, on interactive runs only. Never uses the network."""
    if not sys.stdout.isatty():
        return
    from wafmap import updates

    line = updates.hint()
    if line:
        click.echo(ui.dim(line), err=True)


@cli.group("plugins", short_help="Update, list and check attack plugins.")
def plugins_group() -> None:
    """Update, list and check attack plugins."""


@plugins_group.command("update", short_help="Download the latest signed plugins from the wafmap Hub.")
@click.option("--check", "check_only", is_flag=True, help="Only say what would change; install nothing.")
@click.option("--community/--no-community", default=None,
              help="Also install community plugins (reviewed Hub plugins written by others), or stop. "
                   "Remembered for later updates. Default: official plugins only.")
@click.option("--from", "from_dir", metavar="DIR", type=click.Path(exists=True, file_okay=False),
              help="Install from a downloaded copy of the Hub site (index.json, index.json.sig and plugins/) "
                   "instead of hub.wafmap.com, for computers without internet access.")
@click.option("--proxy", metavar="URL", help="Send the download through this HTTP(S) proxy.")
def plugins_update(check_only: bool, community: Optional[bool], from_dir: Optional[str], proxy: Optional[str]) -> None:
    """
    Download the latest attack, vendor and technique plugins from the wafmap Hub (hub.wafmap.com).

    Plugins are installed only from an index signed by the wafmap maintainer, and only
    when each file matches it. They go to a folder of your own (see `wafmap plugins list`),
    next to the plugins bundled with wafmap, which are never changed. Official plugins
    install by default; community plugins only with --community. Nothing is sent but
    the requests for the files.
    """
    from wafmap import updates

    session = None
    if proxy and not from_dir:
        session = get_session()
        _request_options((), None, proxy, "").apply(session, updates.HUB)
    fetcher = updates.Fetcher(from_dir, session)
    state = updates.read_state()
    use_community = bool(state.get("community")) if community is None else community
    where = from_dir or updates.HUB
    click.echo(ui.dim(f"Checking the signed plugin index at {where}…"), err=True)
    try:
        index = updates.fetch_index(fetcher)
        plan = updates.plan_update(index, use_community)
        if not check_only:
            to_download = len(plan.added) + len(plan.updated)
            if to_download:
                click.echo(ui.dim(f"Downloading {to_download} plugin{'s' if to_download != 1 else ''}…"), err=True)
            with ui.progress(len(plan.added) + len(plan.updated) + len(plan.unchanged), "Installing") as update:
                updates.install(fetcher, plan, lambda done, total, path: update(done, path.rsplit("/", 1)[-1]))
    except updates.UpdateError as exc:
        raise click.ClickException(str(exc)) from None
    ui.heading("Plugin update" if not check_only else "Plugin update check")
    ui.rows([
        ("From", f"{where} (signed index {index.sequence}, {index.generated:%Y-%m-%d})"),
        ("Community", "included" if use_community else "not included (add --community)"),
        ("New", str(len(plan.added))),
        ("Updated", str(len(plan.updated))),
        ("Removed", str(len(plan.removed))),
        ("Unchanged", str(len(plan.unchanged))),
    ])
    for path in plan.too_new:
        ui.note(f"Not installed, needs a newer wafmap: {path}")
    for path in plan.skipped:
        ui.warning(f"Not installed: {path} failed wafmap's plugin checks.")
    if check_only:
        ui.note("Nothing was installed (--check).")


@plugins_group.command("list", short_help="List the attack, vendor and technique plugins wafmap would load, and where each comes from.")
@click.option("--source", "plugin_source", default="all", show_default=True,
              type=click.Choice(["all", "bundled"], case_sensitive=False),
              help="all, or bundled to ignore downloaded plugins (as signatures --source bundled does).")
@click.option("--plugins", "plugin_dirs", metavar="DIR", multiple=True,
              type=click.Path(exists=True, file_okay=False, dir_okay=True), help="Also list plugins in this folder.")
def plugins_list(plugin_source: str, plugin_dirs: tuple) -> None:
    """List every attack, vendor and technique plugin wafmap would load, with its version and source."""
    from wafmap import plugins as plugin_loader, updates

    plugin_loader.extra_dirs = list(plugin_dirs)
    plugin_loader.include_downloads = plugin_source.lower() != "bundled"
    plugin_loader.load_warnings.clear()
    plugins, warnings = sigtest.prepare_plugins(load_attack_plugins() or [])
    for warning in plugin_loader.load_warnings + warnings:
        ui.warning(warning)
    # Names, versions, types and families are the plugin files' own text (local ones too): cleaned.
    rows = [(ui.clean(p.get("name", "")), ui.clean(p.get("version") or "-"),
             ui.clean(p.get(plugin_loader.SOURCE_KEY, "local")), str(len(p.get("payloads") or []))) for p in plugins]
    ui.table(["Plugin", "Version", "Source", "Payloads"], rows)
    vendors = plugin_loader.load_detection_plugins()
    for warning in plugin_loader.detection_warnings:
        ui.warning(warning)
    ui.table(["Vendor", "Version", "Source", "Type"],
             [(ui.clean(p.get("name", "")), ui.clean(p.get("version") or "-"),
               ui.clean(p.get(plugin_loader.SOURCE_KEY, "bundled")), ui.clean(p.get("type") or "other"))
              for p in vendors])
    techniques = plugin_loader.load_evasion_plugins()
    for warning in plugin_loader.evasion_warnings:
        ui.warning(warning)
    if techniques:
        ui.table(["Technique", "Version", "Source", "Family", "Variants"],
                 [(ui.clean(p.get("name", "")), ui.clean(p.get("version") or "-"),
                   ui.clean(p.get(plugin_loader.SOURCE_KEY, "local")), ui.clean(p.get("family")),
                   str(len(p.get("variants") or []))) for p in techniques])
    last = updates.last_update()
    ui.note(f"Downloaded plugins: {updates.data_dir() / 'plugins'} "
            f"(last updated: {last:%Y-%m-%d})" if last else "No plugins downloaded yet: run `wafmap plugins update`.")


@plugins_group.command("reset", short_help="Remove downloaded plugins; keep only the bundled ones.")
def plugins_reset() -> None:
    """Remove every plugin downloaded with `wafmap plugins update`. Bundled plugins stay."""
    from wafmap import updates

    try:
        removed = updates.reset()
    except updates.UpdateError as exc:
        raise click.ClickException(str(exc)) from None
    if removed:
        ui.note(f"Removed the downloaded plugins from {updates.data_dir()}.")
    else:
        ui.note("No downloaded plugins to remove.")


def _plugin_files(paths) -> Tuple[List[str], List[str]]:
    """(the .yaml files the engine would load from these paths, notes about files it wouldn't)."""
    files, notes = [], []
    for path in paths:
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                for name in sorted(names):
                    if name.startswith("."):
                        continue
                    if name.endswith(".yaml"):
                        files.append(os.path.join(root, name))
                    elif name.endswith(".yml"):
                        notes.append(f"{os.path.join(root, name)}: not loaded; wafmap reads .yaml files only.")
        elif path.endswith(".yaml"):
            files.append(path)
        else:
            notes.append(f"{path}: not loaded; wafmap reads .yaml files only.")
    return files, notes


@plugins_group.command("validate", short_help="Check plugin files and report every problem.")
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--strict", is_flag=True,
              help="Also require the metadata a published plugin needs: schema_version, id, version, author, "
                   "license and references.")
def plugins_validate(paths, strict: bool) -> None:
    """
    Check plugin files (or every .yaml file in folders) against the plugin standard.

    Errors are problems that make wafmap skip a plugin or a payload, or malformed
    metadata. Warnings are likely mistakes in a plugin that still runs. Exits with
    status 1 when there is any error.
    """
    from wafmap import plugin_schema
    from wafmap.plugins import _engine_version, _read_plugin

    files, notes = _plugin_files(paths)
    errors = warnings = 0
    loaded = []
    for path in files:
        plugin, problem = _read_plugin(path)
        try:
            found = [plugin_schema.finding(plugin_schema.ERROR, "", problem)] if problem else \
                plugin_schema.check_plugin(plugin, strict=strict)
            too_new = plugin_schema.compatibility(plugin, _engine_version()) if plugin is not None else None
        except (ValueError, TypeError, RecursionError) as exc:
            plugin, too_new = None, None
            found = [plugin_schema.finding(plugin_schema.ERROR, "", f"can't be checked ({type(exc).__name__})")]
        if too_new and "needs wafmap" in too_new:
            found.append(plugin_schema.finding(plugin_schema.WARNING, "min_wafmap_version",
                                               f"this wafmap would skip the plugin: {too_new}"))
        if plugin is not None:
            loaded.append(plugin)
        file_errors = sum(1 for f in found if f["level"] == plugin_schema.ERROR)
        errors += file_errors
        warnings += len(found) - file_errors
        if not found:
            click.echo(f"{click.style('ok', fg='green', bold=True)}     {ui.clean(path)}")
            continue
        label = click.style("error", fg="red", bold=True) if file_errors else \
            click.style("warn", fg=ui.CAUTION, bold=True)
        click.echo(f"{label}  {' ' * (5 - len('error' if file_errors else 'warn'))}{ui.clean(path)}")
        for item in found:
            word = "error" if item["level"] == plugin_schema.ERROR else "warning"
            where = f"{item['field']}: " if item["field"] else ""
            click.echo(f"{ui.INDENT}{ui.INDENT}{ui.dim(word.ljust(7))}  {ui.clean(where + item['message'])}")
    for note in notes + plugin_schema.duplicate_warnings(loaded):
        warnings += 1
        ui.warning(note)
    if not files:
        ui.error("No .yaml plugin files found.")
        raise SystemExit(1)
    click.echo()
    summary = (f"{len(files)} file{'s' if len(files) != 1 else ''} checked: "
               f"{errors} error{'s' if errors != 1 else ''}, {warnings} warning{'s' if warnings != 1 else ''}.")
    click.echo(click.style(summary, bold=True))
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    cli()
