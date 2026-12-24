"""
The plugin standard: what a plugin file may contain, checked by hand (no schema library).

check_plugin() returns findings, each an error or a warning:
- error: the engine would skip the plugin or a payload, a run would fail, or an optional
  metadata field is malformed (the engine ignores it, with a warning).
- warning: the plugin runs, but something is likely a mistake.
Unknown fields are always allowed: plugins written for a newer wafmap must still load.

strict=True also requires the metadata a plugin needs before it is shared with others:
schema_version, id, version, author, license and at least one reference.

The engine itself uses three helpers when it loads plugins: compatibility() (skip a
plugin written for a newer schema or a newer wafmap), clean_metadata() (drop malformed
optional metadata) and duplicate_warnings().
"""

import ipaddress
import re
import unicodedata
try:  # Python 3.11+: the parsed form of a regular expression (private modules, so guarded)
    from re import _constants as _sre
    from re import _parser as _sre_parse
except ImportError:  # pragma: no cover - a future Python that renamed them: refuse every regex
    _sre = _sre_parse = None
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "1"  # The plugin schema this wafmap reads. A plugin may say schema_version: "1".

# Headers a plugin may not set: the HTTP client sets them from the request itself, and
# overriding them breaks or smuggles requests (Host would send the payload to another
# site behind the same server or CDN).
REFUSED_PLUGIN_HEADERS = {"host", "connection", "content-length", "keep-alive", "proxy-authorization",
                          "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"}

ERROR, WARNING = "error", "warning"
METADATA_FIELDS = ("schema_version", "id", "version", "author", "license", "references", "min_wafmap_version", "tags")
STRICT_FIELDS = ("schema_version", "id", "version", "author", "license", "references")
DETECTION_TYPES = ("cdn", "waf", "bot", "other")

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
# SemVer 2.0.0: MAJOR.MINOR.PATCH, optional -prerelease and +build.
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                       r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
# An SPDX licence identifier or expression, e.g. "Apache-2.0", "MIT OR Apache-2.0".
SPDX_RE = re.compile(r"^\(?[A-Za-z0-9.+-]+\)?(?: (?:AND|OR|WITH) \(?[A-Za-z0-9.+-]+\)?)*$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)
REFERENCE_RE = re.compile(r"https://[^\s/]+\S*")
# ASCII digits only, here and in the patterns above: str.isdigit() also accepts characters like
# "²" that int() rejects, and \d accepts every script's digits ("٢").
DIGITS_RE = re.compile(r"[0-9]{1,9}")
MAX_AUTHOR = 64

# Limits on a plugin file's structure. A real plugin is far inside them; past them, Python
# itself fails (deep nesting, numbers too long to print), so the file is skipped instead.
MAX_DEPTH = 40
MAX_INT_BITS = 256
MAX_VALUES = 100_000
# Detection plugins run against every site's headers, cookies and body, so their regular
# expressions are limited: short, no backreferences, and nothing that repeats inside a
# repetition (the shapes that can take exponential time on crafted input).
MAX_REGEX_CHARS = 200
MAX_SIGNALS = 100        # per list: patterns, cookies, cname, block_page body / body_regex / headers
MAX_IP_RANGES = 2000
MIN_PREFIX = {4: 8, 6: 16}  # no network broader than a /8 (IPv4) or /16 (IPv6)
_REPEATS = {_sre.MAX_REPEAT, _sre.MIN_REPEAT, getattr(_sre, "POSSESSIVE_REPEAT", _sre.MAX_REPEAT)} if _sre else set()
LONG_REPEAT = 32  # a repeat allowed more times than this counts as unbounded
# How many ways a pattern's optional parts, alternatives and counted repetitions may combine
# (regex_ways). A regex engine that backtracks can try every one of them at every position of
# the text before it gives up, so the number is a multiplier on the time a search takes.
MAX_REGEX_WAYS = 100
# Regular expressions only ever see this much text, so a slow one stays slow on a small input.
MAX_REGEX_HEADER = 4096
MAX_REGEX_BODY = 16 * 1024
_CATEGORIES = {"CATEGORY_DIGIT": r"\d", "CATEGORY_NOT_DIGIT": r"\D", "CATEGORY_SPACE": r"\s",
               "CATEGORY_NOT_SPACE": r"\S", "CATEGORY_WORD": r"\w", "CATEGORY_NOT_WORD": r"\W"}


def structure_problem(data: Any) -> Optional[str]:
    """Why a parsed plugin file is too unusual to handle safely, or None. Never recurses."""
    stack, seen = [(data, 0)], 0
    while stack:
        value, depth = stack.pop()
        seen += 1
        if seen > MAX_VALUES:
            return f"it has more than {MAX_VALUES:,} values"
        if depth > MAX_DEPTH:
            return f"it is nested more than {MAX_DEPTH} levels deep"
        if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > MAX_INT_BITS:
            return "it contains a number too long to use"
        if isinstance(value, dict):
            stack.extend((item, depth + 1) for pair in value.items() for item in pair)
        elif isinstance(value, (list, tuple, set)):
            stack.extend((item, depth + 1) for item in value)
    return None


# Characters that change what a terminal or a report shows instead of being shown: control
# characters other than tab and newline (ESC starts an escape sequence, a carriage return
# rewrites the line) and the marks that make text read in another order than it is written.
UNSHOWN_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def text_problem(plugin: Any) -> Optional[Tuple[str, str]]:
    """(field, why) for the first name or text value in a plugin that holds a character from
    UNSHOWN_RE, or None. What is sent to the site as it is written isn't checked: a payload, a
    variant's transforms and a request's multipart parts and cookies. Never recurses."""
    stack = [(plugin, "", "")]
    while stack:
        value, key, where = stack.pop()
        if isinstance(value, dict):
            for name, item in value.items():
                if isinstance(name, str) and UNSHOWN_RE.search(name):
                    return where, _unshown(name, "has a field name with")
                if name in ("payload", "transforms") or (key == "request" and name in ("multipart", "cookies")):
                    continue
                stack.append((item, name, f"{where}.{name}"[:80] if where else str(name)[:80]))
        elif isinstance(value, (list, tuple)):
            stack.extend((item, key, f"{where}[{index}]") for index, item in enumerate(value))
        elif isinstance(value, str) and UNSHOWN_RE.search(value):
            return where, _unshown(value, "contains")
    return None


def _unshown(text: str, what: str) -> str:
    return f"{what} a control or text-direction character (U+{ord(UNSHOWN_RE.search(text).group()):04X})"


def schema_number(value: Any) -> Optional[int]:
    """The schema a plugin says it uses, as a number ("1", 1, "2.0" and 2.0 all count), else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() and abs(value) < 1e9 else None
    if isinstance(value, str):
        match = re.fullmatch(r"\s*([0-9]{1,9})(?:\.[0-9]{1,9})?\s*", value)
        return int(match.group(1)) if match else None
    return None


def finding(level: str, where: str, message: str) -> Dict[str, str]:
    return {"level": level, "field": where, "message": message}


def plugin_kind(plugin: Any) -> str:
    """'attack' (has payloads), 'technique' (has variants and no payloads, 1.4.0), 'detection'
    (has vendor signals) or 'unknown'."""
    if not isinstance(plugin, dict):
        return "unknown"
    if "payloads" in plugin:
        return "attack"
    if "variants" in plugin:
        return "technique"
    if any(key in plugin for key in ("patterns", "cname", "cookies", "block_page", "type", "ip_ranges")):
        return "detection"
    return "unknown"


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _text_list(value: Any) -> bool:
    return isinstance(value, list) and all(_is_text(v) for v in value)


# ---- Optional metadata ----

def _metadata_problem(key: str, value: Any) -> Optional[str]:
    """Why an optional metadata value is malformed, or None when it is fine."""
    if key == "schema_version":
        if isinstance(value, int) and not isinstance(value, bool):
            return f'write it as a quoted string, e.g. schema_version: "{value}"'
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value.strip()):
            return 'must be a whole number in quotes, e.g. "1"'
    elif key == "id":
        if not isinstance(value, str) or not ID_RE.fullmatch(value):
            return "must be 2-64 lowercase letters, digits or hyphens, starting with a letter or digit"
    elif key in ("version", "min_wafmap_version"):
        if not isinstance(value, str) or not SEMVER_RE.fullmatch(value.strip()):
            return 'must be a version like "1.2.0" (in quotes)'
    elif key == "author":
        if not _is_text(value) or len(value) > MAX_AUTHOR:
            return f"must be a name or GitHub handle of at most {MAX_AUTHOR} characters"
    elif key == "license":
        if not isinstance(value, str) or not SPDX_RE.fullmatch(value.strip()):
            return 'must be an SPDX licence identifier, e.g. "Apache-2.0"'
    elif key == "references":
        if not isinstance(value, list) or not value:
            return "must be a list of https:// links"
        bad = [v for v in value if not (isinstance(v, str) and REFERENCE_RE.fullmatch(v))]
        if bad:
            shown = bad[0] if isinstance(bad[0], str) else f"a {type(bad[0]).__name__}"
            return f"every reference must be an https:// link (not {shown[:80]!r})"
    elif key == "tags":
        if not isinstance(value, list) or not all(isinstance(t, str) and TAG_RE.fullmatch(t) for t in value):
            return "must be a list of short lowercase words (letters, digits, hyphens; at most 32 characters)"
    return None


def clean_metadata(plugin: dict) -> Tuple[dict, List[str]]:
    """The plugin without malformed optional metadata, plus one warning per field dropped."""
    warnings, cleaned = [], plugin
    for key in METADATA_FIELDS:
        if key in plugin:
            problem = _metadata_problem(key, plugin[key])
            if problem and not (key == "schema_version" and isinstance(plugin[key], int)
                                and not isinstance(plugin[key], bool)):
                if cleaned is plugin:
                    cleaned = dict(plugin)
                cleaned.pop(key)
                warnings.append(f"{key} ignored: it {problem}.")
    return cleaned, warnings


def _version_tuple(text: Any) -> Optional[Tuple[int, int, int]]:
    if not isinstance(text, str):
        return None
    match = re.match(r"\s*v?([0-9]+)\.([0-9]+)(?:\.([0-9]+))?", text)
    if not match:
        return None
    # A part too long to be a real version still counts as a very new one (not as no version).
    part = lambda digits: int(digits) if len(digits) <= 9 else 10 ** 9
    return part(match.group(1)), part(match.group(2)), part(match.group(3) or "0")


def compatibility(plugin: dict, engine_version: str) -> Optional[str]:
    """Why this wafmap can't load the plugin (a newer schema or a newer wafmap), else None."""
    schema = schema_number(plugin.get("schema_version"))
    if schema is not None and schema > int(SCHEMA_VERSION):
        return (f"it uses plugin schema {schema}, and this wafmap reads schema {SCHEMA_VERSION}; "
                "update wafmap to use it")
    wanted = plugin.get("min_wafmap_version")
    needed, have = _version_tuple(wanted), _version_tuple(engine_version)
    if needed and have and needed > have and SEMVER_RE.fullmatch(wanted.strip()):
        return f"it needs wafmap {wanted.strip()} or later, and this is {engine_version}; update wafmap to use it"
    return None


def duplicate_warnings(plugins: List[dict]) -> List[str]:
    """One warning per plugin name or id that more than one loaded plugin uses."""
    warnings: List[str] = []
    for key, label in (("name", "name"), ("id", "id")):
        seen: Dict[str, int] = {}
        for plugin in plugins:
            value = plugin.get(key) if isinstance(plugin, dict) else None
            if isinstance(value, str) and value.strip():
                folded = value.strip().lower()
                seen[folded] = seen.get(folded, 0) + 1
        for value, count in seen.items():
            if count > 1:
                warnings.append(f"{count} plugins use the {label} '{value}'; --only and reports can't tell them apart.")
    return warnings


# ---- Engine fields ----

def _check_request(request: Any, where: str, out: List[dict], inherited: Any = None) -> None:
    """A plugin's or a payload's `request`. A payload's settings are merged over its plugin's,
    so settings that depend on each other (multipart needs POST) are checked on the merge."""
    if request is None:
        return
    if not isinstance(request, dict):
        out.append(finding(ERROR, where, "must be a mapping of request settings"))
        return
    effective = {**(inherited if isinstance(inherited, dict) else {}), **request}
    method = str(effective.get("method", "GET")).upper()
    if "method" in request and method not in ("GET", "POST"):
        out.append(finding(ERROR, f"{where}.method", f"must be GET or POST, not {request.get('method')!r}"))
    header = request.get("header")
    if header is not None:
        if not _is_text(header) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", str(header).strip()):
            out.append(finding(ERROR, f"{where}.header", "must be an HTTP header name, e.g. User-Agent"))
        elif str(header).strip().lower() in REFUSED_PLUGIN_HEADERS:
            out.append(finding(ERROR, f"{where}.header", f"plugins can't set {str(header).strip()}: wafmap sets it "
                                                         "from the target, so this is skipped"))
    if "param" in request and not _is_text(request.get("param")):
        out.append(finding(ERROR, f"{where}.param", "must be a parameter name"))
    location = request.get("location")
    if location is not None and location != "path":
        out.append(finding(WARNING, f"{where}.location", f"only 'path' is understood; {location!r} is ignored "
                                                         "and the payload goes in the query string"))
    multipart = request.get("multipart")
    if multipart is not None:
        if not isinstance(multipart, dict):
            out.append(finding(ERROR, f"{where}.multipart", "must be a mapping with fields and/or file"))
        else:
            if method != "POST":
                out.append(finding(ERROR, f"{where}.multipart", "needs method: POST"))
            if "fields" in multipart and not isinstance(multipart["fields"], dict):
                out.append(finding(ERROR, f"{where}.multipart.fields", "must be a mapping of field names to values"))
            if "file" in multipart and not isinstance(multipart["file"], dict):
                out.append(finding(ERROR, f"{where}.multipart.file",
                                   "must be a mapping (field, filename, content, type)"))
    cookies = request.get("cookies")
    if cookies is not None:
        if not isinstance(cookies, dict):
            out.append(finding(ERROR, f"{where}.cookies", "must be a mapping of cookie names to values"))
        elif not effective.get("multipart"):
            out.append(finding(ERROR, f"{where}.cookies", "request cookies are only sent with multipart"))
    if effective.get("header") and (method == "POST" or effective.get("location") == "path") \
            and ("header" in request or "method" in request or "location" in request):
        out.append(finding(WARNING, where, "a header payload is sent with GET to the target URL; "
                                           "method and location are ignored"))


def _check_cve(value: Any, where: str, out: List[dict]) -> None:
    if value is None:
        return
    items = [value] if isinstance(value, str) else value if isinstance(value, list) else None
    if items is None or not all(isinstance(i, str) for i in items):
        out.append(finding(WARNING, where, "must be a CVE ID or a list of them; it is ignored"))
        return
    for item in items:
        if not CVE_RE.match(item.strip()):
            out.append(finding(WARNING, where, f"{item!r} doesn't look like a CVE ID (CVE-YYYY-NNNN)"))


def _check_attack(plugin: dict, out: List[dict]) -> None:
    for key in ("description", "cwe"):
        if key in plugin and not isinstance(plugin[key], str):
            out.append(finding(WARNING, key, "should be text"))
    if "mitre_ttps" in plugin and not _text_list(plugin["mitre_ttps"]):
        out.append(finding(WARNING, "mitre_ttps", "should be a list of text"))
    _check_cve(plugin.get("cve"), "cve", out)
    _check_request(plugin.get("request"), "request", out)
    match = plugin.get("match_criteria")
    if match is not None:
        if not isinstance(match, dict):
            out.append(finding(ERROR, "match_criteria", "must be a mapping"))
        else:
            statuses = match.get("blocked_statuses")
            if statuses is not None and not (isinstance(statuses, list) and all(
                    (isinstance(s, int) and not isinstance(s, bool) and 100 <= s <= 599)
                    or (isinstance(s, str) and DIGITS_RE.fullmatch(s) and 100 <= int(s) <= 599) for s in statuses)):
                out.append(finding(WARNING, "match_criteria.blocked_statuses",
                                   "should be a list of HTTP status codes; other values are ignored"))
            if "error_signatures" in match and not _text_list(match["error_signatures"]):
                out.append(finding(WARNING, "match_criteria.error_signatures",
                                   "should be a list of text; other values are ignored"))
    payloads = plugin.get("payloads")
    if not isinstance(payloads, list) or not payloads:
        out.append(finding(ERROR, "payloads", "must be a non-empty list; without it the plugin is skipped"))
        return
    seen = set()
    for index, payload in enumerate(payloads):
        where = f"payloads[{index}]"
        if not isinstance(payload, dict):
            out.append(finding(ERROR, where, "must be a mapping with id and payload; it is skipped"))
            continue
        pid = payload.get("id")
        if not pid or isinstance(pid, (dict, list)):
            out.append(finding(ERROR, f"{where}.id", "is required (text or a number other than 0); "
                                                     "a payload without one is skipped"))
        else:
            where = f"payloads[{pid}]"
            if str(pid) in seen:
                out.append(finding(WARNING, f"{where}.id", "is used by another payload in this plugin"))
            seen.add(str(pid))
        if "payload" not in payload:
            out.append(finding(WARNING, f"{where}.payload", "is missing, so an empty value is sent"))
        elif isinstance(payload["payload"], (dict, list)):
            out.append(finding(ERROR, f"{where}.payload", "must be text"))
        _check_request(payload.get("request"), f"{where}.request", out, inherited=plugin.get("request"))
        _check_cve(payload.get("cve"), f"{where}.cve", out)


def _regex_shape(items: Any, inside_repeat: bool) -> Optional[str]:
    for op, av in items:
        if op in (_sre.GROUPREF, _sre.GROUPREF_EXISTS):
            return "uses a backreference"
        if op in _REPEATS:
            low, high, sub = av
            repeats = high == _sre.MAXREPEAT or high > 1
            if repeats and inside_repeat:
                return "repeats inside a repetition, which can take very long on some input"
            problem = _regex_shape(sub, inside_repeat or repeats)
        elif op == _sre.SUBPATTERN:
            problem = _regex_shape(av[-1], inside_repeat)
        elif op == _sre.BRANCH:
            if inside_repeat:
                return "has alternatives inside a repetition, which can take very long on some input"
            problem = next((p for p in (_regex_shape(b, inside_repeat) for b in av[1]) if p), None)
        elif op in (_sre.ASSERT, _sre.ASSERT_NOT):
            problem = _regex_shape(av[1], inside_repeat)
        elif op == getattr(_sre, "ATOMIC_GROUP", None):
            problem = _regex_shape(av, inside_repeat)
        else:
            problem = None
        if problem:
            return problem
    return None


def _exclusive(branches) -> bool:
    """Whether at most one alternative can match at any place: each starts with its own ASCII
    character, compared without case as wafmap matches."""
    firsts = []
    for branch in branches:
        if not len(branch) or branch[0][0] != _sre.LITERAL or branch[0][1] > 127:
            return False
        firsts.append(chr(branch[0][1]).lower())
    return len(set(firsts)) == len(firsts)


def regex_ways(items) -> int:
    """An upper estimate of how many ways the parsed pattern can match one stretch of text, capped
    just above MAX_REGEX_WAYS. Each part that leaves a choice multiplies it: a counted repetition
    with a range ({2,5}, ?) by the size of the range, and by what it repeats for each time round;
    alternatives by how many there are, unless each starts with its own character. Fixed counts,
    fixed text and sets leave no choice. A repetition without limit counts as one way (the
    sequence rules keep it to one reading of the text) and may not repeat a part that has a choice
    in it, as in (?:aa?)+ ."""
    too_many = MAX_REGEX_WAYS + 1
    ways = 1
    for op, av in items:
        if op in _REPEATS:
            low, high, sub = av
            inner = regex_ways(sub)
            if _unbounded(op, av):
                factor = 1 if inner == 1 else too_many
            else:
                factor = (high - low + 1) * inner ** high
        elif op == _sre.SUBPATTERN:
            factor = regex_ways(av[-1])
        elif op == _sre.BRANCH:
            each = [regex_ways(branch) for branch in av[1]]
            factor = max(each) if _exclusive(av[1]) else sum(each)
        elif op in (_sre.ASSERT, _sre.ASSERT_NOT):
            factor = regex_ways(av[1])
        elif op == getattr(_sre, "ATOMIC_GROUP", None):
            factor = regex_ways(av)
        else:
            factor = 1
        ways = min(ways * factor, too_many)
    return ways


def _unbounded(op, av) -> bool:
    return op in _REPEATS and (av[1] == _sre.MAXREPEAT or av[1] > LONG_REPEAT)


# What re.IGNORECASE reads as an ASCII letter besides its two cases: the dotted capital I and
# the dotless small i, the long s and the Kelvin sign. So [a-z] matches "ſ", and "ſ" matches s.
_SAME_LETTER = {"i": "\u0130\u0131", "s": "\u017f", "k": "\u212a"}


def _in_set(item, char: str) -> bool:
    """Whether the one-character item (a literal, ., or a [set]) of a repeat can match char,
    ignoring case as wafmap matches. Anything more complex counts as matching everything, and
    so does every char outside ASCII (what else reads as that letter isn't listed here)."""
    op, av = item
    if not char.isascii():
        return True
    candidates = {char.lower(), char.upper()} | set(_SAME_LETTER.get(char.lower(), ""))
    if op == _sre.LITERAL:
        return chr(av) in candidates
    if op == _sre.IN:
        negate = any(o == _sre.NEGATE for o, _ in av)
        hit = False
        for o, a in av:
            if o == _sre.LITERAL:
                hit |= chr(a) in candidates
            elif o == _sre.RANGE:
                hit |= any(a[0] <= ord(c) <= a[1] for c in candidates)
            elif o == _sre.CATEGORY:
                pattern = _CATEGORIES.get(str(a))
                hit |= pattern is None or any(re.fullmatch(pattern, c) for c in candidates)
            elif o != _sre.NEGATE:
                hit = True
        return hit != negate if negate else hit
    return True


def _sequence_problem(items, anchored: bool) -> Optional[str]:
    """Rules for one run of the pattern, so that re.search stays close to linear: no unbounded
    repeat is of . or a negated set; each one comes right after a ^ at the start, or a character
    it can't match (so two runs of it can't overlap); and between two unbounded repeats there is a
    literal the first one can't match. A group that isn't repeated is read inline, and so are an
    atomic group (?>...) and a group counted once ({1}). An optional group ((...)?, {0,1}) is read
    inline as well, but the text may skip it, so nothing in it keeps two repeats apart."""
    atomic = getattr(_sre, "ATOMIC_GROUP", None)
    previous = None  # the item of the last unbounded repeat with no separator since
    consumed = False
    last = None  # the element just before the current one

    def fence(element, item) -> bool:
        if element is None:
            return False
        op, av = element
        if op == _sre.LITERAL:
            return not _in_set(item, chr(av))
        if op == _sre.BRANCH:
            return all(branch and (branch[-1][0] == _sre.AT or fence(branch[-1], item)) for branch in av[1])
        return False

    def run(seq) -> Optional[str]:
        nonlocal anchored, previous, consumed, last
        for op, av in seq:
            if op in (_sre.SUBPATTERN, atomic):
                problem = run(av[-1] if op == _sre.SUBPATTERN else av)
                if problem:
                    return problem
                continue
            if op in _REPEATS and av[1] <= 1:
                was_anchored, earlier = anchored, previous
                problem = run(av[2])
                if problem:
                    return problem
                if av[0] == 0:  # optional: what follows may come right after what was before it
                    anchored = was_anchored
                    if earlier is not None:
                        previous = earlier if previous in (None, earlier) else (_sre.ANY, None)
                    consumed = True
                    last = (op, av)
                continue
            if op == _sre.AT:
                anchored = anchored or (not consumed and av in (_sre.AT_BEGINNING, _sre.AT_BEGINNING_STRING))
                continue
            if op == _sre.BRANCH:
                for branch in av[1]:
                    problem = _sequence_problem(branch, anchored and not consumed)
                    if problem:
                        return problem
                consumed = True
                last = (op, av)
                continue
            if _unbounded(op, av):
                sub = list(av[2])
                if any(o in (_sre.ANY, _sre.NOT_LITERAL) or (o == _sre.IN and any(x == _sre.NEGATE for x, _ in a))
                       for o, a in sub):
                    return "repeats . or a negated [^...] set without limit; list the characters it may match"
                if not consumed and not anchored:
                    return "starts with a repetition; start with fixed text or anchor it with ^"
                if consumed and not fence(last, sub[0] if len(sub) == 1 else (_sre.ANY, None)):
                    return "has a repetition right after text it can match itself, which can take very long on " \
                           "some input; put a character before it that it can't match"
                if previous is not None:
                    return "has two repetitions that can match the same text one after the other, which can " \
                           "take very long on some input; put a character between them that the first can't match"
                previous = sub[0] if len(sub) == 1 else (_sre.ANY, None)
            elif op == _sre.LITERAL:
                if previous is not None and not _in_set(previous, chr(av)):
                    previous = None
            consumed = True
            last = (op, av)
        return None
    return run(items)


def regex_problem(text: Any) -> Optional[str]:
    """Why a detection plugin's regular expression is refused, or None when it is safe to run."""
    if not isinstance(text, str):
        return "must be text"
    if len(text) > MAX_REGEX_CHARS:
        return f"is longer than {MAX_REGEX_CHARS} characters"
    if _sre_parse is None:  # pragma: no cover
        return "can't be checked by this version of Python, so it is refused"
    try:
        re.compile(text)
        parsed = _sre_parse.parse(text)
    except (re.error, RecursionError, OverflowError, ValueError) as exc:
        return f"isn't a valid regular expression ({exc}); it never matches"
    try:
        if any(op in (_sre.ASSERT, _sre.ASSERT_NOT) for op, _ in _walk(parsed)):
            return "uses a lookahead or lookbehind; match the text directly"
        problem = _regex_shape(parsed, False) or _sequence_problem(parsed, False)
        if not problem and regex_ways(parsed) > MAX_REGEX_WAYS:
            problem = ("has optional parts, alternatives or counted repetitions that combine in too many ways, "
                       "which can take very long on some input; make parts required, give repetitions a fixed "
                       "count, or split the pattern in two")
        return problem
    except RecursionError:
        return "is nested too deeply"


def _walk(items):
    for op, av in items:
        yield op, av
        if op in _REPEATS:
            yield from _walk(av[2])
        elif op == _sre.SUBPATTERN:
            yield from _walk(av[-1])
        elif op == _sre.BRANCH:
            for branch in av[1]:
                yield from _walk(branch)
        elif op in (_sre.ASSERT, _sre.ASSERT_NOT):
            yield from _walk(av[1])
        elif op == getattr(_sre, "ATOMIC_GROUP", None):
            yield from _walk(av)


def name_key(name: Any) -> str:
    """How plugin names are compared everywhere (clashes, --only): letters and digits only, after
    Unicode compatibility folding and case folding, so "XSS", "xss", "X_S_S" and a fullwidth or
    long-s spelling are one name."""
    folded = unicodedata.normalize("NFKC", str(name)).casefold()
    return "".join(c for c in folded if c.isascii() and c.isalnum())


PRINTABLE_NAME = re.compile(r"[\x20-\x7e]{1,64}")


def has_regex(plugin: dict) -> bool:
    """Whether a detection plugin uses any regular expression."""
    block = plugin.get("block_page") if isinstance(plugin.get("block_page"), dict) else {}
    patterns = [p for key in (plugin.get("patterns"), block.get("headers")) if isinstance(key, list) for p in key]
    return bool(block.get("body_regex")) or any(isinstance(p, dict) and "regex" in p for p in patterns)


# Address blocks that are never a vendor's public network: this network, private, shared
# (carrier NAT), loopback, link-local, protocol assignments, documentation, 6to4, benchmarking,
# multicast and reserved; in IPv6, everything outside 2000::/3 (the only public unicast space,
# so loopback, unique local, link-local and multicast are all covered) and the special blocks
# inside it.
NOT_PUBLIC = tuple(ipaddress.ip_network(block) for block in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
    "::/3", "4000::/2", "8000::/1", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"))


def ip_range_problem(value: Any) -> Optional[str]:
    """Why one ip_ranges entry is refused, or None. The text is read exactly as the engine reads
    it, so an entry with spaces around it (which the engine would ignore) is no network here."""
    if not isinstance(value, str):
        return "must be text such as 104.16.0.0/13"
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return f"'{value}' isn't an IP network"
    if not net.is_global:
        return f"'{value}' isn't a public network"
    for block in NOT_PUBLIC:
        if block.version == net.version and net.overlaps(block):
            return f"'{value}' isn't a public network: it overlaps {block}"
    if net.prefixlen < MIN_PREFIX[net.version]:
        return f"'{value}' is broader than /{MIN_PREFIX[net.version]}, so it would match unrelated sites"
    return None


def detection_load_problem(plugin: dict) -> Optional[str]:
    """The first reason the engine refuses to load a detection plugin: an unsafe regular
    expression, a bad IP range or too many signals. Checked on every load, for bundled,
    downloaded and local plugins alike."""
    block = plugin.get("block_page") if isinstance(plugin.get("block_page"), dict) else {}
    lists = {"patterns": plugin.get("patterns"), "cookies": plugin.get("cookies"), "cname": plugin.get("cname"),
             "block_page.body": block.get("body"), "block_page.body_regex": block.get("body_regex"),
             "block_page.headers": block.get("headers"), "ip_ranges": plugin.get("ip_ranges")}
    for key, items in lists.items():
        if isinstance(items, list) and len(items) > (MAX_IP_RANGES if key == "ip_ranges" else MAX_SIGNALS):
            return f"{key} has more than {MAX_IP_RANGES if key == 'ip_ranges' else MAX_SIGNALS} entries"
    for key in ("patterns", "block_page.headers"):
        for index, pattern in enumerate(lists[key] if isinstance(lists[key], list) else []):
            if isinstance(pattern, dict) and "regex" in pattern:
                problem = regex_problem(pattern["regex"])
                if problem:
                    return f"{key}[{index}].regex {problem}"
    for index, pattern in enumerate(lists["block_page.body_regex"] if isinstance(lists["block_page.body_regex"], list) else []):
        problem = regex_problem(pattern)
        if problem:
            return f"block_page.body_regex[{index}] {problem}"
    ranges = plugin.get("ip_ranges")
    if ranges is not None:
        if not isinstance(ranges, list):
            return "ip_ranges must be a list of networks"
        for index, value in enumerate(ranges):
            problem = ip_range_problem(value)
            if problem:
                return f"ip_ranges[{index}] {problem}"
    return None


def _check_header_pattern(pattern: Any, where: str, out: List[dict]) -> None:
    if not isinstance(pattern, dict) or not _is_text(pattern.get("header")):
        out.append(finding(ERROR, where, "must be a mapping with a header name"))
        return
    if "contains" in pattern and not isinstance(pattern["contains"], str):
        out.append(finding(ERROR, f"{where}.contains", "must be text"))
    if "regex" in pattern:
        problem = regex_problem(pattern["regex"])
        if problem:
            out.append(finding(ERROR, f"{where}.regex", f"{problem}; wafmap skips the plugin"))
    if "weight" in pattern and str(pattern["weight"]).lower() not in ("strong", "weak"):
        out.append(finding(WARNING, f"{where}.weight", "must be strong or weak; anything else counts as strong"))


def _check_detection(plugin: dict, out: List[dict]) -> None:
    kind = plugin.get("type")
    if kind is None:
        out.append(finding(WARNING, "type", f"is missing, so the vendor counts as 'other' "
                                            f"({', '.join(DETECTION_TYPES)})"))
    elif str(kind).lower() not in DETECTION_TYPES:
        out.append(finding(ERROR, "type", f"must be one of {', '.join(DETECTION_TYPES)}"))
    patterns = plugin.get("patterns")
    if patterns is not None:
        if not isinstance(patterns, list):
            out.append(finding(ERROR, "patterns", "must be a list"))
        else:
            for index, pattern in enumerate(patterns):
                _check_header_pattern(pattern, f"patterns[{index}]", out)
    for key in ("cookies", "cname"):
        if key in plugin and not _text_list(plugin[key]):
            out.append(finding(ERROR, key, "must be a list of text"))
    ranges = plugin.get("ip_ranges")
    if ranges is not None:
        if not isinstance(ranges, list):
            out.append(finding(ERROR, "ip_ranges", "must be a list of networks such as 104.16.0.0/13"))
        else:
            for index, value in enumerate(ranges):
                problem = ip_range_problem(value)
                if problem:
                    out.append(finding(ERROR, f"ip_ranges[{index}]", f"{problem}; wafmap skips the plugin"))
    limit = detection_load_problem(plugin)
    if limit and "more than" in limit:
        out.append(finding(ERROR, limit.split(" ", 1)[0], f"{limit.split(' ', 1)[1]}; wafmap skips the plugin"))
    if "edge" in plugin and not isinstance(plugin["edge"], bool):
        out.append(finding(WARNING, "edge", "should be true or false"))
    block = plugin.get("block_page")
    if block is not None:
        if not isinstance(block, dict):
            out.append(finding(ERROR, "block_page", "must be a mapping"))
            return
        status = block.get("status")
        if status is not None and not (isinstance(status, list) and all(
                isinstance(s, int) and not isinstance(s, bool) for s in status)):
            out.append(finding(ERROR, "block_page.status", "must be a list of HTTP status codes"))
        if "body" in block and not _text_list(block["body"]):
            out.append(finding(ERROR, "block_page.body", "must be a list of text"))
        body_regex = block.get("body_regex")
        if body_regex is not None and not isinstance(body_regex, list):
            out.append(finding(ERROR, "block_page.body_regex", "must be a list of regular expressions"))
            body_regex = []
        for index, pattern in enumerate(body_regex or []):
            problem = regex_problem(pattern)
            if problem:
                out.append(finding(ERROR, f"block_page.body_regex[{index}]", f"{problem}; wafmap skips the plugin"))
        headers = block.get("headers")
        if headers is not None:
            if not isinstance(headers, list):
                out.append(finding(ERROR, "block_page.headers", "must be a list"))
            else:
                for index, pattern in enumerate(headers):
                    _check_header_pattern(pattern, f"block_page.headers[{index}]", out)


# ---- Technique plugins (1.4.0): how blocked payloads are reshaped for signatures --evasion ----

MAX_VARIANTS = 50
MAX_APPLIES = 100  # categories or tags in applies_to


def _applies_to_problem(value: Any) -> Optional[str]:
    if value == "any":
        return None
    if not isinstance(value, dict) or not value:
        return "must be any, or a mapping with categories, tags and/or sent_in lists"
    from wafmap.evasion_transforms import SENT_IN

    unknown = sorted(str(k) for k in value if k not in ("categories", "tags", "sent_in"))
    if unknown:
        return f"has no field {unknown[0][:40]!r} (only categories, tags, sent_in)"
    for key in ("categories", "tags", "sent_in"):
        if key not in value:
            continue
        items = value[key]
        if not isinstance(items, list) or not items or len(items) > MAX_APPLIES:
            return f"{key} must be a list of 1-{MAX_APPLIES} entries"
        if key == "categories" and not all(_is_text(i) and name_key(i) for i in items):
            return "categories must be attack plugin names, e.g. SQL_Injection"
        if key == "tags" and not all(isinstance(i, str) and TAG_RE.fullmatch(i) for i in items):
            return "tags must be short lowercase words (letters, digits, hyphens)"
        if key == "sent_in" and not all(i in SENT_IN for i in items):
            return "sent_in entries must be among " + ", ".join(SENT_IN)
    if "categories" not in value and "tags" not in value and "sent_in" not in value:
        return "must name categories, tags or sent_in"
    return None


def technique_findings(plugin: dict) -> Tuple[List[dict], Dict[int, dict], List[dict]]:
    """(errors that skip the whole plugin, {variant index: the error that skips that variant},
    warnings) for a technique plugin."""
    from wafmap.evasion_transforms import FAMILIES, pipeline_problem

    errors: List[dict] = []
    bad: Dict[int, dict] = {}
    warnings: List[dict] = []
    if not isinstance(plugin.get("name"), str) or not plugin["name"].strip():
        errors.append(finding(ERROR, "name", "must be a non-empty string"))
    if plugin.get("family") not in FAMILIES:
        errors.append(finding(ERROR, "family", "must be " + ", ".join(FAMILIES)))
    if "applies_to" not in plugin:
        errors.append(finding(ERROR, "applies_to", "is required: any, or categories, tags and/or sent_in lists"))
    else:
        problem = _applies_to_problem(plugin["applies_to"])
        if problem:
            errors.append(finding(ERROR, "applies_to", problem))
    if "description" in plugin and not isinstance(plugin["description"], str):
        warnings.append(finding(WARNING, "description", "should be text"))
    variants = plugin.get("variants")
    if not isinstance(variants, list) or not variants:
        errors.append(finding(ERROR, "variants", "must be a non-empty list; without it the plugin is skipped"))
        return errors, bad, warnings
    if len(variants) > MAX_VARIANTS:
        errors.append(finding(ERROR, "variants", f"at most {MAX_VARIANTS} variants per plugin"))
        return errors, bad, warnings
    seen = set()
    for index, variant in enumerate(variants):
        where = f"variants[{index}]"
        if not isinstance(variant, dict):
            bad[index] = finding(ERROR, where, "must be a mapping with id and transforms; it is skipped")
            continue
        vid = variant.get("id")
        if not isinstance(vid, str) or not ID_RE.fullmatch(vid.replace("_", "-")):
            bad[index] = finding(ERROR, f"{where}.id", "is required: 2-64 lowercase letters, digits, hyphens or "
                                                       "underscores; a variant without one is skipped")
            continue
        where = f"variants[{vid}]"
        if vid in seen:
            bad[index] = finding(ERROR, f"{where}.id", "is used by another variant in this plugin; it is skipped")
            continue
        seen.add(vid)
        problem = pipeline_problem(variant.get("transforms"))
        if problem:
            bad[index] = finding(ERROR, f"{where}.transforms", f"{problem}; the variant is skipped")
        if "description" in variant and not isinstance(variant["description"], str):
            warnings.append(finding(WARNING, f"{where}.description", "should be text"))
    return errors, bad, warnings


def _check_technique(plugin: dict, out: List[dict]) -> None:
    errors, bad, warnings = technique_findings(plugin)
    out.extend(errors)
    out.extend(bad[i] for i in sorted(bad))
    out.extend(warnings)
    variants = plugin.get("variants")
    if not errors and isinstance(variants, list) and variants and len(bad) == len(variants):
        out.append(finding(ERROR, "variants", "no usable variant: the plugin is skipped"))


def usable_technique(plugin: dict) -> Tuple[Optional[dict], List[str]]:
    """The technique plugin with only its usable variants, or None, plus a sentence per thing dropped.
    What the loader uses: a broken variant is skipped, a plugin without a usable one is skipped."""
    errors, bad, _ = technique_findings(plugin)
    if errors:
        first = errors[0]
        return None, [f"{first['field']} {first['message']}".strip()]
    notes = [f"{bad[i]['field']} {bad[i]['message']}" for i in sorted(bad)]
    kept = [v for i, v in enumerate(plugin["variants"]) if i not in bad]
    if not kept:
        return None, notes + ["no usable variant"]
    return {**plugin, "variants": kept}, notes


def check_plugin(plugin: Any, strict: bool = False) -> List[Dict[str, str]]:
    """Every problem with one loaded plugin, errors first."""
    out: List[dict] = []
    if not isinstance(plugin, dict):
        return [finding(ERROR, "", "not a plugin (the file must be a YAML mapping of fields)")]
    problem = structure_problem(plugin)
    if problem:
        return [finding(ERROR, "", f"can't be used: {problem}")]
    if not _is_text(plugin.get("name")):
        out.append(finding(ERROR, "name", "is required"))
    unshown = text_problem(plugin)
    if unshown:
        out.append(finding(ERROR, unshown[0], f"{unshown[1]}; wafmap skips the plugin"))
    kind = plugin_kind(plugin)
    if kind == "attack":
        _check_attack(plugin, out)
        if "variants" in plugin:
            out.append(finding(ERROR, "variants", "a plugin has payloads (an attack plugin) or variants (a "
                                                  "technique plugin), not both; it is skipped"))
    elif kind == "technique":
        _check_technique(plugin, out)
    elif kind == "detection":
        _check_detection(plugin, out)
    else:
        out.append(finding(ERROR, "", "neither an attack plugin (payloads), a technique plugin (variants) nor a "
                                      "detection plugin (patterns, cookies, cname or block_page)"))
    for key in METADATA_FIELDS:
        if key in plugin:
            problem = _metadata_problem(key, plugin[key])
            if problem:
                int_schema = key == "schema_version" and isinstance(plugin[key], int) \
                    and not isinstance(plugin[key], bool)
                out.append(finding(WARNING if int_schema else ERROR, key, problem))
    schema = schema_number(plugin.get("schema_version"))
    if schema is not None and schema > int(SCHEMA_VERSION):
        out.append(finding(ERROR, "schema_version", f"is {schema}, and this wafmap reads schema "
                                                    f"{SCHEMA_VERSION}; update wafmap"))
    if strict:
        for key in STRICT_FIELDS:
            if key not in plugin:
                out.append(finding(ERROR, key, "is required with --strict"))
        if "min_wafmap_version" not in plugin:
            out.append(finding(WARNING, "min_wafmap_version", "is recommended: the oldest wafmap the plugin works with"))
    return sorted(out, key=lambda f: f["level"] != ERROR)
