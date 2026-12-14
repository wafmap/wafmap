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

import re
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
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                       r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
# An SPDX licence identifier or expression, e.g. "Apache-2.0", "MIT OR Apache-2.0".
SPDX_RE = re.compile(r"^\(?[A-Za-z0-9.+-]+\)?(?: (?:AND|OR|WITH) \(?[A-Za-z0-9.+-]+\)?)*$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
MAX_AUTHOR = 64


def finding(level: str, where: str, message: str) -> Dict[str, str]:
    return {"level": level, "field": where, "message": message}


def plugin_kind(plugin: Any) -> str:
    """'attack' (has payloads), 'detection' (has vendor signals) or 'unknown'."""
    if not isinstance(plugin, dict):
        return "unknown"
    if "payloads" in plugin:
        return "attack"
    if any(key in plugin for key in ("patterns", "cname", "cookies", "block_page", "type")):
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
        if not isinstance(value, str) or not re.fullmatch(r"\d+", value.strip()):
            return 'must be a whole number in quotes, e.g. "1"'
    elif key == "id":
        if not isinstance(value, str) or not ID_RE.match(value):
            return "must be 2-64 lowercase letters, digits or hyphens, starting with a letter or digit"
    elif key in ("version", "min_wafmap_version"):
        if not isinstance(value, str) or not SEMVER_RE.match(value.strip()):
            return 'must be a version like "1.2.0" (in quotes)'
    elif key == "author":
        if not _is_text(value) or len(value) > MAX_AUTHOR:
            return f"must be a name or GitHub handle of at most {MAX_AUTHOR} characters"
    elif key == "license":
        if not isinstance(value, str) or not SPDX_RE.match(value.strip()):
            return 'must be an SPDX licence identifier, e.g. "Apache-2.0"'
    elif key == "references":
        if not isinstance(value, list) or not value:
            return "must be a list of https:// links"
        bad = [str(v) for v in value if not (isinstance(v, str) and re.match(r"^https://[^\s/]+\S*$", v))]
        if bad:
            return f"every reference must be an https:// link (not {bad[0]!r})"
    elif key == "tags":
        if not isinstance(value, list) or not all(isinstance(t, str) and TAG_RE.match(t) for t in value):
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
    match = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?", str(text or ""))
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)


def compatibility(plugin: dict, engine_version: str) -> Optional[str]:
    """Why this wafmap can't load the plugin (a newer schema or a newer wafmap), else None."""
    schema = plugin.get("schema_version")
    if schema is not None and not isinstance(schema, bool) and str(schema).strip().isdigit():
        if int(str(schema).strip()) > int(SCHEMA_VERSION):
            return (f"it uses plugin schema {str(schema).strip()}, and this wafmap reads schema {SCHEMA_VERSION}; "
                    "update wafmap to use it")
    needed, have = _version_tuple(plugin.get("min_wafmap_version")), _version_tuple(engine_version)
    if needed and have and needed > have and SEMVER_RE.match(str(plugin.get("min_wafmap_version")).strip()):
        return (f"it needs wafmap {str(plugin['min_wafmap_version']).strip()} or later, and this is "
                f"{engine_version}; update wafmap to use it")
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
                    or (isinstance(s, str) and s.isdigit() and 100 <= int(s) <= 599) for s in statuses)):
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
        if pid in (None, ""):
            out.append(finding(ERROR, f"{where}.id", "is required; a payload without one is skipped"))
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


def _check_header_pattern(pattern: Any, where: str, out: List[dict]) -> None:
    if not isinstance(pattern, dict) or not _is_text(pattern.get("header")):
        out.append(finding(ERROR, where, "must be a mapping with a header name"))
        return
    if "contains" in pattern and not isinstance(pattern["contains"], (str, int)):
        out.append(finding(ERROR, f"{where}.contains", "must be text"))
    if "regex" in pattern:
        try:
            re.compile(str(pattern["regex"]))
        except re.error as exc:
            out.append(finding(ERROR, f"{where}.regex", f"isn't a valid regular expression ({exc}); it never matches"))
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
        for index, pattern in enumerate(block.get("body_regex") or []):
            try:
                re.compile(str(pattern))
            except re.error as exc:
                out.append(finding(ERROR, f"block_page.body_regex[{index}]",
                                   f"isn't a valid regular expression ({exc})"))
        headers = block.get("headers")
        if headers is not None:
            if not isinstance(headers, list):
                out.append(finding(ERROR, "block_page.headers", "must be a list"))
            else:
                for index, pattern in enumerate(headers):
                    _check_header_pattern(pattern, f"block_page.headers[{index}]", out)


def check_plugin(plugin: Any, strict: bool = False) -> List[Dict[str, str]]:
    """Every problem with one loaded plugin, errors first."""
    out: List[dict] = []
    if not isinstance(plugin, dict):
        return [finding(ERROR, "", "not a plugin (the file must be a YAML mapping of fields)")]
    if not _is_text(plugin.get("name")):
        out.append(finding(ERROR, "name", "is required"))
    kind = plugin_kind(plugin)
    if kind == "attack":
        _check_attack(plugin, out)
    elif kind == "detection":
        _check_detection(plugin, out)
    else:
        out.append(finding(ERROR, "", "neither an attack plugin (payloads) nor a detection plugin (patterns, "
                                      "cookies, cname or block_page)"))
    for key in METADATA_FIELDS:
        if key in plugin:
            problem = _metadata_problem(key, plugin[key])
            if problem:
                int_schema = key == "schema_version" and isinstance(plugin[key], int) \
                    and not isinstance(plugin[key], bool)
                out.append(finding(WARNING if int_schema else ERROR, key, problem))
    schema = plugin.get("schema_version")
    if schema is not None and str(schema).strip().isdigit() and int(str(schema).strip()) > int(SCHEMA_VERSION):
        out.append(finding(ERROR, "schema_version", f"is {str(schema).strip()}, and this wafmap reads schema "
                                                    f"{SCHEMA_VERSION}; update wafmap"))
    if strict:
        for key in STRICT_FIELDS:
            if key not in plugin:
                out.append(finding(ERROR, key, "is required with --strict"))
        if "min_wafmap_version" not in plugin:
            out.append(finding(WARNING, "min_wafmap_version", "is recommended: the oldest wafmap the plugin works with"))
    return sorted(out, key=lambda f: f["level"] != ERROR)
