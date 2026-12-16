"""
Evasion transforms (1.4.0): how a technique plugin reshapes a payload the WAF already blocked.

A variant is a pipeline of transforms in three layers:

1. **Value transforms** (`case`, `replace`, `html_entities`) change the text the application should
   end up with. The placement's normal encoding is still applied afterwards, as for the plain
   payload, so `&#60;` in a query string goes out as `%26%2360%3B`.
2. **Encoding transforms** (`percent_encode`, `double_percent_encode`, `percent_u`) *replace* the
   placement's normal encoding: they decide the bytes on the wire. At most one, after the value
   transforms.
3. **Request transforms** (`placement`, `duplicate_param`, `content_type`, `pad_body`) change how
   the request carrying the value is built.

Each transform fits some placements only (`FITS`); a variant is tried on a payload only where every
transform in it fits. Nothing here sends anything: `render()` gives the value and its wire form,
and the request settings, for the sender.

Placements are the signature run's: query, form, json, cookie, header (sent in a header: the
Referer placement or a plugin's own header), path, multipart, and body (a raw POST body with no
parameter name, which gets value transforms only).
"""
import json
import random
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

PLACEMENTS = ("query", "form", "json", "multipart", "cookie", "header", "path", "body")
# What a technique plugin's applies_to.sent_in may name (the raw body is never named).
SENT_IN = ("query", "form", "json", "multipart", "cookie", "header", "path")
FAMILIES = ("encoding", "syntax", "request")

VALUE, ENCODING, REQUEST = "value", "encoding", "request"
LAYERS = {
    "case": VALUE, "replace": VALUE, "html_entities": VALUE,
    "percent_encode": ENCODING, "double_percent_encode": ENCODING, "percent_u": ENCODING,
    "placement": REQUEST, "duplicate_param": REQUEST, "content_type": REQUEST, "pad_body": REQUEST,
}
_ANY = frozenset(PLACEMENTS)
FITS = {
    "case": _ANY, "replace": _ANY, "html_entities": _ANY,
    "percent_encode": frozenset({"query", "form", "path"}),
    "double_percent_encode": frozenset({"query", "form", "path"}),
    "percent_u": frozenset({"query", "path"}),
    "duplicate_param": frozenset({"query", "form"}),
    "content_type": frozenset({"form", "json"}),
    "pad_body": frozenset({"form", "json", "multipart"}),
}
# Where `placement` may move a payload (only payloads the signature run could move: sent as a
# query parameter by their plugin).
MOVE_TO = ("query", "form", "json", "multipart")

CASE_MODES = ("upper", "lower", "alternate", "scrambled")
ENTITY_FORMS = ("decimal", "hex")
HEX_CASES = ("upper", "lower")
DOUBLE_CHARS = ("special", "all")
DUPLICATE_ORDERS = ("payload_last", "payload_first")
CONTENT_TYPES = (
    "text/plain",
    "text/xml",
    "application/octet-stream",
    "application/x-www-form-urlencoded",
    "application/x-www-form-urlencoded; charset=utf-8",
    "application/json",
    "application/json; charset=utf-8",
)

MAX_TRANSFORMS = 8
MAX_REPLACE_PAIRS = 20
MAX_REPLACE_FROM = 64
MAX_REPLACE_TO = 256
MAX_VALUE_BYTES = 8 * 1024  # the value after the value transforms (padding not counted)
MIN_PAD, MAX_PAD = 1024, 1024 * 1024  # pad_body bytes: 1 KB to 1 MB
DEFAULT_PAD_CAP = 128 * 1024  # what a run sends by default; larger needs asking for

UNRESERVED = re.compile(r"[A-Za-z0-9_.~-]")
HARMLESS = "wafmap"  # the other copy of a duplicated parameter, and the padding field's text
PAD_FIELD = "wafmap_pad"


class TransformError(ValueError):
    """A variant that can't be built for this payload (for example, too long once transformed)."""


# ---- Parameters ----

def _step(step: Any) -> Tuple[Optional[str], Any]:
    """(transform name, parameters) of one pipeline step, a one-key mapping; (None, None) if it isn't one."""
    if isinstance(step, dict) and len(step) == 1:
        name, params = next(iter(step.items()))
        if isinstance(name, str):
            return name, params
    return None, None


def _choice(params: Any, key: str, allowed: Iterable[str], default: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """A setting given as `{key: value}`, a bare value or nothing; (value, problem)."""
    allowed = tuple(allowed)
    if params is None or params == {}:
        value = default
    elif isinstance(params, str):
        value = params
    elif isinstance(params, dict) and set(params) <= {key}:
        value = params.get(key, default)
    else:
        return None, f"takes only {key} ({' | '.join(allowed)})"
    if value is None:
        return None, f"needs {key} ({' | '.join(allowed)})"
    if value not in allowed:
        return None, f"{key} must be one of {', '.join(allowed)}, not {str(value)[:40]!r}"
    return value, None


def _settings(params: Any, allowed: Dict[str, Tuple[Tuple[str, ...], str]]) -> Tuple[Dict[str, str], Optional[str]]:
    """Several choice settings in one mapping, each with its default."""
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return {}, "takes a mapping of settings: " + ", ".join(allowed)
    unknown = sorted(str(k) for k in params if k not in allowed)
    if unknown:
        return {}, f"has no setting {unknown[0][:40]!r} (only {', '.join(allowed)})"
    out = {}
    for key, (choices, default) in allowed.items():
        value = params.get(key, default)
        if value not in choices:
            return {}, f"{key} must be one of {', '.join(choices)}, not {str(value)[:40]!r}"
        out[key] = value
    return out, None


def _int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def transform_problem(name: str, params: Any) -> Optional[str]:
    """Why one transform's parameters are wrong, or None."""
    if name not in LAYERS:
        return f"unknown transform {name[:40]!r} (known: {', '.join(LAYERS)})"
    if name == "case":
        return _choice(params, "mode", CASE_MODES, None)[1]
    if name == "replace":
        if not isinstance(params, dict) or not params:
            return "takes a mapping of literal text to its replacement, e.g. {\" \": \"/**/\"}"
        if len(params) > MAX_REPLACE_PAIRS:
            return f"takes at most {MAX_REPLACE_PAIRS} pairs"
        for old, new in params.items():
            if not isinstance(old, str) or not old or len(old) > MAX_REPLACE_FROM:
                return f"each text to replace must be 1-{MAX_REPLACE_FROM} characters"
            if not isinstance(new, str) or len(new) > MAX_REPLACE_TO:
                return f"each replacement must be text of at most {MAX_REPLACE_TO} characters"
        return None
    if name == "html_entities":
        return _choice(params, "form", ENTITY_FORMS, "decimal")[1]
    if name == "percent_encode":
        return _settings(params, {"chars": (("all",), "all"), "hex": (HEX_CASES, "upper")})[1]
    if name == "double_percent_encode":
        return _choice(params, "chars", DOUBLE_CHARS, "special")[1]
    if name == "percent_u":
        return None if params in (None, {}) else "takes no settings"
    if name == "placement":
        if params not in MOVE_TO:
            return f"must be one of {', '.join(MOVE_TO)}"
        return None
    if name == "duplicate_param":
        return _choice(params, "order", DUPLICATE_ORDERS, "payload_last")[1]
    if name == "content_type":
        if params not in CONTENT_TYPES:
            return "must be one of: " + ", ".join(CONTENT_TYPES)
        return None
    if name == "pad_body":
        size = _int(params.get("bytes") if isinstance(params, dict) and set(params) <= {"bytes"} else params)
        if size is None or not MIN_PAD <= size <= MAX_PAD:
            return f"takes bytes, a whole number from {MIN_PAD} to {MAX_PAD} (1 KB to 1 MB)"
        return None
    return None  # pragma: no cover - every name in LAYERS is handled above


def pipeline_problem(transforms: Any) -> Optional[str]:
    """Why a variant's transforms can't be used, or None. Placement fit is checked separately."""
    if not isinstance(transforms, list) or not transforms:
        return "transforms must be a non-empty list"
    if len(transforms) > MAX_TRANSFORMS:
        return f"at most {MAX_TRANSFORMS} transforms"
    seen_encoding = False
    counts: Dict[str, int] = {}
    for index, step in enumerate(transforms):
        name, params = _step(step)
        if name is None:
            return f"transforms[{index}] must be one transform, e.g. {{case: alternate}}"
        problem = transform_problem(name, params)
        if problem:
            return f"transforms[{index}] ({name[:40]}) {problem}"
        layer = LAYERS[name]
        counts[name] = counts.get(name, 0) + 1
        if layer == ENCODING:
            if seen_encoding:
                return "at most one encoding transform (percent_encode, double_percent_encode, percent_u)"
            seen_encoding = True
        elif layer == VALUE and seen_encoding:
            return f"transforms[{index}] ({name}) comes after the encoding; text changes go first"
        elif layer == REQUEST and counts[name] > 1:
            return f"{name} can be used once per variant"
    if fitting_placements(transforms) == set():
        return "its transforms fit no placement together (see which placements each transform fits)"
    return None


# ---- Fits ----

def fitting_placements(transforms: List[Any], sent_in: Optional[Iterable[str]] = None) -> set:
    """The placements (where the payload ends up) a valid pipeline can be used in."""
    target = None
    for step in transforms:
        name, params = _step(step)
        if name == "placement":
            target = params
    places = {target} if target else set(PLACEMENTS)
    if sent_in is not None:
        places &= set(sent_in)
    for step in transforms:
        name, _ = _step(step)
        if name in FITS:
            places &= FITS[name]
    return places


def fits(transforms: List[Any], sent_in: str, can_move: bool, narrow_to: Optional[Iterable[str]] = None) -> bool:
    """Whether a valid pipeline can be tried on a payload sent in `sent_in`.

    `can_move` is whether the payload's plugin can be moved (`signature_tests.movable()`: sent as a
    query parameter by its plugin). A `placement` step needs it. `narrow_to` is the technique's
    applies_to.sent_in, if any: it only ever narrows.
    """
    target = next((params for name, params in map(_step, transforms) if name == "placement"), None)
    if target is not None and not can_move:
        return False
    where = target or sent_in
    return where in fitting_placements(transforms, narrow_to)


def sent_in(plugin: dict, placement: str = "query") -> str:
    """Where the signature run sent one of this plugin's payloads in `placement` (one of PLACEMENTS).

    `plugin` carries the request settings that applied to the payload (the payload's own `request`
    merged over its plugin's). Only payloads that can move follow `placement`.
    """
    request = plugin.get("request") if isinstance(plugin.get("request"), dict) else {}
    if request.get("multipart"):
        return "multipart"
    if request.get("header"):
        return "header"
    method = str(request.get("method", "GET")).upper()
    if method == "POST":
        return "form" if request.get("param") else "body"
    if request.get("location") == "path":
        return "path"
    return placement if placement in ("query", "form", "json", "cookie") else (
        "header" if placement == "header" else "query")


# ---- Value transforms ----

def _case(value: str, mode: str, seed: str) -> str:
    if mode == "upper":
        return value.upper()
    if mode == "lower":
        return value.lower()
    if mode == "alternate":
        out, upper = [], True
        for ch in value:
            if ch.isalpha():
                out.append(ch.upper() if upper else ch.lower())
                upper = not upper
            else:
                out.append(ch)
        return "".join(out)
    rnd = random.Random(seed)  # scrambled: the same seed gives the same bytes on every run
    return "".join(ch.upper() if rnd.random() < 0.5 else ch.lower() for ch in value)


def _replace(value: str, pairs: Dict[str, str]) -> str:
    """Every pair at once, longest match first; literal text only (no regular expressions)."""
    pattern = re.compile("|".join(re.escape(old) for old in sorted(pairs, key=len, reverse=True)))
    return pattern.sub(lambda m: pairs[m.group(0)], value)


def _html_entities(value: str, form: str) -> str:
    """Every character other than an ASCII letter or digit as a character reference."""
    return "".join(ch if ch.isascii() and ch.isalnum() else
                   (f"&#{ord(ch)};" if form == "decimal" else f"&#x{ord(ch):x};") for ch in value)


# ---- Encodings ----

def _percent_all(value: str, hex_case: str = "upper") -> str:
    fmt = "%{:02X}" if hex_case == "upper" else "%{:02x}"
    return "".join(fmt.format(b) for b in value.encode("utf-8"))


def _double_percent(value: str, chars: str) -> str:
    once = _percent_all(value) if chars == "all" else urllib.parse.quote(value, safe="")
    return once.replace("%", "%25")


def _percent_u(value: str) -> str:
    """IIS-style %uXXXX for every character other than an unreserved one (UTF-16 code units)."""
    out = []
    for ch in value:
        if UNRESERVED.fullmatch(ch):
            out.append(ch)
        else:
            units = ch.encode("utf-16-be")
            out.extend(f"%u{units[i]:02X}{units[i + 1]:02X}" for i in range(0, len(units), 2))
    return "".join(out)


def _header_safe(value: str, also: str = "") -> str:
    from wafmap.signature_tests import _header_safe as header_safe

    return header_safe(value, also)


def normal_wire(placement: str, value: str) -> str:
    """The value as the signature run writes it in this placement (the plain payload's encoding).

    query, form: application/x-www-form-urlencoded as requests writes it; path: as the URL is
    re-quoted when the payload is joined to it; json: the JSON string; cookie and header: as
    `_header_safe` writes them; multipart and body: the text itself.
    """
    if placement in ("query", "form"):
        return urllib.parse.quote_plus(value, safe="")
    if placement == "path":
        from requests.utils import requote_uri

        return requote_uri(value.lstrip("/"))
    if placement == "json":
        return json.dumps(value)
    if placement == "cookie":
        return _header_safe(value, ";,")
    if placement == "header":
        return _header_safe(value)
    return value


# ---- Rendering ----

@dataclass
class Rendered:
    """One variant of one payload: what the sender needs."""

    placement: str           # where the payload goes (after any `placement` step)
    value: str               # the text after the value transforms
    wire: str                # the value as written in that placement (normal encoding, or the encoding transform's)
    encoding: str = "normal"  # "normal", or the encoding transform used
    duplicate: Optional[str] = None      # duplicate_param order, if any
    content_type: Optional[str] = None   # content_type, if any
    pad_bytes: int = 0                   # pad_body size, if any
    steps: List[str] = field(default_factory=list)  # transform names, in order


def render(value: str, transforms: List[Any], placement: str, seed: str = "") -> Rendered:
    """Apply a valid pipeline to a payload sent in `placement`. Raises TransformError when the
    variant can't be built for this payload (too long once transformed)."""
    target = placement
    encoding_name, encoding_params = None, None
    out = Rendered(placement=placement, value=value, wire="")
    for step in transforms:
        name, params = _step(step)
        out.steps.append(name)
        # Checked after every step, not only at the end: 8 replace steps can each grow the text a
        # lot, and the whole chain would build gigabytes before a final check.
        if len(out.value) > MAX_VALUE_BYTES or len(out.value.encode("utf-8")) > MAX_VALUE_BYTES:
            raise TransformError(f"longer than {MAX_VALUE_BYTES // 1024} KB once transformed")
        if name == "case":
            out.value = _case(out.value, _choice(params, "mode", CASE_MODES, None)[0], seed)
        elif name == "replace":
            out.value = _replace(out.value, params)
        elif name == "html_entities":
            out.value = _html_entities(out.value, _choice(params, "form", ENTITY_FORMS, "decimal")[0])
        elif LAYERS.get(name) == ENCODING:
            encoding_name, encoding_params = name, params
        elif name == "placement":
            target = params
        elif name == "duplicate_param":
            out.duplicate = _choice(params, "order", DUPLICATE_ORDERS, "payload_last")[0]
        elif name == "content_type":
            out.content_type = params
        elif name == "pad_body":
            out.pad_bytes = params["bytes"] if isinstance(params, dict) else params
            if out.pad_bytes > DEFAULT_PAD_CAP:
                raise TransformError(f"pads the body to {out.pad_bytes // 1024} KB, over the "
                                     f"{DEFAULT_PAD_CAP // 1024} KB a run sends")
        else:
            raise TransformError(f"unknown transform {name!r}")
    if len(out.value.encode("utf-8")) > MAX_VALUE_BYTES:
        raise TransformError(f"longer than {MAX_VALUE_BYTES // 1024} KB once transformed")
    out.placement = target
    if (target in ("cookie", "header") and normal_wire(target, out.value) != out.value
            and normal_wire(target, value) == value):
        # A cookie or header can't carry tabs or line breaks as they are: wafmap would send them
        # percent-encoded, which neither the app nor most WAFs decode there. Meaningless, so not sent.
        raise TransformError("adds characters a cookie or header can't carry as they are (such as tabs or "
                             "line breaks)")
    if encoding_name == "percent_encode":
        settings = _settings(encoding_params, {"chars": (("all",), "all"), "hex": (HEX_CASES, "upper")})[0]
        out.wire, out.encoding = _percent_all(out.value, settings["hex"]), encoding_name
    elif encoding_name == "double_percent_encode":
        chars = _choice(encoding_params, "chars", DOUBLE_CHARS, "special")[0]
        out.wire, out.encoding = _double_percent(out.value, chars), encoding_name
    elif encoding_name == "percent_u":
        out.wire, out.encoding = _percent_u(out.value), encoding_name
    else:
        out.wire = normal_wire(target, out.value)
    return out


def same_as_plain(rendered: Rendered, plain_value: str, plain_placement: str) -> bool:
    """True when the variant would send exactly what the plain payload sent: it is not sent then."""
    return (rendered.placement == plain_placement and rendered.wire == normal_wire(plain_placement, plain_value)
            and not (rendered.duplicate or rendered.content_type or rendered.pad_bytes))
