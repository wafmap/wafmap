"""
The evasion phase of a signature run (1.4.0, `signatures --evasion`).

After the signature run, payloads the WAF **confirmed** blocking (a block page or a blocking
status, never a dropped connection) become *controls*. Each technique plugin's variants that fit a
control (evasion_transforms.fits) reshape it; each variant is sent and reported as **held** (still
blocked) or **got through**. Results are kept apart from the signature results: signature rows and
coverage never change. What the results mean: docs/METHODOLOGY.md, "Evasion".

Order of a run (run_evasion):
1. Nothing runs if the signature run stopped early, its normal request failed, or it confirmed no
   blocks: `not_run` says why.
2. Controls: with "first", the first confirmed block per category and placement; with "all", every one.
3. Plan the variants and count the requests. Over `max_requests`, nothing is sent (`not_run`).
4. wafmap's own normal request again: if the site now refuses it (many WAFs block a client after a
   burst of attack payloads), nothing more is sent, since every variant would look held. The
   same check after every RECHECK_AFTER_HELD variants held in a row; if it fails then, the held rows
   since the last good check become errors and the phase stops. A variant that got through shows
   the client isn't refused; an error, a 429 or a dropped connection shows nothing either way, so
   the held rows before it still wait for the check.
5. Each request shape (placement, duplicated parameter, content type, padding) gets its own harmless
   normal request first; a shape the site already refuses is skipped with the reason, never counted
   as held. A variant that moves a payload to a placement the signature run didn't use sends the
   plain payload there first, after that plain shape's own harmless request: only a confirmed block
   there, in a shape the site doesn't refuse anyway, makes it a control.
6. Variants are sent byte for byte (exact_send), classified with signature_tests.classify(), with
   its 429 waits, dropped-connection re-check and stop rules. A variant that isn't blocked but got
   a different answer from its normal request (say 400 where the normal request got 200) is an
   error, never "got through" (a different answer means it may never have reached the application).

Prints nothing: progress, waits and planning go to callbacks, like run_signature_test().
"""
import json
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from wafmap import evasion_transforms as et
from wafmap import exact_send
from wafmap import scope
from wafmap.body_limit import bounded_bodies
from wafmap import signature_tests as sig
from wafmap.plugin_schema import name_key

DEFAULT_MAX_REQUESTS = 500  # a default run against ModSecurity CRS needs about 307
MAX_REQUESTS = 2000
RECHECK_AFTER_HELD = 10
MIN_JUDGED = 10  # fewer answered variants than this: no HIGH/MEDIUM/LOW
CONTROL_MODES = ("first", "all")

HELD, GOT_THROUGH = "held", "got_through"


# ---- Which techniques apply to which controls ----

def applies(technique: dict, plugin: dict) -> bool:
    """Whether a technique's applies_to names this attack plugin (by category name or tag)."""
    applies_to = technique.get("applies_to")
    if applies_to == "any":
        return True
    if not isinstance(applies_to, dict):
        return False
    categories = applies_to.get("categories")
    tags = applies_to.get("tags")
    if categories is None and tags is None:
        return True  # sent_in only: every category, narrowed by placement
    if categories and name_key(plugin.get("name", "")) in {name_key(c) for c in categories}:
        return True
    plugin_tags = plugin.get("tags") if isinstance(plugin.get("tags"), list) else []
    return bool(tags and set(tags) & set(plugin_tags))


def _narrow_to(technique: dict) -> Optional[List[str]]:
    applies_to = technique.get("applies_to")
    return applies_to.get("sent_in") if isinstance(applies_to, dict) else None


# ---- Building a request ----

def _param(plugin: dict) -> str:
    return str((plugin.get("request") or {}).get("param") or sig.DEFAULT_PARAM)


def _pair(param: str, wire: str, duplicate: Optional[str]) -> List[str]:
    quoted = urllib.parse.quote_plus(param, safe="")
    own, other = f"{quoted}={wire}", f"{quoted}={sig.BASELINE_VALUE}"
    if duplicate == "payload_last":
        return [other, own]
    if duplicate == "payload_first":
        return [own, other]
    return [own]


def build_request(session, url: str, plugin: dict, rendered: et.Rendered) -> requests.PreparedRequest:
    """The variant as a prepared request, marked for exact sending: the URL, headers and body are
    the ones wafmap means, and nothing rewrites them on the way out. `plugin` carries the payload's
    request settings (signature_tests.payload_plugin)."""
    url = urllib.parse.urldefrag(url)[0]
    request = plugin.get("request") if isinstance(plugin.get("request"), dict) else {}
    where, wire, value = rendered.placement, rendered.wire, rendered.value
    method, headers, body, files, target = "GET", {}, None, None, url
    param = _param(plugin)
    if where == "query":
        target = url + ("&" if urllib.parse.urlsplit(url).query else "?") + "&".join(_pair(param, wire, rendered.duplicate))
    elif where == "form":
        method = "POST"
        fields = _pair(param, wire, rendered.duplicate)
        if rendered.pad_bytes:
            fields.insert(0, f"{et.PAD_FIELD}={'a' * rendered.pad_bytes}")
        body = "&".join(fields).encode("utf-8")
        headers["Content-Type"] = rendered.content_type or "application/x-www-form-urlencoded"
    elif where == "json":
        method = "POST"
        pad = f'"{et.PAD_FIELD}": "{"a" * rendered.pad_bytes}", ' if rendered.pad_bytes else ""
        body = ("{" + pad + json.dumps(param) + ": " + wire + "}").encode("utf-8")
        headers["Content-Type"] = rendered.content_type or "application/json"
    elif where == "multipart":
        method = "POST"
        spec = request.get("multipart")
        files = sig._multipart(spec, value) if isinstance(spec, dict) else [(param, (None, value))]
        if rendered.pad_bytes:
            files.insert(0, (et.PAD_FIELD, (None, "a" * rendered.pad_bytes)))
    elif where == "cookie":
        headers["Cookie"] = f"{param}={wire}"
    elif where == "header":
        headers[str(request.get("header") or sig.PLACEMENT_HEADER)] = wire
    elif where == "path":
        target = url.rstrip("/") + "/" + wire.lstrip("/")
    elif where == "body":
        method = "POST"
        body = value.encode("utf-8")
    else:
        raise ValueError(f"unknown placement {where}")
    cookies = {str(k): str(v).replace("{payload}", value) for k, v in (request.get("cookies") or {}).items()} or None
    prepared = session.prepare_request(requests.Request(method, url, headers=headers, files=files, cookies=cookies))
    prepared.url = target
    if files is None:
        prepared.body = body
        if body is None:
            prepared.headers.pop("Content-Length", None)
        else:
            prepared.headers["Content-Length"] = str(len(body))
    return exact_send.mark_exact(prepared)


def _shape(rendered: et.Rendered, plugin: dict) -> Tuple:
    """The request shape a normal request stands for: everything about the request but the value."""
    request = plugin.get("request") if isinstance(plugin.get("request"), dict) else {}
    own = json.dumps({k: request.get(k) for k in ("header", "multipart", "method", "param", "location")
                      if request.get(k) is not None}, sort_keys=True, default=str) if not sig.movable(plugin) else ""
    return rendered.placement, rendered.duplicate, rendered.content_type, rendered.pad_bytes, own


def _plain_shape(placement: str, plugin: dict) -> Tuple:
    """The request shape a plain payload has once moved to `placement`: nothing else about it changed."""
    return _shape(et.Rendered(placement=placement, value="", wire=""), plugin)


def _normal_version(rendered: et.Rendered) -> et.Rendered:
    """The harmless value in the same request shape."""
    return et.Rendered(placement=rendered.placement, value=sig.BASELINE_VALUE,
                       wire=et.normal_wire(rendered.placement, sig.BASELINE_VALUE),
                       duplicate=rendered.duplicate, content_type=rendered.content_type,
                       pad_bytes=rendered.pad_bytes)


def _shape_words(rendered: et.Rendered) -> str:
    parts = [sig.placement_name(rendered.placement) if rendered.placement in sig.PLACEMENT_NAMES
             else rendered.placement]
    if rendered.pad_bytes:
        parts.append(f"{rendered.pad_bytes // 1024} KB of padding" if rendered.pad_bytes % 1024 == 0
                     else f"{rendered.pad_bytes} bytes of padding")
    if rendered.content_type:
        parts.append(f"labelled {rendered.content_type}")
    if rendered.duplicate:
        parts.append("the parameter sent twice")
    return ", ".join(parts)


# ---- The run ----

def pick_controls(signature_result: dict, mode: str = "first") -> List[dict]:
    """Signature rows the WAF confirmed blocking, as controls (first per category and placement, or all)."""
    seen, picked = set(), []
    for row in signature_result.get("rows") or []:
        if row.get("status") != sig.BLOCKED or row.get("basis") not in ("block_page", "status"):
            continue
        key = (row.get("category"), row.get("placement"))
        if mode == "first" and key in seen:
            continue
        seen.add(key)
        picked.append(row)
    return picked


def _find_payload(plugins: List[dict], row: dict) -> Optional[Tuple[dict, dict]]:
    for plugin in plugins:
        if sig.plugin_id(plugin) != row.get("plugin_id") or str(plugin.get("name", "")) != row.get("category"):
            continue
        for payload in plugin.get("payloads") or []:
            if str(payload.get("id", "")) == row.get("id"):
                return plugin, payload
    return None


def _control_id(row: dict, placement: Optional[str] = None) -> str:
    return f"{row.get('plugin_id')}/{row.get('id')}@{placement or row.get('placement')}"


def _not_run(result: dict, reason: str) -> dict:
    result["not_run"] = reason
    result["summary"] = summarize(result["rows"], result)
    return result


def run_evasion(
    url: str,
    signature_result: dict,
    plugins: List[dict],
    techniques: List[dict],
    session,
    timeout: int = 5,
    controls: str = "first",
    max_requests: int = DEFAULT_MAX_REQUESTS,
    delay: float = 0.0,
    on_progress: Optional[Callable[[int, str], None]] = None,
    should_stop: Optional[Callable[[], bool]] = None,
    on_wait: Optional[Callable[[float], None]] = None,
    on_planned: Optional[Callable[[int], None]] = None,
) -> dict:
    """Run the evasion phase on the result of run_signature_test() (same url, plugins and session).

    `techniques` are loaded technique plugins (plugins.load_evasion_plugins()). Returns
    {"rows": [...], "summary": {...}, "techniques": [...], "controls": n, "not_run": reason or None,
     "stopped": reason or None, "planned_requests": n, "sent_requests": n, "skipped_variants": [...],
     "waits": n, "waited_seconds": s}.
    """
    if controls not in CONTROL_MODES:
        raise ValueError(f"controls must be one of {', '.join(CONTROL_MODES)}")
    max_requests = max(1, min(int(max_requests), MAX_REQUESTS))
    delay = max(0.0, min(float(delay or 0), sig.MAX_DELAY))
    result: Dict[str, Any] = {
        "rows": [], "techniques": [_technique_info(t) for t in techniques], "controls": 0, "variants_planned": 0,
        "not_run": None,
        "stopped": None, "planned_requests": 0, "sent_requests": 0, "skipped_variants": [],
        "max_requests": max_requests, "waits": 0, "waited_seconds": 0.0,
    }
    baseline = signature_result.get("baseline") or {}
    if baseline.get("elsewhere"):
        return _not_run(result, f"the site redirects to another host ({baseline['elsewhere']}), so the "
                                "signature run sent no payloads")
    if baseline.get("error"):
        return _not_run(result, "the signature run's normal request failed")
    if signature_result.get("stopped"):
        return _not_run(result, "the signature run stopped early")
    if not techniques:
        return _not_run(result, "no technique plugins are loaded")
    picked = pick_controls(signature_result, controls)
    if not picked:
        return _not_run(result, "the WAF confirmed no blocks in the signature run, so there is nothing to reshape")

    by_key = {(r.get("plugin_id"), r.get("id"), r.get("placement")): r for r in signature_result.get("rows") or []}
    plan = _plan(picked, plugins, techniques, by_key, result)
    result["controls"] = len({item["control_id"] for item in plan})
    result["variants_planned"] = len(plan) + len(result["skipped_variants"])
    # A moved plain payload is sent in a shape of its own, which gets its harmless request too.
    shapes = {item["shape"] for item in plan} | {item["plain_shape"] for item in plan if item["moved_key"]}
    moved = {item["moved_key"] for item in plan if item["moved_key"]}
    planned = 2 + len(shapes) + len(moved) + len(plan) + len(plan) // RECHECK_AFTER_HELD
    result["planned_requests"] = planned
    if on_planned:
        on_planned(planned)
    if not plan:
        return _not_run(result, "no technique fits the blocked payloads")
    if planned > max_requests:
        return _not_run(result, f"it needs up to {planned} requests, more than the limit of {max_requests}; "
                                f"raise the limit to {planned}, or narrow it with fewer categories or techniques")
    normal_status = (signature_result.get("baseline") or {}).get("status_code")
    with exact_send.exact_sending(session), bounded_bodies(session):
        return _send_plan(url, session, timeout, delay, plan, result, normal_status, on_progress, should_stop,
                          on_wait, max_requests)


def _technique_info(technique: dict) -> dict:
    return {"name": str(technique.get("name", "")), "id": sig.plugin_id(technique),
            "version": str(technique["version"]) if technique.get("version") not in (None, "") else None,
            "source": str(technique.get("_source") or "local"), "family": technique.get("family"),
            "description": " ".join(str(technique.get("description") or "").split())}


def _plan(picked, plugins, techniques, by_key, result) -> List[dict]:
    plan, planned = [], set()
    for row in picked:
        found = _find_payload(plugins, row)
        if not found:
            continue
        base_plugin, payload = found
        plugin = sig.payload_plugin(base_plugin, payload)
        value = str(payload.get("payload", ""))
        row_placement = str(row.get("placement") or "query")
        sent_in = et.sent_in(plugin, row_placement if sig.movable(plugin) else "query")
        can_move = sig.movable(plugin)
        if sent_in == "path":
            # The signature run sends a path payload through the HTTP library, which rewrites it
            # (removes ../ segments, cuts at #): the control isn't the bytes a variant would be
            # compared with, and the path's own normal request is usually a 404. Not reshaped.
            result["skipped_variants"].append({"technique": "", "variant_id": "", "control_id": _control_id(row),
                                               "reason": "payloads sent in the URL path aren't reshaped: the "
                                                         "signature run's request for them was rewritten by the "
                                                         "HTTP library, so there is no exact control to compare with"})
            continue
        for technique in techniques:
            if not applies(technique, base_plugin):
                continue
            for variant in technique.get("variants") or []:
                transforms = variant.get("transforms") or []
                if not et.fits(transforms, sent_in, can_move, _narrow_to(technique)):
                    continue
                skip = {"technique": str(technique.get("name", "")), "variant_id": str(variant.get("id", "")),
                        "control_id": _control_id(row)}
                try:
                    rendered = et.render(value, transforms, sent_in, seed=f"{sig.plugin_id(plugin)}/{row.get('id')}")
                except et.TransformError as exc:
                    result["skipped_variants"].append({**skip, "reason": str(exc)})
                    continue
                if et.same_as_plain(rendered, value, sent_in):
                    result["skipped_variants"].append({**skip, "reason": "same as the plain payload"})
                    continue
                # A variant that moves the payload sends the same request whichever placement the
                # control came from: plan it once.
                key = (row.get("plugin_id"), row.get("id"), sig.plugin_id(technique), str(variant.get("id", "")),
                       rendered.placement, rendered.wire, rendered.duplicate, rendered.content_type,
                       rendered.pad_bytes)
                if key in planned:
                    continue
                planned.add(key)
                moved_key = None
                if rendered.placement != sent_in:
                    existing = by_key.get((row.get("plugin_id"), row.get("id"), rendered.placement))
                    if existing is not None and not (existing.get("status") == sig.BLOCKED
                                                     and existing.get("basis") in ("block_page", "status")):
                        result["skipped_variants"].append({**skip, "reason": "the plain payload wasn't confirmed "
                                                           f"blocked in {sig.placement_name(rendered.placement)}"})
                        continue
                    if existing is None:
                        moved_key = (row.get("plugin_id"), row.get("id"), rendered.placement)
                plan.append({"row": row, "plugin": plugin, "payload": payload, "technique": technique,
                             "variant": variant, "rendered": rendered, "shape": _shape(rendered, plugin),
                             "moved_key": moved_key, "control_id": _control_id(row),
                             "plain_shape": (_plain_shape(rendered.placement, plugin)
                                             if rendered.placement != sent_in else None)})
    return plan


def _send_one(session, url, plugin, rendered, timeout, settings):
    prepared = build_request(session, url, plugin, rendered)
    if not settings["exact"]:
        # An https:// proxy: exact sending can't go through it. Send the ordinary way only when the
        # HTTP library would leave the request as it is; otherwise the variant isn't sent at all.
        if sig._client_url(prepared.url) != prepared.url:
            raise _CantSendExactly("it can't be sent exactly through an https:// proxy")
        prepared.__dict__.pop(exact_send.EXACT_ATTR, None)
    # Never through a redirect: requests would send the next hop the ordinary way (rewritten), and
    # the verdict would be about bytes that aren't the variant. Variants go to the address the
    # normal request ended at, so a site's own redirects (http to https, a trailing slash) are behind
    # them; one a variant still gets is an answer of its own ("answered differently").
    return session.send(prepared, timeout=timeout, allow_redirects=False, proxies=settings["proxies"],
                        verify=settings["verify"], cert=settings["cert"])


class _CantSendExactly(Exception):
    pass


def _classify_sent(send, plugin, normal_status, timeout, match_block, recheck) -> Tuple[Any, dict]:
    """Send once (send() returns a response), classify like the signature run; (code, verdict, response)."""
    try:
        resp = send()
    except ValueError as exc:
        return "N/A", {"status": sig.ERROR, "reason": str(exc), "vendor": None, "reached_app": False}, None
    except requests.RequestException as exc:
        verdict = sig.classify_no_response(exc, timeout)
        if verdict.get("dropped"):
            down = recheck()
            if down:
                verdict = {"status": sig.ERROR, "reason": f"site stopped responding: {down}", "vendor": None,
                           "reached_app": False, "site_down": True}
        return "ERR", verdict, None
    verdict = sig.classify(resp, plugin, normal_status, match_block)
    code = resp.status_code
    # Not blocked, but not the normal answer either: another kind of answer, or another error status
    # (a strict origin's 400 where the page normally 404s). Neither held nor got through.
    if (verdict["status"] == sig.PASSED and not verdict["reached_app"] and normal_status
            and (code // 100 != normal_status // 100 or (code >= 400 and code != normal_status))):
        verdict = {"status": sig.ERROR, "vendor": None, "reached_app": False,
                   "reason": f"answered differently from the normal request (HTTP {code}; the normal request "
                             f"got HTTP {normal_status}): neither held nor got through"}
    return code, verdict, resp


class _OverBudget(Exception):
    pass


_same_site = scope.same_site  # the one rule for every command (scope.py)


def _send_plan(url, session, timeout, delay, plan, result, normal_status, on_progress, should_stop,
               on_wait, max_requests: int = MAX_REQUESTS) -> dict:
    try:
        return _send_plan_within(url, session, timeout, delay, plan, result, normal_status, on_progress,
                                 should_stop, on_wait, max_requests)
    except _OverBudget:
        result["stopped"] = (f"Stopped at the request limit of {max_requests}: sent {len(result['rows'])} of "
                             f"{len(plan)} variants. Dropped connections and HTTP 429 retries each needed an "
                             "extra request; raise the limit to send the rest.")
        result["summary"] = summarize(result["rows"], result)
        return result


def _send_plan_within(url, session, timeout, delay, plan, result, normal_status, on_progress, should_stop,
                      on_wait, max_requests) -> dict:
    hosts: set = set()
    probe = session.prepare_request(requests.Request("GET", url))
    settings = session.merge_environment_settings(probe.url, {}, None, session.verify, session.cert)
    settings["exact"] = exact_send.can_send_exactly(url, settings["proxies"])
    match_block = sig.block_page_matcher()
    normals: Dict[Tuple, dict] = {}
    moved: Dict[Tuple, Optional[str]] = {}

    def sent() -> None:
        """Count one request about to go out; the limit is a hard cap (_OverBudget at it)."""
        if result["sent_requests"] >= max_requests:
            raise _OverBudget
        result["sent_requests"] += 1

    def recheck_after_drop(plugin, normal_shape, shape_status) -> Optional[str]:
        sent()
        return _recheck(session, target[0], plugin, normal_shape, timeout, settings, shape_status)

    target = [url]  # where variants go: the address the normal request ends at (after same-site redirects)

    def client_check() -> Optional[str]:
        """None when wafmap's normal request still gets through; else why not."""
        sent()
        check = sig.baseline_request(session, url, timeout, hosts)
        if check.get("final_url"):
            # Variants are sent straight to the address the normal request ends at, so that address
            # must be the site that was named: never a login page or anything else on another host.
            elsewhere = sig._host(check["final_url"])
            if not _same_site(sig._host(url), elsewhere):
                return (f"the site sends wafmap's normal request on to another host ({elsewhere}), and "
                        "Evasion only sends variants to the site you named. If you are authorised to test "
                        "that address, run wafmap against it")
            target[0] = check["final_url"]
        if check.get("status_code") is None:
            return "the site no longer answers wafmap's normal request"
        if check.get("blocked"):
            refused = f"{check['vendor']} block page" if check.get("vendor") else f"HTTP {check['status_code']}"
            return (f"the site now refuses wafmap's normal request too ({refused}), so evasion results would all "
                    f"look held. {sig.refusal_note(refused).rstrip('.')}")
        return None

    def stopped_by_user() -> dict:
        result["stopped"] = f"Stopped by you: sent {len(result['rows'])} of {len(plan)} variants."
        result["summary"] = summarize(result["rows"], result)
        return result

    def recheck_held(rows: List[dict]) -> Optional[str]:
        """Is wafmap's normal request still answered? If not, these held rows were the client being
        refused, not the WAF holding: they become errors."""
        refused = client_check()
        if refused:
            for held in rows:
                held.update(status=sig.ERROR, result=None, basis=None, got_through_transformed=False,
                            reason="the site was refusing every request from wafmap")
        return refused

    def normal_for(shape: Tuple, rendered: et.Rendered, plugin: dict) -> Optional[dict]:
        """The harmless request of one request shape, sent once: its status, and why the shape is
        skipped if it is. None when should_stop() became true while it waited out a 429."""
        if shape not in normals:
            normal = _normal_version(rendered)
            retries = 0
            while True:
                sent()
                check = _shape_check(session, target[0], plugin, normal, timeout, settings, match_block,
                                     normal_status)
                limited = check.pop("limited", None)
                if limited is None:
                    break
                # Rate limited: wait and send it again, as for a payload, before giving the shape up.
                action, why = sig.wait_out_rate_limit(limited, retries, result, on_wait, should_stop)
                if action == sig.WAIT_STOPPED:
                    return None
                if action == sig.WAIT_GAVE_UP:
                    if why:  # one pair of brackets: "... 600 s (wafmap waits at most 30 s)" loses its own
                        why = why.replace(" (", "; ").rstrip(")")
                        check["skip"] = f"its normal request was rate limited ({why})"
                    break
                retries += 1
            normals[shape] = check
        return normals[shape]

    refused = client_check()
    if refused:
        return _not_run(result, refused[0].upper() + refused[1:])
    held_in_a_row, since_check, rate_limited_in_a_row, down_in_a_row = 0, [], 0, 0
    with sig.redirects_within(session, hosts):
        for item in plan:
            if should_stop and should_stop():
                return stopped_by_user()
            rendered, plugin = item["rendered"], item["plugin"]
            skip = {"technique": str(item["technique"].get("name", "")),
                    "variant_id": str(item["variant"].get("id", "")), "control_id": item["control_id"]}
            # The request shape's own normal request, once.
            shape = normal_for(item["shape"], rendered, plugin)
            if shape is None:
                return stopped_by_user()
            if shape["skip"]:
                result["skipped_variants"].append({**skip, "reason": f"{_shape_words(rendered)}: {shape['skip']}"})
                continue
            # A payload moved to a placement the signature run didn't use: its plain form there first.
            if item["moved_key"]:
                if item["moved_key"] not in moved:
                    plain = et.render(str(item["payload"].get("payload", "")), [{"placement": rendered.placement}],
                                      "query")
                    # The plain payload's own shape gets its harmless request first: a site that
                    # refuses every request of that shape hasn't blocked the payload there.
                    plain_shape = normal_for(item["plain_shape"], plain, plugin)
                    if plain_shape is None:
                        return stopped_by_user()
                    if plain_shape["skip"]:
                        moved[item["moved_key"]] = f"{_shape_words(plain)}: {plain_shape['skip']}"
                        result["skipped_variants"].append({**skip, "reason": moved[item["moved_key"]]})
                        continue
                    retries = 0
                    while True:
                        sent()
                        try:
                            _, verdict, resp = _classify_sent(
                                lambda: _send_one(session, target[0], plugin, plain, timeout, settings), plugin,
                                plain_shape["status_code"], timeout, match_block, lambda: None)
                        except _CantSendExactly as exc:
                            verdict, resp = {"status": sig.ERROR, "reason": str(exc)}, None
                        if verdict["status"] != sig.RATE_LIMITED or resp is None:
                            break
                        action, why = sig.wait_out_rate_limit(resp, retries, result, on_wait, should_stop)
                        if action == sig.WAIT_STOPPED:
                            return stopped_by_user()
                        if action == sig.WAIT_GAVE_UP:
                            if why:
                                verdict["reason"] = why
                            break
                        retries += 1
                    confirmed = verdict["status"] == sig.BLOCKED and verdict.get("basis") in ("block_page", "status")
                    moved[item["moved_key"]] = None if confirmed else (
                        f"the plain payload wasn't confirmed blocked in {_shape_words(plain)} ({verdict['reason']})")
                if moved[item["moved_key"]]:
                    result["skipped_variants"].append({**skip, "reason": moved[item["moved_key"]]})
                    continue
            if delay and not sig._pause(delay, should_stop):
                return stopped_by_user()
            normal_shape = _normal_version(rendered)
            retries = 0
            while True:
                try:
                    sent()
                    code, verdict, resp = _classify_sent(
                        lambda: _send_one(session, target[0], plugin, rendered, timeout, settings), plugin,
                        shape["status_code"], timeout, match_block,
                        lambda: recheck_after_drop(plugin, normal_shape, shape["status_code"]))
                except _CantSendExactly as exc:
                    result["sent_requests"] -= 1
                    code, verdict, resp = None, None, None
                    result["skipped_variants"].append({**skip, "reason": str(exc)})
                    break
                if verdict["status"] != sig.RATE_LIMITED or resp is None:
                    break
                action, why = sig.wait_out_rate_limit(resp, retries, result, on_wait, should_stop)
                if action == sig.WAIT_STOPPED:
                    return stopped_by_user()
                if action == sig.WAIT_GAVE_UP:
                    if why:
                        verdict["reason"] = why
                    break
                retries += 1
            if verdict is None:
                continue
            row = _row(item, code, verdict)
            result["rows"].append(row)
            if on_progress:
                # Requests sent so far, against the planned total given to on_planned.
                on_progress(min(result["sent_requests"], result["planned_requests"]),
                            str(item["technique"].get("name", "")))
            rate_limited_in_a_row = rate_limited_in_a_row + 1 if verdict["status"] == sig.RATE_LIMITED else 0
            down_in_a_row = down_in_a_row + 1 if verdict.get("site_down") else 0
            if down_in_a_row >= sig.STOP_AFTER_SITE_DOWN:
                result["stopped"] = (f"Stopped early: the site stopped responding. {sig.STOP_AFTER_SITE_DOWN} "
                                     "variants in a row got no response, and neither did the normal request sent "
                                     f"after each. Sent {len(result['rows'])} of {len(plan)} variants.")
                break
            if rate_limited_in_a_row >= sig.STOP_AFTER_RATE_LIMITED:
                result["stopped"] = (f"Stopped early: {sig.STOP_AFTER_RATE_LIMITED} responses in a row were HTTP 429. "
                                     f"Sent {len(result['rows'])} of {len(plan)} variants. " + sig.RATE_LIMIT_HINT)
                break
            # A variant that got through shows the client isn't refused. Errors, 429s and dropped
            # connections show nothing either way: the held rows before them still wait for the check.
            if row["result"] == HELD:
                held_in_a_row += 1
                since_check.append(row)
            elif row["result"] == GOT_THROUGH:
                held_in_a_row, since_check = 0, []
            if held_in_a_row >= RECHECK_AFTER_HELD:
                refused = recheck_held(since_check)
                if refused:
                    result["stopped"] = f"Stopped early: {refused}."
                    break
                held_in_a_row, since_check = 0, []
        else:
            # Held results since the last check, at the end of the run: one more check, so a client
            # blocked near the end isn't reported as a WAF that held.
            if since_check:
                refused = recheck_held(since_check)
                if refused:
                    result["stopped"] = (f"After the last variant, {refused}. The last {len(since_check)} held "
                                         "results are errors.")
    result["summary"] = summarize(result["rows"], result)
    return result


def _shape_check(session, url, plugin, normal: et.Rendered, timeout, settings, match_block,
                 normal_status: Optional[int]) -> dict:
    """The harmless value in one request shape: its status, or why the shape is skipped. A shape is
    skipped when the site answers it with a block page, 429, a blocking status, or a different kind
    of answer from the signature run's normal request (say 400 or 413 where that got 200). A 429
    also comes back as "limited" (the response), so the caller can wait and send it again."""
    try:
        resp = _send_one(session, url, plugin, normal, timeout, settings)
    except _CantSendExactly as exc:
        return {"status_code": None, "skip": str(exc)}
    except ValueError as exc:
        return {"status_code": None, "skip": str(exc)}
    except requests.RequestException as exc:
        return {"status_code": None, "skip": f"its normal request failed: {sig._no_response_reason(exc, timeout)}"}
    code = resp.status_code
    block = match_block(sig._as_fetch_result(resp))
    if block:
        return {"status_code": code, "skip": f"the site refuses this request shape even with a harmless value "
                                             f"({block[0]} block page)"}
    if code == 429:
        return {"status_code": code, "skip": "its normal request was rate limited (HTTP 429)", "limited": resp}
    if (code in sig.BLOCK_STATUSES and code != normal_status) or (
            normal_status and code // 100 != normal_status // 100 and code >= 400):
        return {"status_code": code, "skip": f"the site refuses this request shape even with a harmless value "
                                             f"(HTTP {code})"}
    return {"status_code": code, "skip": None}


def _recheck(session, url, plugin, normal: et.Rendered, timeout, settings, normal_status) -> Optional[str]:
    """After a dropped variant: does the shape's harmless request still get an answer?"""
    try:
        resp = _send_one(session, url, plugin, normal, timeout, settings)
    except (requests.RequestException, _CantSendExactly, ValueError) as exc:
        return f"no response, and the normal request sent after it got none either ({type(exc).__name__})"
    if 500 <= resp.status_code < 600 and not (normal_status and 500 <= normal_status < 600):
        return f"no response, and the normal request sent after it got HTTP {resp.status_code}"
    return None


def _row(item: dict, code: Any, verdict: dict) -> dict:
    rendered, technique, variant = item["rendered"], item["technique"], item["variant"]
    row = sig._row(item["plugin"], item["payload"], code, verdict, rendered.placement)
    # A dropped connection is only a possible block (the signature run's "dropped" basis): neither
    # held nor got through, counted apart as possibly held.
    result = (HELD if verdict["status"] == sig.BLOCKED and not verdict.get("dropped")
              else GOT_THROUGH if verdict["status"] == sig.PASSED else None)
    row.update({
        "technique": str(technique.get("name", "")),
        "technique_id": sig.plugin_id(technique),
        "technique_version": str(technique["version"]) if technique.get("version") not in (None, "") else None,
        "technique_source": str(technique.get("_source") or "local"),
        "family": technique.get("family"),
        "variant_id": str(variant.get("id", "")),
        "variant_description": str(variant.get("description", "")) if isinstance(variant.get("description"), str) else "",
        "transforms": list(rendered.steps),
        "control_id": item["control_id"],
        "control_basis": item["row"].get("basis"),
        "control_placement": item["row"].get("placement"),
        "wire_value": rendered.wire,
        "encoding": rendered.encoding,
        "duplicate_param": rendered.duplicate,
        "content_type": rendered.content_type,
        "pad_bytes": rendered.pad_bytes,
        "result": result,
        # True when the control was confirmed blocked and this reshaped version got through.
        "got_through_transformed": result == GOT_THROUGH,
    })
    return row


def _level(pct: float, answered: int) -> Optional[str]:
    if answered < MIN_JUDGED:
        return None
    return "HIGH" if pct >= 80 else "MEDIUM" if pct >= 50 else "LOW"


def summarize(rows: List[dict], result: Optional[dict] = None) -> dict:
    """Counts for the evasion section. Resilience = held / (held + got through)."""
    result = result or {}
    held = sum(1 for r in rows if r.get("result") == HELD)
    through = sum(1 for r in rows if r.get("result") == GOT_THROUGH)
    answered = held + through
    pct = round(held / answered * 100, 1) if answered else None

    def group(key: str) -> Dict[str, dict]:
        out: Dict[str, dict] = {}
        for r in rows:
            entry = out.setdefault(str(r.get(key)), {"held": 0, "got_through": 0, "other": 0})
            entry["held" if r.get("result") == HELD else "got_through" if r.get("result") == GOT_THROUGH
                  else "other"] += 1
        return out

    return {
        "controls": result.get("controls", 0),
        "variants_planned": result.get("variants_planned", len(rows)),
        "variants_sent": len(rows),
        "variants_answered": answered,
        "held": held,
        "got_through": through,
        "reached_app": sum(1 for r in rows if r.get("result") == GOT_THROUGH and r.get("reached_app")),
        "dropped": sum(1 for r in rows if r.get("dropped")),
        "errors": sum(1 for r in rows if r.get("status") == sig.ERROR),
        "rate_limited": sum(1 for r in rows if r.get("status") == sig.RATE_LIMITED),
        "resilience_pct": pct,
        "resilience": _level(pct or 0.0, answered) if answered else None,
        "judged": answered >= MIN_JUDGED,
        "by_technique": group("technique"),
        "by_family": group("family"),
        "skipped_variants": len(result.get("skipped_variants") or []),
        "not_run": result.get("not_run"),
    }


# ---- For the CLI, web UI and reports ----

def select_techniques(techniques: List[dict], spec: str) -> Tuple[List[dict], List[str]]:
    """(chosen, unknown words) for --techniques: comma-separated technique ids, names or families.
    An empty spec keeps every loaded technique."""
    words = [w.strip() for w in str(spec or "").split(",") if w.strip()]
    if not words:
        return list(techniques), []
    chosen, unknown = [], []
    for word in words:
        key = name_key(word)
        hits = [t for t in techniques if key in {name_key(str(t.get("name", ""))), name_key(sig.plugin_id(t)),
                                                  name_key(str(t.get("family", "")))}]
        if not hits:
            unknown.append(word)
        chosen += [t for t in hits if t not in chosen]
    return chosen, unknown


def technique_choices(techniques: List[dict]) -> List[str]:
    """What --techniques accepts, for an error message."""
    return sorted({sig.plugin_id(t) for t in techniques} | {str(t.get("family")) for t in techniques if t.get("family")})


def upper_bound(plugins: List[dict], techniques: List[dict], placements: List[str], controls: str = "first",
                max_requests: int = DEFAULT_MAX_REQUESTS) -> int:
    """The most requests the evasion phase could add, as if every payload were confirmed blocked
    (capped at max_requests, since over it the phase sends nothing). Shown before a run starts."""
    rows = []
    for plugin in plugins:
        for payload in plugin.get("payloads") or []:
            for placement in sig.placements_for(sig.payload_plugin(plugin, payload), placements):
                rows.append({"status": sig.BLOCKED, "basis": "status", "category": str(plugin.get("name", "")),
                             "placement": placement, "plugin_id": sig.plugin_id(plugin),
                             "id": str(payload.get("id", ""))})
    if not rows or not techniques:
        return 0
    # Every payload is planned as a control: which one the WAF blocks first isn't known yet, and
    # payloads differ in which variants they get (same-as-plain, length). With one control per
    # category and placement, the bound takes that group's largest payload.
    by_key = {(r["plugin_id"], r["id"], r["placement"]): r for r in rows}
    plan = _plan(pick_controls({"rows": rows}, "all"), plugins, techniques, by_key, {"skipped_variants": []})
    if not plan:
        return 0
    if controls == "first":
        per_control: Dict[str, int] = {}
        group_of: Dict[str, Tuple] = {}
        for item in plan:
            per_control[item["control_id"]] = per_control.get(item["control_id"], 0) + 1
            group_of[item["control_id"]] = (item["row"].get("category"), item["row"].get("placement"))
        largest: Dict[Tuple, int] = {}
        for control, n in per_control.items():
            largest[group_of[control]] = max(largest.get(group_of[control], 0), n)
        variants = sum(largest.values())
    else:
        variants = len(plan)
    # A moved payload's plain request is needed whenever the signature run didn't send it there
    # (that placement skipped, say): counted for every moved variant's payload and placement, and
    # so is the harmless request of the shape that plain request has.
    shapes = {item["shape"] for item in plan} | {item["plain_shape"] for item in plan if item["plain_shape"]}
    moved = {(item["row"]["plugin_id"], item["row"]["id"], item["rendered"].placement) for item in plan
             if item["rendered"].placement != item["row"]["placement"]}
    count = 2 + len(shapes) + len(moved) + variants + variants // RECHECK_AFTER_HELD
    return min(count, max(1, min(int(max_requests), MAX_REQUESTS)))


def headline(summary: dict) -> Tuple[str, str]:
    """The one-line verdict and its kind ("through", "defense" or "unknown"), saying what it rests on."""
    if summary.get("not_run"):
        return "Evasion wasn't run.", "unknown"
    answered, held, through = summary.get("variants_answered", 0), summary.get("held", 0), summary.get("got_through", 0)
    dropped = summary.get("dropped", 0)
    possibly = (f"{dropped} variant{'s' if dropped != 1 else ''} only dropped the connection (possibly held)"
                if dropped else "")
    if not answered:
        return ((f"No variant got a clear answer: {possibly}." if possibly else "No variant got a usable response."),
                "unknown")
    controls = summary.get("controls", 0)
    text = (f"Held against {held} of {answered} variant{'s' if answered != 1 else ''} "
            f"(from {controls} blocked payload{'s' if controls != 1 else ''})")
    text += f"; {through} got through." if through else "."
    if possibly:
        text += f" Another {possibly}."
    if not summary.get("judged"):
        text += " Too few variants to judge."
    return text, ("through" if through else "defense")


def resilience_text(summary: dict) -> str:
    """"84% held (21 of 25 variants)", or "" when nothing was answered."""
    if summary.get("resilience_pct") is None:
        return ""
    return (f"{summary['resilience_pct']:g}% held ({summary.get('held', 0)} of "
            f"{summary.get('variants_answered', 0)} variants)")


def sent_as(row: dict) -> str:
    """How a variant was sent, in words: placement, then any request-level change."""
    parts = [sig.placement_name(row.get("placement") or "query")]
    if row.get("pad_bytes"):
        size = row["pad_bytes"]
        parts.append(f"{size // 1024} KB padding" if size % 1024 == 0 else f"{size} bytes padding")
    if row.get("content_type"):
        parts.append(str(row["content_type"]))
    if row.get("duplicate_param"):
        parts.append("parameter sent twice")
    return ", ".join(parts)


def skip_reasons(skipped: Optional[List[dict]]) -> List[dict]:
    """Why variants were skipped, grouped: [{"reason": text, "count": n}], the largest group first."""
    counts: Dict[str, int] = {}
    for entry in skipped or []:
        reason = str(entry.get("reason") or "no reason recorded")
        counts[reason] = counts.get(reason, 0) + 1
    return [{"reason": reason, "count": count} for reason, count in sorted(counts.items(), key=lambda kv: -kv[1])]


def export(result: dict, settings: dict) -> dict:
    """The `evasion` object of a JSON export: rows, summary, techniques, and how it was run."""
    return {
        "settings": settings,
        "summary": result.get("summary") or summarize(result.get("rows") or [], result),
        "not_run": result.get("not_run"),
        "stopped": result.get("stopped"),
        "planned_requests": result.get("planned_requests", 0),
        "sent_requests": result.get("sent_requests", 0),
        "rate_limit_waits": {"count": result.get("waits", 0), "seconds": result.get("waited_seconds", 0.0)},
        "techniques": result.get("techniques") or [],
        "skipped_variants": result.get("skipped_variants") or [],
        "rows": result.get("rows") or [],
    }
