# wafmap/request_options.py
"""Extra headers, cookies and a proxy for every request a command sends.

Header and cookie values often carry secrets (session cookies, bearer tokens), so only their names
and the proxy's address (without any user name or password) are ever shown or saved. They are only
sent to the site that was named, on its own port: its host, or the same name with or without "www."
(the one other host wafmap tests as the same site, see scope.py). A redirect or request anywhere
else goes without them.

A site can send a secret back: a sliding session re-sets its cookie on every response, a debug page
echoes the request. Private (below) takes those values, and a user name and password written into
the target URL, out of a result before it is printed or saved, also when the site sends them back
in another form (percent-encoded or decoded, HTML- or JSON-escaped, base64, another letter case)."""
import base64
import dataclasses
import html
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Union
from urllib.parse import quote, quote_plus, unquote, urlsplit, urlunsplit

from requests.utils import requote_uri

from . import scope

MAX_HEADERS = 30
MAX_NAME = 100
MAX_VALUE = 8000

_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")       # RFC 9110 field name
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")             # anything but tab
# Set by the HTTP client from the request itself; overriding them breaks or smuggles requests.
_REFUSED = {"connection", "content-length", "keep-alive", "proxy-connection", "te", "trailer",
            "transfer-encoding", "upgrade"}
# Extra headers whose value is taken to be a credential, by name.
_CREDENTIAL_HEADER = re.compile(r"auth|token|key|secret|session|password|credential", re.IGNORECASE)
# A value shorter than this is only hidden where it is certain to be the secret (its own Set-Cookie):
# hiding "1" or "en" everywhere would shred a page's text.
PRIVATE_MIN_CHARS = 8
NOT_SHOWN = "(not shown)"


class RequestOptionError(ValueError):
    """An extra header, cookie or proxy that can't be used; the message says why."""


@dataclass
class RequestOptions:
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    proxy: Optional[str] = None

    def apply(self, session, url: str) -> None:
        """Send the headers and cookies with the session's requests to URL's site, through the proxy."""
        if self.headers or self.cookies:
            _only_to_target(session, url, self.headers, self.cookies)
        if self.proxy:
            session.proxies.update({"http": self.proxy, "https": self.proxy})
            # requests lets HTTP(S)_PROXY in the environment override a session's proxies, so stop it
            # reading the environment, but keep a CA bundle given there (how an intercepting proxy's
            # certificate is trusted).
            session.trust_env = False
            bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")
            if bundle and session.verify is True:
                session.verify = bundle

    def describe(self) -> Dict[str, Union[List[str], str]]:
        """What a report may show: header and cookie names and the proxy's address, never values or passwords."""
        shown: Dict[str, Union[List[str], str]] = {}
        if self.headers:
            shown["extra_headers"] = list(self.headers)
        if self.cookies:
            shown["cookies"] = list(self.cookies)
        if self.proxy:
            shown["proxy"] = proxy_address(self.proxy)
        return shown

    def private(self, url: str = "") -> "Private":
        """The values of this run that must not be shown or saved, for the target URL."""
        return Private(self, url)


def _base64_forms(text: str) -> Set[str]:
    """The text as base64, the ways it is commonly written."""
    forms: Set[str] = set()
    for encoding in ("utf-8", "latin-1"):  # header lines travel as Latin-1
        try:
            raw = text.encode(encoding)
        except UnicodeEncodeError:
            continue
        for encoded in (base64.b64encode(raw), base64.urlsafe_b64encode(raw)):
            forms |= {encoded.decode("ascii"), encoded.decode("ascii").rstrip("=")}
    return forms


def _echoed_forms(value: str) -> Set[str]:
    """A secret as it was given and as a site may send it back: percent-encoded or decoded, HTML- or
    JSON-escaped, or as base64. Letter case is ignored when these are looked for (Private._text)."""
    forms: Set[str] = set()
    for text in {value, unquote(value)}:
        encoded = {quote(text, safe=""), quote(text), quote_plus(text)}
        forms |= {text, html.escape(text), html.escape(text, quote=False),
                  json.dumps(text)[1:-1], json.dumps(text, ensure_ascii=False)[1:-1]}
        forms |= encoded | _base64_forms(text)
    return forms


# "user:password@" at the start of an address: everything up to the last "@" before the path. The
# scheme may be missing or there twice (http://http://user:password@host/, or the ftp:// of an
# address wafmap put https:// in front of): the credentials are then still where the eye finds them,
# though a URL parser reads "http:" or "ftp:" as the host.
_USERINFO = re.compile(r"^((?:[A-Za-z][A-Za-z0-9+.-]*://)*)([^/?#]*)@")
# In an address that can't be read at all: everything up to its last "@".
_ANY_USERINFO = re.compile(r"^((?:[A-Za-z][A-Za-z0-9+.-]*://)*)(.*)@", re.DOTALL)


def without_userinfo(url: str) -> str:
    """The URL without a user name and password written into it (http://user:password@host/, or the
    same typed without its scheme, with spaces around it or inside the password)."""
    return _USERINFO.sub(r"\1", (url or "").strip())


def shown_address(url: str) -> str:
    """The URL as a message or a log line may repeat it: without_userinfo(), or nothing at all when
    an "@" is still in it. A password with a "/" in it (http://user:pass/word@host/) is not where a
    URL keeps its credentials, so it can't be told from a path: the caller then names no address."""
    shown = without_userinfo(url)
    return "" if "@" in shown else shown


class Private:
    """
    What a run must not print or save: the cookie values given, the values of extra headers that
    carry a credential (by name: Authorization, X-Api-Key, ...), and a user name and password
    written into the target URL (http://user:password@host/).

    clean() returns a copy of a result (text, dict, list, dataclass) without them. A value of
    PRIVATE_MIN_CHARS or more is replaced wherever it appears, as it was given and in the forms a
    site may send it back in (_echoed_forms), whatever the letter case; a shorter cookie value only
    in a Set-Cookie header that sets that cookie. The URL's "user:password@" is removed, as for a
    proxy; so is a user name of PRIVATE_MIN_CHARS or more given without a password ("token@"), which
    is then the credential and is replaced like a password. The Basic credentials the HTTP client
    makes of them are replaced too.
    """

    def __init__(self, options: "RequestOptions", url: str = ""):
        values = list(options.cookies.values())
        for name, value in options.headers.items():
            if _CREDENTIAL_HEADER.search(name):
                values += [value, value.rpartition(" ")[2]]  # "Bearer TOKEN": the token alone too
        self._userinfo: List[str] = []
        url = (url or "").strip()
        # Found in the text, the way without_userinfo() removes them, not by a URL parser: for an
        # address a parser reads, that is the same "user:password"; for one with its scheme twice,
        # the parser finds none.
        try:
            urlsplit(url).port  # not a number: "user:pass/word@host", read as a host and a port
            pattern = _USERINFO
        except ValueError:
            # An address that can't be read is still repeated in the run's error: whatever stands
            # before its last "@" is taken for "user:password", also when a shorter "user@" would
            # fit (http://user@corp:pass/word@host/).
            pattern = _ANY_USERINFO
        found = pattern.match(url)
        raw = found.group(2) if found else ""
        username, _, password = raw.partition(":")
        forms: Set[str] = set()
        # With no password a long user name is the credential (http://TOKEN@host/, http://KEY:@host/);
        # a short one ("admin@") is only a name and stays.
        credential = password or (username if len(username or "") >= PRIVATE_MIN_CHARS else None)
        if credential:
            # As typed, and as the HTTP client rewrites it (it re-quotes the URL it reports back).
            self._userinfo = sorted({raw + "@", requote_uri(raw) + "@"}, key=len, reverse=True)
            values.append(credential)
            # What the HTTP client sends for them: "Authorization: Basic base64(user:password)".
            forms |= _base64_forms(f"{unquote(username or '')}:{unquote(password or '')}")
        for value in values:
            if len(value) >= PRIVATE_MIN_CHARS:
                forms |= _echoed_forms(value)
        # Longest first, so a form that contains another is replaced whole.
        self._values = [(form, re.compile(re.escape(form), re.IGNORECASE))
                        for form in sorted({f.lower() for f in forms if len(f) >= PRIVATE_MIN_CHARS},
                                           key=lambda f: (-len(f), f))]
        self._set_cookie = [re.compile(rf"(^|[\s,;])({re.escape(name)})=[^;,\s]*") for name in options.cookies]

    def __bool__(self) -> bool:
        return bool(self._values or self._set_cookie or self._userinfo)

    def clean(self, data: Any) -> Any:
        return self._clean(data) if self else data

    def _text(self, text: str) -> str:
        for userinfo in self._userinfo:
            text = text.replace(userinfo, "")
        if self._values:
            lowered = text.lower()
            for form, pattern in self._values:
                if form in lowered:
                    text = pattern.sub(lambda match: NOT_SHOWN, text)
                    lowered = text.lower()
        return text

    def _cookie_header(self, value: Any) -> Any:
        if isinstance(value, str):
            for pattern in self._set_cookie:
                value = pattern.sub(rf"\1\2={NOT_SHOWN}", value)
            return self._text(value)
        return self._clean(value)

    def _clean(self, data: Any) -> Any:
        if isinstance(data, str):
            return self._text(data)
        if isinstance(data, Mapping):
            cleaned = {key: (self._cookie_header(value) if isinstance(key, str) and key.lower() == "set-cookie"
                             else self._clean(value)) for key, value in data.items()}
            try:
                return type(data)(cleaned)  # keeps a case-insensitive header mapping what it is
            except Exception:
                return cleaned
        if isinstance(data, tuple) and hasattr(data, "_fields"):
            return type(data)(*(self._clean(item) for item in data))
        if isinstance(data, (list, tuple, set, frozenset)):
            return type(data)(self._clean(item) for item in data)
        if dataclasses.is_dataclass(data) and not isinstance(data, type):
            return dataclasses.replace(data, **{f.name: self._clean(getattr(data, f.name))
                                                for f in dataclasses.fields(data)})
        return data


def _on_host(url: str, hostname: str) -> str:
    """The URL's scheme and port, on another host name."""
    parts = urlsplit(url)
    netloc = f"[{hostname}]" if ":" in hostname else hostname
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))


def _only_to_target(session, target: str, headers: Dict[str, str], cookies: Dict[str, str]) -> None:
    """Add the headers and cookies to each request the session sends to the site that was named, on
    the target's port (or from http to https), and remove them from any other: checked on every send,
    so a redirect, or a later request to a final URL on another host, never carries them. The site is
    the target's host or the same name with or without "www." (scope.same_site), the one other host
    wafmap sends test traffic to; an internationalised name matches its ASCII form."""
    send = session.send
    names = list(headers)
    named = scope.host(target)

    def elsewhere(url: str) -> bool:
        try:
            there = urlsplit(url).hostname or ""
            if not scope.same_site(named, scope.host(url)):
                return True
            # requests' own rule for Authorization (scheme and port), asked as if the target were
            # written with the host name this request uses.
            return session.should_strip_auth(_on_host(target, there), url)
        except ValueError:
            return True

    def guarded_send(request, **kwargs):
        if elsewhere(request.url):
            for name in names:
                request.headers.pop(name, None)
        else:
            request.headers.update(headers)
            if cookies:
                # Cookies the site itself set (from the session's jar) stay, unless given here.
                # Only the space after each ";" is dropped: a value keeps its own whitespace, which
                # matters for payloads sent in a cookie ("' OR '1'='1' -- " ends in a space).
                jar = [p.lstrip() for p in request.headers.get("Cookie", "").split(";") if p.strip()]
                kept = [p for p in jar if p.split("=", 1)[0].strip() not in cookies]
                request.headers["Cookie"] = "; ".join([f"{k}={v}" for k, v in cookies.items()] + kept)
        return send(request, **kwargs)

    session.send = guarded_send


def _lines(headers: Union[None, str, Iterable[str]]) -> List[str]:
    if not headers:
        return []
    if isinstance(headers, str):
        return [line for line in headers.splitlines() if line.strip()]
    return [str(line) for line in headers if str(line).strip()]


def _sendable(text: str, what: str) -> None:
    """HTTP header lines are sent as Latin-1: refuse a character outside it here, with a reason,
    before the HTTP client fails on it mid-run."""
    for ch in text:
        if ord(ch) > 255:
            raise RequestOptionError(f'{what} has a character HTTP headers can\'t carry ("{ch}"). '
                                     "Encode the value the way the site expects it, for example percent-encoded.")


def check_user_agent(value: Optional[str]) -> None:
    """Refuse a User-Agent the HTTP client can't send, with a reason, before the run starts.

    `random` and an empty value are for the caller to handle; they pass here.
    """
    if not value:
        return
    if _CONTROL.search(value):
        raise RequestOptionError("The User-Agent has a control character or a line break.")
    _sendable(value, "The User-Agent")


def parse_headers(headers: Union[None, str, Iterable[str]], user_agent_hint: str = "") -> Dict[str, str]:
    """'Name: value' lines (or a list of them) as a dict, checked so nothing can be injected."""
    lines = _lines(headers)
    if len(lines) > MAX_HEADERS:
        raise RequestOptionError(f"At most {MAX_HEADERS} extra headers.")
    parsed: Dict[str, str] = {}
    for number, line in enumerate(lines, 1):
        # A line that is refused for its form is named by its number, never repeated: a line pasted
        # wrongly is often the credential itself ("Authorization Bearer TOKEN", or the token alone).
        if _CONTROL.search(line):
            raise RequestOptionError("Extra headers can't contain line breaks or control characters.")
        _sendable(line, "An extra header")
        name, colon, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not colon or not name:
            raise RequestOptionError(f'Write each extra header as "Name: value" (extra header {number} has no '
                                     + ("colon)." if not colon else "name before its colon)."))
        if not _TOKEN.match(name) or len(name) > MAX_NAME:
            raise RequestOptionError(f"The name of extra header {number} is not a valid header name: "
                                     "use letters, digits and hyphens, without spaces.")
        if len(value) > MAX_VALUE:
            raise RequestOptionError(f"The {name} header is longer than {MAX_VALUE} characters.")
        lowered = name.lower()
        if lowered in _REFUSED:
            raise RequestOptionError(f"wafmap sets {name} itself, so it can't be an extra header.")
        if lowered == "user-agent":
            raise RequestOptionError(user_agent_hint or "Set the User-Agent with its own option, not as an extra header.")
        if any(existing.lower() == lowered for existing in parsed):
            raise RequestOptionError(f"The {name} header is given twice.")
        parsed[name] = value
    return parsed


def parse_cookie(cookie: Optional[str]) -> Dict[str, str]:
    """Cookies written as in a Cookie header, 'session=abc; theme=dark', checked."""
    cookie = (cookie or "").strip()
    if not cookie:
        return {}
    if _CONTROL.search(cookie):
        raise RequestOptionError("Cookies can't contain line breaks or control characters.")
    _sendable(cookie, "A cookie")
    if len(cookie) > MAX_VALUE:
        raise RequestOptionError(f"The cookies are longer than {MAX_VALUE} characters.")
    parsed: Dict[str, str] = {}
    for pair in filter(None, (p.strip() for p in cookie.split(";"))):
        name, equals, value = pair.partition("=")
        name = name.strip()
        if not equals or not _TOKEN.match(name):
            raise RequestOptionError('Write cookies as "name=value", several separated by "; ".')
        if name in parsed:
            raise RequestOptionError(f"The {name} cookie is given twice.")
        parsed[name] = value.strip()
    return parsed


def parse_proxy(proxy: Optional[str]) -> Optional[str]:
    """An http:// or https:// proxy URL, checked."""
    proxy = (proxy or "").strip()
    if not proxy:
        return None
    if _CONTROL.search(proxy) or " " in proxy:
        raise RequestOptionError("The proxy address can't contain spaces or control characters.")
    if "://" not in proxy:
        proxy = "http://" + proxy
    try:
        parts = urlsplit(proxy)
    except ValueError:  # an address that can't be read, such as http://[::1
        raise RequestOptionError("The proxy address isn't valid. Give the proxy as http://HOST:PORT, "
                                 "for example http://127.0.0.1:8080.") from None
    if parts.scheme.startswith("socks"):
        raise RequestOptionError("SOCKS proxies aren't supported. Use an HTTP proxy, such as Burp or ZAP "
                                 "(http://127.0.0.1:8080).")
    try:
        port = parts.port
    except ValueError:
        raise RequestOptionError("The proxy's port must be a number from 1 to 65535.") from None
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.path not in ("", "/") \
            or parts.query or parts.fragment or port == 0:
        raise RequestOptionError("Give the proxy as http://HOST:PORT, for example http://127.0.0.1:8080.")
    return proxy


def proxy_address(proxy: str) -> str:
    """The proxy URL without any user name or password."""
    parts = urlsplit(proxy)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")


def build(headers: Union[None, str, Iterable[str]] = None, cookie: Optional[str] = None,
          proxy: Optional[str] = None, user_agent_hint: str = "") -> RequestOptions:
    """Check the extra headers, cookie and proxy together. Raises RequestOptionError."""
    parsed = parse_headers(headers, user_agent_hint)
    # A Cookie header (as copied from a browser or Burp) is the same as the cookie option.
    cookie_header = next((name for name in parsed if name.lower() == "cookie"), None)
    if cookie_header:
        if (cookie or "").strip():
            raise RequestOptionError("Give cookies once: either as a Cookie header or with the cookie option.")
        cookie = parsed.pop(cookie_header)
    return RequestOptions(headers=parsed, cookies=parse_cookie(cookie), proxy=parse_proxy(proxy))
