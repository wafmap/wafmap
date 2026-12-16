# wafmap/request_options.py
"""Extra headers, cookies and a proxy for every request a command sends.

Header and cookie values often carry secrets (session cookies, bearer tokens), so only their names
and the proxy's address (without any user name or password) are ever shown or saved. They are only
sent to the target's own host and port: a redirect or request anywhere else goes without them."""
import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Union
from urllib.parse import urlsplit

MAX_HEADERS = 30
MAX_NAME = 100
MAX_VALUE = 8000

_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")       # RFC 9110 field name
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")             # anything but tab
# Set by the HTTP client from the request itself; overriding them breaks or smuggles requests.
_REFUSED = {"connection", "content-length", "keep-alive", "proxy-connection", "te", "trailer",
            "transfer-encoding", "upgrade"}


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


def _only_to_target(session, target: str, headers: Dict[str, str], cookies: Dict[str, str]) -> None:
    """Add the headers and cookies to each request the session sends to the target's host and port (or
    from http to https on the same host), and remove them from any other: checked on every send, so a
    redirect, or a later request to a final URL on another host, never carries them."""
    send = session.send
    names = list(headers)

    def guarded_send(request, **kwargs):
        if session.should_strip_auth(target, request.url):  # requests' own rule for Authorization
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


def parse_headers(headers: Union[None, str, Iterable[str]], user_agent_hint: str = "") -> Dict[str, str]:
    """'Name: value' lines (or a list of them) as a dict, checked so nothing can be injected."""
    lines = _lines(headers)
    if len(lines) > MAX_HEADERS:
        raise RequestOptionError(f"At most {MAX_HEADERS} extra headers.")
    parsed: Dict[str, str] = {}
    for line in lines:
        if _CONTROL.search(line):
            raise RequestOptionError("Extra headers can't contain line breaks or control characters.")
        name, colon, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not colon or not name:
            raise RequestOptionError(f'Write each extra header as "Name: value" (got "{line.strip()[:60]}").')
        if not _TOKEN.match(name) or len(name) > MAX_NAME:
            raise RequestOptionError(f'"{name[:60]}" is not a valid header name.')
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
    parts = urlsplit(proxy)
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
