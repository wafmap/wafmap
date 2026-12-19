# wafmap/scope.py
"""
Which hosts a test may send to: the site that was named, and nothing else.

A site often answers its bare name with a redirect to the same name with "www.", or the other way
round. Those two count as the same site (same_site()). Any other host does not, even one of the
same organisation: a login service, a shop on another name, a country site. A person authorised to
test one address isn't thereby authorised to test where it redirects, so every command that sends
test traffic (signatures, its evasion phase, rate-limit, discover --probe) stops with the same
message instead (elsewhere_note()), and the person can run wafmap against the other address.

redirects_within() holds a session to a set of hosts while test requests are sent.

This module prints nothing and imports nothing from the rest of wafmap.
"""
from contextlib import contextmanager
from typing import Iterable, Optional, Set
from urllib.parse import urljoin, urlsplit

import idna
from urllib3.util import parse_url


def host(url: str) -> str:
    """The URL's host name, lowercased, or "" when it has none or can't be read. A name with
    non-ASCII letters is given in its ASCII form (xn--...), encoded the way the HTTP client does:
    that is the name it sends to and reports back, so the two compare equal."""
    try:
        name = (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""
    if name.isascii():
        return name
    try:
        return idna.encode(name, uts46=True).decode("ascii").lower()
    except UnicodeError:  # not a name the client can send either; idna's own error is a UnicodeError
        return name


def client_url(url: str) -> Optional[str]:
    """The URL as the HTTP client (urllib3) will send it, or None if it can't parse it."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return None
    try:
        return parse_url(url).url
    except ValueError:  # urllib3's LocationParseError is a ValueError
        return None


def client_host(url: str) -> str:
    """The host the HTTP client (urllib3) reads from the URL."""
    try:
        return (parse_url(url).host or "").lower().strip("[]")
    except ValueError:
        return ""


def hosts(urls: Iterable[str]) -> Set[str]:
    return {h for h in (host(u) for u in urls) if h}


def same_site(named: str, other: str) -> bool:
    """Is `other` the host that was named, or the same name with or without a leading "www."?"""
    def bare(name: str) -> str:
        name = (name or "").lower().rstrip(".")
        return name[4:] if name.startswith("www.") else name

    return bool(named) and bare(named) == bare(other)


def elsewhere(named_url: str, final_url: str) -> Optional[str]:
    """The host `final_url` is on when that isn't the site `named_url` names; None when it is."""
    other = host(final_url)
    if not other or same_site(host(named_url), other):
        return None
    return other


def elsewhere_note(other: str, what: str) -> str:
    """The one sentence every command gives when the site redirects to another host. `what` says
    what wasn't sent there: "payloads", "the test request", "the burst"."""
    return (f"The site redirects to another host ({other}), and wafmap only sends {what} to the site you "
            "named. If you are authorised to test that address, run wafmap against it.")


@contextmanager
def redirects_within(session, allowed: Set[str]):
    """
    While active, the session follows a redirect only to a host in `allowed`. A test request is
    never sent on to another site. A redirect elsewhere ends the chain there, and the 3xx response
    carries `wafmap_offsite` (the URL it pointed to).
    """
    original = getattr(session, "get_redirect_target", None)
    if original is None or not allowed:  # a test double, or nothing to compare with
        yield
        return

    def get_redirect_target(resp):
        location = original(resp)
        if not location:
            return location
        where = urljoin(resp.url, location)
        checked = client_url(where)
        # The host is read the way the HTTP client reads it (urllib3), and must agree with
        # urllib.parse: a Location such as "http://other\\@target/" reads differently in the
        # two, so it is treated as another site. The client gets back the URL checked here.
        if checked is None or client_host(checked) not in allowed or host(checked) != client_host(checked):
            resp.wafmap_offsite = where
            return None
        return checked

    session.get_redirect_target = get_redirect_target
    try:
        yield
    finally:
        del session.get_redirect_target
