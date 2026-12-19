"""
Sending a request's exact bytes (1.4.0, for signatures --evasion).

requests and urllib3 rewrite a request target before sending it: `%u0027` becomes `%25u0027`,
`%2e` becomes `%2E` (and `.` in a path), invalid escapes are re-encoded and `..` segments are
removed. An evasion variant sent that way would test something else. A trial before 1.4.0
(16 December 2026) chose this: a requests transport adapter that sends through `http.client`
(the standard library's public API).

The adapter is mounted on the session *below* `session.send`, so everything wafmap wraps around
sending still applies: `-H`/`--cookie` only to the target (request_options), the redirect scope
(signature_tests.redirects_within) and response hooks. Only requests marked with `mark_exact()`
take this path; every other request goes to the adapter that was mounted before.

What it keeps: TLS certificate and host name checks (never turned off; a CA bundle path such as
REQUESTS_CA_BUNDLE works), `http://` proxies (absolute-form targets, CONNECT for HTTPS, proxy
credentials), timeouts, and requests' own exception types, so callers classify failures the same
way. What it can't do: an `https://` proxy (TLS to the proxy itself); `can_send_exactly()` says
so before anything is sent. Each request uses its own connection.

The TLS setup is urllib3's own (`_tls_context`), the one every other request of the run gets, so
the site sees the same TLS client hello from a variant as from the signature run. Some WAFs and
bot managers score a client by that hello; a variant sent with another one could be held, or let
through, for the hello and not for what the variant changed.
"""
import http.client
import os
import ssl
import urllib.parse
from contextlib import contextmanager
from typing import Optional

import requests
from requests.adapters import BaseAdapter, HTTPAdapter
from requests.utils import select_proxy

from wafmap import body_limit

try:
    from urllib3 import HTTPResponse
    from urllib3._collections import HTTPHeaderDict
except ImportError:  # pragma: no cover - very old urllib3 layouts
    from urllib3.response import HTTPResponse  # type: ignore
    from urllib3._collections import HTTPHeaderDict  # type: ignore
from urllib3.util.ssl_ import create_urllib3_context

try:
    from urllib3.util.ssl_ import ALPN_PROTOCOLS
except ImportError:  # pragma: no cover - urllib3 has had it since 1.26
    ALPN_PROTOCOLS = ["http/1.1"]

EXACT_ATTR = "wafmap_exact"


def mark_exact(prepared: requests.PreparedRequest) -> requests.PreparedRequest:
    """Send this prepared request's URL and body exactly as set (after mounting with exact_sending)."""
    setattr(prepared, EXACT_ATTR, True)
    return prepared


def can_send_exactly(url: str, proxies: Optional[dict]) -> bool:
    """False when the request would go through an https:// proxy, which this path can't use."""
    proxy = select_proxy(url, proxies or {})
    return not proxy or urllib.parse.urlsplit(proxy).scheme == "http"


def _timeouts(timeout):
    if isinstance(timeout, tuple):
        return timeout
    return timeout, timeout


def _cafile(verify) -> Optional[str]:
    if isinstance(verify, str):
        return verify
    try:
        import certifi

        return certifi.where()
    except ImportError:  # pragma: no cover - requests depends on certifi
        return None


def tls_settings() -> ssl.SSLContext:
    """
    The TLS settings urllib3 gives a connection, ALPN included: everything that shapes the TLS
    client hello. Built by urllib3's own function, not copied, so the two can't drift apart;
    tests/test_exact_send_tls.py compares the hello each path really sends. No CA certificates are
    loaded here (they don't change the hello): `_tls_context` adds them for a real connection.
    """
    context = create_urllib3_context()
    try:
        context.set_alpn_protocols(ALPN_PROTOCOLS)  # urllib3 sets it when it wraps the socket
    except NotImplementedError:  # pragma: no cover - a TLS library without ALPN; urllib3 skips it too
        pass
    return context


def _tls_context(cafile: Optional[str]) -> ssl.SSLContext:
    """`tls_settings()` for a real connection: certificate and host name checks always on."""
    context = tls_settings()
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True  # urllib3 1.26 leaves it off and checks the name itself
    if cafile and os.path.isdir(cafile):  # requests accepts a folder of CA certificates too
        context.load_verify_locations(capath=cafile)
    elif cafile:
        context.load_verify_locations(cafile=cafile)
    else:
        context.load_default_certs()
    return context


class ExactAdapter(BaseAdapter):
    """Sends marked requests through http.client; hands every other request to `delegate`."""

    def __init__(self, delegate: BaseAdapter):
        super().__init__()
        self.delegate = delegate
        self._proxy_headers = HTTPAdapter().proxy_headers  # Proxy-Authorization from the proxy URL

    def close(self):
        self.delegate.close()

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        if not getattr(request, EXACT_ATTR, False):
            return self.delegate.send(request, stream=stream, timeout=timeout, verify=verify, cert=cert,
                                      proxies=proxies)
        parts = urllib.parse.urlsplit(request.url)
        https = parts.scheme == "https"
        host, port = parts.hostname, parts.port or (443 if https else 80)
        origin = f"{parts.scheme}://{parts.netloc}"
        target = request.url[len(origin):] or "/"
        # Never user:password@ from the URL in Host or a proxy's request line.
        host_header = parts.netloc.rpartition("@")[2]
        bare_origin = f"{parts.scheme}://{host_header}"
        connect, read = _timeouts(timeout)
        proxy = select_proxy(request.url, proxies or {})
        context = None
        if https:
            if verify is False:  # wafmap never turns certificate checks off, and this path can't either
                raise requests.exceptions.SSLError("certificate checks can't be turned off", request=request)
            cafile = _cafile(verify)
            try:
                context = _tls_context(cafile)
                if cert:
                    context.load_cert_chain(*(cert if isinstance(cert, tuple) else (cert,)))
            except OSError as exc:  # ssl.SSLError is an OSError too
                raise requests.exceptions.RequestException(
                    f"the CA certificates or client certificate can't be read ({exc})", request=request) from exc
        proxy_headers = {}
        if proxy:
            p = urllib.parse.urlsplit(proxy)
            if p.scheme != "http":
                raise requests.exceptions.InvalidProxyURL("exact sending works through http:// proxies only",
                                                          request=request)
            proxy_headers = self._proxy_headers(proxy)
            if https:
                conn = http.client.HTTPSConnection(p.hostname, p.port or 80, context=context, timeout=connect)
                conn.set_tunnel(host, port, headers=proxy_headers)
            else:
                conn = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=connect)
                target = bare_origin + target  # absolute form, to the proxy
        elif https:
            conn = http.client.HTTPSConnection(host, port, context=context, timeout=connect)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=connect)
        phase = "connect"
        try:
            conn.connect()
            phase = "send"
            conn.putrequest(request.method, target, skip_host=True, skip_accept_encoding=True)
            if not any(name.lower() == "host" for name in request.headers):
                conn.putheader("Host", host_header)
            for name, value in request.headers.items():
                conn.putheader(name, value)
            if proxy and not https:
                for name, value in proxy_headers.items():
                    conn.putheader(name, value)
            body = request.body
            conn.endheaders(body.encode("utf-8") if isinstance(body, str) else body)
            conn.sock.settimeout(read)
            phase = "read"
            raw = conn.getresponse()
        except ssl.SSLError as exc:
            conn.close()
            raise requests.exceptions.SSLError(exc, request=request) from exc
        except TimeoutError as exc:  # socket.timeout is TimeoutError since Python 3.10
            conn.close()
            if phase == "connect":
                raise requests.exceptions.ConnectTimeout(exc, request=request) from exc
            raise requests.exceptions.ReadTimeout(exc, request=request) from exc
        except OSError as exc:
            conn.close()
            if proxy and phase == "connect":
                raise requests.exceptions.ProxyError(exc, request=request) from exc
            raise requests.exceptions.ConnectionError(exc, request=request) from exc
        except http.client.HTTPException as exc:
            conn.close()
            raise requests.exceptions.ConnectionError(exc, request=request) from exc
        # enforce_content_length is urllib3 2's default; urllib3 1.26 needs it said, or a body shorter
        # than its Content-Length reads as complete.
        resp = HTTPResponse(body=raw, headers=HTTPHeaderDict(raw.getheaders()), status=raw.status,
                            reason=raw.reason, preload_content=False, decode_content=True,
                            original_response=raw, enforce_content_length=True)
        response = HTTPAdapter.build_response(self, request, resp)
        try:
            if not stream:
                # Read now (up to the limit every test request has), then close: each exact request
                # has its own connection.
                body_limit.read_bounded(response, seconds=body_limit.body_seconds(timeout))
        except requests.RequestException as exc:
            conn.close()
            if isinstance(exc, requests.ConnectionError):  # what requests raises for a body cut short
                raise requests.exceptions.ChunkedEncodingError(exc, request=request) from exc
            raise
        except (OSError, http.client.HTTPException) as exc:
            # The status line and headers came: a body that breaks off is an error, never a drop
            # (a dropped connection is how some WAFs block). requests raises the same.
            conn.close()
            raise requests.exceptions.ChunkedEncodingError(exc, request=request) from exc
        finally:
            if not stream:
                conn.close()
        return response


@contextmanager
def exact_sending(session: requests.Session):
    """While active, requests marked with mark_exact() are sent byte for byte; others as before."""
    saved = dict(session.adapters)
    try:
        for prefix in ("https://", "http://"):
            session.mount(prefix, ExactAdapter(session.get_adapter(prefix)))
        yield session
    finally:
        session.adapters.clear()
        for prefix, adapter in saved.items():
            session.adapters[prefix] = adapter
