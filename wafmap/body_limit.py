# wafmap/body_limit.py
"""
A limit on how much of a response body a test run reads.

A verdict needs the status, the headers and the start of the body (block pages and application
errors are matched in text near the top). The HTTP library, left alone, reads every body to its
end, so a site that answers with a very large or endless body would cost the run its memory and
its time. bounded_bodies() stops reading at MAX_READ_BYTES, counted after decompression, so a
small compressed body that unpacks to a huge one is cut as well.

A body can also be slow instead of large: a site that sends a byte every few seconds never trips
the timeout, which only counts the wait for the next byte. So a body is given as long as the
request's timeout in all, and what has arrived by then is what is kept. That needs the body as it
arrives and not in filled blocks, which urllib3 offers from 2.1 on (read1); with an older urllib3
only the size limit applies.

It applies to every response of the session while active, redirect hops included, and leaves
alone a response whose body the caller reads itself (stream=True, as `discover` does with its own
smaller limit) or that was already read. A redirect is the exception: the HTTP library reads its
body to the end before it goes on, also with stream=True, so that body is always limited.

This module prints nothing.
"""
import time
from contextlib import contextmanager
from typing import Iterator, Optional

import requests
import urllib3

MAX_READ_BYTES = 1024 * 1024
_CHUNK = 16 * 1024


def body_seconds(timeout) -> Optional[float]:
    """The time a whole body gets, from a request's timeout: the number itself, or the read part
    of a (connect, read) pair. None, for no limit, when there is no usable number."""
    if isinstance(timeout, tuple) and len(timeout) == 2:
        timeout = timeout[1]
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        return None
    return float(timeout)


def arriving(response, size: int = _CHUNK) -> Iterator[bytes]:
    """The response's body, decompressed, in pieces of at most `size` bytes as they arrive: a
    piece is returned as soon as there is one, without waiting for `size` bytes. Errors are the
    ones response.iter_content() raises. Stopping before the end closes the connection, which has
    the rest of the body on it; close() the generator to do that at once. Falls back to
    iter_content(), which waits for full pieces, when the HTTP library can't do this."""
    raw = getattr(response, "raw", None)
    read1 = getattr(raw, "read1", None)
    if not callable(read1) or getattr(response, "_content_consumed", False):
        yield from response.iter_content(size)
        return
    ended = False
    try:
        while True:
            piece = read1(size, decode_content=True)
            if not piece:
                ended = True
                break
            yield piece
    except urllib3.exceptions.ProtocolError as exc:
        raise requests.exceptions.ChunkedEncodingError(exc) from exc
    except urllib3.exceptions.DecodeError as exc:
        raise requests.exceptions.ContentDecodingError(exc) from exc
    except urllib3.exceptions.ReadTimeoutError as exc:
        raise requests.exceptions.ConnectionError(exc) from exc
    except urllib3.exceptions.SSLError as exc:
        raise requests.exceptions.SSLError(exc) from exc
    finally:
        response._content_consumed = True
        if not ended:
            raw.close()


def read_bounded(response, limit: int = MAX_READ_BYTES, seconds: Optional[float] = None) -> bool:
    """Read at most `limit` bytes of the response's body into it, for at most `seconds` when given
    (counted from this call; one more wait for a piece can come on top). True if the body was cut
    short; the caller then closes the connection, which can't be used again. A read error is
    raised to the caller, as it is without a limit."""
    chunks, size, cut = [], 0, False
    deadline = time.monotonic() + seconds if seconds else None
    pieces = arriving(response)
    try:
        for chunk in pieces:
            chunks.append(chunk)
            size += len(chunk)
            if size >= limit:
                cut = True
                break
            if deadline is not None and time.monotonic() >= deadline:
                cut = True
                response.wafmap_slow = True
                break
    finally:
        pieces.close()
    response._content = b"".join(chunks)[:limit]
    response._content_consumed = True
    if cut:
        response.wafmap_truncated = True
    return cut


def _read_redirect(response, limit: int, seconds: Optional[float]) -> None:
    """read_bounded() for a redirect inside a streamed request. Only its headers are needed to go
    on, so a body that can't be read is left empty instead of ending the request."""
    try:
        cut = read_bounded(response, limit, seconds)
    except requests.RequestException:
        response._content, response._content_consumed, cut = b"", True, True
    if cut:
        response.close()


@contextmanager
def bounded_bodies(session, limit: int = MAX_READ_BYTES):
    """While active, at most `limit` bytes of each response body are read, for at most as long as
    the request's timeout; the rest is dropped and its connection closed. A response cut short
    carries `wafmap_truncated = True`, and `wafmap_slow = True` when time was the reason."""
    hooks = getattr(session, "hooks", None)
    if not isinstance(hooks, dict) or not isinstance(hooks.get("response"), list):  # a test double
        yield
        return

    def cap(response, *args, **kwargs):
        if getattr(response, "_content_consumed", True):
            return response
        seconds = body_seconds(kwargs.get("timeout"))
        if kwargs.get("stream"):
            if response.is_redirect:
                _read_redirect(response, limit, seconds)
        elif read_bounded(response, limit, seconds):
            response.close()  # the rest is never read, so this connection can't be used again
        return response

    hooks["response"].append(cap)
    try:
        yield
    finally:
        if cap in hooks["response"]:
            hooks["response"].remove(cap)
