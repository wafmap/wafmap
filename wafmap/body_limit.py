# wafmap/body_limit.py
"""
A limit on how much of a response body a test run reads.

A verdict needs the status, the headers and the start of the body (block pages and application
errors are matched in text near the top). The HTTP library, left alone, reads every body to its
end, so a site that answers with a very large or endless body would cost the run its memory and
its time. bounded_bodies() stops reading at MAX_READ_BYTES, counted after decompression, so a
small compressed body that unpacks to a huge one is cut as well. A gzip or deflate body is unpacked
here, a piece at a time, and not by the HTTP library: its older versions unpack a body compressed
twice all at once, and its newer ones keep reading a compressed body that never unpacks to
anything without handing back control, so neither limit would hold. A body compressed more than
once with a coding that is not unpacked here is kept as it was sent, for the same reason.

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
import re
import time
import zlib
from contextlib import contextmanager
from typing import Iterator, Optional

import requests
import urllib3

MAX_READ_BYTES = 1024 * 1024
_CHUNK = 16 * 1024
_SURROGATE = re.compile("[\ud800-\udfff]")
_UNPACKED_HERE = {"gzip", "x-gzip", "deflate"}
MAX_CODINGS = 5  # how many times over a body may be compressed


def clean_text(value: str) -> str:
    """`value` with each unpaired surrogate replaced by U+FFFD. A site can name a character set
    that decodes to one (`unicode_escape`, `utf-7`), and no terminal or file can take it."""
    return _SURROGATE.sub("\ufffd", value) if _SURROGATE.search(value) else value


def text(response) -> str:
    """The response's body as text, whatever character set the site names. One that isn't a text
    encoding (`undefined`, `idna`) raises on decoding: the body is then read as UTF-8, with what
    doesn't fit replaced, instead of the run ending on it."""
    try:
        value = response.text or ""
    except (LookupError, ValueError):  # UnicodeError is a ValueError
        value = (response.content or b"").decode("utf-8", "replace")
    return clean_text(value)


def body_seconds(timeout) -> Optional[float]:
    """The time a whole body gets, from a request's timeout: the number itself, or the read part
    of a (connect, read) pair. None, for no limit, when there is no usable number."""
    if isinstance(timeout, tuple) and len(timeout) == 2:
        timeout = timeout[1]
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        return None
    return float(timeout)


def _codings(value: str) -> list:
    """The codings a Content-Encoding value names, in the order they were applied."""
    return [c for c in (part.strip().lower() for part in value.split(",")) if c and c != "identity"]


def _unpacked(pieces: Iterator[bytes], coding: str, size: int) -> Iterator[bytes]:
    """`pieces` with one gzip or deflate layer taken off, at most `size` bytes at a time, so a
    small piece that unpacks to a very large one is never held whole. A piece that unpacks to
    nothing comes out as an empty one: the reader gets control back and can stop for time."""
    gzip = coding != "deflate"

    def fresh(raw_deflate: bool = False):
        return zlib.decompressobj(-zlib.MAX_WBITS if raw_deflate else zlib.MAX_WBITS + (16 if gzip else 0))

    unpack, started, members = fresh(), False, 0
    for data in pieces:
        produced = False
        while True:
            if unpack.eof:  # gzip members can follow one another; anything else after the end is dropped
                if not data or not gzip:
                    break
                unpack, members = fresh(), members + 1
            try:
                out = unpack.decompress(data, size)
            except zlib.error as exc:
                if not gzip and not started:  # deflate sent without its zlib header, as some servers do
                    unpack, started = fresh(raw_deflate=True), True
                    continue
                if members:  # what follows a complete gzip member isn't another one: dropped
                    return
                raise requests.exceptions.ContentDecodingError(exc) from exc
            started = True
            data = unpack.unused_data if unpack.eof else unpack.unconsumed_tail
            if out:  # and asked again, also with nothing new to give: more can be waiting inside
                produced = True
                yield out
            elif not unpack.eof:
                break  # everything given was taken in: more is needed
        if not produced:
            yield b""


def arriving(response, size: int = _CHUNK) -> Iterator[bytes]:
    """The response's body, decompressed, in pieces of at most `size` bytes as they arrive: a
    piece is returned as soon as there is one, without waiting for `size` bytes, and is empty
    when compressed bytes arrived that unpack to nothing yet. Errors are the ones
    response.iter_content() raises. Stopping before the end closes the connection, which has
    the rest of the body on it; close() the generator to do that at once. Falls back to
    iter_content(), which waits for full pieces, when the HTTP library can't do this."""
    raw = getattr(response, "raw", None)
    read1 = getattr(raw, "read1", None)
    if getattr(response, "_content_consumed", False):
        yield from response.iter_content(size)
        return
    # Who unpacks the body is settled from the whole list of codings, before anything is read.
    # gzip and deflate layers come off here. One coding of another kind (br, zstd) is left to the
    # HTTP library, and only when the header names nothing else. Any other list is never left to
    # the HTTP library: its older versions read a name they don't know as deflate and unpack every
    # layer at once, so a "gzip, gzip, anything" or "br, identity, identity" body would get past
    # the limit. That body is kept as it was sent.
    # The list is judged as the HTTP library reads it: from its own copy of the header, where
    # "identity" and an empty item count as items too (it would read each as deflate).
    listed = ""
    if isinstance(raw, urllib3.response.HTTPResponse):
        listed = str(getattr(raw, "headers", {}).get("content-encoding") or "")
    codings = _codings(listed)
    here = bool(codings) and all(c in _UNPACKED_HERE for c in codings)
    kept_as_sent = not here and "," in listed
    if len(codings) > MAX_CODINGS:
        response._content_consumed = True
        raw.close()
        raise requests.exceptions.ContentDecodingError(f"the body is compressed {len(codings)} times over")
    if not here and not kept_as_sent and not callable(read1):
        yield from response.iter_content(size)
        return
    state = {"ended": False}

    def as_sent() -> Iterator[bytes]:
        """The body's bytes as the site sent them, or unpacked by the HTTP library."""
        while True:
            if callable(read1):
                piece = read1(size, decode_content=not here and not kept_as_sent)
            else:  # an HTTP library without read1: full pieces, so only the size limit applies
                piece = raw.read(size, decode_content=False)
            if not piece:
                state["ended"] = True
                return
            yield piece

    pieces = as_sent()
    if here:
        for coding in reversed(codings):  # the last one applied comes off first
            pieces = _unpacked(pieces, coding, size)
    try:
        yield from pieces
    except urllib3.exceptions.ProtocolError as exc:
        raise requests.exceptions.ChunkedEncodingError(exc) from exc
    except urllib3.exceptions.DecodeError as exc:
        raise requests.exceptions.ContentDecodingError(exc) from exc
    except urllib3.exceptions.ReadTimeoutError as exc:  # the body stopped arriving: a timeout
        raise requests.exceptions.ReadTimeout(exc) from exc
    except urllib3.exceptions.SSLError as exc:
        raise requests.exceptions.SSLError(exc) from exc
    finally:
        response._content_consumed = True
        if not state["ended"]:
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
