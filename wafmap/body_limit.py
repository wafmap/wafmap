# wafmap/body_limit.py
"""
A limit on how much of a response body a test run reads.

A verdict needs the status, the headers and the start of the body (block pages and application
errors are matched in text near the top). The HTTP library, left alone, reads every body to its
end, so a site that answers with a very large or endless body would cost the run its memory and
its time. bounded_bodies() stops reading at MAX_READ_BYTES, counted after decompression, so a
small compressed body that unpacks to a huge one is cut as well.

It applies to every response of the session while active, redirect hops included, and leaves
alone a response whose body the caller reads itself (stream=True, as `discover` does with its own
smaller limit) or that was already read.

This module prints nothing.
"""
from contextlib import contextmanager

MAX_READ_BYTES = 1024 * 1024
_CHUNK = 16 * 1024


def read_bounded(response, limit: int = MAX_READ_BYTES) -> bool:
    """Read at most `limit` bytes of the response's body into it. True if the body was cut short;
    the caller then closes the connection, which can't be used again. A read error is raised to
    the caller, as it is without a limit."""
    chunks, size, cut = [], 0, False
    for chunk in response.iter_content(_CHUNK):
        chunks.append(chunk)
        size += len(chunk)
        if size >= limit:
            cut = True
            break
    response._content = b"".join(chunks)[:limit]
    response._content_consumed = True
    if cut:
        response.wafmap_truncated = True
    return cut


@contextmanager
def bounded_bodies(session, limit: int = MAX_READ_BYTES):
    """While active, at most `limit` bytes of each response body are read; the rest is dropped and
    its connection closed. A response cut short carries `wafmap_truncated = True`."""
    hooks = getattr(session, "hooks", None)
    if not isinstance(hooks, dict) or not isinstance(hooks.get("response"), list):  # a test double
        yield
        return

    def cap(response, *args, **kwargs):
        if kwargs.get("stream") or getattr(response, "_content_consumed", True):
            return response
        if read_bounded(response, limit):
            response.close()  # the rest is never read, so this connection can't be used again
        return response

    hooks["response"].append(cap)
    try:
        yield
    finally:
        if cap in hooks["response"]:
            hooks["response"].remove(cap)
